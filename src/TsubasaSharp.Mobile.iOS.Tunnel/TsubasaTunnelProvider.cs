using System.Text;
using Foundation;
using NetworkExtension;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.iOS.Core;

namespace TsubasaSharp.Mobile.iOS.Tunnel;

/// <summary>
/// NEPacketTunnelProvider app extension for Tsubasa-Sharp. It is the process that owns the packet
/// tunnel: IosTunnelSession drives the shared L3QuicTunClient adapter, which negotiates an L3 OFFER,
/// applies NEPacketTunnelNetworkSettings, binds the PacketTunnelFlowDevice before CONFIRM, and clears
/// settings on stop. No raw TUN fd exists on iOS. The provider is fail-closed until the shared L3
/// configuration path supplies an IL3TunClient through <see cref="ConfigureClientFactory"/>; with no
/// configured client, startTunnel completes with an error and never reports success or applies routes.
/// This type is intended to be packaged and run inside an Apple-provisioned Network Extension; that
/// device runtime is not verified by the managed unit tests or a simulator build.
/// </summary>
[Register("TsubasaTunnelProvider")]
public sealed class TsubasaTunnelProvider : NEPacketTunnelProvider
{
    private const string ErrorDomain = "to.aloen.tsubasasharp.tunnel";
    private static Func<IL3TunClient?>? _clientFactory;
    private IosTunnelSession? _session;
    private IosTunnelStatus _status = new(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage);

    /// <summary>
    /// Installs the factory that returns the configured shared L3 client for a new tunnel start.
    /// The extension process starts with no factory, so it stays fail-closed until configuration is
    /// wired. Passing null removes the factory again. This static hook is process-local to the
    /// extension and is not a substitute for shared configuration provisioning.
    /// </summary>
    public static void ConfigureClientFactory(Func<IL3TunClient?>? clientFactory) =>
        Volatile.Write(ref _clientFactory, clientFactory);

    /// <summary>Latest non-secret provider status (diagnostics / app message replies).</summary>
    public IosTunnelStatus Status => Volatile.Read(ref _status);

    /// <summary>Begin a tunnel start when NetworkExtension requests it.</summary>
    public override void StartTunnel(NSDictionary<NSString, NSObject>? options, Action<NSError> completionHandler)
    {
        ArgumentNullException.ThrowIfNull(completionHandler);
        Action<NSError> complete = completionHandler;
        var session = new IosTunnelSession(new NetworkExtensionTunnelPlatform(this, OnStatusPublished));
        if (Interlocked.CompareExchange(ref _session, session, null) is not null)
        {
            complete(CreateError("A tunnel session is already active in this provider."));
            return;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                await session.StartAsync(CreateConfiguredClient, CancellationToken.None).ConfigureAwait(false);
                // NetworkExtension expects nil on success. The session only returns after settings
                // were accepted, the packet-flow device was bound and CONFIRM succeeded.
                complete(null!);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                // Never call completionHandler(nil) after a failed start; the system tears the tunnel down.
                complete(CreateError(exception.Message));
            }
        });
    }

    /// <summary>Stop a tunnel at NetworkExtension's request and clear settings/client state.</summary>
    public override void StopTunnel(NEProviderStopReason reason, Action? completionHandler)
    {
        ArgumentNullException.ThrowIfNull(completionHandler);
        Action complete = completionHandler!;
        IosTunnelSession? session = Interlocked.Exchange(ref _session, null);
        _ = Task.Run(async () =>
        {
            try
            {
                if (session is not null)
                {
                    await session.StopAsync("Provider stopped: " + reason, CancellationToken.None).ConfigureAwait(false);
                    await session.DisposeAsync().ConfigureAwait(false);
                }
                OnStatusPublished(new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage));
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                OnStatusPublished(new IosTunnelStatus(IosTunnelPhase.Faulted, "Tunnel stop failed: " + exception.Message));
            }
            finally
            {
                complete();
            }
        });
    }

    /// <summary>
    /// Re-applies the active lease's network settings and toggles NETunnelProvider.Reasserting.
    /// Exposed to the containing app through the "reassert" provider message; the OS path-change
    /// integration is intentionally not assumed here because this provider does not monitor paths.
    /// </summary>
    public async ValueTask ReassertAsync(CancellationToken cancellationToken = default)
    {
        IosTunnelSession? session = Volatile.Read(ref _session);
        if (session is null) throw new InvalidOperationException("No active iOS tunnel session.");
        await session.ReassertAsync("Reassert requested by the containing app.", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Small UTF-8 control channel used by the containing app (status, reassert).</summary>
    public override void HandleAppMessage(NSData message, Action<NSData>? completionHandler)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(completionHandler);
        Action<NSData> reply = completionHandler!;
        string command = Encoding.UTF8.GetString(message.ToArray()).Trim();
        if (command == "status")
        {
            Reply(reply, FormatStatus(Status));
            return;
        }
        if (command == "reassert")
        {
            IosTunnelSession? session = Volatile.Read(ref _session);
            _ = Task.Run(async () =>
            {
                string replyText;
                try
                {
                    if (session is null)
                    {
                        replyText = "error:not-running";
                    }
                    else
                    {
                        await session.ReassertAsync("Reassert requested by the containing app.").ConfigureAwait(false);
                        replyText = "ok";
                    }
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    replyText = "error:" + exception.Message;
                }
                Reply(reply, replyText);
            });
            return;
        }
        Reply(reply, "error:unsupported-command");
    }

    private static IL3TunClient? CreateConfiguredClient()
    {
        Func<IL3TunClient?>? factory = Volatile.Read(ref _clientFactory);
        return factory?.Invoke();
    }

    private void OnStatusPublished(IosTunnelStatus status) => Volatile.Write(ref _status, status);

    private static string FormatStatus(IosTunnelStatus status) =>
        status.Phase.ToString().ToLowerInvariant() + "|" + status.Message;

    private static void Reply(Action<NSData> completionHandler, string text) =>
        completionHandler(NSData.FromArray(Encoding.UTF8.GetBytes(text)));

    private static NSError CreateError(string message)
    {
        NSDictionary userInfo = NSDictionary.FromObjectsAndKeys(
            [new NSString(message)],
            [NSError.LocalizedDescriptionKey]);
        return NSError.FromDomain(new NSString(ErrorDomain), 1, userInfo);
    }
}