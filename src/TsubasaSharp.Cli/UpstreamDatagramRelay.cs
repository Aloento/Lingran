using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.UpstreamStreams;

namespace TsubasaSharp.Cli;

/// <summary>
/// Carries one public upstream datagram stream (<c>udp:</c> target) to a connected UDP socket.
/// Target-to-stream datagrams preserve boundaries and never become reliable bytes. The stream
/// ends cleanly when either side closes; DNS or socket setup failures reset the stream.
/// </summary>
internal static class UpstreamDatagramRelay
{
    private const int IdleTimeoutMilliseconds = 120_000;

    public static async Task RunAsync(StreamChannel channel, string host, int port, int maxDatagramSize, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(channel);
        if (port is < 1 or > 65535 || maxDatagramSize <= 0)
        {
            TryReset(channel);
            return;
        }
        Socket? socket = null;
        try
        {
            IPAddress address;
            if (!IPAddress.TryParse(host, out address!))
            {
                IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                address = addresses.FirstOrDefault(static a => a.AddressFamily == AddressFamily.InterNetwork)
                    ?? addresses.FirstOrDefault()
                    ?? throw new SocketException((int)SocketError.HostNotFound);
            }
            socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(new IPEndPoint(address, port));
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is SocketException or ArgumentException or IOException or InvalidOperationException)
        {
            socket?.Dispose();
            TryReset(channel);
            CliLog.Info("relay", $"udp stream target={host}:{port} unavailable: {ex.Message}");
            return;
        }

        long lastActivity = Stopwatch.GetTimestamp();
        using Socket connected = socket;
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task targetToStream = PumpTargetToStreamAsync(connected, channel, maxDatagramSize, abort.Token, () => Volatile.Write(ref lastActivity, Stopwatch.GetTimestamp()));
        Task streamToTarget = PumpStreamToTargetAsync(channel, connected, abort.Token, () => Volatile.Write(ref lastActivity, Stopwatch.GetTimestamp()));
        Task idle = WatchIdleAsync(abort.Token, () => Volatile.Read(ref lastActivity));
        try
        {
            await Task.WhenAny(targetToStream, streamToTarget, idle).ConfigureAwait(false);
        }
        finally
        {
            try { abort.Cancel(); } catch (ObjectDisposedException) { }
            try { connected.Dispose(); } catch (ObjectDisposedException) { }
            try { channel.CompleteWrites(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
            try { await Task.WhenAll(targetToStream, streamToTarget, idle).ConfigureAwait(false); }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException) { }
        }
    }

    private static async Task PumpTargetToStreamAsync(Socket socket, StreamChannel channel, int maxDatagramSize, CancellationToken ct, Action markActivity)
    {
        byte[] buffer = GC.AllocateUninitializedArray<byte>(maxDatagramSize + 1);
        while (!ct.IsCancellationRequested)
        {
            int read = await socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, ct).ConfigureAwait(false);
            markActivity();
            if (read > maxDatagramSize) continue;
            try
            {
                channel.SendDatagram(buffer.AsMemory(0, read));
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private static async Task PumpStreamToTargetAsync(StreamChannel channel, Socket socket, CancellationToken ct, Action markActivity)
    {
        while (true)
        {
            byte[]? payload = await channel.ReadDatagramAsync(ct).ConfigureAwait(false);
            if (payload is null) return;
            markActivity();
            try
            {
                await socket.SendAsync(payload.AsMemory(), SocketFlags.None, ct).ConfigureAwait(false);
            }
            catch (SocketException)
            {
                // A target that refuses one datagram does not tear down the UDP association.
            }
        }
    }

    private static async Task WatchIdleAsync(CancellationToken ct, Func<long> lastActivity)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(1_000, ct).ConfigureAwait(false);
            if (Stopwatch.GetElapsedTime(lastActivity()).TotalMilliseconds >= IdleTimeoutMilliseconds) return;
        }
    }

    private static void TryReset(StreamChannel channel)
    {
        try { channel.Reset(StreamResetCodes.DialFailed); }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
    }
}
