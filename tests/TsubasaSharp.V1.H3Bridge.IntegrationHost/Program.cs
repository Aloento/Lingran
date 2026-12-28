using System.Security.Cryptography;
using System.Text.Json;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.H3Bridge;

namespace TsubasaSharp.V1.H3Bridge.IntegrationHost;

/// <summary>
/// Loopback-only integration host for real Go edge to .NET bridge interoperability tests.
/// It issues one ephemeral synthetic bearer token, starts the real introspection endpoint
/// and fabric listener, and echoes authenticated opaque lane datagrams without logging them.
/// </summary>
internal static class Program
{
    private const int ExpectedMaxDatagramPayload = 1200;

    public static async Task<int> Main()
    {
        byte[]? key = null;
        IssuedBearerToken? issued = null;
        FabricListener? fabric = null;
        BearerIntrospectionServer? introspection = null;
        try
        {
            var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
            key = H3LocalTrust.GenerateKey();
            var trust = new H3LocalTrust(key);
            issued = await tokens.IssueAsync("synthetic-h3-local-trust-integration").ConfigureAwait(false);
            string bearer = issued.RevealSecret();
            string subject = issued.DeviceId.ToString("D");
            string tokenId = issued.TokenId.ToString("D");
            var lanes = new EchoLaneHandler();
            lanes.Allow(subject, tokenId);
            fabric = new FabricListener(lanes, trust);
            introspection = new BearerIntrospectionServer(tokens, trust);
            await fabric.StartAsync().ConfigureAwait(false);
            await introspection.StartAsync().ConfigureAwait(false);
            Uri endpoint = introspection.Endpoint
                ?? throw new InvalidOperationException("The introspection endpoint did not report an address.");

            // This line goes only to the test parent over a private pipe. The token and key are
            // ephemeral, loopback-only, and must never be written to repository files or logs.
            var ready = new
            {
                key = H3LocalTrust.EncodeBase64Url(key),
                bearer,
                subject,
                tokenId,
                introspection = endpoint.AbsoluteUri,
                fabric = $"127.0.0.1:{fabric.BoundPort}",
            };
            Console.Out.WriteLine(JsonSerializer.Serialize(ready));
            Console.Out.Flush();

            using var stopping = new CancellationTokenSource();
            ConsoleCancelEventHandler onCancel = (_, args) =>
            {
                args.Cancel = true;
                stopping.Cancel();
            };
            Console.CancelKeyPress += onCancel;
            try
            {
                while (true)
                {
                    string? line;
                    try
                    {
                        line = await Console.In.ReadLineAsync(stopping.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (stopping.IsCancellationRequested)
                    {
                        break;
                    }

                    if (line is null || string.Equals(line, "stop", StringComparison.Ordinal))
                    {
                        break;
                    }

                    if (string.Equals(line, "revoke", StringComparison.Ordinal))
                    {
                        bool revoked = await tokens.RevokeAsync(issued.TokenId).ConfigureAwait(false);
                        SendAck(new Dictionary<string, object?> { ["command"] = "revoke", ["ok"] = revoked });
                    }
                    else if (string.Equals(line, "rotate", StringComparison.Ordinal))
                    {
                        BearerTokenRotationResult rotation = await tokens.RotateAsync(issued.TokenId).ConfigureAwait(false);
                        if (rotation.Succeeded && rotation.Issued is { } successor)
                        {
                            IssuedBearerToken previous = issued;
                            issued = successor;
                            previous.Dispose();
                            string nextSubject = successor.DeviceId.ToString("D");
                            string nextTokenId = successor.TokenId.ToString("D");
                            lanes.Allow(nextSubject, nextTokenId);
                            SendAck(new Dictionary<string, object?>
                            {
                                ["command"] = "rotate", ["ok"] = true, ["bearer"] = successor.RevealSecret(),
                                ["subject"] = nextSubject, ["tokenId"] = nextTokenId,
                            });
                        }
                        else
                        {
                            SendAck(new Dictionary<string, object?> { ["command"] = "rotate", ["ok"] = false });
                        }
                    }
                    else if (line.StartsWith("issue ", StringComparison.Ordinal))
                    {
                        if (int.TryParse(line.AsSpan("issue ".Length), out int lifetimeMs) && lifetimeMs is >= 200 and <= 600000)
                        {
                            IssuedBearerToken fresh = await tokens.IssueAsync("synthetic-h3-local-trust-dynamic", TimeSpan.FromMilliseconds(lifetimeMs)).ConfigureAwait(false);
                            IssuedBearerToken previous = issued;
                            issued = fresh;
                            previous.Dispose();
                            string nextSubject = fresh.DeviceId.ToString("D");
                            string nextTokenId = fresh.TokenId.ToString("D");
                            lanes.Allow(nextSubject, nextTokenId);
                            SendAck(new Dictionary<string, object?>
                            {
                                ["command"] = "issue", ["ok"] = true, ["bearer"] = fresh.RevealSecret(),
                                ["subject"] = nextSubject, ["tokenId"] = nextTokenId, ["lifetimeMs"] = lifetimeMs,
                            });
                        }
                        else
                        {
                            SendAck(new Dictionary<string, object?> { ["command"] = "issue", ["ok"] = false });
                        }
                    }
                    else
                    {
                        SendAck(new Dictionary<string, object?> { ["command"] = "unknown", ["ok"] = false });
                    }
                }
            }
            finally
            {
                Console.CancelKeyPress -= onCancel;
            }

            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine($"integration host failed: {exception.GetType().Name}: {exception.Message}");
            return 1;
        }
        finally
        {
            if (introspection is not null)
            {
                try
                {
                    await introspection.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }

            if (fabric is not null)
            {
                try
                {
                    await fabric.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }

            issued?.Dispose();
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    private sealed class EchoLaneHandler : IFabricLaneHandler
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, string> _subjectsByTokenId = new(StringComparer.Ordinal);

        public void Allow(string subject, string tokenId)
        {
            lock (_gate)
            {
                _subjectsByTokenId[tokenId] = subject;
            }
        }

        private bool Allows(string subject, string tokenId)
        {
            lock (_gate)
            {
                return _subjectsByTokenId.TryGetValue(tokenId, out string? allowedSubject)
                    && string.Equals(allowedSubject, subject, StringComparison.Ordinal);
            }
        }

        public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
        {
            // Binding the opaque lane identities to issued token service output makes a
            // mismatch close the lane instead of accidentally treating an anonymous lane as valid.
            if (!Allows(lane.Subject, lane.TokenId) || lane.MaxDatagramPayload != ExpectedMaxDatagramPayload)
            {
                throw new InvalidOperationException("Unexpected authenticated lane identity or payload limit.");
            }

            while (true)
            {
                ReadOnlyMemory<byte>? incoming = await lane.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (incoming is null)
                {
                    return;
                }

                await lane.SendAsync(incoming.Value, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static void SendAck(Dictionary<string, object?> ack)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(ack));
        Console.Out.Flush();
    }
}
