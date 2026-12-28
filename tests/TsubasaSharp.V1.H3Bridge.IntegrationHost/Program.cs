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
            fabric = new FabricListener(new EchoLaneHandler(subject, tokenId), trust);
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
        private readonly string _subject;
        private readonly string _tokenId;

        public EchoLaneHandler(string subject, string tokenId)
        {
            _subject = subject;
            _tokenId = tokenId;
        }

        public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
        {
            // Binding the opaque lane identities to the real token service output makes a
            // mismatch close the lane instead of accidentally treating an anonymous lane as valid.
            if (!string.Equals(lane.Subject, _subject, StringComparison.Ordinal)
                || !string.Equals(lane.TokenId, _tokenId, StringComparison.Ordinal)
                || lane.MaxDatagramPayload != ExpectedMaxDatagramPayload)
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
}
