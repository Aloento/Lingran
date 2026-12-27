using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Dns;

/// <summary>Establishes one authenticated encrypted connection to a bootstrap address.</summary>
internal sealed class DnsTlsConnection : IAsyncDisposable
{
    private readonly TcpClient _client;

    private DnsTlsConnection(TcpClient client, SslStream stream, IPAddress remoteAddress)
    {
        _client = client;
        Stream = stream;
        RemoteAddress = remoteAddress;
    }

    public SslStream Stream { get; }

    public IPAddress RemoteAddress { get; }

    public static async ValueTask<DnsTlsConnection> ConnectAsync(
        string host,
        int port,
        DnsBootstrapResolver bootstrap,
        DnsUpstreamOptions options,
        SslApplicationProtocol? applicationProtocol,
        CancellationToken cancellationToken)
    {
        DnsBootstrapResult bootstrapResult;
        try
        {
            bootstrapResult = await bootstrap.ResolveAsync(host, cancellationToken).ConfigureAwait(false);
        }
        catch (DnsBootstrapException ex)
        {
            throw new DnsUpstreamException(DnsUpstreamFailure.Bootstrap, ex.Message, ex);
        }

        if (bootstrapResult.Addresses.Count == 0)
        {
            throw new DnsUpstreamException(DnsUpstreamFailure.Bootstrap, $"The bootstrap source returned no addresses for '{host}'.");
        }

        var sslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = SslProtocols.None,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        };
        if (applicationProtocol is { } protocol)
        {
            sslOptions.ApplicationProtocols = [protocol];
        }

        if (options.TrustRoots is { Count: > 0 } trustRoots)
        {
            // The chain, validity window and host name are still checked by SslStream; only the trust anchor set is replaced.
            var chainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.NoFlag,
            };
            chainPolicy.CustomTrustStore.AddRange(trustRoots);
            sslOptions.CertificateChainPolicy = chainPolicy;
        }

        Exception? lastConnectError = null;
        foreach (IPAddress address in bootstrapResult.Addresses)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var client = new TcpClient(address.AddressFamily) { NoDelay = true };
            try
            {
                await client.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                client.Dispose();
                throw;
            }
            catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException)
            {
                client.Dispose();
                lastConnectError = ex;
                continue;
            }

            SslStream? stream = null;
            try
            {
                stream = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                await stream.AuthenticateAsClientAsync(sslOptions, cancellationToken).ConfigureAwait(false);
                if (applicationProtocol is { } required
                    && stream.NegotiatedApplicationProtocol != default
                    && stream.NegotiatedApplicationProtocol != required)
                {
                    throw new DnsUpstreamException(DnsUpstreamFailure.Tls, $"The server negotiated unexpected ALPN protocol '{stream.NegotiatedApplicationProtocol}'.");
                }

                bootstrap.RecordEncryptedSuccess(host, address);
                return new DnsTlsConnection(client, stream, address);
            }
            catch (DnsUpstreamException)
            {
                await DisposeQuietlyAsync(stream, client).ConfigureAwait(false);
                throw;
            }
            catch (OperationCanceledException)
            {
                await DisposeQuietlyAsync(stream, client).ConfigureAwait(false);
                throw;
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException or ObjectDisposedException)
            {
                await DisposeQuietlyAsync(stream, client).ConfigureAwait(false);
                throw new DnsUpstreamException(DnsUpstreamFailure.Tls, $"TLS authentication with '{host}' ({address}) failed: {ex.Message}", ex);
            }
        }

        throw new DnsUpstreamException(DnsUpstreamFailure.Connection, $"Could not connect to any bootstrap address for '{host}:{port}'.", lastConnectError);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (IOException)
        {
        }
        finally
        {
            _client.Dispose();
        }
    }

    private static async ValueTask DisposeQuietlyAsync(SslStream? stream, TcpClient client)
    {
        if (stream is not null)
        {
            try
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
            catch (IOException)
            {
            }
        }

        client.Dispose();
    }
}
