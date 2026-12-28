using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme.Hosting;

/// <summary>
/// Minimal TLS-ALPN-01 responder (RFC 8737). It accepts TCP on a loopback address and ephemeral port,
/// negotiates only ALPN 'acme-tls/1', and selects the short-lived validation certificate for the SNI
/// name from <see cref="AcmeChallengeRegistry"/>. It does not serve application data and does not
/// log. Kestrel cannot negotiate this ALPN protocol, so this server wraps TcpListener + SslStream.
/// For real validation the host must expose the bound port at 443 for the requested identifiers
/// (the ACME server uses port 443), which is a deployment decision outside this class.
/// </summary>
public sealed class AcmeTlsAlpn01Server : IAsyncDisposable
{
    private static readonly SslApplicationProtocol s_acmeTls = new(AcmeTlsAlpn01.AlpnProtocol);
    private readonly AcmeChallengeRegistry _challenges;
    private readonly IPAddress _listenAddress;
    private readonly object _lifecycleGate = new();
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private IPEndPoint? _endpoint;

    public AcmeTlsAlpn01Server(AcmeChallengeRegistry challenges, IPAddress? listenAddress = null)
    {
        ArgumentNullException.ThrowIfNull(challenges);
        _challenges = challenges;
        _listenAddress = listenAddress ?? IPAddress.Loopback;
    }

    public bool IsRunning
    {
        get
        {
            lock (_lifecycleGate)
            {
                return _listener is not null;
            }
        }
    }

    /// <summary>The bound endpoint after start, or null when stopped.</summary>
    public IPEndPoint? Endpoint
    {
        get
        {
            lock (_lifecycleGate)
            {
                return _endpoint;
            }
        }
    }

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_lifecycleGate)
        {
            if (_listener is not null)
            {
                throw new InvalidOperationException("The TLS-ALPN-01 server is already running.");
            }

            TcpListener listener = new(_listenAddress, 0);
            try
            {
                listener.Start();
            }
            catch
            {
                listener.Stop();
                throw;
            }

            CancellationTokenSource cts = new();
            _listener = listener;
            _cts = cts;
            _endpoint = (IPEndPoint)listener.LocalEndpoint;
            _loop = AcceptLoopAsync(listener, cts.Token);
        }

        return Task.CompletedTask;
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }

            _ = HandleClientAsync(client, stoppingToken);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken stoppingToken)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using NetworkStream transport = client.GetStream();
                using SslStream tls = new(transport, leaveInnerStreamOpen: false);
                using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                SslServerAuthenticationOptions options = new()
                {
                    ServerCertificateSelectionCallback = (_, hostName) =>
                    {
                        if (!string.IsNullOrWhiteSpace(hostName) && _challenges.TryGetValidationCertificate(hostName, out X509Certificate2? certificate))
                        {
                            return certificate;
                        }

                        throw new AuthenticationException("No active TLS-ALPN-01 validation certificate for the requested SNI name.");
                    },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ApplicationProtocols = [s_acmeTls],
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    ClientCertificateRequired = false,
                    AllowRenegotiation = false,
                };
                await tls.AuthenticateAsServerAsync(options, timeout.Token).ConfigureAwait(false);
                if (!string.Equals(tls.NegotiatedApplicationProtocol.ToString(), AcmeTlsAlpn01.AlpnProtocol, StringComparison.Ordinal))
                {
                    return;
                }

                // The validation client has received the certificate. No application protocol data is
                // defined for acme-tls/1, so the connection is closed by leaving this scope.
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Handshake failures, missing SNI entries, wrong ALPN, client disconnects and timeouts
                // are all expected on a public listener. Intentionally no logging of connection data.
            }
        }
    }

    public async Task StopAsync()
    {
        TcpListener? listener;
        CancellationTokenSource? cts;
        Task? loop;
        lock (_lifecycleGate)
        {
            listener = _listener;
            cts = _cts;
            loop = _loop;
            _listener = null;
            _cts = null;
            _loop = null;
            _endpoint = null;
        }

        if (listener is null)
        {
            return;
        }

        cts!.Cancel();
        listener.Stop();
        if (loop is not null)
        {
            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        cts.Dispose();
        listener.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }
}
