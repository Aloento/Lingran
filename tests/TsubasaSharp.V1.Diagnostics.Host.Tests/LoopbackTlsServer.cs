using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

/// <summary>A single-connection-at-a-time local SslStream server; no external traffic is involved.</summary>
internal sealed class LoopbackTlsServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly X509Certificate2 _certificate;
    private readonly SslProtocols _protocols;
    private readonly CancellationTokenSource _cancellation = new();
    private readonly Task _acceptLoop;
    private int _negotiatedProtocol;

    public LoopbackTlsServer(X509Certificate2 certificate, SslProtocols protocols)
    {
        _certificate = certificate;
        _protocols = protocols;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = AcceptLoopAsync();
    }

    public int Port { get; }

    public SslProtocols NegotiatedProtocol => (SslProtocols)Volatile.Read(ref _negotiatedProtocol);

    private async Task AcceptLoopAsync()
    {
        while (true)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException) when (_cancellation.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException) when (_cancellation.IsCancellationRequested)
            {
                break;
            }
            catch (InvalidOperationException) when (_cancellation.IsCancellationRequested)
            {
                // Some runtime/socket combinations report a stopped listener as "not listening"
                // rather than cancellation when Stop races with AcceptTcpClientAsync.
                break;
            }

            using (client)
            {
                await ServeAsync(client).ConfigureAwait(false);
            }
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
        try
        {
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = _certificate,
                EnabledSslProtocols = _protocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            }, _cancellation.Token).ConfigureAwait(false);
            Volatile.Write(ref _negotiatedProtocol, (int)ssl.SslProtocol);
            var scratch = new byte[1];
            while (await ssl.ReadAsync(scratch.AsMemory(), _cancellation.Token).ConfigureAwait(false) > 0)
            {
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        catch (AuthenticationException)
        {
        }
        catch (SocketException)
        {
        }
        finally
        {
            try
            {
                await ssl.DisposeAsync().ConfigureAwait(false);
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cancellation.Cancel();
        _listener.Stop();
        try
        {
            await _acceptLoop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        _cancellation.Dispose();
    }
}
