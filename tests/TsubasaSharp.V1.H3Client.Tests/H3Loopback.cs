using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.H3Client;

namespace TsubasaSharp.V1.H3Client.Tests;

/// <summary>Owns one loopback certificate, integration host and real Go HTTP/3 edge.</summary>
internal sealed class H3Loopback : IAsyncDisposable
{
    private int _disposed;

    private H3Loopback(H3TestCertificate certificate, H3IntegrationHost host, H3EdgeProcess edge, int maxDatagramPayload)
    {
        Certificate = certificate;
        Host = host;
        Edge = edge;
        MaxDatagramPayload = maxDatagramPayload;
    }

    public H3TestCertificate Certificate { get; }

    public H3IntegrationHost Host { get; }

    public H3EdgeProcess Edge { get; private set; }

    public int MaxDatagramPayload { get; }

    public string Bearer => Host.Ready.Bearer;

    public Uri BaseEndpoint => new(Edge.Endpoint, "/");

    public static async Task<H3Loopback> StartAsync(
        string mode = "ts1",
        int maxDatagramPayload = 1200,
        int maxLanes = 64,
        int? revalidateIntervalMs = null,
        CancellationToken cancellationToken = default)
    {
        H3TestCertificate? certificate = null;
        H3IntegrationHost? host = null;
        try
        {
            certificate = H3TestCertificate.Create();
            host = await H3IntegrationHost.StartAsync(mode, maxDatagramPayload, cancellationToken).ConfigureAwait(false);
            H3EdgeProcess edge = await H3EdgeProcess.StartAsync(
                certificate, host.Ready, maxDatagramPayload, maxLanes: maxLanes,
                revalidateIntervalMs: revalidateIntervalMs, cancellationToken: cancellationToken).ConfigureAwait(false);
            return new H3Loopback(certificate, host, edge, maxDatagramPayload);
        }
        catch
        {
            if (host is not null) await host.DisposeAsync().ConfigureAwait(false);
            certificate?.Dispose();
            throw;
        }
    }

    /// <summary>Stops the current edge and starts another on the same loopback UDP port.</summary>
    public async Task RestartEdgeOnSamePortAsync(int maxLanes = 64, CancellationToken cancellationToken = default)
    {
        int port = Edge.Port;
        await Edge.DisposeAsync().ConfigureAwait(false);
        Edge = await H3EdgeProcess.StartAsync(
            Certificate, Host.Ready, MaxDatagramPayload, listenPort: port, maxLanes: maxLanes,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        Assert.Equal(port, Edge.Port);
    }

    public H3ClientCarrierFactory Factory(
        string? bearer = null,
        int? maxPacketSize = null,
        int initialPacketSize = H3ClientOptions.DefaultQuicInitialPacketSize,
        X509Certificate2? trustRoot = null,
        string? serverName = null,
        string? helperPath = null,
        int handshakeTimeoutMs = 5_000,
        int startupTimeoutMs = 10_000)
    {
        var options = new H3ClientOptions
        {
            Endpoint = Edge.Endpoint,
            ServerName = serverName,
            BearerToken = bearer ?? Bearer,
            TrustRoots = new[] { trustRoot ?? Certificate.TrustRoot },
            MaxPacketSize = maxPacketSize ?? MaxDatagramPayload,
            QuicInitialPacketSize = initialPacketSize,
            HelperExecutablePath = helperPath ?? H3IntegrationEnvironment.Required(H3IntegrationEnvironment.HelperVariable),
            StartupTimeoutMs = startupTimeoutMs,
            HandshakeTimeoutMs = handshakeTimeoutMs,
        };
        return new H3ClientCarrierFactory(options);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await Edge.DisposeAsync().ConfigureAwait(false);
        await Host.DisposeAsync().ConfigureAwait(false);
        Certificate.Dispose();
    }
}
