using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Client;

/// <summary>
/// Creates one fresh standards-only HTTP/3 datagram carrier per connection attempt by launching the configured
/// local helper. It does not retry, pool or replace a session; those policies belong to the TS1 runtime.
/// </summary>
public sealed class H3ClientCarrierFactory : ITs1CarrierFactory
{
    private readonly H3ClientSettings _settings;

    /// <summary>Validates and snapshots carrier options. The bearer and trust roots are never exposed by this type.</summary>
    /// <param name="options">HTTPS endpoint, explicit trust roots and helper executable for each new carrier.</param>
    public H3ClientCarrierFactory(H3ClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _settings = H3ClientSettings.Validate(options);
    }

    /// <inheritdoc />
    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicHttp3;

    /// <summary>The configured TS1 packet payload bound in bytes.</summary>
    public int MaxPacketSize => _settings.MaxPacketSize;

    /// <summary>The fixed quic-go datagram payload capability for the configured initial QUIC packet size.</summary>
    public int DatagramPayloadCapability => H3ClientOptions.GetDatagramPayloadCapability(_settings.QuicInitialPacketSize);

    /// <summary>The canonical TLS server name used for SNI and certificate hostname validation.</summary>
    public string ServerName => _settings.ServerName;

    /// <summary>The configured explicit QUIC InitialPacketSize.</summary>
    public int QuicInitialPacketSize => _settings.QuicInitialPacketSize;

    /// <summary>Checks only that the caller has not canceled; it performs no network I/O and launches no helper.</summary>
    public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(true);
    }

    /// <inheritdoc />
    public async ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        H3HelperSession session = await H3HelperSession.ConnectAsync(_settings, cancellationToken).ConfigureAwait(false);
        try
        {
            return new H3ClientCarrierConnection(_settings, session);
        }
        catch
        {
            session.Kill();
            session.Dispose();
            throw;
        }
    }
}
