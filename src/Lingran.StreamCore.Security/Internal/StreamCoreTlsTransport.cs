using System.Net.Security;
using System.Security.Authentication;
using Lingran.TlsPortable;

namespace Lingran.StreamCore.Security;

/// <summary>Uniform view of one authenticated TLS 1.3 connection (native SslStream or portable record layer).</summary>
internal sealed class StreamCoreTlsTransport
{
    private readonly SslStream? _sslStream;
    private readonly PortableTls13Stream? _portableStream;

    private StreamCoreTlsTransport(SslStream sslStream) => _sslStream = sslStream;
    private StreamCoreTlsTransport(PortableTls13Stream portableStream) => _portableStream = portableStream;

    internal static StreamCoreTlsTransport FromSslStream(SslStream sslStream)
        => new(sslStream ?? throw new ArgumentNullException(nameof(sslStream)));

    internal static StreamCoreTlsTransport FromPortable(PortableTls13Stream portableStream)
        => new(portableStream ?? throw new ArgumentNullException(nameof(portableStream)));

    internal Stream Stream => _sslStream is not null ? _sslStream : _portableStream!;
    internal SslStream? SslStream => _sslStream;

    internal SslProtocols SslProtocol
        => _sslStream is not null ? _sslStream.SslProtocol : SslProtocols.Tls13;

    internal SslApplicationProtocol NegotiatedApplicationProtocol
        => _sslStream is not null
            ? _sslStream.NegotiatedApplicationProtocol
            : new SslApplicationProtocol(_portableStream!.NegotiatedApplicationProtocol);

    /// <summary>Sends TLS close_notify for the write direction and flushes it without closing the read side.</summary>
    internal async ValueTask ShutdownAsync(CancellationToken cancellationToken)
    {
        if (_sslStream is not null)
        {
            await _sslStream.ShutdownAsync().ConfigureAwait(false);
            await _sslStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            return;
        }
        await _portableStream!.ShutdownAsync(cancellationToken).ConfigureAwait(false);
    }

    internal async ValueTask DisposeAsync()
    {
        if (_sslStream is not null)
        {
            try { await _sslStream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { _sslStream.Dispose(); } catch (Exception) { }
            return;
        }
        try { await _portableStream!.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    internal void Dispose()
    {
        try
        {
            if (_sslStream is not null)
                _sslStream.Dispose();
            else
                _portableStream!.Dispose();
        }
        catch (Exception)
        {
        }
    }
}
