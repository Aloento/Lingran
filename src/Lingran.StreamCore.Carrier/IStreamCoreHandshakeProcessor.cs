using System.Net;

namespace Lingran.StreamCore.Carrier;

/// <summary>
/// Seam around <see cref="StreamCoreHandshakeServer"/> so the datagram server can be tested deterministically; the
/// production implementation is <see cref="StreamCoreHandshakeServerAdapter"/>.
/// </summary>
public interface IStreamCoreHandshakeProcessor : IDisposable
{
    int PendingHandshakes { get; }
    StreamCoreHandshakeDecision ProcessDatagram(ReadOnlySpan<byte> datagram, IPEndPoint remoteEndPoint, long nowMs, Span<byte> response);
    bool TryTakePending(StreamCoreSessionId sessionId, out StreamCoreSessionContext context);
}

/// <summary>Thin adapter that forwards the handshake seam to the real <see cref="StreamCoreHandshakeServer"/>.</summary>
public sealed class StreamCoreHandshakeServerAdapter : IStreamCoreHandshakeProcessor
{
    private readonly StreamCoreHandshakeServer _server;

    public StreamCoreHandshakeServerAdapter(StreamCoreHandshakeServer server)
    {
        ArgumentNullException.ThrowIfNull(server);
        _server = server;
    }

    public int PendingHandshakes => _server.PendingHandshakes;

    public StreamCoreHandshakeDecision ProcessDatagram(ReadOnlySpan<byte> datagram, IPEndPoint remoteEndPoint, long nowMs, Span<byte> response)
        => _server.ProcessDatagram(datagram, remoteEndPoint, nowMs, response);

    public bool TryTakePending(StreamCoreSessionId sessionId, out StreamCoreSessionContext context)
        => _server.TryTakePending(sessionId, out context);

    public void Dispose() => _server.Dispose();
}
