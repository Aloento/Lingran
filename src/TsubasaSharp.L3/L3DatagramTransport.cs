namespace TsubasaSharp.L3;

/// <summary>
/// Minimal unreliable datagram transport consumed by the QUIC-L3/1 session layer.
/// It intentionally exposes only RFC 9221 datagram semantics and the current send-size limit;
/// QUIC owns TLS, stream 0 admission framing and stream 4 reliable control framing.
/// </summary>
public interface IL3DatagramTransport
{
    /// <summary>True only when both peers negotiated RFC 9221 DATAGRAM support.</summary>
    bool IsSendEnabled { get; }

    /// <summary>Current maximum datagram payload accepted by <see cref="SendDatagramAsync"/>; zero when disabled.</summary>
    int MaxDatagramSendSize { get; }

    /// <summary>Sends one best-effort datagram. Implementations surface a size failure distinctly so the session can drop the whole IP packet.</summary>
    ValueTask SendDatagramAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default);

    /// <summary>Waits for the next best-effort datagram from the peer.</summary>
    ValueTask<byte[]> ReceiveDatagramAsync(CancellationToken cancellationToken = default);
}
