namespace TsubasaSharp.Transport;

/// <summary>
/// A datagram carrier carries opaque latest-v2 session wire datagrams to one remote flow.
/// It is a byte pipe only: session, handshake, path ids, replay and policy stay in Transport.
/// Implementations deliver each received datagram as an owned buffer, serialize callbacks,
/// buffer datagrams that arrive before subscription, and raise Closed once when IsOpen becomes false.
/// One carrier is one path endpoint; multiple carriers may feed the same latest session.
/// </summary>
public interface ITransportDatagramCarrier : IAsyncDisposable
{
    /// <summary>A stable diagnostic name unique within its transport (for example udp-ipv4 or faketcp).</summary>
    string Name { get; }

    /// <summary>True while the carrier can send and deliver datagrams. It must be false before Closed fires.</summary>
    bool IsOpen { get; }

    /// <summary>Accepts one wire datagram for transmission. Concurrent calls are safe; after close it throws.</summary>
    ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default);

    /// <summary>One complete received wire datagram. Callbacks are serialized and must be quick and nonblocking.</summary>
    event Action<ReadOnlyMemory<byte>>? DatagramReceived;

    /// <summary>Raised exactly once after IsOpen becomes false: null for a local/graceful close, otherwise the unexpected fault.</summary>
    event Action<Exception?>? Closed;
}
