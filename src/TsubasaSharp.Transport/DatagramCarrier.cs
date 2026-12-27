using System.Net;

namespace TsubasaSharp.Transport;

/// <summary>How a carrier reaches its peer. UDP is the ordinary path kind; FakeTcp is an unreliable carrier under TCP headers.</summary>
public enum TransportCarrierKind
{
    Other,
    Udp,
    FakeTcp,
}

/// <summary>Optional endpoint and kind metadata a carrier may expose to its owning transport.</summary>
public interface ITransportCarrierInfo
{
    /// <summary>The local endpoint of this carrier flow.</summary>
    IPEndPoint LocalEndPoint { get; }
    /// <summary>The peer endpoint of this carrier flow, when it has one.</summary>
    IPEndPoint? RemoteEndPoint { get; }
    /// <summary>The carrier's wire kind; the server uses FakeTcp to learn which path is apart from the UDP paths.</summary>
    TransportCarrierKind Kind { get; }
}

/// <summary>Optional peer TCP metadata for a carrier that carries TCP-header Look handshakes.</summary>
public interface ITransportCarrierSegmentSize
{
    /// <summary>The remote peer's advertised maximum TCP segment payload size.</summary>
    int RemoteMaximumSegmentSize { get; }
}

/// <summary>Optional TCP-header Look carrier that can release inbound segments by sequence number.</summary>
public interface ITransportCarrierOrderedReassembly
{
    /// <summary>Enable ordered reassembly of inbound TCP payload segments before subscription.</summary>
    bool ReassembleIncoming { get; set; }
}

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

/// <summary>
/// Optional capability for a carrier whose send completes on the caller's thread. A carrier that
/// returns false is sent through its normal asynchronous path instead.
/// </summary>
public interface ISynchronousDatagramCarrier
{
    /// <summary>Attempts one send without parking work on the thread pool; false asks the caller to use SendAsync.</summary>
    bool TrySend(ReadOnlyMemory<byte> wire);
}

/// <summary>
/// Optional capability for a carrier that can prepare the exact outbound datagram for a STREAM wire
/// (including its wire framing / obfuscation / look wrapper) before the shared STREAM rate shaper
/// queues it. The transport charges the actual prepared datagram size plus IP and UDP headers and
/// calls <see cref="TrySendPrepared"/> later, on the shaper worker. Implementations must be thread-safe.
/// </summary>
public interface IStreamDatagramCarrier
{
    /// <summary>Prepares one complete datagram for a STREAM transport wire; returns false when the carrier cannot accept it.</summary>
    bool TryPrepareStream(byte[] wire, out byte[] datagram);

    /// <summary>Sends one datagram previously returned by <see cref="TryPrepareStream"/>; a closed carrier or refused socket is a dropped send.</summary>
    void SendPrepared(byte[] datagram);
}
