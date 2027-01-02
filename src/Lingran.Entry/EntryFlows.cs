using System.Net;

namespace Lingran.Entry;

/// <summary>
/// The only egress seam of the entry library. Every accepted CONNECT request, and every UDP
/// destination seen by an association, is handed to this dispatcher. The entry never dials a
/// remote host, never resolves names, and never falls back to a direct connection: an exception,
/// null result or unavailable flow is a failure for the client.
/// </summary>
public interface IEntryFlowDispatcher
{
    /// <summary>
    /// Opens one TCP flow for a SOCKS5 CONNECT or HTTP CONNECT request. The dispatcher is
    /// responsible for all routing policy, resolution and fail-closed behavior.
    /// </summary>
    /// <param name="request">The neutral flow description.</param>
    /// <param name="cancellationToken">Cancellation for the pending dispatch.</param>
    /// <returns>A connected flow owned by the server, which disposes it when the tunnel ends.</returns>
    ValueTask<IEntryTcpFlow> DispatchTcpAsync(EntryFlowRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Opens one UDP flow for a destination observed inside a SOCKS5 UDP ASSOCIATE tunnel.
    /// The dispatcher is invoked at most once per distinct active destination in an association.
    /// </summary>
    /// <param name="request">The neutral flow description for this destination.</param>
    /// <param name="cancellationToken">Cancellation for the pending dispatch.</param>
    /// <returns>A UDP flow owned by the server, which disposes it when the association ends.</returns>
    ValueTask<IEntryUdpFlow> DispatchUdpAsync(EntryFlowRequest request, CancellationToken cancellationToken);
}

/// <summary>A bi-directional TCP byte flow returned by an <see cref="IEntryFlowDispatcher"/>.</summary>
public interface IEntryTcpFlow : IAsyncDisposable
{
    /// <summary>Reads bytes from the remote flow. Returns 0 after a graceful end of stream.</summary>
    /// <param name="destination">Buffer to fill.</param>
    /// <param name="cancellationToken">Cancels the pending read.</param>
    /// <returns>The number of bytes read, or 0 at end of stream.</returns>
    ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default);

    /// <summary>Writes the complete buffer to the remote flow.</summary>
    /// <param name="source">Bytes to write.</param>
    /// <param name="cancellationToken">Cancels the pending write.</param>
    ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default);

    /// <summary>Signals end of stream for the write direction (a TCP half-close).</summary>
    /// <param name="cancellationToken">Cancels the pending operation.</param>
    ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default);
}

/// <summary>One UDP datagram received from an <see cref="IEntryUdpFlow"/>.</summary>
/// <param name="Payload">The datagram payload.</param>
public readonly record struct EntryDatagram(ReadOnlyMemory<byte> Payload);

/// <summary>A datagram flow bound to one remote destination by an <see cref="IEntryFlowDispatcher"/>.</summary>
public interface IEntryUdpFlow : IAsyncDisposable
{
    /// <summary>Sends one complete datagram to the remote destination.</summary>
    /// <param name="datagram">The datagram payload.</param>
    /// <param name="cancellationToken">Cancels the pending send.</param>
    ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default);

    /// <summary>
    /// Waits for the next datagram from the remote destination. The returned payload is only read
    /// by the server until the next call. Returns null after the flow has closed gracefully.
    /// </summary>
    /// <param name="cancellationToken">Cancels the pending receive.</param>
    ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default);
}

/// <summary>An ICMP or ICMPv6 echo flow bound to one remote destination by an `IClientHost`.</summary>
public interface IEntryIcmpFlow : IAsyncDisposable
{
    /// <summary>Sends one echo payload and waits for the matching reply; null means no reply arrived in time.</summary>
    /// <param name="payload">Echo payload without the eight-byte echo header.</param>
    /// <param name="cancellationToken">Cancels the pending echo.</param>
    ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional capability for an in-process UDP flow whose transport can resume a receive continuation on the
/// thread that delivers the datagram. The consumer's continuation must therefore never block or synchronously
/// wait on the transport.
/// </summary>
internal interface IEntryUdpFlowInlineReceive
{
    ValueTask<EntryDatagram?> ReceiveInlineAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional non-waiting drain capability used by the Linux relay send batching path. A returned datagram follows
/// the normal single-reader lifetime: it stays valid only until the next receive or drain call. Returning false
/// means no datagram is queued now; the caller must await the normal inline receive for the next item.
/// </summary>
internal interface IEntryUdpFlowBatchReceive
{
    bool TryReceiveOne(out EntryDatagram datagram);
}

/// <summary>Machine-readable reason a dispatcher rejected or could not open a flow.</summary>
public enum EntryFlowFailure
{
    /// <summary>An unspecified connection failure.</summary>
    Failed,
    /// <summary>Policy or the remote side denied the destination.</summary>
    Denied,
    /// <summary>The destination network or service is unavailable.</summary>
    Unavailable,
    /// <summary>The dispatch timed out.</summary>
    Timeout,
    /// <summary>The destination was invalid or unsupported.</summary>
    InvalidTarget,
}

/// <summary>
/// Typed failure thrown by an <see cref="IEntryFlowDispatcher"/>. The entry maps it to a protocol
/// reply and never exposes its message to the client. Any other exception from a dispatcher is
/// treated as <see cref="EntryFlowFailure.Failed"/>.
/// </summary>
public sealed class EntryFlowDispatchException : Exception
{
    /// <summary>Creates a typed dispatch failure.</summary>
    /// <param name="failure">The failure class.</param>
    /// <param name="message">An internal diagnostic message that is never sent to the client.</param>
    /// <param name="innerException">The underlying error, if any.</param>
    public EntryFlowDispatchException(EntryFlowFailure failure, string? message = null, Exception? innerException = null)
        : base(message ?? failure.ToString(), innerException)
    {
        if (!Enum.IsDefined(failure))
            throw new ArgumentOutOfRangeException(nameof(failure));
        Failure = failure;
    }

    /// <summary>The failure class used to choose the protocol reply code.</summary>
    public EntryFlowFailure Failure { get; }
}
