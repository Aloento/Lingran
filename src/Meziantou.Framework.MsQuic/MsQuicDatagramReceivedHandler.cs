namespace Meziantou.Framework.MsQuic;

/// <summary>
/// Receives one RFC 9221 datagram synchronously. Queued datagrams drained during SetDatagramReceiveHandler run on the
/// installing thread; later datagrams run on the MsQuic callback thread. Implementations must copy any bytes they keep
/// before returning, must not block (including synchronously disposing the connection, which waits for the drain
/// callback to return), and must not let exceptions escape. The span is only valid for the call.
/// </summary>
/// <param name="datagram">The complete datagram payload.</param>
public delegate void MsQuicDatagramReceivedHandler(ReadOnlySpan<byte> datagram);
