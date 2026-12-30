namespace Meziantou.Framework.MsQuic;

/// <summary>
/// Receives one RFC 9221 datagram synchronously on the MsQuic callback thread. Implementations must copy any bytes
/// they keep before returning, must not block, and must not let exceptions escape. The span is only valid for the call.
/// </summary>
/// <param name="datagram">The complete datagram payload.</param>
public delegate void MsQuicDatagramReceivedHandler(ReadOnlySpan<byte> datagram);
