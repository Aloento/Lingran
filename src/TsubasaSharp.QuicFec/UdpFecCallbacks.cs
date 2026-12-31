namespace TsubasaSharp.QuicFec;

/// <summary>
/// Sends one complete UDP-FEC datagram supplied as two contiguous segments. Implementations must
/// treat it as best-effort and must not retain either span after returning.
/// </summary>
public delegate void UdpFecSendCallback(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second);

/// <summary>Delivers one reconstructed UDP payload to the local UDP ingress. Must not retain the span.</summary>
public delegate void UdpFecDeliverCallback(ReadOnlySpan<byte> payload);
