namespace TsubasaSharp.QuicFec;

/// <summary>Synchronous sink for one encoded QUIC-FEC/1 DATAGRAM payload. The callee must copy bytes it retains.</summary>
public delegate void FecDatagramSendCallback(ReadOnlySpan<byte> datagram);

/// <summary>Synchronous sink for one QUIC-FEC/1 control frame on the reliable flow stream.</summary>
public delegate void FecControlSendCallback(FecControlFrame frame);

/// <summary>Callback delivering ordered TCP bytes to the application.</summary>
public delegate void FecDataCallback(ReadOnlySpan<byte> data);
