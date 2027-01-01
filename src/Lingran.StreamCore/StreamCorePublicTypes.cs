using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.StreamCore;

/// <summary>Role of the local endpoint; also the wire direction bit (0 initiator→responder, 1 responder→initiator).</summary>
public enum StreamCoreRole : byte
{
    Initiator = 0,
    Responder = 1,
}

/// <summary>Wire v2 packet types. Handshake kinds are 0x30..0x32, transport kinds 0x21..0x26.</summary>
public enum StreamCorePacketKind : byte
{
    Data = 0x21,
    Parity = 0x22,
    Report = 0x23,
    RepairData = 0x24,
    End = 0x25,
    KeepAlive = 0x26,
    Hello = 0x30,
    Retry = 0x31,
    Accept = 0x32,
}

/// <summary>Results of a non-blocking byte-source poll. Data means bytes copied; NeedMoreData means open but empty; EndOfStream means no more bytes.</summary>
public enum StreamCoreReadStatus
{
    Data,
    NeedMoreData,
    EndOfStream,
}

public readonly record struct StreamCoreReadResult(StreamCoreReadStatus Status, int BytesRead);

/// <summary>Application boundary used by the sender: short reads never imply EOF; only EndOfStream does.</summary>
public interface IStreamCoreByteSource
{
    StreamCoreReadResult Poll(Span<byte> destination);
}

/// <summary>Random 128-bit connection identifier carried in every wire-v2 packet.</summary>
public readonly struct StreamCoreSessionId : IEquatable<StreamCoreSessionId>
{
    private readonly ulong _a;
    private readonly ulong _b;

    public StreamCoreSessionId(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != StreamCoreWire.SessionIdBytes) throw new ArgumentException("Session id must be 16 bytes.", nameof(bytes));
        _a = BinaryPrimitives.ReadUInt64BigEndian(bytes);
        _b = BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(8));
    }

    public static StreamCoreSessionId CreateRandom()
    {
        Span<byte> bytes = stackalloc byte[StreamCoreWire.SessionIdBytes];
        do RandomNumberGenerator.Fill(bytes); while (IsAllZero(bytes));
        return new StreamCoreSessionId(bytes);
    }

    public bool IsZero => (_a | _b) == 0;
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < StreamCoreWire.SessionIdBytes) throw new ArgumentException("Destination too small.", nameof(destination));
        BinaryPrimitives.WriteUInt64BigEndian(destination, _a);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(8), _b);
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        foreach (byte value in bytes) if (value != 0) return false;
        return true;
    }

    public bool Equals(StreamCoreSessionId other) => _a == other._a && _b == other._b;
    public override bool Equals(object? obj) => obj is StreamCoreSessionId other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(_a, _b);
    public static bool operator ==(StreamCoreSessionId left, StreamCoreSessionId right) => left.Equals(right);
    public static bool operator !=(StreamCoreSessionId left, StreamCoreSessionId right) => !left.Equals(right);
    public override string ToString()
    {
        Span<byte> bytes = stackalloc byte[16]; WriteTo(bytes); return Convert.ToHexString(bytes);
    }
}

/// <summary>Session identity and local role established by StreamCoreHandshake.</summary>
public readonly record struct StreamCoreSessionContext(StreamCoreSessionId SessionId, StreamCoreRole LocalRole)
{
    public StreamCoreRole PeerRole => LocalRole == StreamCoreRole.Initiator ? StreamCoreRole.Responder : StreamCoreRole.Initiator;
    public void Validate()
    {
        if (SessionId.IsZero) throw new ArgumentException("Session id must not be zero.", nameof(SessionId));
        if (LocalRole != StreamCoreRole.Initiator && LocalRole != StreamCoreRole.Responder) throw new ArgumentOutOfRangeException(nameof(LocalRole));
    }
}

/// <summary>
/// Injectable datagram transport for one session. A connected-socket adapter is built in; a shared-listener server
/// implements this per session (bounded inbound queue receiving demuxed datagrams, SendAsync via SendTo(peer)).
/// </summary>
public interface IStreamCoreDatagramTransport : IAsyncDisposable
{
    ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken);
    ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken);
}

/// <summary>
/// Optional synchronous send fast path for an <see cref="IStreamCoreDatagramTransport"/>. A session send thread calls
/// <see cref="Send"/> for every packet when the transport implements this interface, avoiding an async call per
/// datagram. Send may hand the datagram to a bounded internal queue and return once it is accepted, or send inline; it
/// must fail closed before acceptance (throw when closed or over a hard capacity) and must account for every accepted
/// datagram that is later discarded on close rather than silently dropping it. Implementations must be safe for a
/// single caller thread concurrently with the transport's receive and send-pump sides.
/// </summary>
public interface IStreamCoreSyncSendTransport
{
    void Send(ReadOnlySpan<byte> datagram);
}

/// <summary>
/// Optional synchronous receive fast path for an <see cref="IStreamCoreDatagramTransport"/>. The session receive
/// thread calls <see cref="Receive"/> instead of ReceiveAsync(...).GetAwaiter().GetResult(); an implementation can
/// block on a kernel wait or monitor instead of round-tripping each queued datagram through a TaskCompletionSource
/// and thread-pool continuation. It must copy at most buffer.Length bytes, return one datagram per call, and throw
/// ObjectDisposedException when closed (including while a caller is blocked). A single receiver may call it while
/// other threads send or enqueue.
/// </summary>
public interface IStreamCoreSyncReceiveTransport
{
    int Receive(Span<byte> buffer, CancellationToken cancellationToken);
}

/// <summary>Parsed wire-v2 header, safe for dispatcher/demux use after TryParsePacketInfo succeeds.</summary>
public readonly record struct StreamCorePacketInfo(
    byte Version, StreamCorePacketKind Kind, StreamCoreSessionId SessionId, StreamCoreRole Direction,
    byte Flags, ushort PayloadLength, uint Sequence, uint BlockId, uint Aux, ushort Index, byte DataCount, byte BaseParityRows, int DatagramLength);

/// <summary>Stable public wire-v2 header constants and header parser for dispatchers.</summary>
public static class StreamCoreWire
{
    public const int HeaderBytes = 40;
    public const byte Version = 2;
    public const int SessionIdBytes = 16;
    public const int ReportFixedBytes = 20;
    public const int ReportEntryBytes = 24;
    public const int MaxReportEntries = 32;
    public const byte FlagEndAcknowledged = 0x01;
    public const byte FlagReportAuthenticated = 0x02;
    public const byte EntryFlagGap = 0x01;
    public const int ReportAuthKeyBytes = 32;
    public const int ReportAuthTagBytes = 16;

    public static bool TryParsePacketInfo(ReadOnlySpan<byte> datagram, out StreamCorePacketInfo info)
    {
        info = default;
        if (datagram.Length < HeaderBytes || datagram[0] != (byte)'T' || datagram[1] != (byte)'S' || datagram[2] != Version) return false;
        byte kindByte = datagram[3];
        if (kindByte is not ((byte)StreamCorePacketKind.Data or (byte)StreamCorePacketKind.Parity or (byte)StreamCorePacketKind.Report
            or (byte)StreamCorePacketKind.RepairData or (byte)StreamCorePacketKind.End or (byte)StreamCorePacketKind.KeepAlive
            or (byte)StreamCorePacketKind.Hello or (byte)StreamCorePacketKind.Retry or (byte)StreamCorePacketKind.Accept)) return false;
        byte direction = datagram[20];
        if (direction > 1) return false;
        ushort payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(datagram.Slice(22, 2));
        if (payloadLength != datagram.Length - HeaderBytes) return false;
        var sessionId = new StreamCoreSessionId(datagram.Slice(4, SessionIdBytes));
        if (sessionId.IsZero) return false;
        info = new StreamCorePacketInfo(
            Version, (StreamCorePacketKind)kindByte, sessionId,
            (StreamCoreRole)direction, datagram[21], payloadLength, BinaryPrimitives.ReadUInt32LittleEndian(datagram.Slice(24, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(datagram.Slice(28, 4)), BinaryPrimitives.ReadUInt32LittleEndian(datagram.Slice(32, 4)),
            BinaryPrimitives.ReadUInt16LittleEndian(datagram.Slice(36, 2)), datagram[38], datagram[39], datagram.Length);
        return true;
    }

    public static int ReportLength(int entryCount) => HeaderBytes + ReportFixedBytes + entryCount * ReportEntryBytes;
}
