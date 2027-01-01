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
/// One datagram leased to a session receive thread without an intermediate copy. The buffer stays owned by the
/// transport until <see cref="Release"/> is called; the span is only valid until then and must not be retained.
/// </summary>
public readonly struct StreamCoreInboundDatagram
{
    private readonly IStreamCoreSyncBatchReceiveTransport? _owner;
    private readonly byte[]? _buffer;
    /// <summary>Creates a lease; transports call this from <see cref="IStreamCoreSyncBatchReceiveTransport.ReceiveBatch"/>.</summary>
    public StreamCoreInboundDatagram(IStreamCoreSyncBatchReceiveTransport owner, byte[] buffer, int length)
    {
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentNullException.ThrowIfNull(buffer);
        if ((uint)length > (uint)buffer.Length) throw new ArgumentOutOfRangeException(nameof(length));
        _owner = owner;
        _buffer = buffer;
        Length = length;
    }
    /// <summary>Number of valid bytes in <see cref="Span"/>.</summary>
    public int Length { get; }
    /// <summary>The transport's pooled buffer. Do not retain or mutate; it is returned to the pool by <see cref="Release"/>.</summary>
    public byte[]? Buffer => _buffer;
    /// <summary>The datagram bytes; valid only until <see cref="Release"/>.</summary>
    public ReadOnlySpan<byte> Span => _buffer.AsSpan(0, Length);
    /// <summary>Returns the leased buffer to the transport. Must be called exactly once per received datagram.</summary>
    public void Release()
    {
        if (_owner is not null && _buffer is not null) _owner.Release(this);
    }
}

/// <summary>
/// Optional synchronous zero-copy, batched receive protocol for an <see cref="IStreamCoreDatagramTransport"/>.
/// <see cref="ReceiveBatch"/> blocks until at least one datagram is queued, then moves up to destination.Length queued
/// datagrams in FIFO order into destination and returns the count; every returned entry stays owned by the caller and
/// must be released exactly once (buffer pool reuse), under the same FIFO, byte accounting and close semantics as
/// ReceiveAsync. It throws ObjectDisposedException when closed (including while a caller is blocked), and an
/// OperationCanceledException when the token is canceled before or during the wait. A single receiver may call it while
/// other threads send or enqueue. NOTE: not enabled on any product path yet - the blocking Monitor.Wait receive path
/// stalled the full product stack on A1 Linux and Windows (82.8 -> 49.6 Mbps, p95 ~2.1 s) and is only exercised by
/// tests through DuplexSession.EnableSharedReceiveFastPathForTests.
/// </summary>
public interface IStreamCoreSyncBatchReceiveTransport
{
    int ReceiveBatch(StreamCoreInboundDatagram[] destination, CancellationToken cancellationToken);
    void Release(StreamCoreInboundDatagram datagram);
}

/// <summary>Parsed wire-v2/v3 header, safe for dispatcher/demux use after TryParsePacketInfo succeeds. For v3 packets
/// (Version == Version3) SessionId is default and SessionTag carries the 8-byte derived tag; Direction is default
/// because v3 does not carry a direction byte (the session binding supplies it).</summary>
public readonly record struct StreamCorePacketInfo(
    byte Version, StreamCorePacketKind Kind, StreamCoreSessionId SessionId, StreamCoreRole Direction,
    byte Flags, ushort PayloadLength, uint Sequence, uint BlockId, uint Aux, ushort Index, byte DataCount, byte BaseParityRows, int DatagramLength)
{
    /// <summary>Derived 8-byte session tag of a wire-v3 packet; zero for v2.</summary>
    public ulong SessionTag { get; init; }
};

/// <summary>Stable public wire header constants, v2/v3 parsers and the v3 session tag derivation for dispatchers.</summary>
public static class StreamCoreWire
{
    public const int HeaderBytes = 40;
    public const byte Version = 2;
    /// <summary>Wire v3 compact header: 'T','S',3,kind + 8-byte tag + seq + blockId + aux + index + dataCount + baseParityRows.</summary>
    public const byte Version3 = 3;
    public const int CompactHeaderBytes = 27;
    public const int SessionIdBytes = 16;
    public const int SessionTagBytes = 8;
    /// <summary>KeepAlive sequence value announcing wire-v3 capability over a v2 frame; ordinary v2 peers ignore seq.</summary>
    public const uint V3AnnounceSequence = 0x76545333;
    public const int ReportFixedBytes = 20;
    public const int ReportEntryBytes = 24;
    public const int MaxReportEntries = 32;
    public const byte FlagEndAcknowledged = 0x01;
    public const byte FlagReportAuthenticated = 0x02;
    public const byte EntryFlagGap = 0x01;
    public const int ReportAuthKeyBytes = 32;
    public const int ReportAuthTagBytes = 16;
    /// <summary>Largest symbol payload any supported wire version can carry in one datagram (1412 bytes fits IPv6+UDP
    /// with the v2 40-byte header at MTU 1500: 40 + 1412 + 48 = 1500).</summary>
    public const int WireMaxSymbolBytes = 1412;

    /// <summary>Deterministic 8-byte session tag for wire v3: first 64 bits (big-endian) of SHA-256(sessionId bytes ||
    /// "Lingran.StreamCore/v3/session-tag"). The tag is only a short demux identifier; TLS/TS1Q authentication and the
    /// REPORT HMAC keep using the full 16-byte SessionId, so truncation does not weaken end-to-end security.</summary>
    public static ulong DeriveSessionTag(StreamCoreSessionId sessionId)
    {
        if (sessionId.IsZero) throw new ArgumentException("Session id must not be zero.", nameof(sessionId));
        Span<byte> sid = stackalloc byte[SessionIdBytes];
        sessionId.WriteTo(sid);
        ReadOnlySpan<byte> label = "Lingran.StreamCore/v3/session-tag"u8;
        Span<byte> input = stackalloc byte[SessionIdBytes + label.Length];
        sid.CopyTo(input);
        label.CopyTo(input.Slice(SessionIdBytes));
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input, hash);
        return BinaryPrimitives.ReadUInt64BigEndian(hash);
    }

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

    /// <summary>Parses a wire-v3 packet header for dispatchers. Handshake kinds are never v3; SessionId/Direction are
    /// default and SessionTag carries the 8-byte tag. The caller resolves the session by remote endpoint + tag.</summary>
    public static bool TryParsePacketInfoV3(ReadOnlySpan<byte> datagram, out StreamCorePacketInfo info)
    {
        info = default;
        if (datagram.Length < CompactHeaderBytes || datagram[0] != (byte)'T' || datagram[1] != (byte)'S' || datagram[2] != Version3) return false;
        byte kindByte = datagram[3];
        if (kindByte is not ((byte)StreamCorePacketKind.Data or (byte)StreamCorePacketKind.Parity or (byte)StreamCorePacketKind.Report
            or (byte)StreamCorePacketKind.RepairData or (byte)StreamCorePacketKind.End or (byte)StreamCorePacketKind.KeepAlive)) return false;
        ulong tag = BinaryPrimitives.ReadUInt64BigEndian(datagram.Slice(4, SessionTagBytes));
        if (tag == 0) return false;
        uint rawAux = BinaryPrimitives.ReadUInt32LittleEndian(datagram.Slice(20, 4));
        byte flags = 0;
        uint aux = rawAux;
        if (kindByte == (byte)StreamCorePacketKind.Report)
        {
            if (rawAux > byte.MaxValue) return false;
            flags = (byte)rawAux;
            aux = 0;
        }
        int payloadLength = datagram.Length - CompactHeaderBytes;
        if (payloadLength > ushort.MaxValue) return false;
        info = new StreamCorePacketInfo(
            Version3, (StreamCorePacketKind)kindByte, default, default,
            flags, (ushort)payloadLength, BinaryPrimitives.ReadUInt32LittleEndian(datagram.Slice(12, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(datagram.Slice(16, 4)), aux, datagram[24], datagram[25], datagram[26], datagram.Length)
        {
            SessionTag = tag,
        };
        return true;
    }

    public static int ReportLength(int entryCount) => HeaderBytes + ReportFixedBytes + entryCount * ReportEntryBytes;
    public static int ReportLengthV3(int entryCount) => CompactHeaderBytes + ReportFixedBytes + entryCount * ReportEntryBytes;
}
