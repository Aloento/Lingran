using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.FastTcp.Datagram;

/// <summary>Frame kinds of the native unreliable FastTCP datagram channel.</summary>
public enum FastTcpDatagramFrameType : byte
{
    /// <summary>Client asks to open one numeric UDP association.</summary>
    OpenUdp = 1,
    /// <summary>Client asks to open one ICMP or ICMPv6 echo association.</summary>
    OpenIcmp = 2,
    /// <summary>One opaque UDP datagram or ICMP echo request/reply.</summary>
    Data = 3,
    /// <summary>Ends or refuses an association; an optional leading status byte reports the reason.</summary>
    Close = 4,
    /// <summary>Server response to an open request: correlation nonce followed by a status byte.</summary>
    OpenStatus = 5,
}

/// <summary>Direction bound into every authenticated frame header.</summary>
public enum FastTcpDatagramDirection : byte
{
    /// <summary>Client to server.</summary>
    ClientToServer = 1,
    /// <summary>Server to client.</summary>
    ServerToClient = 2,
}

/// <summary>Result of one native FastTCP datagram association open.</summary>
public enum FastTcpDatagramStatus : byte
{
    /// <summary>The association is open.</summary>
    Success = 0,
    /// <summary>Policy or a missing connector denied the destination.</summary>
    Denied = 1,
    /// <summary>The exit could not connect to the destination.</summary>
    ConnectFailed = 2,
    /// <summary>Authorization or connection establishment exceeded its deadline.</summary>
    Timeout = 3,
    /// <summary>A per-flow or server-wide association limit was reached.</summary>
    LimitExceeded = 4,
    /// <summary>The open request was malformed or not valid for this frame.</summary>
    InvalidRequest = 5,
    /// <summary>The upstream reported an unreachable destination.</summary>
    Unreachable = 6,
    /// <summary>The upstream connection failed and the association was closed.</summary>
    SocketFailed = 7,
}

/// <summary>Machine-readable failure from the native datagram frame codec.</summary>
public enum FastTcpDatagramProtocolError
{
    /// <summary>The frame is valid.</summary>
    None = 0,
    /// <summary>The frame is shorter than the fixed header plus authentication tag.</summary>
    Truncated,
    /// <summary>The frame exceeds the permitted wire length.</summary>
    Oversized,
    /// <summary>The fixed magic is not present.</summary>
    BadMagic,
    /// <summary>The version byte is not supported.</summary>
    UnsupportedVersion,
    /// <summary>The frame kind is unknown or invalid for its direction.</summary>
    InvalidKind,
    /// <summary>The direction byte does not match the receiving endpoint.</summary>
    InvalidDirection,
    /// <summary>The declared payload length does not match the frame or header invariants are broken.</summary>
    InvalidLength,
    /// <summary>The AES-GCM authentication tag did not verify.</summary>
    AuthenticationFailed,
}

/// <summary>One decoded, authenticated native datagram frame.</summary>
public readonly record struct FastTcpDatagramFrame(
    FastTcpDatagramFrameType Type, FastTcpDatagramDirection Direction, byte Flags,
    ulong AssociationId, ulong Counter, byte[] Payload);

/// <summary>
/// Direction-scoped AES-256-GCM keys for one native FastTCP datagram session. Control and data frames use
/// separate keys so their independent counters never reuse an AES-GCM nonce.
/// </summary>
public sealed class FastTcpDatagramKeys
{
    private static readonly byte[] FlowContext = "lingran fasttcp datagram flow v1"u8.ToArray();
    private static readonly byte[] ClientControlContext = "lingran fasttcp datagram c2s control v1"u8.ToArray();
    private static readonly byte[] ServerControlContext = "lingran fasttcp datagram s2c control v1"u8.ToArray();
    private static readonly byte[] ClientDataContext = "lingran fasttcp datagram c2s data v1"u8.ToArray();
    private static readonly byte[] ServerDataContext = "lingran fasttcp datagram s2c data v1"u8.ToArray();

    private FastTcpDatagramKeys(byte[] clientToServerControl, byte[] serverToClientControl, byte[] clientToServerData, byte[] serverToClientData)
    {
        ClientToServerControl = clientToServerControl;
        ServerToClientControl = serverToClientControl;
        ClientToServerData = clientToServerData;
        ServerToClientData = serverToClientData;
    }

    /// <summary>Key for client-to-server open, close and status-control frames.</summary>
    public ReadOnlyMemory<byte> ClientToServerControl { get; }
    /// <summary>Key for server-to-client open-status and close frames.</summary>
    public ReadOnlyMemory<byte> ServerToClientControl { get; }
    /// <summary>Key for client-to-server data frames.</summary>
    public ReadOnlyMemory<byte> ClientToServerData { get; }
    /// <summary>Key for server-to-client data frames.</summary>
    public ReadOnlyMemory<byte> ServerToClientData { get; }

    /// <summary>
    /// Derives the four directional keys from the FastTCP raw admission key, both pseudo-TCP initial sequence
    /// numbers and both endpoints. The client and server compute identical keys for the same appearance session.
    /// </summary>
    public static FastTcpDatagramKeys Derive(ReadOnlySpan<byte> admissionKey, uint clientIsn, uint serverIsn,
        IPEndPoint clientEndPoint, IPEndPoint serverEndPoint)
    {
        if (!FastTcpDatagramProtocol.IsAdmissionKeyUsable(admissionKey))
            throw new ArgumentException("The FastTCP admission key must be configured with at least 32 non-trivial bytes for native datagrams.", nameof(admissionKey));
        ArgumentNullException.ThrowIfNull(clientEndPoint);
        ArgumentNullException.ThrowIfNull(serverEndPoint);
        if (clientEndPoint.AddressFamily != serverEndPoint.AddressFamily)
            throw new ArgumentException("Client and server endpoints must use the same address family.");
        int addressLength = clientEndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4;
        byte[] input = new byte[FlowContext.Length + addressLength + 2 + addressLength + 2 + 4 + 4];
        int offset = 0;
        FlowContext.CopyTo(input, offset); offset += FlowContext.Length;
        if (!clientEndPoint.Address.TryWriteBytes(input.AsSpan(offset, addressLength), out int written) || written != addressLength)
            throw new ArgumentException("The client endpoint address could not be encoded.");
        offset += addressLength;
        BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset, 2), (ushort)clientEndPoint.Port); offset += 2;
        if (!serverEndPoint.Address.TryWriteBytes(input.AsSpan(offset, addressLength), out written) || written != addressLength)
            throw new ArgumentException("The server endpoint address could not be encoded.");
        offset += addressLength;
        BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset, 2), (ushort)serverEndPoint.Port); offset += 2;
        BinaryPrimitives.WriteUInt32BigEndian(input.AsSpan(offset, 4), clientIsn); offset += 4;
        BinaryPrimitives.WriteUInt32BigEndian(input.AsSpan(offset, 4), serverIsn); offset += 4;
        byte[] flowSecret = HMACSHA256.HashData(admissionKey, input);
        try
        {
            return new FastTcpDatagramKeys(
                HMACSHA256.HashData(flowSecret, ClientControlContext),
                HMACSHA256.HashData(flowSecret, ServerControlContext),
                HMACSHA256.HashData(flowSecret, ClientDataContext),
                HMACSHA256.HashData(flowSecret, ServerDataContext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(flowSecret);
            CryptographicOperations.ZeroMemory(input);
        }
    }
}

/// <summary>
/// Native unreliable FastTCP datagram framing. Each frame travels as one pseudo-TCP appearance payload (optionally
/// wrapped by the existing TLS record look): fixed 26-byte header authenticated as AES-256-GCM associated data,
/// ciphertext and a 16-byte tag. Header fields: magic, version, kind, direction, flags, association id, counter and
/// payload length. Nonce is the zero 32-bit prefix followed by the frame counter. There is no retransmission or
/// ordering in this layer.
/// </summary>
public static class FastTcpDatagramProtocol
{
    /// <summary>The wire version accepted by this implementation.</summary>
    public const byte Version = 1;
    /// <summary>Fixed header size in bytes: magic(4) version(1) kind(1) direction(1) flags(1) association(8) counter(8) length(2).</summary>
    public const int HeaderLength = 4 + 1 + 1 + 1 + 1 + 8 + 8 + 2;
    /// <summary>AES-GCM authentication tag length appended to every frame.</summary>
    public const int AuthenticationTagBytes = 16;
    /// <summary>Size of each directional AES-256 key.</summary>
    public const int KeyBytes = 32;
    /// <summary>Length of the client correlation nonce carried in open and open-status payloads.</summary>
    public const int NonceBytes = 16;
    /// <summary>Length of the ICMP echo correlation prefix carried in ICMP data payloads.</summary>
    public const int CorrelationBytes = 4;
    /// <summary>Data flag marking an ICMP echo request for which the exit did not receive a reply.</summary>
    public const byte NoReplyFlag = 0x01;

    /// <summary>The neutral ASCII frame magic.</summary>
    public static ReadOnlySpan<byte> Magic => "LFDG"u8;

    /// <summary>Public Internet MTU used as the upper bound for every native datagram frame (no IP fragmentation).</summary>
    public const int PublicInternetMtuBytes = 1500;

    /// <summary>Minimum admission key length required for the native datagram channel.</summary>
    public const int MinimumAdmissionKeyBytes = 32;

    /// <summary>Returns true only when the configured admission key is present, long enough and not a trivial repeated pattern.</summary>
    public static bool IsAdmissionKeyUsable(ReadOnlySpan<byte> admissionKey)
    {
        if (admissionKey.Length < MinimumAdmissionKeyBytes) return false;
        Span<ulong> seen = stackalloc ulong[4];
        for (int i = 0; i < admissionKey.Length; i++)
        {
            int value = admissionKey[i];
            seen[value >> 6] |= 1UL << (value & 63);
        }
        int distinct = 0;
        for (int i = 0; i < seen.Length; i++) distinct += System.Numerics.BitOperations.PopCount(seen[i]);
        return distinct >= 8;
    }

    /// <summary>Returns true when the payload begins with the native datagram magic.</summary>
    public static bool HasMagic(ReadOnlySpan<byte> payload)
        => payload.Length >= 4 && payload.StartsWith(Magic);

    /// <summary>Largest native frame that fits the pseudo-TCP IP MTU budget including record look and timestamps.</summary>
    public static int GetMaxFrameBytes(int mtuBytes, bool isIpv6, bool recordLook, bool tcpTimestamps)
    {
        if (mtuBytes is < 576 or > 65535) throw new ArgumentOutOfRangeException(nameof(mtuBytes));
        int effectiveMtu = Math.Min(mtuBytes, PublicInternetMtuBytes);
        int overhead = (isIpv6 ? 40 : 20) + 20 + (recordLook ? 5 : 0) + (tcpTimestamps ? 12 : 0);
        int frameBytes = effectiveMtu - overhead;
        if (frameBytes <= HeaderLength + AuthenticationTagBytes)
            throw new ArgumentOutOfRangeException(nameof(mtuBytes), "The MTU leaves no room for a native datagram frame.");
        return frameBytes;
    }

    /// <summary>Largest application payload (UDP datagram or ICMP data including its correlation prefix) for one frame.</summary>
    public static int GetMaxPayloadBytes(int mtuBytes, bool isIpv6, bool recordLook, bool tcpTimestamps)
        => GetMaxFrameBytes(mtuBytes, isIpv6, recordLook, tcpTimestamps) - HeaderLength - AuthenticationTagBytes;

    /// <summary>Encodes and authenticates one frame with the supplied directional key.</summary>
    public static byte[] Encode(FastTcpDatagramDirection direction, FastTcpDatagramFrameType type, byte flags,
        ulong associationId, ulong counter, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> key)
    {
        ValidateEncodeArguments(direction, type, associationId, counter, payload);
        if (key.Length != KeyBytes) throw new ArgumentException("A datagram key must be exactly 32 bytes.", nameof(key));
        byte[] frame = new byte[HeaderLength + payload.Length + AuthenticationTagBytes];
        using var aes = new AesGcm(key, AuthenticationTagBytes);
        WriteEncodedFrame(frame, aes, direction, type, flags, associationId, counter, payload);
        return frame;
    }

    /// <summary>Encodes and authenticates one frame into a caller-owned buffer using a reusable directional cipher.</summary>
    internal static int EncodeInto(Span<byte> frame, AesGcm cipher, FastTcpDatagramDirection direction, FastTcpDatagramFrameType type,
        byte flags, ulong associationId, ulong counter, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ValidateEncodeArguments(direction, type, associationId, counter, payload);
        int length = HeaderLength + payload.Length + AuthenticationTagBytes;
        if (frame.Length < length)
            throw new ArgumentException("The destination buffer is smaller than the encoded frame.", nameof(frame));
        WriteEncodedFrame(frame, cipher, direction, type, flags, associationId, counter, payload);
        return length;
    }

    private static void ValidateEncodeArguments(FastTcpDatagramDirection direction, FastTcpDatagramFrameType type,
        ulong associationId, ulong counter, ReadOnlySpan<byte> payload)
    {
        if (direction is not (FastTcpDatagramDirection.ClientToServer or FastTcpDatagramDirection.ServerToClient))
            throw new ArgumentOutOfRangeException(nameof(direction));
        if (!IsDefinedKind(type)) throw new ArgumentOutOfRangeException(nameof(type));
        if (counter == 0) throw new ArgumentOutOfRangeException(nameof(counter));
        if (type is FastTcpDatagramFrameType.OpenUdp or FastTcpDatagramFrameType.OpenIcmp && direction != FastTcpDatagramDirection.ClientToServer)
            throw new ArgumentException("Open frames are only valid from client to server.", nameof(type));
        if (type is FastTcpDatagramFrameType.OpenUdp or FastTcpDatagramFrameType.OpenIcmp && associationId != 0)
            throw new ArgumentException("Open frames carry no association id before the server assigns one.", nameof(associationId));
        if (type == FastTcpDatagramFrameType.OpenStatus && direction != FastTcpDatagramDirection.ServerToClient)
            throw new ArgumentException("Open status frames are only valid from server to client.", nameof(type));
        if (type is FastTcpDatagramFrameType.Data or FastTcpDatagramFrameType.Close && associationId == 0)
            throw new ArgumentException("Data and close frames require a non-zero association id.", nameof(associationId));
        if (payload.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(payload));
    }

    private static bool IsDefinedKind(FastTcpDatagramFrameType type)
        => (uint)type - (uint)FastTcpDatagramFrameType.OpenUdp <= (uint)(FastTcpDatagramFrameType.OpenStatus - FastTcpDatagramFrameType.OpenUdp);

    private static void WriteEncodedFrame(Span<byte> frame, AesGcm cipher, FastTcpDatagramDirection direction,
        FastTcpDatagramFrameType type, byte flags, ulong associationId, ulong counter, ReadOnlySpan<byte> payload)
    {
        Magic.CopyTo(frame);
        frame[4] = Version;
        frame[5] = (byte)type;
        frame[6] = (byte)direction;
        frame[7] = flags;
        BinaryPrimitives.WriteUInt64BigEndian(frame.Slice(8, 8), associationId);
        BinaryPrimitives.WriteUInt64BigEndian(frame.Slice(16, 8), counter);
        BinaryPrimitives.WriteUInt16BigEndian(frame.Slice(24, 2), (ushort)payload.Length);
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), counter);
        cipher.Encrypt(nonce, payload, frame.Slice(HeaderLength, payload.Length),
            frame.Slice(HeaderLength + payload.Length, AuthenticationTagBytes), frame.Slice(0, HeaderLength));
    }

    /// <summary>Validates header invariants and authenticates/decrypts one frame using the expected direction key.</summary>
    public static bool TryOpen(ReadOnlySpan<byte> frame, ReadOnlySpan<byte> key, FastTcpDatagramDirection expectedDirection,
        out FastTcpDatagramFrame decoded, out FastTcpDatagramProtocolError error)
    {
        decoded = default;
        if (key.Length != KeyBytes) throw new ArgumentException("A datagram key must be exactly 32 bytes.", nameof(key));
        if (!TryParseHeader(frame, expectedDirection, out FastTcpDatagramFrameType type, out FastTcpDatagramDirection direction,
                out byte flags, out ulong associationId, out ulong counter, out int declared, out error))
            return false;
        byte[] payload = new byte[declared];
        using var aes = new AesGcm(key, AuthenticationTagBytes);
        if (!TryDecryptPayload(frame, aes, counter, declared, payload, out error)) return false;
        decoded = new FastTcpDatagramFrame(type, direction, flags, associationId, counter, payload);
        error = FastTcpDatagramProtocolError.None;
        return true;
    }

    /// <summary>Validates header invariants and authenticates/decrypts one frame into a reusable plaintext buffer.</summary>
    internal static bool TryOpen(ReadOnlySpan<byte> frame, AesGcm cipher, FastTcpDatagramDirection expectedDirection,
        Span<byte> plaintext, out FastTcpDatagramFrameType type, out byte flags, out ulong associationId, out ulong counter,
        out int payloadLength, out FastTcpDatagramProtocolError error)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        type = default;
        flags = 0;
        associationId = 0;
        counter = 0;
        payloadLength = 0;
        if (!TryParseHeader(frame, expectedDirection, out type, out _, out flags, out associationId, out counter,
                out int declared, out error))
            return false;
        if (declared > plaintext.Length) { error = FastTcpDatagramProtocolError.Oversized; return false; }
        if (!TryDecryptPayload(frame, cipher, counter, declared, plaintext[..declared], out error)) return false;
        payloadLength = declared;
        error = FastTcpDatagramProtocolError.None;
        return true;
    }

    private static bool TryParseHeader(ReadOnlySpan<byte> frame, FastTcpDatagramDirection expectedDirection,
        out FastTcpDatagramFrameType type, out FastTcpDatagramDirection direction, out byte flags,
        out ulong associationId, out ulong counter, out int declared, out FastTcpDatagramProtocolError error)
    {
        type = default;
        direction = default;
        flags = 0;
        associationId = 0;
        counter = 0;
        declared = 0;
        if (frame.Length < HeaderLength + AuthenticationTagBytes) { error = FastTcpDatagramProtocolError.Truncated; return false; }
        if (frame.Length > ushort.MaxValue + HeaderLength + AuthenticationTagBytes) { error = FastTcpDatagramProtocolError.Oversized; return false; }
        if (!frame.StartsWith(Magic)) { error = FastTcpDatagramProtocolError.BadMagic; return false; }
        if (frame[4] != Version) { error = FastTcpDatagramProtocolError.UnsupportedVersion; return false; }
        type = (FastTcpDatagramFrameType)frame[5];
        if (!IsDefinedKind(type)) { error = FastTcpDatagramProtocolError.InvalidKind; return false; }
        direction = (FastTcpDatagramDirection)frame[6];
        if (direction != expectedDirection) { error = FastTcpDatagramProtocolError.InvalidDirection; return false; }
        if (type is FastTcpDatagramFrameType.OpenUdp or FastTcpDatagramFrameType.OpenIcmp && direction != FastTcpDatagramDirection.ClientToServer)
        {
            error = FastTcpDatagramProtocolError.InvalidKind;
            return false;
        }
        if (type == FastTcpDatagramFrameType.OpenStatus && direction != FastTcpDatagramDirection.ServerToClient)
        {
            error = FastTcpDatagramProtocolError.InvalidKind;
            return false;
        }
        flags = frame[7];
        associationId = BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(8, 8));
        counter = BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(16, 8));
        if (counter == 0) { error = FastTcpDatagramProtocolError.InvalidLength; return false; }
        if (type is FastTcpDatagramFrameType.OpenUdp or FastTcpDatagramFrameType.OpenIcmp && associationId != 0)
        {
            error = FastTcpDatagramProtocolError.InvalidLength;
            return false;
        }
        if (type is FastTcpDatagramFrameType.Data or FastTcpDatagramFrameType.Close && associationId == 0)
        {
            error = FastTcpDatagramProtocolError.InvalidLength;
            return false;
        }
        declared = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(24, 2));
        if (declared != frame.Length - HeaderLength - AuthenticationTagBytes)
        {
            error = FastTcpDatagramProtocolError.InvalidLength;
            return false;
        }
        error = FastTcpDatagramProtocolError.None;
        return true;
    }

    private static bool TryDecryptPayload(ReadOnlySpan<byte> frame, AesGcm cipher, ulong counter, int declared,
        Span<byte> plaintext, out FastTcpDatagramProtocolError error)
    {
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), counter);
        try
        {
            cipher.Decrypt(nonce, frame.Slice(HeaderLength, declared),
                frame.Slice(HeaderLength + declared, AuthenticationTagBytes), plaintext[..declared], frame.Slice(0, HeaderLength));
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext[..declared]);
            error = FastTcpDatagramProtocolError.AuthenticationFailed;
            return false;
        }
        error = FastTcpDatagramProtocolError.None;
        return true;
    }
}

/// <summary>Sliding 64-frame replay window for one authenticated counter direction.</summary>
public sealed class FastTcpDatagramReplayWindow
{
    private readonly object _gate = new();
    private ulong _highest;
    private ulong _seen;

    /// <summary>Returns true and records the counter when it is fresh; duplicates and counters behind the window are rejected.</summary>
    public bool TryAccept(ulong counter)
    {
        if (counter == 0) return false;
        lock (_gate)
        {
            if (counter > _highest)
            {
                ulong delta = counter - _highest;
                _seen = delta >= 64 ? 1UL : (_seen << (int)delta) | 1UL;
                _highest = counter;
                return true;
            }
            ulong behind = _highest - counter;
            if (behind >= 64) return false;
            ulong mask = 1UL << (int)behind;
            if ((_seen & mask) != 0) return false;
            _seen |= mask;
            return true;
        }
    }
}
