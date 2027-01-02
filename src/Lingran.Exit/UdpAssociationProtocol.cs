using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Lingran.Exit;

/// <summary>Machine-readable failure from the native UDP association codec or its authenticated datagram frame.</summary>
public enum UdpAssociationProtocolError
{
    /// <summary>The bytes are valid.</summary>
    None = 0,
    /// <summary>The message ended before its fixed header, address or authentication tag was complete.</summary>
    Truncated,
    /// <summary>The message is longer than the protocol permits.</summary>
    Oversized,
    /// <summary>Bytes remain after the exact length required by the kind or address family.</summary>
    TrailingData,
    /// <summary>The version byte is not the supported version.</summary>
    UnsupportedVersion,
    /// <summary>The kind, direction or frame magic is not valid for this message.</summary>
    InvalidKind,
    /// <summary>The address family is not IPv4 (4) or IPv6 (6).</summary>
    UnsupportedAddressFamily,
    /// <summary>The UDP destination port is zero.</summary>
    InvalidPort,
    /// <summary>The address is not an exact permitted numeric unicast destination.</summary>
    InvalidDestination,
    /// <summary>The status byte is not a defined <see cref="UdpExitStatus"/> value.</summary>
    UnknownStatus,
    /// <summary>The association identifier is zero.</summary>
    InvalidAssociation,
    /// <summary>The datagram counter is zero.</summary>
    InvalidCounter,
    /// <summary>The authenticated payload length does not match the frame length.</summary>
    LengthMismatch,
    /// <summary>The authenticated encryption tag did not verify.</summary>
    AuthenticationFailed,
}

/// <summary>Direction encoded in the authenticated header of a native association datagram.</summary>
public enum UdpDatagramDirection : byte
{
    /// <summary>A datagram sent by the client to the exit.</summary>
    ClientToServer = 1,
    /// <summary>A datagram sent by the exit to the client.</summary>
    ServerToClient = 2,
}

/// <summary>
/// Native UDP association wire protocol for StreamCore. The association control open and response travel
/// inside the authenticated StreamCore TLS and admission session; user datagrams travel directly on the same UDP listener
/// as unreliable, unordered native packets authenticated per association with AES-256-GCM. Nothing here adds
/// retransmission, ordering or head-of-line blocking to the datagram path.
/// </summary>
public static class UdpAssociationProtocol
{
    /// <summary>The wire format version accepted by this implementation.</summary>
    public const byte WireVersion = 1;

    /// <summary>The control open request kind carried in the StreamCore TLS session.</summary>
    public const byte ControlOpenKind = 2;

    /// <summary>The portless ICMP echo control open request kind carried in the StreamCore TLS session.</summary>
    public const byte ControlIcmpOpenKind = 3;

    /// <summary>The fixed control request prefix: version, kind, family, port high, port low.</summary>
    public const int ControlRequestPrefixLength = 5;

    /// <summary>The encoded IPv4 control open request length.</summary>
    public const int MinControlRequestLength = 9;

    /// <summary>The encoded IPv6 control open request length.</summary>
    public const int MaxControlRequestLength = 21;

    /// <summary>The fixed ICMP control request prefix: version, kind, family.</summary>
    public const int IcmpControlRequestPrefixLength = 3;

    /// <summary>The encoded IPv4 ICMP control open request length.</summary>
    public const int MinIcmpControlRequestLength = 7;

    /// <summary>The encoded IPv6 ICMP control open request length.</summary>
    public const int MaxIcmpControlRequestLength = 19;

    /// <summary>The fixed control response prefix: version and status.</summary>
    public const int ControlResponsePrefixLength = 2;

    /// <summary>The size of an association identifier in bytes.</summary>
    public const int AssociationIdBytes = 8;

    /// <summary>The size of each directional AES-256 key in bytes.</summary>
    public const int KeyBytes = 32;

    /// <summary>The complete successful control response: version, status, association id and two directional keys.</summary>
    public const int ControlSuccessResponseLength = ControlResponsePrefixLength + AssociationIdBytes + (2 * KeyBytes);

    /// <summary>The largest UDP payload the IPv4 UDP length permits (also valid for IPv6).</summary>
    public const int MaxDatagramPayloadBytes = 65507;

    /// <summary>The neutral ASCII frame magic of a native association datagram.</summary>
    public static ReadOnlySpan<byte> DatagramMagic => "LRUD"u8;

    /// <summary>
    /// The fixed authenticated header: magic (4), direction (1), association id (8), counter (8), payload length (2).
    /// The header is authenticated as associated data together with the encrypted payload.
    /// </summary>
    public const int DatagramHeaderLength = 4 + 1 + AssociationIdBytes + 8 + 2;

    /// <summary>The AES-GCM authentication tag length appended to every native datagram.</summary>
    public const int AuthenticationTagBytes = 16;

    /// <summary>The counter length used in the AES-GCM nonce.</summary>
    public const int CounterBytes = 8;

    /// <summary>The maximum wire length of one native UDP datagram.</summary>
    public const int MaxDatagramMessageLength = MaxDatagramPayloadBytes;

    /// <summary>The largest application payload one native datagram can carry after header and tag overhead.</summary>
    public const int MaxPlaintextPayloadBytes = MaxDatagramMessageLength - DatagramHeaderLength - AuthenticationTagBytes;

    /// <summary>Encodes one numeric UDP destination as a control open request.</summary>
    public static byte[] EncodeOpenRequest(UdpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (UdpExitProtocol.ValidateDestinationAddress(request.DestinationAddress) is not UdpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(request));
        byte[] address = request.DestinationAddress.GetAddressBytes();
        byte[] encoded = new byte[ControlRequestPrefixLength + address.Length];
        encoded[0] = WireVersion;
        encoded[1] = ControlOpenKind;
        encoded[2] = address.Length == 4 ? (byte)4 : (byte)6;
        encoded[3] = (byte)(request.DestinationPort >> 8);
        encoded[4] = (byte)request.DestinationPort;
        address.CopyTo(encoded, ControlRequestPrefixLength);
        return encoded;
    }

    /// <summary>Decodes exactly one complete numeric control open request.</summary>
    public static bool TryDecodeOpenRequest(ReadOnlySpan<byte> encoded, out UdpExitRequest? request, out UdpAssociationProtocolError error)
    {
        request = null;
        if (encoded.Length == 0)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded[0] != WireVersion)
        {
            error = UdpAssociationProtocolError.UnsupportedVersion;
            return false;
        }
        if (encoded.Length < 2)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded[1] != ControlOpenKind)
        {
            error = UdpAssociationProtocolError.InvalidKind;
            return false;
        }
        if (encoded.Length < 3)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        int expected = encoded[2] switch
        {
            4 => MinControlRequestLength,
            6 => MaxControlRequestLength,
            _ => 0,
        };
        if (expected == 0)
        {
            error = UdpAssociationProtocolError.UnsupportedAddressFamily;
            return false;
        }
        if (encoded.Length < expected)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded.Length > expected)
        {
            error = UdpAssociationProtocolError.TrailingData;
            return false;
        }
        int port = (encoded[3] << 8) | encoded[4];
        if (port == 0)
        {
            error = UdpAssociationProtocolError.InvalidPort;
            return false;
        }
        IPAddress address = encoded[2] == 4
            ? new IPAddress(encoded.Slice(ControlRequestPrefixLength, 4))
            : new IPAddress(encoded.Slice(ControlRequestPrefixLength, 16));
        if (UdpExitProtocol.ValidateDestinationAddress(address) is not UdpExitProtocolError.None)
        {
            error = UdpAssociationProtocolError.InvalidDestination;
            return false;
        }
        request = new UdpExitRequest(address, port);
        error = UdpAssociationProtocolError.None;
        return true;
    }

    /// <summary>Encodes the two-byte failure control response.</summary>
    public static byte[] EncodeFailureResponse(UdpExitStatus status)
    {
        if (!Enum.IsDefined(status) || status == UdpExitStatus.Success)
            throw new ArgumentOutOfRangeException(nameof(status));
        return [WireVersion, (byte)status];
    }

    /// <summary>Encodes one numeric ICMP echo destination as a portless control open request.</summary>
    public static byte[] EncodeIcmpOpenRequest(IcmpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (IcmpExitProtocol.ValidateDestinationAddress(request.DestinationAddress) is not IcmpExitProtocolError.None)
            throw new ArgumentException("The destination must be an exact non-wildcard unicast IPv4 or IPv6 address.", nameof(request));
        byte[] address = request.DestinationAddress.GetAddressBytes();
        byte[] encoded = new byte[IcmpControlRequestPrefixLength + address.Length];
        encoded[0] = WireVersion;
        encoded[1] = ControlIcmpOpenKind;
        encoded[2] = address.Length == 4 ? (byte)4 : (byte)6;
        address.CopyTo(encoded, IcmpControlRequestPrefixLength);
        return encoded;
    }

    /// <summary>Decodes exactly one complete portless ICMP control open request.</summary>
    public static bool TryDecodeIcmpOpenRequest(ReadOnlySpan<byte> encoded, out IcmpExitRequest? request, out UdpAssociationProtocolError error)
    {
        request = null;
        if (encoded.Length == 0)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded[0] != WireVersion)
        {
            error = UdpAssociationProtocolError.UnsupportedVersion;
            return false;
        }
        if (encoded.Length < 2)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded[1] != ControlIcmpOpenKind)
        {
            error = UdpAssociationProtocolError.InvalidKind;
            return false;
        }
        if (encoded.Length < IcmpControlRequestPrefixLength)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        int expected = encoded[2] switch
        {
            4 => MinIcmpControlRequestLength,
            6 => MaxIcmpControlRequestLength,
            _ => 0,
        };
        if (expected == 0)
        {
            error = UdpAssociationProtocolError.UnsupportedAddressFamily;
            return false;
        }
        if (encoded.Length < expected)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded.Length > expected)
        {
            error = UdpAssociationProtocolError.TrailingData;
            return false;
        }
        IPAddress address = encoded[2] == 4
            ? new IPAddress(encoded.Slice(IcmpControlRequestPrefixLength, 4))
            : new IPAddress(encoded.Slice(IcmpControlRequestPrefixLength, 16));
        if (IcmpExitProtocol.ValidateDestinationAddress(address) is not IcmpExitProtocolError.None)
        {
            error = UdpAssociationProtocolError.InvalidDestination;
            return false;
        }
        request = new IcmpExitRequest(address);
        error = UdpAssociationProtocolError.None;
        return true;
    }

    /// <summary>Encodes the successful control response carrying the association id and the two directional keys.</summary>
    public static byte[] EncodeSuccessResponse(ulong associationId, ReadOnlySpan<byte> clientToServerKey, ReadOnlySpan<byte> serverToClientKey)
    {
        if (associationId == 0)
            throw new ArgumentOutOfRangeException(nameof(associationId));
        if (clientToServerKey.Length != KeyBytes || serverToClientKey.Length != KeyBytes)
            throw new ArgumentException("Both directional association keys must be exactly 32 bytes.");
        byte[] encoded = new byte[ControlSuccessResponseLength];
        encoded[0] = WireVersion;
        encoded[1] = (byte)UdpExitStatus.Success;
        BinaryPrimitives.WriteUInt64BigEndian(encoded.AsSpan(ControlResponsePrefixLength, AssociationIdBytes), associationId);
        clientToServerKey.CopyTo(encoded.AsSpan(ControlResponsePrefixLength + AssociationIdBytes, KeyBytes));
        serverToClientKey.CopyTo(encoded.AsSpan(ControlResponsePrefixLength + AssociationIdBytes + KeyBytes, KeyBytes));
        return encoded;
    }

    /// <summary>Decodes exactly one complete control response (two bytes for failure, 74 bytes for success).</summary>
    public static bool TryDecodeResponse(
        ReadOnlySpan<byte> encoded,
        out UdpExitStatus status,
        out ulong associationId,
        out byte[]? clientToServerKey,
        out byte[]? serverToClientKey,
        out UdpAssociationProtocolError error)
    {
        status = default;
        associationId = 0;
        clientToServerKey = null;
        serverToClientKey = null;
        if (encoded.Length == 0)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded[0] != WireVersion)
        {
            error = UdpAssociationProtocolError.UnsupportedVersion;
            return false;
        }
        if (encoded.Length < ControlResponsePrefixLength)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        UdpExitStatus decoded = (UdpExitStatus)encoded[1];
        if (!Enum.IsDefined(decoded))
        {
            error = UdpAssociationProtocolError.UnknownStatus;
            return false;
        }
        if (decoded != UdpExitStatus.Success)
        {
            if (encoded.Length > ControlResponsePrefixLength)
            {
                error = UdpAssociationProtocolError.TrailingData;
                return false;
            }
            status = decoded;
            error = UdpAssociationProtocolError.None;
            return true;
        }
        if (encoded.Length < ControlSuccessResponseLength)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (encoded.Length > ControlSuccessResponseLength)
        {
            error = UdpAssociationProtocolError.TrailingData;
            return false;
        }
        ulong id = BinaryPrimitives.ReadUInt64BigEndian(encoded.Slice(ControlResponsePrefixLength, AssociationIdBytes));
        if (id == 0)
        {
            error = UdpAssociationProtocolError.InvalidAssociation;
            return false;
        }
        status = decoded;
        associationId = id;
        clientToServerKey = encoded.Slice(ControlResponsePrefixLength + AssociationIdBytes, KeyBytes).ToArray();
        serverToClientKey = encoded.Slice(ControlResponsePrefixLength + AssociationIdBytes + KeyBytes, KeyBytes).ToArray();
        error = UdpAssociationProtocolError.None;
        return true;
    }

    /// <summary>Returns true when the datagram is long enough to carry the native association magic.</summary>
    public static bool HasDatagramMagic(ReadOnlySpan<byte> datagram)
        => datagram.Length >= DatagramMagic.Length && datagram[..DatagramMagic.Length].SequenceEqual(DatagramMagic);

    /// <summary>Encodes and authenticates one datagram payload as a single native UDP packet.</summary>
    public static byte[] EncodeDatagram(
        ulong associationId,
        UdpDatagramDirection direction,
        ulong counter,
        ReadOnlyMemory<byte> payload,
        ReadOnlySpan<byte> key)
    {
        if (associationId == 0)
            throw new ArgumentOutOfRangeException(nameof(associationId));
        if (direction is not (UdpDatagramDirection.ClientToServer or UdpDatagramDirection.ServerToClient))
            throw new ArgumentOutOfRangeException(nameof(direction));
        if (counter == 0)
            throw new ArgumentOutOfRangeException(nameof(counter));
        if (payload.Length > MaxPlaintextPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "The datagram payload exceeds the native UDP packet limit (no IP fragmentation).");
        if (key.Length != KeyBytes)
            throw new ArgumentException("The datagram key must be exactly 32 bytes.", nameof(key));

        byte[] packet = new byte[DatagramHeaderLength + payload.Length + AuthenticationTagBytes];
        WriteHeader(packet, direction, associationId, counter, checked((ushort)payload.Length));
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), counter);
        using var aes = new AesGcm(key, AuthenticationTagBytes);
        aes.Encrypt(
            nonce,
            payload.Span,
            packet.AsSpan(DatagramHeaderLength, payload.Length),
            packet.AsSpan(DatagramHeaderLength + payload.Length, AuthenticationTagBytes),
            packet.AsSpan(0, DatagramHeaderLength));
        return packet;
    }

    private static void WriteHeader(Span<byte> packet, UdpDatagramDirection direction, ulong associationId, ulong counter, ushort payloadLength)
    {
        DatagramMagic.CopyTo(packet);
        packet[4] = (byte)direction;
        BinaryPrimitives.WriteUInt64BigEndian(packet.Slice(5, AssociationIdBytes), associationId);
        BinaryPrimitives.WriteUInt64BigEndian(packet.Slice(5 + AssociationIdBytes, CounterBytes), counter);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(5 + AssociationIdBytes + CounterBytes, 2), payloadLength);
    }

    /// <summary>
    /// Parses and authenticates one native datagram packet. Header fields, including direction, association id
    /// and the declared payload length, are validated before decryption and authenticated as associated data.
    /// </summary>
    public static bool TryOpenDatagram(
        ReadOnlySpan<byte> packet,
        ReadOnlySpan<byte> key,
        UdpDatagramDirection expectedDirection,
        out ulong associationId,
        out ulong counter,
        out byte[]? payload,
        out UdpAssociationProtocolError error)
    {
        associationId = 0;
        counter = 0;
        payload = null;
        if (key.Length != KeyBytes)
            throw new ArgumentException("The datagram key must be exactly 32 bytes.", nameof(key));
        if (packet.Length < DatagramHeaderLength + AuthenticationTagBytes)
        {
            error = UdpAssociationProtocolError.Truncated;
            return false;
        }
        if (packet.Length > MaxDatagramMessageLength)
        {
            error = UdpAssociationProtocolError.Oversized;
            return false;
        }
        if (!packet[..DatagramMagic.Length].SequenceEqual(DatagramMagic))
        {
            error = UdpAssociationProtocolError.InvalidKind;
            return false;
        }
        if (packet[4] != (byte)expectedDirection)
        {
            error = UdpAssociationProtocolError.InvalidKind;
            return false;
        }
        ulong id = BinaryPrimitives.ReadUInt64BigEndian(packet.Slice(5, AssociationIdBytes));
        if (id == 0)
        {
            error = UdpAssociationProtocolError.InvalidAssociation;
            return false;
        }
        ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(packet.Slice(5 + AssociationIdBytes, CounterBytes));
        if (sequence == 0)
        {
            error = UdpAssociationProtocolError.InvalidCounter;
            return false;
        }
        int declared = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(5 + AssociationIdBytes + CounterBytes, 2));
        int actual = packet.Length - DatagramHeaderLength - AuthenticationTagBytes;
        if (declared != actual)
        {
            error = UdpAssociationProtocolError.LengthMismatch;
            return false;
        }
        if (declared > MaxPlaintextPayloadBytes)
        {
            error = UdpAssociationProtocolError.Oversized;
            return false;
        }
        byte[] plaintext = new byte[declared];
        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), sequence);
        try
        {
            using var aes = new AesGcm(key, AuthenticationTagBytes);
            aes.Decrypt(
                nonce,
                packet.Slice(DatagramHeaderLength, declared),
                packet.Slice(DatagramHeaderLength + declared, AuthenticationTagBytes),
                plaintext,
                packet[..DatagramHeaderLength]);
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            error = UdpAssociationProtocolError.AuthenticationFailed;
            return false;
        }
        associationId = id;
        counter = sequence;
        payload = plaintext;
        error = UdpAssociationProtocolError.None;
        return true;
    }
}

/// <summary>Sliding 64-packet replay window for one direction of a native UDP association.</summary>
public sealed class UdpReplayWindow
{
    private readonly object _sync = new();
    private ulong _highest;
    private ulong _seen;

    /// <summary>Returns true and records the counter when it is fresh; duplicates and counters outside the window are rejected.</summary>
    public bool TryAccept(ulong counter)
    {
        if (counter == 0)
            return false;
        lock (_sync)
        {
            if (counter > _highest)
            {
                ulong delta = counter - _highest;
                _seen = delta >= 64 ? 1UL : (_seen << (int)delta) | 1UL;
                _highest = counter;
                return true;
            }
            ulong behind = _highest - counter;
            if (behind >= 64)
                return false;
            ulong mask = 1UL << (int)behind;
            if ((_seen & mask) != 0)
                return false;
            _seen |= mask;
            return true;
        }
    }
}
