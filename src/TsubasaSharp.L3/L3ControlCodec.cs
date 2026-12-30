using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3;

public enum L3ControlFrameType : byte
{
    Hello = L3ControlFrameTypes.Hello,
    Offer = L3ControlFrameTypes.Offer,
    Confirm = L3ControlFrameTypes.Confirm,
    Confirmed = L3ControlFrameTypes.Confirmed,
    Renew = L3ControlFrameTypes.Renew,
    Renewed = L3ControlFrameTypes.Renewed,
    Bye = L3ControlFrameTypes.Bye,
    Error = L3ControlFrameTypes.Error,
}

public abstract record L3ControlMessage
{
    public abstract L3ControlFrameType FrameType { get; }
}

public sealed record L3Hello(byte OfferedFamilies, ushort RequestedMtu) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Hello;
}

public sealed record L3Offer(
    ulong LeaseId,
    ushort TtlSeconds,
    byte FamilyMask,
    ushort Mtu,
    IPAddress Ipv4Address,
    IPAddress Ipv6Address) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Offer;
}

public sealed record L3Confirm(ulong LeaseId) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Confirm;
}

public sealed record L3Confirmed(ulong LeaseId) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Confirmed;
}

public sealed record L3Renew(ulong LeaseId) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Renew;
}

public sealed record L3Renewed(ulong LeaseId, ushort TtlSeconds) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Renewed;
}

public sealed record L3Bye(ulong LeaseId, ushort Reason) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Bye;
}

public sealed record L3Error(ushort ErrorCode) : L3ControlMessage
{
    public override L3ControlFrameType FrameType => L3ControlFrameType.Error;
}

/// <summary>
/// Strict L3C/1 control-frame codec: version 1, u8 type, u16 big-endian payload length, fixed-size payload.
/// Every malformed or out-of-range value is rejected with a specific error that maps to 0x1003 on the wire.
/// </summary>
public static class L3ControlCodec
{
    public const int HeaderLength = L3Protocol.ControlHeaderLength;
    public const int HelloPayloadLength = 3;
    public const int OfferPayloadLength = 34;
    public const int LeaseIdPayloadLength = 8;
    public const int RenewedPayloadLength = 10;
    public const int ByePayloadLength = 10;
    public const int ErrorPayloadLength = 2;
    public const int MaxFrameLength = HeaderLength + OfferPayloadLength;
    private const int MaxDecodablePayloadLength = 64;

    public static int GetExpectedPayloadLength(byte frameType)
    {
        return frameType switch
        {
            L3ControlFrameTypes.Hello => HelloPayloadLength,
            L3ControlFrameTypes.Offer => OfferPayloadLength,
            L3ControlFrameTypes.Confirm => LeaseIdPayloadLength,
            L3ControlFrameTypes.Confirmed => LeaseIdPayloadLength,
            L3ControlFrameTypes.Renew => LeaseIdPayloadLength,
            L3ControlFrameTypes.Renewed => RenewedPayloadLength,
            L3ControlFrameTypes.Bye => ByePayloadLength,
            L3ControlFrameTypes.Error => ErrorPayloadLength,
            _ => -1,
        };
    }

    /// <summary>Encodes a validated control message. Invalid outbound messages indicate a caller bug and throw ArgumentException.</summary>
    public static byte[] Encode(L3ControlMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        Span<byte> payload = stackalloc byte[L3Protocol.MaxControlPayloadLength];
        if (!TryEncodePayload(message, payload, out int payloadLength, out L3ProtocolError error))
        {
            throw new ArgumentException("Invalid control message: " + error.ToString(), nameof(message));
        }

        byte[] frame = new byte[HeaderLength + payloadLength];
        frame[0] = L3Protocol.Version;
        frame[1] = (byte)message.FrameType;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(2, 2), (ushort)payloadLength);
        payload.Slice(0, payloadLength).CopyTo(frame.AsSpan(HeaderLength));
        return frame;
    }

    public static bool TryEncode(
        L3ControlMessage message,
        Span<byte> destination,
        out int bytesWritten,
        out L3ProtocolError error)
    {
        ArgumentNullException.ThrowIfNull(message);
        bytesWritten = 0;
        Span<byte> payload = stackalloc byte[L3Protocol.MaxControlPayloadLength];
        if (!TryEncodePayload(message, payload, out int payloadLength, out error))
        {
            return false;
        }

        int totalLength = HeaderLength + payloadLength;
        if (destination.Length < totalLength)
        {
            throw new ArgumentException("Destination buffer is too small for the control frame.", nameof(destination));
        }

        destination[0] = L3Protocol.Version;
        destination[1] = (byte)message.FrameType;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2, 2), (ushort)payloadLength);
        payload.Slice(0, payloadLength).CopyTo(destination.Slice(HeaderLength));
        bytesWritten = totalLength;
        return true;
    }

    /// <summary>Decodes exactly one complete frame; extra bytes are reported as TrailingBytes.</summary>
    public static bool TryDecode(
        ReadOnlySpan<byte> frame,
        out L3ControlMessage? message,
        out L3ProtocolError error)
    {
        message = null;
        error = L3ProtocolError.None;

        if (frame.Length < HeaderLength)
        {
            error = L3ProtocolError.Truncated;
            return false;
        }

        if (frame[0] != L3Protocol.Version)
        {
            error = L3ProtocolError.UnsupportedVersion;
            return false;
        }

        byte frameType = frame[1];
        int expectedLength = GetExpectedPayloadLength(frameType);
        if (expectedLength < 0)
        {
            error = L3ProtocolError.UnknownFrameType;
            return false;
        }

        int declaredLength = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(2, 2));
        if (declaredLength != expectedLength)
        {
            error = L3ProtocolError.LengthMismatch;
            return false;
        }

        int totalLength = HeaderLength + declaredLength;
        if (frame.Length < totalLength)
        {
            error = L3ProtocolError.Truncated;
            return false;
        }

        if (frame.Length > totalLength)
        {
            error = L3ProtocolError.TrailingBytes;
            return false;
        }

        return TryDecodePayload(frameType, frame.Slice(HeaderLength, declaredLength), out message, out error);
    }

    /// <summary>
    /// Consumes one frame from a stream buffer. Returns false with NeedMoreData when the buffer is a valid prefix
    /// of a frame; bytes after the consumed frame belong to the next frame.
    /// </summary>
    public static bool TryDecodeFromStream(
        ReadOnlySpan<byte> buffer,
        out L3ControlMessage? message,
        out int consumed,
        out L3ProtocolError error)
    {
        message = null;
        consumed = 0;
        error = L3ProtocolError.None;

        if (buffer.IsEmpty)
        {
            error = L3ProtocolError.NeedMoreData;
            return false;
        }

        if (buffer[0] != L3Protocol.Version)
        {
            error = L3ProtocolError.UnsupportedVersion;
            return false;
        }

        if (buffer.Length < 2)
        {
            error = L3ProtocolError.NeedMoreData;
            return false;
        }

        byte frameType = buffer[1];
        int expectedLength = GetExpectedPayloadLength(frameType);
        if (expectedLength < 0)
        {
            error = L3ProtocolError.UnknownFrameType;
            return false;
        }

        if (buffer.Length < HeaderLength)
        {
            error = L3ProtocolError.NeedMoreData;
            return false;
        }

        int declaredLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2, 2));
        if (declaredLength != expectedLength || declaredLength > MaxDecodablePayloadLength)
        {
            error = L3ProtocolError.LengthMismatch;
            return false;
        }

        int totalLength = HeaderLength + declaredLength;
        if (buffer.Length < totalLength)
        {
            error = L3ProtocolError.NeedMoreData;
            return false;
        }

        if (!TryDecode(buffer.Slice(0, totalLength), out message, out error))
        {
            return false;
        }

        consumed = totalLength;
        return true;
    }

    private static bool TryEncodePayload(
        L3ControlMessage message,
        Span<byte> payload,
        out int length,
        out L3ProtocolError error)
    {
        length = 0;
        error = L3ProtocolError.None;
        switch (message)
        {
            case L3Hello hello:
                if (!L3AddressFamilies.IsValidMask(hello.OfferedFamilies))
                {
                    error = L3ProtocolError.InvalidFamilyMask;
                    return false;
                }

                if (!IsValidMtu(hello.RequestedMtu))
                {
                    error = L3ProtocolError.InvalidMtu;
                    return false;
                }

                payload[0] = hello.OfferedFamilies;
                BinaryPrimitives.WriteUInt16BigEndian(payload.Slice(1, 2), hello.RequestedMtu);
                length = HelloPayloadLength;
                return true;

            case L3Offer offer:
                if (offer.LeaseId == 0)
                {
                    error = L3ProtocolError.InvalidLeaseId;
                    return false;
                }

                if (!IsValidTtl(offer.TtlSeconds))
                {
                    error = L3ProtocolError.InvalidTtl;
                    return false;
                }

                if (!L3AddressFamilies.IsValidMask(offer.FamilyMask))
                {
                    error = L3ProtocolError.InvalidFamilyMask;
                    return false;
                }

                if (!IsValidMtu(offer.Mtu))
                {
                    error = L3ProtocolError.InvalidMtu;
                    return false;
                }

                if (!TryEncodeOfferAddresses(offer, payload.Slice(14, 20)))
                {
                    error = L3ProtocolError.InvalidAddress;
                    return false;
                }

                BinaryPrimitives.WriteUInt64BigEndian(payload.Slice(0, 8), offer.LeaseId);
                BinaryPrimitives.WriteUInt16BigEndian(payload.Slice(8, 2), offer.TtlSeconds);
                payload[10] = offer.FamilyMask;
                payload[11] = 0;
                BinaryPrimitives.WriteUInt16BigEndian(payload.Slice(12, 2), offer.Mtu);
                length = OfferPayloadLength;
                return true;

            case L3Confirm confirm:
                return WriteLeaseOnly(confirm.LeaseId, payload, out length, out error);
            case L3Confirmed confirmed:
                return WriteLeaseOnly(confirmed.LeaseId, payload, out length, out error);
            case L3Renew renew:
                return WriteLeaseOnly(renew.LeaseId, payload, out length, out error);

            case L3Renewed renewed:
                if (!WriteLease(renewed.LeaseId, payload, out error))
                {
                    return false;
                }

                if (!IsValidTtl(renewed.TtlSeconds))
                {
                    error = L3ProtocolError.InvalidTtl;
                    return false;
                }

                BinaryPrimitives.WriteUInt16BigEndian(payload.Slice(8, 2), renewed.TtlSeconds);
                length = RenewedPayloadLength;
                return true;

            case L3Bye bye:
                if (!WriteLease(bye.LeaseId, payload, out error))
                {
                    return false;
                }

                BinaryPrimitives.WriteUInt16BigEndian(payload.Slice(8, 2), bye.Reason);
                length = ByePayloadLength;
                return true;

            case L3Error controlError:
                if (!L3ErrorCodes.IsKnown(controlError.ErrorCode))
                {
                    error = L3ProtocolError.InvalidErrorCode;
                    return false;
                }

                BinaryPrimitives.WriteUInt16BigEndian(payload.Slice(0, 2), controlError.ErrorCode);
                length = ErrorPayloadLength;
                return true;

            default:
                error = L3ProtocolError.UnsupportedFrame;
                return false;
        }
    }

    private static bool TryDecodePayload(
        byte frameType,
        ReadOnlySpan<byte> payload,
        out L3ControlMessage? message,
        out L3ProtocolError error)
    {
        message = null;
        error = L3ProtocolError.None;
        switch (frameType)
        {
            case L3ControlFrameTypes.Hello:
            {
                byte families = payload[0];
                if (!L3AddressFamilies.IsValidMask(families))
                {
                    error = L3ProtocolError.InvalidFamilyMask;
                    return false;
                }

                ushort mtu = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(1, 2));
                if (!IsValidMtu(mtu))
                {
                    error = L3ProtocolError.InvalidMtu;
                    return false;
                }

                message = new L3Hello(families, mtu);
                return true;
            }

            case L3ControlFrameTypes.Offer:
            {
                ulong leaseId = BinaryPrimitives.ReadUInt64BigEndian(payload.Slice(0, 8));
                if (leaseId == 0)
                {
                    error = L3ProtocolError.InvalidLeaseId;
                    return false;
                }

                byte familyMask = payload[10];
                if (!L3AddressFamilies.IsValidMask(familyMask))
                {
                    error = L3ProtocolError.InvalidFamilyMask;
                    return false;
                }

                ushort ttl = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(8, 2));
                if (!IsValidTtl(ttl))
                {
                    error = L3ProtocolError.InvalidTtl;
                    return false;
                }

                if (payload[11] != 0)
                {
                    error = L3ProtocolError.ReservedNonZero;
                    return false;
                }

                ushort mtu = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(12, 2));
                if (!IsValidMtu(mtu))
                {
                    error = L3ProtocolError.InvalidMtu;
                    return false;
                }

                if (!TryDecodeOfferAddresses(payload.Slice(14, 20), familyMask, out IPAddress v4, out IPAddress v6))
                {
                    error = L3ProtocolError.InvalidAddress;
                    return false;
                }

                message = new L3Offer(leaseId, ttl, familyMask, mtu, v4, v6);
                return true;
            }

            case L3ControlFrameTypes.Confirm:
            {
                if (!TryReadLease(payload, out ulong leaseId, out error))
                {
                    return false;
                }

                message = new L3Confirm(leaseId);
                return true;
            }

            case L3ControlFrameTypes.Confirmed:
            {
                if (!TryReadLease(payload, out ulong leaseId, out error))
                {
                    return false;
                }

                message = new L3Confirmed(leaseId);
                return true;
            }

            case L3ControlFrameTypes.Renew:
            {
                if (!TryReadLease(payload, out ulong leaseId, out error))
                {
                    return false;
                }

                message = new L3Renew(leaseId);
                return true;
            }

            case L3ControlFrameTypes.Renewed:
            {
                if (!TryReadLease(payload, out ulong leaseId, out error))
                {
                    return false;
                }

                ushort ttl = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(8, 2));
                if (!IsValidTtl(ttl))
                {
                    error = L3ProtocolError.InvalidTtl;
                    return false;
                }

                message = new L3Renewed(leaseId, ttl);
                return true;
            }

            case L3ControlFrameTypes.Bye:
            {
                if (!TryReadLease(payload, out ulong leaseId, out error))
                {
                    return false;
                }

                ushort reason = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(8, 2));
                message = new L3Bye(leaseId, reason);
                return true;
            }

            case L3ControlFrameTypes.Error:
            {
                ushort errorCode = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
                if (!L3ErrorCodes.IsKnown(errorCode))
                {
                    error = L3ProtocolError.InvalidErrorCode;
                    return false;
                }

                message = new L3Error(errorCode);
                return true;
            }

            default:
                error = L3ProtocolError.UnknownFrameType;
                return false;
        }
    }

    private static bool WriteLease(ulong leaseId, Span<byte> destination, out L3ProtocolError error)
    {
        error = L3ProtocolError.None;
        if (leaseId == 0)
        {
            error = L3ProtocolError.InvalidLeaseId;
            return false;
        }

        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(0, 8), leaseId);
        return true;
    }

    private static bool WriteLeaseOnly(ulong leaseId, Span<byte> destination, out int length, out L3ProtocolError error)
    {
        length = 0;
        if (!WriteLease(leaseId, destination, out error))
        {
            return false;
        }

        length = LeaseIdPayloadLength;
        return true;
    }

    private static bool TryReadLease(ReadOnlySpan<byte> payload, out ulong leaseId, out L3ProtocolError error)
    {
        error = L3ProtocolError.None;
        leaseId = BinaryPrimitives.ReadUInt64BigEndian(payload.Slice(0, 8));
        if (leaseId == 0)
        {
            error = L3ProtocolError.InvalidLeaseId;
            return false;
        }

        return true;
    }

    private static bool IsValidMtu(ushort mtu) => mtu >= L3Protocol.MinMtu && mtu <= L3Protocol.MaxMtu;

    private static bool IsValidTtl(ushort ttl) => ttl >= 1 && ttl <= L3Protocol.MaxTtlSeconds;

    private static bool TryEncodeOfferAddresses(L3Offer offer, Span<byte> destination)
    {
        destination.Clear();
        bool hasV4 = L3AddressFamilies.Contains(offer.FamilyMask, L3AddressFamilies.IPv4);
        bool hasV6 = L3AddressFamilies.Contains(offer.FamilyMask, L3AddressFamilies.IPv6);
        if (offer.Ipv4Address is null || offer.Ipv6Address is null)
        {
            return false;
        }

        if (hasV4)
        {
            if (offer.Ipv4Address.AddressFamily != AddressFamily.InterNetwork || !L3IpPacket.IsUnicast(offer.Ipv4Address))
            {
                return false;
            }

            if (!offer.Ipv4Address.TryWriteBytes(destination.Slice(0, 4), out int written4) || written4 != 4)
            {
                return false;
            }
        }
        else if (!offer.Ipv4Address.Equals(IPAddress.Any))
        {
            return false;
        }

        if (hasV6)
        {
            if (offer.Ipv6Address.AddressFamily != AddressFamily.InterNetworkV6
                || offer.Ipv6Address.Equals(IPAddress.IPv6Any)
                || !L3IpPacket.IsUnicast(offer.Ipv6Address))
            {
                return false;
            }

            if (!offer.Ipv6Address.TryWriteBytes(destination.Slice(4, 16), out int written6) || written6 != 16)
            {
                return false;
            }
        }
        else if (!offer.Ipv6Address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        return true;
    }

    private static bool TryDecodeOfferAddresses(
        ReadOnlySpan<byte> payload,
        byte familyMask,
        out IPAddress ipv4,
        out IPAddress ipv6)
    {
        ipv4 = IPAddress.Any;
        ipv6 = IPAddress.IPv6Any;
        ReadOnlySpan<byte> v4Bytes = payload.Slice(0, 4);
        ReadOnlySpan<byte> v6Bytes = payload.Slice(4, 16);
        bool hasV4 = L3AddressFamilies.Contains(familyMask, L3AddressFamilies.IPv4);
        bool hasV6 = L3AddressFamilies.Contains(familyMask, L3AddressFamilies.IPv6);

        if (hasV4)
        {
            if (v4Bytes.IndexOfAnyExcept((byte)0) < 0)
            {
                return false;
            }

            IPAddress decoded = new(v4Bytes);
            if (!L3IpPacket.IsUnicast(decoded))
            {
                return false;
            }

            ipv4 = decoded;
        }
        else if (v4Bytes.IndexOfAnyExcept((byte)0) >= 0)
        {
            return false;
        }

        if (hasV6)
        {
            if (v6Bytes.IndexOfAnyExcept((byte)0) < 0)
            {
                return false;
            }

            IPAddress decoded = new(v6Bytes);
            if (!L3IpPacket.IsUnicast(decoded))
            {
                return false;
            }

            ipv6 = decoded;
        }
        else if (v6Bytes.IndexOfAnyExcept((byte)0) >= 0)
        {
            return false;
        }

        return true;
    }
}
