using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.FastTcp.Appearance;

public enum FakeTcpRecordLookError
{
    None,
    TooShort,
    InvalidMaskKey,
    NotApplicationData,
    UnsupportedVersion,
    LengthMismatch,
    RecordTooLarge,
}

/// <summary>
/// Outer TLS application-data record look for fake-TCP appearance payloads. After the TCP handshake, each segment
/// carries one record shaped like <c>0x17 0x03 0x03 || length u16 || keyed-mask || body</c>. All 27 header bytes of
/// the inner StreamCore v3 datagram are XOR-masked with a keyed HMAC derived from the admission key, both TCP
/// initial sequence numbers and the remaining ciphertext body, so passive DPI no longer sees a fixed 'TS' header.
/// No extra AEAD is added: StreamCore's inner DATA AEAD and TLS 1.3 / TS1Q authentication remain authoritative and
/// this mask is only an obfuscation look, never a security boundary.
/// </summary>
public static class FakeTcpTlsRecordLook
{
    public const byte ApplicationData = 0x17;
    public const byte LegacyVersionMajor = 0x03;
    public const byte LegacyVersionMinor = 0x03;
    public const int HeaderBytes = 5;
    public const int MinimumMaskKeyBytes = 16;
    public const int MaskedHeaderBytes = 27;
    public const int MaximumPlaintextBytes = 1 << 14;
    public const int StandardMtuBytes = 1500;
    public const int Ipv4HeaderBytes = 20;
    public const int Ipv6HeaderBytes = 40;
    public const int TcpHeaderBytes = 20;
    public const int TcpTimestampOptionBytes = 12;
    /// <summary>Largest StreamCore datagram that fits IPv6+TCP(20)+record(5) at MTU 1500 (equals IPv4 cap).</summary>
    public const int MaxDatagramBytesIpv6 = StandardMtuBytes - Ipv6HeaderBytes - TcpHeaderBytes - HeaderBytes;
    /// <summary>Largest StreamCore datagram when TCP timestamps (12 option bytes) are also present at MTU 1500.</summary>
    public const int MaxDatagramBytesIpv6WithTcpTimestamps = StandardMtuBytes - Ipv6HeaderBytes - TcpHeaderBytes - TcpTimestampOptionBytes - HeaderBytes;
    private static readonly byte[] MaskContext = "lingran fasttcp tls record mask v1"u8.ToArray();
    private static readonly byte[] FlowContext = "lingran fasttcp tls record flow v1"u8.ToArray();

    /// <summary>Total TCP payload bytes of the encoded record for a given inner datagram length.</summary>
    public static int GetEncodedLength(int datagramLength)
    {
        if (datagramLength is < 1 or > MaximumPlaintextBytes) throw new ArgumentOutOfRangeException(nameof(datagramLength));
        return checked(HeaderBytes + datagramLength);
    }

    /// <summary>Largest inner datagram that fits the IP MTU with the record header and optional TCP timestamp option.</summary>
    public static int GetMaxDatagramBytes(int mtuBytes = StandardMtuBytes, bool isIpv6 = true, bool tcpTimestamps = false)
    {
        if (mtuBytes is < 68 or > 65535) throw new ArgumentOutOfRangeException(nameof(mtuBytes));
        int overhead = (isIpv6 ? Ipv6HeaderBytes : Ipv4HeaderBytes) + TcpHeaderBytes + HeaderBytes + (tcpTimestamps ? TcpTimestampOptionBytes : 0);
        if (mtuBytes <= overhead + 1) throw new ArgumentOutOfRangeException(nameof(mtuBytes));
        return mtuBytes - overhead;
    }

    /// <summary>Derives the per-flow mask key shared by both appearance endpoints after the SYN / SYN-ACK exchange.</summary>
    public static byte[] DeriveFlowMaskKey(ReadOnlySpan<byte> admissionKey, uint clientIsn, uint serverIsn, IPEndPoint clientEndPoint, IPEndPoint serverEndPoint)
    {
        if (admissionKey.Length < MinimumMaskKeyBytes)
            throw new ArgumentException("The admission key must be at least 16 bytes to derive a record-look mask key.", nameof(admissionKey));
        ArgumentNullException.ThrowIfNull(clientEndPoint);
        ArgumentNullException.ThrowIfNull(serverEndPoint);
        if (clientEndPoint.AddressFamily != serverEndPoint.AddressFamily)
            throw new ArgumentException("Client and server endpoints must use the same address family.");
        Span<byte> buffer = stackalloc byte[FlowContext.Length + 4 + 4 + 16 + 16 + 4 + 4];
        int offset = 0;
        FlowContext.CopyTo(buffer.Slice(offset)); offset += FlowContext.Length;
        if (!clientEndPoint.Address.TryWriteBytes(buffer.Slice(offset), out int written) || written != (clientEndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4))
            throw new ArgumentException("Unsupported client address family.");
        offset += written;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(offset, 2), (ushort)clientEndPoint.Port); offset += 2;
        if (!serverEndPoint.Address.TryWriteBytes(buffer.Slice(offset), out written) || written != (serverEndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4))
            throw new ArgumentException("Unsupported server address family.");
        offset += written;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(offset, 2), (ushort)serverEndPoint.Port); offset += 2;
        BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(offset, 4), clientIsn); offset += 4;
        BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(offset, 4), serverIsn); offset += 4;
        return HMACSHA256.HashData(admissionKey, buffer.Slice(0, offset));
    }

    /// <summary>Wraps one inner datagram in a masked TLS application-data record and enforces the IP MTU.</summary>
    public static byte[] Encode(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> maskKey, int mtuBytes = StandardMtuBytes, bool isIpv6 = true, bool tcpTimestamps = false)
    {
        byte[] record = new byte[GetEncodedLength(datagram.Length)];
        EncodeInto(record, datagram, maskKey, mtuBytes, isIpv6, tcpTimestamps);
        return record;
    }

    /// <summary>Writes one masked record into a reusable destination buffer and returns its exact byte length.</summary>
    public static int EncodeInto(Span<byte> destination, ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> maskKey, int mtuBytes = StandardMtuBytes, bool isIpv6 = true, bool tcpTimestamps = false)
    {
        if (maskKey.Length < MinimumMaskKeyBytes) throw new ArgumentException("The record-look mask key must be at least 16 bytes.", nameof(maskKey));
        if (datagram.Length is < 1 or > MaximumPlaintextBytes) throw new ArgumentOutOfRangeException(nameof(datagram));
        int max = GetMaxDatagramBytes(mtuBytes, isIpv6, tcpTimestamps);
        if (datagram.Length > max)
            throw new ArgumentOutOfRangeException(nameof(datagram), $"Datagram of {datagram.Length} bytes exceeds the TLS record look budget of {max} bytes for the configured MTU.");
        int length = HeaderBytes + datagram.Length;
        if (destination.Length < length) throw new ArgumentException("Destination is smaller than the encoded record.", nameof(destination));
        destination[0] = ApplicationData;
        destination[1] = LegacyVersionMajor;
        destination[2] = LegacyVersionMinor;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(3, 2), (ushort)datagram.Length);
        datagram.CopyTo(destination.Slice(HeaderBytes));
        ApplyMask(destination.Slice(HeaderBytes, datagram.Length), maskKey);
        return length;
    }

    /// <summary>Validates and unwraps one TLS application-data record-shaped segment.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> record, ReadOnlySpan<byte> maskKey, out byte[] datagram, out FakeTcpRecordLookError error)
    {
        datagram = [];
        if (!TryValidate(record, maskKey, out int length, out error)) return false;
        byte[] decoded = new byte[length];
        if (!TryDecodeInto(record, maskKey, decoded, out _, out error)) return false;
        datagram = decoded;
        return true;
    }

    /// <summary>Validates and unwraps one record into a caller-owned destination, avoiding a per-packet allocation.</summary>
    public static bool TryDecodeInto(ReadOnlySpan<byte> record, ReadOnlySpan<byte> maskKey, Span<byte> destination, out int datagramLength, out FakeTcpRecordLookError error)
    {
        datagramLength = 0;
        if (!TryValidate(record, maskKey, out int length, out error)) return false;
        if (destination.Length < length) { error = FakeTcpRecordLookError.LengthMismatch; return false; }
        record.Slice(HeaderBytes, length).CopyTo(destination);
        ApplyMask(destination.Slice(0, length), maskKey);
        datagramLength = length;
        error = FakeTcpRecordLookError.None;
        return true;
    }

    private static bool TryValidate(ReadOnlySpan<byte> record, ReadOnlySpan<byte> maskKey, out int length, out FakeTcpRecordLookError error)
    {
        length = 0;
        if (maskKey.Length < MinimumMaskKeyBytes) { error = FakeTcpRecordLookError.InvalidMaskKey; return false; }
        if (record.Length < HeaderBytes) { error = FakeTcpRecordLookError.TooShort; return false; }
        if (record[0] != ApplicationData) { error = FakeTcpRecordLookError.NotApplicationData; return false; }
        if (record[1] != LegacyVersionMajor || record[2] != LegacyVersionMinor) { error = FakeTcpRecordLookError.UnsupportedVersion; return false; }
        int decodedLength = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(3, 2));
        if (decodedLength == 0 || decodedLength > MaximumPlaintextBytes) { error = FakeTcpRecordLookError.RecordTooLarge; return false; }
        if (decodedLength != record.Length - HeaderBytes) { error = FakeTcpRecordLookError.LengthMismatch; return false; }
        length = decodedLength;
        error = FakeTcpRecordLookError.None;
        return true;
    }

    private static void ApplyMask(Span<byte> payload, ReadOnlySpan<byte> maskKey)
    {
        if (payload.Length == 0) return;
        int masked = Math.Min(MaskedHeaderBytes, payload.Length);
        int bodyStart = masked;
        int inputLength = MaskContext.Length + (payload.Length - bodyStart);
        Span<byte> stackInput = stackalloc byte[2048];
        byte[]? rented = null;
        Span<byte> macInput = stackInput;
        if (inputLength > stackInput.Length)
        {
            rented = ArrayPool<byte>.Shared.Rent(inputLength);
            macInput = rented;
        }
        else
        {
            macInput = stackInput.Slice(0, inputLength);
        }
        try
        {
            MaskContext.CopyTo(macInput);
            payload.Slice(bodyStart).CopyTo(macInput.Slice(MaskContext.Length));
            Span<byte> mac = stackalloc byte[32];
            HMACSHA256.HashData(maskKey, macInput, mac);
            for (int index = 0; index < masked; index++) payload[index] ^= mac[index];
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
