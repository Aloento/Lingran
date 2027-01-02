using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.FastTcp.Appearance;

public enum FastTcpRecordLookError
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
/// Outer TLS application-data record look for FastTCP appearance payloads. After the TCP handshake, each segment
/// carries one record shaped like <c>0x17 0x03 0x03 || length u16 || keyed-mask || body</c>. The first 27 bytes of
/// the inner StreamCore v3 datagram are XOR-masked with a ChaCha20 keystream derived from the per-flow mask key
/// (admission key, both initial sequence numbers and both endpoints) and the segment's TCP sequence number, so
/// passive DPI no longer sees a fixed 'TS' header. No extra AEAD is added: StreamCore's inner DATA AEAD and TLS 1.3 /
/// StreamCore admission authentication remain authoritative and this mask is only an obfuscation look, never a security boundary.
/// </summary>
public static class FastTcpTlsRecordLook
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
    private static readonly byte[] MaskStreamContext = "lingran fasttcp tls record mask stream v2"u8.ToArray();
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

    /// <summary>Per-flow ChaCha20 mask keystream keyed by the flow mask key and the TCP sequence number.</summary>
    internal sealed class Masker : IDisposable
    {
        private const uint NonceDomain0 = 0x4C524654; // "LRFT"
        private const uint NonceDomain1 = 0x4D41534B; // "MASK"
        private readonly uint[] _keyWords = new uint[8];

        public Masker(ReadOnlySpan<byte> maskKey)
        {
            if (maskKey.Length < MinimumMaskKeyBytes)
                throw new ArgumentException("The record-look mask key must be at least 16 bytes.", nameof(maskKey));
            byte[] input = new byte[MaskStreamContext.Length + maskKey.Length];
            MaskStreamContext.CopyTo(input, 0);
            maskKey.CopyTo(input.AsSpan(MaskStreamContext.Length));
            Span<byte> derived = stackalloc byte[32];
            SHA256.HashData(input, derived);
            CryptographicOperations.ZeroMemory(input);
            for (int i = 0; i < 8; i++) _keyWords[i] = BinaryPrimitives.ReadUInt32LittleEndian(derived.Slice(i * 4, 4));
        }

        public void Apply(Span<byte> payload, uint sequence)
        {
            if (payload.Length == 0) return;
            int masked = Math.Min(MaskedHeaderBytes, payload.Length);
            uint x0 = 0x61707865, x1 = 0x3320646e, x2 = 0x79622d32, x3 = 0x6b206574;
            uint x4 = _keyWords[0], x5 = _keyWords[1], x6 = _keyWords[2], x7 = _keyWords[3];
            uint x8 = _keyWords[4], x9 = _keyWords[5], x10 = _keyWords[6], x11 = _keyWords[7];
            uint x12 = 0, x13 = NonceDomain0, x14 = NonceDomain1, x15 = sequence;
            uint w0 = x0, w1 = x1, w2 = x2, w3 = x3, w4 = x4, w5 = x5, w6 = x6, w7 = x7;
            uint w8 = x8, w9 = x9, w10 = x10, w11 = x11, w12 = x12, w13 = x13, w14 = x14, w15 = x15;
            for (int round = 0; round < 10; round++)
            {
                QuarterRound(ref w0, ref w4, ref w8, ref w12);
                QuarterRound(ref w1, ref w5, ref w9, ref w13);
                QuarterRound(ref w2, ref w6, ref w10, ref w14);
                QuarterRound(ref w3, ref w7, ref w11, ref w15);
                QuarterRound(ref w0, ref w5, ref w10, ref w15);
                QuarterRound(ref w1, ref w6, ref w11, ref w12);
                QuarterRound(ref w2, ref w7, ref w8, ref w13);
                QuarterRound(ref w3, ref w4, ref w9, ref w14);
            }
            Span<uint> words = stackalloc uint[16]
            {
                w0 + x0, w1 + x1, w2 + x2, w3 + x3, w4 + x4, w5 + x5, w6 + x6, w7 + x7,
                w8 + x8, w9 + x9, w10 + x10, w11 + x11, w12 + x12, w13 + x13, w14 + x14, w15 + x15,
            };
            Span<byte> stream = stackalloc byte[64];
            for (int i = 0; i < 16; i++) BinaryPrimitives.WriteUInt32LittleEndian(stream.Slice(i * 4, 4), words[i]);
            for (int index = 0; index < masked; index++) payload[index] ^= stream[index];
        }

        public void Dispose() { }

        private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
        {
            a += b; d ^= a; d = (d << 16) | (d >> 16);
            c += d; b ^= c; b = (b << 12) | (b >> 20);
            a += b; d ^= a; d = (d << 8) | (d >> 24);
            c += d; b ^= c; b = (b << 7) | (b >> 25);
        }
    }

    /// <summary>Writes one masked record into a reusable destination buffer and returns its exact byte length.</summary>
    public static int EncodeInto(Span<byte> destination, ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> maskKey, int mtuBytes = StandardMtuBytes, bool isIpv6 = true, bool tcpTimestamps = false, uint sequence = 0)
    {
        using var masker = new Masker(maskKey);
        return EncodeInto(masker, destination, datagram, mtuBytes, isIpv6, tcpTimestamps, sequence);
    }

    internal static int EncodeInto(Masker masker, Span<byte> destination, ReadOnlySpan<byte> datagram, int mtuBytes, bool isIpv6, bool tcpTimestamps, uint sequence)
    {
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
        masker.Apply(destination.Slice(HeaderBytes, datagram.Length), sequence);
        return length;
    }

    /// <summary>Validates and unwraps one TLS application-data record-shaped segment.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> record, ReadOnlySpan<byte> maskKey, out byte[] datagram, out FastTcpRecordLookError error)
    {
        datagram = [];
        if (!TryValidate(record, maskKey, out int length, out error)) return false;
        byte[] decoded = new byte[length];
        if (!TryDecodeInto(record, maskKey, decoded, out _, out error)) return false;
        datagram = decoded;
        return true;
    }

    /// <summary>Validates and unwraps one record into a caller-owned destination, avoiding a per-packet allocation.</summary>
    public static bool TryDecodeInto(ReadOnlySpan<byte> record, ReadOnlySpan<byte> maskKey, Span<byte> destination, out int datagramLength, out FastTcpRecordLookError error, uint sequence = 0)
    {
        datagramLength = 0;
        if (!TryValidate(record, maskKey, out int length, out error)) return false;
        using var masker = new Masker(maskKey);
        return TryDecodeInto(masker, record, destination, length, out datagramLength, out error, sequence);
    }

    internal static bool TryDecodeInto(Masker masker, ReadOnlySpan<byte> record, Span<byte> destination, out int datagramLength, out FastTcpRecordLookError error, uint sequence)
    {
        datagramLength = 0;
        if (!TryValidateRecord(record, out int length, out error)) return false;
        return TryDecodeInto(masker, record, destination, length, out datagramLength, out error, sequence);
    }

    private static bool TryDecodeInto(Masker masker, ReadOnlySpan<byte> record, Span<byte> destination, int length, out int datagramLength, out FastTcpRecordLookError error, uint sequence)
    {
        if (destination.Length < length) { datagramLength = 0; error = FastTcpRecordLookError.LengthMismatch; return false; }
        record.Slice(HeaderBytes, length).CopyTo(destination);
        masker.Apply(destination.Slice(0, length), sequence);
        datagramLength = length;
        error = FastTcpRecordLookError.None;
        return true;
    }

    private static bool TryValidate(ReadOnlySpan<byte> record, ReadOnlySpan<byte> maskKey, out int length, out FastTcpRecordLookError error)
    {
        length = 0;
        if (maskKey.Length < MinimumMaskKeyBytes) { error = FastTcpRecordLookError.InvalidMaskKey; return false; }
        return TryValidateRecord(record, out length, out error);
    }

    private static bool TryValidateRecord(ReadOnlySpan<byte> record, out int length, out FastTcpRecordLookError error)
    {
        length = 0;
        if (record.Length < HeaderBytes) { error = FastTcpRecordLookError.TooShort; return false; }
        if (record[0] != ApplicationData) { error = FastTcpRecordLookError.NotApplicationData; return false; }
        if (record[1] != LegacyVersionMajor || record[2] != LegacyVersionMinor) { error = FastTcpRecordLookError.UnsupportedVersion; return false; }
        int decodedLength = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(3, 2));
        if (decodedLength == 0 || decodedLength > MaximumPlaintextBytes) { error = FastTcpRecordLookError.RecordTooLarge; return false; }
        if (decodedLength != record.Length - HeaderBytes) { error = FastTcpRecordLookError.LengthMismatch; return false; }
        length = decodedLength;
        error = FastTcpRecordLookError.None;
        return true;
    }

}
