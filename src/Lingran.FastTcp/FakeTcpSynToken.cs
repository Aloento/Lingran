using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Lingran.FastTcp;

/// <summary>
/// Prototype SYN admission token carried as an experimental TCP option (kind 253, length 10, 8-byte HMAC-SHA256 tag).
/// It gates which SYNs receive a FastTCP application handshake; it is not transport encryption and is not a substitute
/// for TLS 1.3 / TS1Q authentication, which runs inside the accepted stream. The tag covers the time slot, server
/// endpoint and client endpoint; verification accepts adjacent slots to tolerate bounded clock skew.
/// </summary>
public static class FastTcpSynToken
{
    public const byte OptionKind = 253;
    public const int TagBytes = 8;
    public const int OptionLength = 2 + TagBytes;
    public const int DefaultSlotSeconds = 30;

    /// <summary>Builds the complete option record (kind, length, tag) for appending to the SYN options.</summary>
    public static byte[] BuildOption(ReadOnlySpan<byte> key, DateTimeOffset nowUtc, IPEndPoint localEndPoint, IPEndPoint remoteEndPoint, int slotSeconds = DefaultSlotSeconds)
    {
        if (key.Length < 16) throw new ArgumentException("The admission key must be at least 16 bytes.", nameof(key));
        ArgumentNullException.ThrowIfNull(localEndPoint);
        ArgumentNullException.ThrowIfNull(remoteEndPoint);
        if (slotSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(slotSeconds));
        byte[] option = new byte[OptionLength];
        option[0] = OptionKind;
        option[1] = OptionLength;
        ComputeTag(key, nowUtc, Math.Floor(nowUtc.ToUnixTimeSeconds() / (double)slotSeconds), localEndPoint, remoteEndPoint).CopyTo(option, 2);
        return option;
    }

    /// <summary>Verifies the experimental option in a parsed SYN against the current time slot and +/- one slot.</summary>
    public static bool Verify(ReadOnlySpan<byte> packetOptions, ReadOnlySpan<byte> key, DateTimeOffset nowUtc, IPEndPoint localEndPoint, IPEndPoint remoteEndPoint, int slotSeconds = DefaultSlotSeconds)
    {
        if (key.Length < 16 || slotSeconds is < 1 or > 3600) return false;
        byte[] found = new byte[TagBytes];
        if (!TryReadOption(packetOptions, OptionKind, found, out int length) || length != TagBytes) return false;
        double slot = Math.Floor(nowUtc.ToUnixTimeSeconds() / (double)slotSeconds);
        for (int delta = -1; delta <= 1; delta++)
        {
            byte[] expected = ComputeTag(key, nowUtc, slot + delta, localEndPoint, remoteEndPoint);
            if (CryptographicOperations.FixedTimeEquals(found, expected)) return true;
        }
        return false;
    }

    /// <summary>Reads one option's value from a TCP option byte sequence (NOP/end aware).</summary>
    public static bool TryReadOption(ReadOnlySpan<byte> options, byte kind, Span<byte> value, out int valueLength)
    {
        valueLength = 0;
        int index = 0;
        while (index < options.Length)
        {
            byte current = options[index];
            if (current == 0) break;
            if (current == 1) { index++; continue; }
            if (index + 1 >= options.Length) return false;
            int length = options[index + 1];
            if (length < 2 || index + length > options.Length) return false;
            if (current == kind)
            {
                int body = length - 2;
                if (body > value.Length) return false;
                options.Slice(index + 2, body).CopyTo(value);
                valueLength = body;
                return true;
            }
            index += length;
        }
        return false;
    }

    private static byte[] ComputeTag(ReadOnlySpan<byte> key, DateTimeOffset nowUtc, double slot, IPEndPoint localEndPoint, IPEndPoint remoteEndPoint)
    {
        Span<byte> buffer = stackalloc byte[160];
        int offset = 0;
        BinaryPrimitives.WriteInt64BigEndian(buffer.Slice(offset, 8), (long)slot); offset += 8;
        offset += WriteAddress(buffer.Slice(offset), localEndPoint.Address);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(offset, 2), (ushort)localEndPoint.Port); offset += 2;
        offset += WriteAddress(buffer.Slice(offset), remoteEndPoint.Address);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(offset, 2), (ushort)remoteEndPoint.Port); offset += 2;
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(key, buffer.Slice(0, offset), mac);
        return mac.Slice(0, TagBytes).ToArray();
    }

    private static int WriteAddress(Span<byte> destination, IPAddress address)
    {
        if (!address.TryWriteBytes(destination, out int written)) throw new ArgumentException("Unsupported address family.");
        return written;
    }
}
