using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.QuicLook;

/// <summary>RFC 8446 / RFC 9001 TLS 1.3 HKDF-SHA256/SHA384 key schedule helpers.</summary>
public static class Tls13KeySchedule
{
    public static byte[] HashData(HashAlgorithmName hash, ReadOnlySpan<byte> data)
    {
        if (hash == HashAlgorithmName.SHA256) return SHA256.HashData(data);
        if (hash == HashAlgorithmName.SHA384) return SHA384.HashData(data);
        throw new NotSupportedException("Unsupported TLS 1.3 hash algorithm " + hash.Name + ".");
    }

    public static byte[] HkdfExtract(HashAlgorithmName hash, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> ikm)
    {
        using HMAC hmac = CreateHmac(hash, salt.ToArray());
        return hmac.ComputeHash(ikm.ToArray());
    }

    public static byte[] HkdfExpand(HashAlgorithmName hash, ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int length)
    {
        if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
        int hashLength = HashLength(hash);
        if (length > 255 * hashLength) throw new ArgumentOutOfRangeException(nameof(length));
        byte[] output = new byte[length];
        byte[] previous = [];
        using HMAC hmac = CreateHmac(hash, prk.ToArray());
        int written = 0;
        byte counter = 1;
        while (written < length)
        {
            byte[] input = new byte[previous.Length + info.Length + 1];
            previous.CopyTo(input, 0);
            info.CopyTo(input.AsSpan(previous.Length));
            input[^1] = counter++;
            previous = hmac.ComputeHash(input);
            int take = Math.Min(previous.Length, length - written);
            previous.AsSpan(0, take).CopyTo(output.AsSpan(written, take));
            written += take;
        }
        return output;
    }

    public static byte[] ExpandLabel(HashAlgorithmName hash, ReadOnlySpan<byte> secret, string label, ReadOnlySpan<byte> context, int length)
    {
        byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
        if (fullLabel.Length > 255 || context.Length > 255) throw new ArgumentException("TLS 1.3 label or context exceeds 255 bytes.");
        byte[] info = new byte[2 + 1 + fullLabel.Length + 1 + context.Length];
        BinaryPrimitives.WriteUInt16BigEndian(info.AsSpan(0, 2), checked((ushort)length));
        info[2] = (byte)fullLabel.Length;
        fullLabel.CopyTo(info, 3);
        info[3 + fullLabel.Length] = (byte)context.Length;
        context.CopyTo(info.AsSpan(4 + fullLabel.Length));
        return HkdfExpand(hash, secret, info, length);
    }

    public static byte[] DeriveSecret(HashAlgorithmName hash, ReadOnlySpan<byte> secret, string label, ReadOnlySpan<byte> transcriptHash) =>
        ExpandLabel(hash, secret, label, transcriptHash, HashLength(hash));

    public static byte[] ComputeEarlySecret(HashAlgorithmName hash)
    {
        byte[] zeros = new byte[HashLength(hash)];
        return HkdfExtract(hash, zeros, zeros);
    }

    public static QuicPacketProtectionKeys DeriveQuicKeys(Tls13CipherSuiteInfo suite, ReadOnlySpan<byte> trafficSecret)
    {
        byte[] key = ExpandLabel(suite.HashAlgorithm, trafficSecret, "quic key", [], suite.AeadKeyLength);
        byte[] iv = ExpandLabel(suite.HashAlgorithm, trafficSecret, "quic iv", [], 12);
        byte[] hp = ExpandLabel(suite.HashAlgorithm, trafficSecret, "quic hp", [], suite.HeaderProtectionKeyLength);
        return new QuicPacketProtectionKeys(key, iv, hp);
    }

    public static QuicPacketProtectionKeys DeriveServerInitialKeys(ReadOnlySpan<byte> destinationConnectionId, ShuttleDirection direction)
    {
        ReadOnlySpan<byte> salt = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
        byte[] initialSecret = HkdfExtract(HashAlgorithmName.SHA256, salt, destinationConnectionId);
        string label = direction == ShuttleDirection.Server ? "server in" : "client in";
        byte[] trafficSecret = ExpandLabel(HashAlgorithmName.SHA256, initialSecret, label, [], 32);
        byte[] key = ExpandLabel(HashAlgorithmName.SHA256, trafficSecret, "quic key", [], 16);
        byte[] iv = ExpandLabel(HashAlgorithmName.SHA256, trafficSecret, "quic iv", [], 12);
        byte[] hp = ExpandLabel(HashAlgorithmName.SHA256, trafficSecret, "quic hp", [], 16);
        return new QuicPacketProtectionKeys(key, iv, hp);
    }

    public enum ShuttleDirection { Client, Server }

    private static HMAC CreateHmac(HashAlgorithmName hash, byte[] key)
    {
        if (hash == HashAlgorithmName.SHA256) return new HMACSHA256(key);
        if (hash == HashAlgorithmName.SHA384) return new HMACSHA384(key);
        throw new NotSupportedException("Unsupported TLS 1.3 hash algorithm " + hash.Name + ".");
    }

    private static int HashLength(HashAlgorithmName hash)
    {
        if (hash == HashAlgorithmName.SHA256) return 32;
        if (hash == HashAlgorithmName.SHA384) return 48;
        throw new NotSupportedException("Unsupported TLS 1.3 hash algorithm " + hash.Name + ".");
    }
}