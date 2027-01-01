using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Lingran.UdpCarrier;

/// <summary>Packet-body protection seam. The Null implementation exists only for protocol tests and microbenchmarks.</summary>
public interface IPacketProtector
{
    int TagBytes { get; }
    /// <summary>Protects packet[headerLength .. headerLength+bodyLength) in place and appends TagBytes.</summary>
    void Seal(uint sessionId, uint epoch, uint wireSeq, Span<byte> packet, int headerLength, int bodyLength);
    /// <summary>Authenticates/decrypts packet body in place; returns false on any authentication failure.</summary>
    bool TryOpen(uint sessionId, uint epoch, uint wireSeq, Span<byte> packet, int headerLength, int bodyLength);
}

/// <summary>Test/benchmark-only no-op protector. It provides no confidentiality or integrity.</summary>
public sealed class NullPacketProtector : IPacketProtector
{
    public static NullPacketProtector Instance { get; } = new();
    public int TagBytes => 0;
    public void Seal(uint sessionId, uint epoch, uint wireSeq, Span<byte> packet, int headerLength, int bodyLength) { }
    public bool TryOpen(uint sessionId, uint epoch, uint wireSeq, Span<byte> packet, int headerLength, int bodyLength) => true;
}

/// <summary>
/// AES-256-GCM body protection (BCL cryptography only). Nonce = sessionId(4 LE) || epoch(4 LE) || wireSeq(4 LE);
/// AAD = the 24-byte LUC/1 header; 16-byte tag. Direction keys are separate and each rekey epoch
/// derives a fresh key, so nonces never repeat across directions or epochs. This is a prototype AEAD
/// seam with PSK-derived keys (no forward secrecy), not a full TLS replacement.
/// </summary>
public sealed class AesGcmPacketProtector : IPacketProtector, IDisposable
{
    private readonly AesGcm _aes;
    private readonly byte[] _nonce = new byte[12];
    private bool _disposed;

    public AesGcmPacketProtector(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("AES-256-GCM requires a 32-byte key.", nameof(key));
        _aes = new AesGcm(key, LucProtocol.AeadTagLength);
    }

    public int TagBytes => LucProtocol.AeadTagLength;

    private void BuildNonce(uint sessionId, uint epoch, uint wireSeq)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(_nonce.AsSpan(0, 4), sessionId);
        BinaryPrimitives.WriteUInt32LittleEndian(_nonce.AsSpan(4, 4), epoch);
        BinaryPrimitives.WriteUInt32LittleEndian(_nonce.AsSpan(8, 4), wireSeq);
    }

    public void Seal(uint sessionId, uint epoch, uint wireSeq, Span<byte> packet, int headerLength, int bodyLength)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (packet.Length < headerLength + bodyLength + TagBytes) throw new ArgumentException("Packet buffer too small for seal.", nameof(packet));
        BuildNonce(sessionId, epoch, wireSeq);
        Span<byte> plaintext = packet.Slice(headerLength, bodyLength);
        Span<byte> tag = packet.Slice(headerLength + bodyLength, TagBytes);
        _aes.Encrypt(_nonce.AsSpan(), plaintext, plaintext, tag, packet.Slice(0, headerLength));
    }

    public bool TryOpen(uint sessionId, uint epoch, uint wireSeq, Span<byte> packet, int headerLength, int bodyLength)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (packet.Length < headerLength + bodyLength + TagBytes) return false;
        BuildNonce(sessionId, epoch, wireSeq);
        Span<byte> ciphertext = packet.Slice(headerLength, bodyLength);
        ReadOnlySpan<byte> tag = packet.Slice(headerLength + bodyLength, TagBytes);
        try
        {
            _aes.Decrypt(_nonce.AsSpan(), ciphertext, tag, ciphertext, packet.Slice(0, headerLength));
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _aes.Dispose();
    }
}

/// <summary>Pre-shared-token handshake authentication and AEAD key derivation for the prototype.</summary>
public static class LucHandshakeCrypto
{
    private const int TagLength = LucProtocol.HandshakeTagLength;

    private static byte[] Label(string label) => Encoding.ASCII.GetBytes(label);

    public static byte[] HelloTag(ReadOnlySpan<byte> psk, uint sessionId, ulong clientNonce, ushort symbolBytes, byte blockK)
    {
        byte[] input = new byte[8 + 4 + 8 + 2 + 1];
        "LUC1-HEL"u8.CopyTo(input.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(8, 4), sessionId);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(12, 8), clientNonce);
        BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(20, 2), symbolBytes);
        input[22] = blockK;
        return Truncate(HMACSHA256.HashData(psk, input));
    }

    public static byte[] AcceptTag(ReadOnlySpan<byte> psk, uint sessionId, byte status, byte blockK, ushort symbolBytes, ulong clientNonce, ulong serverNonce)
    {
        byte[] input = new byte[8 + 4 + 1 + 1 + 2 + 8 + 8];
        "LUC1-ACC"u8.CopyTo(input.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(8, 4), sessionId);
        input[12] = status;
        input[13] = blockK;
        BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(14, 2), symbolBytes);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(16, 8), clientNonce);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(24, 8), serverNonce);
        return Truncate(HMACSHA256.HashData(psk, input));
    }

    public static byte[] ConfirmTag(ReadOnlySpan<byte> psk, uint sessionId, ulong clientNonce, ulong serverNonce)
    {
        byte[] input = new byte[8 + 4 + 8 + 8];
        "LUC1-CNF"u8.CopyTo(input.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(8, 4), sessionId);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(12, 8), clientNonce);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(20, 8), serverNonce);
        return Truncate(HMACSHA256.HashData(psk, input));
    }

    public static (byte[] ClientToServerKey, byte[] ServerToClientKey) DeriveAeadKeys(ReadOnlySpan<byte> psk, uint sessionId, ulong clientNonce, ulong serverNonce)
        => DeriveAeadKeys(psk, sessionId, clientNonce, serverNonce, 0);

    /// <summary>Direction keys for a rekey epoch. Epoch 0 keeps the original LUC/1 labels; later epochs bind the epoch into the HKDF info string so every key rotation yields independent keys (still PSK-rooted, no PFS).</summary>
    public static (byte[] ClientToServerKey, byte[] ServerToClientKey) DeriveAeadKeys(ReadOnlySpan<byte> psk, uint sessionId, ulong clientNonce, ulong serverNonce, uint epoch)
    {
        byte[] salt = new byte[4 + 8 + 8];
        BinaryPrimitives.WriteUInt32LittleEndian(salt.AsSpan(0, 4), sessionId);
        BinaryPrimitives.WriteUInt64LittleEndian(salt.AsSpan(4, 8), clientNonce);
        BinaryPrimitives.WriteUInt64LittleEndian(salt.AsSpan(12, 8), serverNonce);
        byte[] ikm = psk.ToArray();
        byte[] clientToServer = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, EpochLabel("LUC1 c2s key", epoch));
        byte[] serverToClient = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, EpochLabel("LUC1 s2c key", epoch));
        return (clientToServer, serverToClient);
    }

    private static byte[] EpochLabel(string label, uint epoch)
    {
        byte[] baseLabel = Label(label);
        if (epoch == 0) return baseLabel;
        byte[] withEpoch = new byte[baseLabel.Length + 4];
        baseLabel.CopyTo(withEpoch.AsSpan(0, baseLabel.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(withEpoch.AsSpan(baseLabel.Length, 4), epoch);
        return withEpoch;
    }

    public static bool TagEquals(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual)
    {
        if (expected.Length != TagLength || actual.Length != TagLength) return false;
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    private static byte[] Truncate(byte[] hash) => hash.AsSpan(0, TagLength).ToArray();
}
