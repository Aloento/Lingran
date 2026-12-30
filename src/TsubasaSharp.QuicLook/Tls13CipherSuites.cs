using System.Security.Cryptography;

namespace TsubasaSharp.QuicLook;

public sealed class QuicPacketProtectionKeys
{
    private readonly object _sync = new();
    private AesGcm? _gcm;
    private Aes? _headerAes;

    public QuicPacketProtectionKeys(byte[] key, byte[] iv, byte[] headerProtectionKey)
    {
        Key = key; Iv = iv; HeaderProtectionKey = headerProtectionKey;
    }

    public byte[] Key { get; }
    public byte[] Iv { get; }
    public byte[] HeaderProtectionKey { get; }

    internal void EncryptGcm(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> ciphertext, Span<byte> tag)
    {
        lock (_sync) { (_gcm ??= new AesGcm(Key, 16)).Encrypt(nonce, plaintext, ciphertext, tag, aad); }
    }

    internal void DecryptGcm(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> aad, Span<byte> plaintext)
    {
        lock (_sync) { (_gcm ??= new AesGcm(Key, 16)).Decrypt(nonce, ciphertext, tag, plaintext, aad); }
    }

    internal void AesEcb(ReadOnlySpan<byte> input, Span<byte> output)
    {
        lock (_sync)
        {
            if (_headerAes is null) { _headerAes = Aes.Create(); _headerAes.Key = HeaderProtectionKey; }
            _headerAes.EncryptEcb(input, output, PaddingMode.None);
        }
    }

    internal void Clear()
    {
        lock (_sync)
        {
            _gcm?.Dispose(); _gcm = null;
            _headerAes?.Dispose(); _headerAes = null;
            CryptographicOperations.ZeroMemory(Key);
            CryptographicOperations.ZeroMemory(Iv);
            CryptographicOperations.ZeroMemory(HeaderProtectionKey);
        }
    }
}

public sealed record QuicInitialProtectionKeys(QuicPacketProtectionKeys Client, QuicPacketProtectionKeys Server);

public sealed record Tls13CipherSuiteInfo(
    ushort Id,
    string Name,
    int AeadKeyLength,
    int HashLength,
    HashAlgorithmName HashAlgorithm,
    int HeaderProtectionKeyLength,
    bool IsChaCha20Poly1305);

public static class Tls13CipherSuites
{
    public const ushort Aes128GcmSha256 = 0x1301;
    public const ushort Aes256GcmSha384 = 0x1302;
    public const ushort ChaCha20Poly1305Sha256 = 0x1303;
    private static readonly Tls13CipherSuiteInfo Aes128 = new(Aes128GcmSha256, "TLS_AES_128_GCM_SHA256", 16, 32, HashAlgorithmName.SHA256, 16, false);
    private static readonly Tls13CipherSuiteInfo Aes256 = new(Aes256GcmSha384, "TLS_AES_256_GCM_SHA384", 32, 48, HashAlgorithmName.SHA384, 32, false);
    private static readonly Tls13CipherSuiteInfo ChaCha = new(ChaCha20Poly1305Sha256, "TLS_CHACHA20_POLY1305_SHA256", 32, 32, HashAlgorithmName.SHA256, 32, true);

    public static Tls13CipherSuiteInfo Resolve(ushort id) => id switch
    {
        Aes128GcmSha256 => Aes128,
        Aes256GcmSha384 => Aes256,
        ChaCha20Poly1305Sha256 => ChaCha,
        _ => throw new NotSupportedException("Unsupported TLS 1.3 cipher suite 0x" + id.ToString("x4") + "."),
    };
}