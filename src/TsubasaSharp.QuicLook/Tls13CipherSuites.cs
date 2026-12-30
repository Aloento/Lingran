using System.Security.Cryptography;

namespace TsubasaSharp.QuicLook;

public sealed record QuicPacketProtectionKeys(byte[] Key, byte[] Iv, byte[] HeaderProtectionKey)
{
    internal void Clear()
    {
        CryptographicOperations.ZeroMemory(Key);
        CryptographicOperations.ZeroMemory(Iv);
        CryptographicOperations.ZeroMemory(HeaderProtectionKey);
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