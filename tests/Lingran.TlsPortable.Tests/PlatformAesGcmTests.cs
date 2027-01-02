using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Tls;

namespace Lingran.TlsPortable.Tests;

public sealed class PlatformAesGcmTests : IClassFixture<TestPki>
{
    private readonly TestPki _pki;

    public PlatformAesGcmTests(TestPki pki) => _pki = pki;

    [Theory]
    [InlineData(16, 0)]
    [InlineData(16, 1)]
    [InlineData(16, 15)]
    [InlineData(16, 16)]
    [InlineData(16, 17)]
    [InlineData(16, 1024)]
    [InlineData(32, 1)]
    [InlineData(32, 63)]
    [InlineData(32, 1024)]
    public void Platform_cipher_matches_bouncycastle_gcm_and_roundtrips(int keySize, int plaintextLength)
    {
        if (!PortableTlsCrypto.PlatformAesGcmIsSupported)
            return;
        var random = new Random(1234 + keySize + plaintextLength);
        byte[] key = new byte[keySize];
        byte[] nonce = new byte[12];
        byte[] plaintext = new byte[plaintextLength];
        byte[] aad = new byte[5];
        random.NextBytes(key);
        random.NextBytes(nonce);
        random.NextBytes(plaintext);
        random.NextBytes(aad);

        var reference = new GcmBlockCipher(new AesEngine());
        reference.Init(true, new AeadParameters(new KeyParameter(key), 128, nonce, aad));
        byte[] expected = new byte[reference.GetOutputSize(plaintext.Length)];
        int written = reference.ProcessBytes(plaintext, 0, plaintext.Length, expected, 0);
        written += reference.DoFinal(expected, written);

        var encrypt = new PlatformAesGcmCipher(isEncrypting: true, macSize: 16);
        encrypt.SetKey(key, 0, key.Length);
        encrypt.Init(nonce, 16, Array.Empty<byte>());
        byte[] ciphertext = new byte[encrypt.GetOutputSize(plaintext.Length)];
        int encrypted = encrypt.DoFinal(aad, plaintext, 0, plaintext.Length, ciphertext, 0);
        Assert.Equal(expected, ciphertext);
        Assert.Equal(expected.Length, encrypted);

        var decrypt = new PlatformAesGcmCipher(isEncrypting: false, macSize: 16);
        decrypt.SetKey(key.AsSpan());
        decrypt.Init(nonce, 16, Array.Empty<byte>());
        byte[] output = new byte[decrypt.GetOutputSize(ciphertext.Length)];
        int decrypted = decrypt.DoFinal(aad, ciphertext, 0, ciphertext.Length, output, 0);
        Assert.Equal(plaintext, output);
        Assert.Equal(plaintext.Length, decrypted);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Platform_cipher_rejects_tampered_tag_ciphertext_aad_and_nonce(int tamperMode)
    {
        if (!PortableTlsCrypto.PlatformAesGcmIsSupported)
            return;
        byte[] key = Enumerable.Range(0, 16).Select(i => (byte)(i + 1)).ToArray();
        byte[] nonce = Enumerable.Range(20, 12).Select(i => (byte)i).ToArray();
        byte[] plaintext = Enumerable.Range(0, 128).Select(i => (byte)(i * 3)).ToArray();
        byte[] aad = [1, 2, 3, 4, 5];
        var encrypt = new PlatformAesGcmCipher(true, 16);
        encrypt.SetKey(key, 0, key.Length);
        encrypt.Init(nonce, 16, Array.Empty<byte>());
        byte[] ciphertext = new byte[encrypt.GetOutputSize(plaintext.Length)];
        encrypt.DoFinal(aad, plaintext, 0, plaintext.Length, ciphertext, 0);
        byte[] touchedNonce = (byte[])nonce.Clone();
        byte[] touchedAad = (byte[])aad.Clone();
        if (tamperMode == 0) ciphertext[^1] ^= 1;
        else if (tamperMode == 1) ciphertext[0] ^= 1;
        else if (tamperMode == 2) touchedAad[0] ^= 1;
        else touchedNonce[0] ^= 1;

        var decrypt = new PlatformAesGcmCipher(false, 16);
        decrypt.SetKey(key, 0, key.Length);
        decrypt.Init(touchedNonce, 16, Array.Empty<byte>());
        byte[] output = new byte[decrypt.GetOutputSize(ciphertext.Length)];
        TlsFatalAlert alert = Assert.Throws<TlsFatalAlert>(() => decrypt.DoFinal(touchedAad, ciphertext, 0, ciphertext.Length, output, 0));
        Assert.Equal(AlertDescription.bad_record_mac, alert.AlertDescription);
    }

    [Fact]
    public async Task Portable_handshake_defaults_to_aes_gcm_suite_and_exchanges_data()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        try
        {
            var clientStream = Assert.IsType<PortableTls13Stream>(client);
            var serverStream = Assert.IsType<PortableTls13Stream>(server);
            Assert.Contains(clientStream.NegotiatedCipherSuite, new[] { "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384" });
            Assert.Equal(clientStream.NegotiatedCipherSuite, serverStream.NegotiatedCipherSuite);
            byte[] payload = Encoding.UTF8.GetBytes("platform aes-gcm tls 1.3 record path");
            await clientStream.WriteAsync(payload);
            await clientStream.FlushAsync();
            byte[] received = new byte[payload.Length];
            await TestHelpers.ReadExactlyAsync(serverStream, received, 0, received.Length);
            Assert.Equal(payload, received);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public void Platform_factory_can_be_disabled_for_fallback_and_ab()
    {
        Assert.False(new PortableTlsCrypto(usePlatformAesGcm: false).WillUsePlatformAesGcm);
        if (PortableTlsCrypto.PlatformAesGcmIsSupported)
            Assert.True(new PortableTlsCrypto(usePlatformAesGcm: true).WillUsePlatformAesGcm);
    }
}
