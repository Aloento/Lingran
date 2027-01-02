using System.Security.Cryptography;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Lingran.TlsPortable;

/// <summary>
/// Portable TLS crypto factory. AES-GCM records use the platform <see cref="AesGcm"/> implementation when it is
/// available (hardware accelerated on supported OS/CPU combinations); all other primitives, including the
/// ChaCha20-Poly1305 suite, remain on BouncyCastle. Set LINGRAN_TLS_PORTABLE_PLATFORM_AESGCM=0 to force the
/// pure managed BouncyCastle AES-GCM path for A/B testing; unsupported platforms transparently use that path.
/// </summary>
internal sealed class PortableTlsCrypto : BcTlsCrypto
{
    internal const string PlatformAesGcmEnvironmentVariable = "LINGRAN_TLS_PORTABLE_PLATFORM_AESGCM";
    private static readonly Lazy<bool> PlatformAesGcmSupported = new(ProbePlatformAesGcm);
    private readonly bool _usePlatformAesGcm;

    public PortableTlsCrypto()
        : this(ReadUsePlatformAesGcm())
    {
    }

    internal PortableTlsCrypto(bool usePlatformAesGcm)
    {
        _usePlatformAesGcm = usePlatformAesGcm;
    }

    internal static bool PlatformAesGcmIsSupported => PlatformAesGcmSupported.Value;

    internal bool WillUsePlatformAesGcm => _usePlatformAesGcm && PlatformAesGcmSupported.Value;

    internal static bool ReadUsePlatformAesGcm()
    {
        string? value = Environment.GetEnvironmentVariable(PlatformAesGcmEnvironmentVariable);
        return string.IsNullOrWhiteSpace(value) || !string.Equals(value.Trim(), "0", StringComparison.Ordinal);
    }

    protected override TlsAeadCipher CreateCipher_Aes_Gcm(TlsCryptoParameters cryptoParams, int cipherKeySize, int macSize)
    {
        if (_usePlatformAesGcm && PlatformAesGcmSupported.Value
            && macSize == 16 && cipherKeySize is 16 or 32)
        {
            return new TlsAeadCipher(
                cryptoParams,
                new PlatformAesGcmCipher(isEncrypting: true, macSize),
                new PlatformAesGcmCipher(isEncrypting: false, macSize),
                cipherKeySize,
                macSize,
                TlsAeadCipher.AEAD_GCM);
        }
        return base.CreateCipher_Aes_Gcm(cryptoParams, cipherKeySize, macSize);
    }

    private static bool ProbePlatformAesGcm()
    {
        try
        {
            if (!AesGcm.IsSupported)
                return false;
            using var key128 = new AesGcm(new byte[16], 16);
            using var key256 = new AesGcm(new byte[32], 16);
            return true;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

/// <summary>AEAD adapter passed to BouncyCastle's TLS 1.3 record layer; semantics mirror BcTlsAeadCipherImpl.</summary>
internal sealed class PlatformAesGcmCipher : TlsAeadCipherImpl
{
    private readonly bool _isEncrypting;
    private readonly int _macSize;
    private AesGcm? _aes;
    private byte[] _nonce = Array.Empty<byte>();
    private byte[] _initialAad = Array.Empty<byte>();
    private byte[] _scratch = Array.Empty<byte>();
    private byte[] _combinedAad = Array.Empty<byte>();

    internal PlatformAesGcmCipher(bool isEncrypting, int macSize)
    {
        if (macSize != 16)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        _isEncrypting = isEncrypting;
        _macSize = macSize;
    }

    public void SetKey(byte[] key, int keyOff, int keyLen)
    {
        if (key is null || keyOff < 0 || keyLen < 0 || keyOff > key.Length - keyLen)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        SetKey(key.AsSpan(keyOff, keyLen));
    }

    public void SetKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 32))
            throw new TlsFatalAlert(AlertDescription.internal_error);
        AesGcm? replacement = null;
        try
        {
            replacement = new AesGcm(key, _macSize);
        }
        catch (Exception exception) when (exception is CryptographicException or PlatformNotSupportedException)
        {
            throw new TlsFatalAlert(AlertDescription.internal_error, exception);
        }
        _aes?.Dispose();
        _aes = replacement;
    }

    public void Init(byte[] nonce, int macSize, byte[] additionalData)
    {
        if (_aes is null || nonce is null || nonce.Length != 12 || macSize != _macSize)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        _nonce = (byte[])nonce.Clone();
        _initialAad = additionalData is { Length: > 0 } ? (byte[])additionalData.Clone() : Array.Empty<byte>();
    }

    public int GetOutputSize(int inputLength)
    {
        if (inputLength < 0)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        if (_isEncrypting)
        {
            if (inputLength > int.MaxValue - _macSize)
                throw new TlsFatalAlert(AlertDescription.internal_error);
            return inputLength + _macSize;
        }
        return Math.Max(0, inputLength - _macSize);
    }

    public int DoFinal(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset)
        => DoFinalCore(null, input, inputOffset, inputLength, output, outputOffset);

    public int DoFinal(byte[] additionalData, byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset)
        => DoFinalCore(additionalData, input, inputOffset, inputLength, output, outputOffset);

    public void Reset()
    {
    }

    private int DoFinalCore(byte[]? additionalData, byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset)
    {
        if (_aes is null || _nonce.Length != 12)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        if (input is null || output is null || inputOffset < 0 || outputOffset < 0 || inputLength < 0
            || inputOffset > input.Length - inputLength)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        int outputLength = GetOutputSize(inputLength);
        if (outputOffset > output.Length - outputLength)
            throw new TlsFatalAlert(AlertDescription.internal_error);
        if (_scratch.Length < inputLength)
            _scratch = new byte[inputLength];
        input.AsSpan(inputOffset, inputLength).CopyTo(_scratch);
        ReadOnlySpan<byte> aad = GetAdditionalData(additionalData);
        if (_isEncrypting)
        {
            try
            {
                _aes.Encrypt(_nonce, _scratch.AsSpan(0, inputLength), output.AsSpan(outputOffset, inputLength),
                    output.AsSpan(outputOffset + inputLength, _macSize), aad);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(_scratch.AsSpan(0, inputLength));
            }
            return outputLength;
        }
        if (inputLength < _macSize)
            throw new TlsFatalAlert(AlertDescription.bad_record_mac);
        int plaintextLength = inputLength - _macSize;
        try
        {
            _aes.Decrypt(_nonce, _scratch.AsSpan(0, plaintextLength),
                _scratch.AsSpan(plaintextLength, _macSize), output.AsSpan(outputOffset, plaintextLength), aad);
        }
        catch (AuthenticationTagMismatchException exception)
        {
            throw new TlsFatalAlert(AlertDescription.bad_record_mac, exception);
        }
        catch (CryptographicException exception)
        {
            throw new TlsFatalAlert(AlertDescription.bad_record_mac, exception);
        }
        return plaintextLength;
    }

    private ReadOnlySpan<byte> GetAdditionalData(byte[]? additionalData)
    {
        bool hasInit = _initialAad.Length > 0;
        bool hasFinal = additionalData is { Length: > 0 };
        if (!hasInit)
            return hasFinal ? additionalData : ReadOnlySpan<byte>.Empty;
        if (!hasFinal)
            return _initialAad;
        if (_combinedAad.Length != _initialAad.Length + additionalData!.Length)
            _combinedAad = new byte[_initialAad.Length + additionalData.Length];
        _initialAad.CopyTo(_combinedAad, 0);
        additionalData.CopyTo(_combinedAad, _initialAad.Length);
        return _combinedAad;
    }
}
