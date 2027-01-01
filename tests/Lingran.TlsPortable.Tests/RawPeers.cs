using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using BcHashAlgorithm = Org.BouncyCastle.Tls.HashAlgorithm;
using BcCertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Lingran.TlsPortable.Tests;

/// <summary>Raw BouncyCastle peers used only as test peers (interop, wrong version, ALPN and downgrade attacks).</summary>
internal static class RawPeerHelpers
{
    public static Certificate CreateChain(BcTlsCrypto crypto, X509Certificate2 leaf, IEnumerable<X509Certificate2> intermediates)
    {
        var certificates = new List<TlsCertificate>
        {
            crypto.CreateCertificate(CertificateType.X509, leaf.RawData),
        };
        foreach (X509Certificate2 intermediate in intermediates)
            certificates.Add(crypto.CreateCertificate(CertificateType.X509, intermediate.RawData));
        var entries = new CertificateEntry[certificates.Count];
        for (int index = 0; index < entries.Length; index++)
            entries[index] = new CertificateEntry(certificates[index], null);
        return new Certificate(Array.Empty<byte>(), entries);
    }

    public static AsymmetricKeyParameter GetRsaPrivateKey(X509Certificate2 certificate)
    {
        using RSA rsa = certificate.GetRSAPrivateKey() ?? throw new InvalidOperationException("The test certificate has no RSA private key.");
        return DotNetUtilities.GetRsaKeyPair(rsa).Private;
    }

    public static AsymmetricKeyParameter GetEcdsaPrivateKey(X509Certificate2 certificate)
    {
        using ECDsa ecdsa = certificate.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The test certificate has no ECDSA private key.");
        return DotNetUtilities.GetECDsaKeyPair(ecdsa).Private;
    }
}

internal sealed class NoValidationAuthentication : TlsAuthentication
{
    public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
    {
    }

    public TlsCredentials GetClientCredentials(BcCertificateRequest certificateRequest) => null!;
}

/// <summary>Configurable raw TLS client: can omit ALPN, offer only TLS 1.2, or send an early_data extension.</summary>
internal class RawTls13Client : AbstractTlsClient
{
    private readonly byte[]? _alpn;
    private readonly ProtocolVersion[]? _versions;
    private readonly int[]? _cipherSuites;
    private readonly bool _sendEarlyData;

    public RawTls13Client(
        BcTlsCrypto crypto,
        string? alpn = TestConstants.Alpn,
        ProtocolVersion[]? versions = null,
        int[]? cipherSuites = null,
        bool sendEarlyData = false)
        : base(crypto)
    {
        _alpn = alpn is null ? null : Encoding.ASCII.GetBytes(alpn);
        _versions = versions;
        _cipherSuites = cipherSuites;
        _sendEarlyData = sendEarlyData;
    }

    public int NewSessionTicketCount { get; private set; }

    protected override ProtocolVersion[] GetSupportedVersions() => _versions ?? [ProtocolVersion.TLSv13];

    public override ProtocolVersion[] GetProtocolVersions() => _versions ?? [ProtocolVersion.TLSv13];

    protected override int[] GetSupportedCipherSuites()
        => _cipherSuites ?? [CipherSuite.TLS_AES_128_GCM_SHA256, CipherSuite.TLS_AES_256_GCM_SHA384, CipherSuite.TLS_CHACHA20_POLY1305_SHA256];

    protected override IList<ProtocolName> GetProtocolNames()
        => _alpn is null ? null! : [ProtocolName.AsRawBytes(_alpn)];

    protected override CertificateStatusRequest GetCertificateStatusRequest() => null!;

    public override IDictionary<int, byte[]> GetClientExtensions()
    {
        IDictionary<int, byte[]> extensions = base.GetClientExtensions();
        if (_sendEarlyData)
            extensions[ExtensionType.early_data] = Array.Empty<byte>();
        return extensions;
    }

    public override TlsAuthentication GetAuthentication() => new NoValidationAuthentication();

    public override void NotifyNewSessionTicket(NewSessionTicket newSessionTicket) => NewSessionTicketCount++;
}

/// <summary>Raw TLS 1.3 server that can omit ALPN or maliciously select a protocol the client never offered.</summary>
internal sealed class RawTls13Server : AbstractTlsServer
{
    private readonly BcTlsCrypto _crypto;
    private readonly Certificate _chain;
    private readonly AsymmetricKeyParameter _key;
    private readonly SignatureAndHashAlgorithm _algorithm;
    private readonly byte[]? _offeredAlpn;
    private readonly byte[]? _forcedSelectedAlpn;

    public RawTls13Server(
        BcTlsCrypto crypto,
        Certificate chain,
        AsymmetricKeyParameter key,
        SignatureAndHashAlgorithm algorithm,
        string? offeredAlpn = null,
        string? forcedSelectedAlpn = null)
        : base(crypto)
    {
        _crypto = crypto;
        _chain = chain;
        _key = key;
        _algorithm = algorithm;
        _offeredAlpn = offeredAlpn is null ? null : Encoding.ASCII.GetBytes(offeredAlpn);
        _forcedSelectedAlpn = forcedSelectedAlpn is null ? null : Encoding.ASCII.GetBytes(forcedSelectedAlpn);
    }

    protected override ProtocolVersion[] GetSupportedVersions() => [ProtocolVersion.TLSv13];

    public override ProtocolVersion[] GetProtocolVersions() => [ProtocolVersion.TLSv13];

    protected override int[] GetSupportedCipherSuites() => [CipherSuite.TLS_AES_128_GCM_SHA256];

    protected override IList<ProtocolName> GetProtocolNames()
        => _offeredAlpn is null ? null! : [ProtocolName.AsRawBytes(_offeredAlpn)];

    protected override ProtocolName SelectProtocolName()
        => _forcedSelectedAlpn is null ? base.SelectProtocolName() : ProtocolName.AsRawBytes(_forcedSelectedAlpn);

    public override TlsCredentials GetCredentials()
        => new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(m_context), _crypto, _key, _chain, _algorithm);

    public override BcCertificateRequest GetCertificateRequest() => null!;

    public override NewSessionTicket GetNewSessionTicket() => null!;
}

/// <summary>Raw TLS 1.2-only RSA server used to prove the portable client refuses older protocol versions.</summary>
internal sealed class RawTls12Server : AbstractTlsServer
{
    private readonly BcTlsCrypto _crypto;
    private readonly Certificate _chain;
    private readonly AsymmetricKeyParameter _key;

    public RawTls12Server(BcTlsCrypto crypto, Certificate chain, AsymmetricKeyParameter key)
        : base(crypto)
    {
        _crypto = crypto;
        _chain = chain;
        _key = key;
    }

    protected override ProtocolVersion[] GetSupportedVersions() => [ProtocolVersion.TLSv12];

    public override ProtocolVersion[] GetProtocolVersions() => [ProtocolVersion.TLSv12];

    protected override int[] GetSupportedCipherSuites() => [CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256];

    protected override IList<ProtocolName> GetProtocolNames()
        => [ProtocolName.AsRawBytes(Encoding.ASCII.GetBytes(TestConstants.Alpn))];

    public override TlsCredentials GetCredentials()
        => new BcDefaultTlsCredentialedSigner(
            new TlsCryptoParameters(m_context),
            _crypto,
            _key,
            _chain,
            SignatureAndHashAlgorithm.GetInstance(BcHashAlgorithm.sha256, SignatureAlgorithm.rsa));

    public override NewSessionTicket GetNewSessionTicket() => null!;
}
