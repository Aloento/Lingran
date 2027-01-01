using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Lingran.TlsPortable;

/// <summary>
/// TLS 1.3-only BouncyCastle server: no versions below 1.3, no PSK or early data, mandatory exact ALPN,
/// no session tickets and no client-certificate requests.
/// </summary>
internal sealed class Tls13Server : DefaultTlsServer
{
    private readonly byte[] _alpnProtocol;
    private readonly Certificate _certificateChain;
    private readonly BcTlsCrypto _crypto;
    private readonly AsymmetricKeyParameter _privateKey;
    private readonly SignatureAndHashAlgorithm[] _signatureCandidates;

    public Tls13Server(
        BcTlsCrypto crypto,
        byte[] alpnProtocol,
        Certificate certificateChain,
        AsymmetricKeyParameter privateKey,
        SignatureAndHashAlgorithm[] signatureCandidates)
        : base(crypto)
    {
        _crypto = crypto;
        _alpnProtocol = alpnProtocol;
        _certificateChain = certificateChain;
        _privateKey = privateKey;
        _signatureCandidates = signatureCandidates;
    }

    public SecurityParameters SecurityParameters => m_context.SecurityParameters;

    protected override ProtocolVersion[] GetSupportedVersions() => Tls13Policy.SupportedVersions;

    public override ProtocolVersion[] GetProtocolVersions() => Tls13Policy.SupportedVersions;

    protected override int[] GetSupportedCipherSuites() => (int[])Tls13Policy.SupportedCipherSuites.Clone();

    protected override IList<ProtocolName> GetProtocolNames()
        => [ProtocolName.AsRawBytes(_alpnProtocol)];

    public override void ProcessClientExtensions(IDictionary<int, byte[]> clientExtensions)
    {
        if (clientExtensions is null)
            throw new TlsFatalAlert(AlertDescription.no_application_protocol, "ALPN is required.");
        if (clientExtensions.ContainsKey(ExtensionType.early_data))
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Early data is not supported.");
        if (clientExtensions.ContainsKey(ExtensionType.pre_shared_key))
            throw new TlsFatalAlert(AlertDescription.handshake_failure, "Session resumption and pre-shared keys are not supported.");

        IList<ProtocolName> clientProtocols = TlsExtensionsUtilities.GetAlpnExtensionClient(clientExtensions);
        if (clientProtocols is null || clientProtocols.Count == 0)
            throw new TlsFatalAlert(AlertDescription.no_application_protocol, "ALPN is required.");
        if (!clientProtocols.Contains(ProtocolName.AsRawBytes(_alpnProtocol)))
            throw new TlsFatalAlert(AlertDescription.no_application_protocol, "The required ALPN protocol was not offered.");

        base.ProcessClientExtensions(clientExtensions);
    }

    public override IDictionary<int, byte[]> GetServerExtensions()
    {
        IDictionary<int, byte[]> extensions = base.GetServerExtensions();
        extensions.Remove(ExtensionType.early_data);
        extensions.Remove(ExtensionType.pre_shared_key);
        return extensions;
    }

    public override TlsCredentials GetCredentials()
    {
        IList<SignatureAndHashAlgorithm>? clientSignatureAlgorithms = m_context.SecurityParameters.ClientSigAlgs;
        SignatureAndHashAlgorithm? selected = null;
        if (clientSignatureAlgorithms is null)
        {
            selected = _signatureCandidates[0];
        }
        else
        {
            foreach (SignatureAndHashAlgorithm candidate in _signatureCandidates)
            {
                foreach (SignatureAndHashAlgorithm offered in clientSignatureAlgorithms)
                {
                    if (candidate.Equals(offered))
                    {
                        selected = candidate;
                        break;
                    }
                }
                if (selected is not null)
                    break;
            }
        }
        if (selected is null)
            throw new TlsFatalAlert(AlertDescription.handshake_failure, "No mutually supported TLS 1.3 signature scheme for the server certificate key.");

        return new BcDefaultTlsCredentialedSigner(
            new TlsCryptoParameters(m_context),
            _crypto,
            _privateKey,
            _certificateChain,
            selected);
    }

    // No TLS 1.3 session tickets: the default implementation would send one after the handshake.
    public override NewSessionTicket GetNewSessionTicket() => null!;

    public override TlsSession GetSessionToResume(byte[] sessionID) => null!;

    public override byte[] GetNewSessionID() => null!;

    public override TlsPskExternal GetExternalPsk(IList<PskIdentity> identities) => null!;

    public override CertificateRequest GetCertificateRequest() => null!;
}
