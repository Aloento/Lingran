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
    private readonly byte[][] _alpnProtocols;
    private readonly bool _allowNoApplicationProtocol;
    private readonly Certificate _certificateChain;
    private readonly BcTlsCrypto _crypto;
    private readonly AsymmetricKeyParameter _privateKey;
    private readonly SignatureAndHashAlgorithm[] _signatureCandidates;
    private IList<ProtocolName>? _offeredClientProtocolNames;

    public Tls13Server(
        BcTlsCrypto crypto,
        byte[][] alpnProtocols,
        bool allowNoApplicationProtocol,
        Certificate certificateChain,
        AsymmetricKeyParameter privateKey,
        SignatureAndHashAlgorithm[] signatureCandidates)
        : base(crypto)
    {
        _crypto = crypto;
        _alpnProtocols = alpnProtocols;
        _allowNoApplicationProtocol = allowNoApplicationProtocol;
        _certificateChain = certificateChain;
        _privateKey = privateKey;
        _signatureCandidates = signatureCandidates;
    }

    public SecurityParameters SecurityParameters => m_context.SecurityParameters;

    protected override ProtocolVersion[] GetSupportedVersions() => Tls13Policy.SupportedVersions;

    public override ProtocolVersion[] GetProtocolVersions() => Tls13Policy.SupportedVersions;

    protected override int[] GetSupportedCipherSuites() => (int[])Tls13Policy.SupportedCipherSuites.Clone();

    protected override IList<ProtocolName> GetProtocolNames()
    {
        var names = new List<ProtocolName>(_alpnProtocols.Length);
        foreach (byte[] protocol in _alpnProtocols) names.Add(ProtocolName.AsRawBytes(protocol));
        return names;
    }

    // BouncyCastle selects the protocol early through the parameterless overload when the server exposes ALPN
    // protocols; the two-argument overload is also kept for the late-selection path. Both use the server's configured
    // preference order, and the client's offered list is captured from the ClientHello extension.
    protected override ProtocolName SelectProtocolName()
        => SelectProtocolName(GetProtocolNames(), _offeredClientProtocolNames!);

    protected override ProtocolName SelectProtocolName(IList<ProtocolName> serverProtocolNames, IList<ProtocolName> clientProtocolNames)
    {
        if (clientProtocolNames is null || clientProtocolNames.Count == 0)
        {
            if (_allowNoApplicationProtocol) return null!;
            throw new TlsFatalAlert(AlertDescription.no_application_protocol, "ALPN is required.");
        }
        foreach (ProtocolName serverProtocol in serverProtocolNames)
        {
            foreach (ProtocolName clientProtocol in clientProtocolNames)
            {
                if (serverProtocol.Equals(clientProtocol)) return serverProtocol;
            }
        }
        throw new TlsFatalAlert(AlertDescription.no_application_protocol, "No mutually supported ALPN protocol was offered.");
    }

    public override void ProcessClientExtensions(IDictionary<int, byte[]> clientExtensions)
    {
        if (clientExtensions is null) clientExtensions = new Dictionary<int, byte[]>();
        if (clientExtensions.ContainsKey(ExtensionType.early_data))
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Early data is not supported.");
        if (clientExtensions.ContainsKey(ExtensionType.pre_shared_key))
            throw new TlsFatalAlert(AlertDescription.handshake_failure, "Session resumption and pre-shared keys are not supported.");

        IList<ProtocolName> clientProtocols = TlsExtensionsUtilities.GetAlpnExtensionClient(clientExtensions);
        _offeredClientProtocolNames = clientProtocols;
        if (clientProtocols is null || clientProtocols.Count == 0)
        {
            if (!_allowNoApplicationProtocol)
                throw new TlsFatalAlert(AlertDescription.no_application_protocol, "ALPN is required.");
            base.ProcessClientExtensions(clientExtensions);
            return;
        }
        bool overlap = false;
        foreach (ProtocolName clientProtocol in clientProtocols)
        {
            foreach (byte[] configured in _alpnProtocols)
            {
                if (clientProtocol.Equals(ProtocolName.AsRawBytes(configured))) { overlap = true; break; }
            }
            if (overlap) break;
        }
        if (!overlap)
            throw new TlsFatalAlert(AlertDescription.no_application_protocol, "No mutually supported ALPN protocol was offered.");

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
