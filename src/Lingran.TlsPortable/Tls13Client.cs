using System.Security.Authentication;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Lingran.TlsPortable;

/// <summary>TLS 1.3-only BouncyCastle client: no versions below 1.3, no PSK, no early data, no tickets.</summary>
internal sealed class Tls13Client : DefaultTlsClient
{
    private readonly byte[][] _alpnProtocols;
    private readonly bool _isIpLiteral;
    private readonly string _targetHost;
    private readonly ServerCertificateValidator _validator;
    private AuthenticationException? _authenticationFailure;

    public Tls13Client(BcTlsCrypto crypto, string targetHost, byte[][] alpnProtocols, bool isIpLiteral, ServerCertificateValidator validator)
        : base(crypto)
    {
        _targetHost = targetHost;
        _alpnProtocols = alpnProtocols;
        _isIpLiteral = isIpLiteral;
        _validator = validator;
    }

    public SecurityParameters SecurityParameters => m_context.SecurityParameters;

    /// <summary>The certificate validation failure, preserved because BouncyCastle wraps callback exceptions.</summary>
    public AuthenticationException? AuthenticationFailure => _authenticationFailure;

    protected override ProtocolVersion[] GetSupportedVersions() => Tls13Policy.SupportedVersions;

    public override ProtocolVersion[] GetProtocolVersions() => Tls13Policy.SupportedVersions;

    protected override int[] GetSupportedCipherSuites() => (int[])Tls13Policy.SupportedCipherSuites.Clone();

    protected override IList<ProtocolName> GetProtocolNames()
    {
        if (_alpnProtocols.Length == 0) return null!;
        var names = new List<ProtocolName>(_alpnProtocols.Length);
        foreach (byte[] protocol in _alpnProtocols) names.Add(ProtocolName.AsRawBytes(protocol));
        return names;
    }

    protected override IList<ServerName> GetSniServerNames()
        => _isIpLiteral
            ? null!
            : [new ServerName(NameType.host_name, System.Text.Encoding.ASCII.GetBytes(_targetHost))];

    // Do not ask for OCSP status: this backend never performs online revocation lookups.
    protected override CertificateStatusRequest GetCertificateStatusRequest() => null!;

    public override IDictionary<int, byte[]> GetClientExtensions()
    {
        IDictionary<int, byte[]> extensions = base.GetClientExtensions();
        // Defense in depth: these are never offered by this client, even if BouncyCastle defaults change.
        extensions.Remove(ExtensionType.pre_shared_key);
        extensions.Remove(ExtensionType.early_data);
        extensions.Remove(ExtensionType.psk_key_exchange_modes);
        extensions.Remove(ExtensionType.session_ticket);
        return extensions;
    }

    public override void NotifyServerVersion(ProtocolVersion serverVersion)
    {
        if (!ProtocolVersion.TLSv13.Equals(serverVersion))
            throw new TlsFatalAlert(AlertDescription.protocol_version, "Only TLS 1.3 is supported.");
    }

    public override void NotifySelectedCipherSuite(int selectedCipherSuite)
    {
        if (!Tls13Policy.IsSupportedCipherSuite(selectedCipherSuite))
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Only TLS 1.3 cipher suites are supported.");
    }

    public override void NotifySelectedPsk(TlsPsk selectedPsk)
    {
        if (selectedPsk is not null)
            throw new TlsFatalAlert(AlertDescription.handshake_failure, "Pre-shared key authentication and session resumption are not supported.");
    }

    public override void ProcessServerExtensions(IDictionary<int, byte[]> serverExtensions)
    {
        base.ProcessServerExtensions(serverExtensions);
        if (serverExtensions is null)
            return;
        if (serverExtensions.ContainsKey(ExtensionType.early_data))
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Early data is not supported.");
        if (serverExtensions.ContainsKey(ExtensionType.pre_shared_key))
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Pre-shared key authentication is not supported.");
    }

    public override TlsAuthentication GetAuthentication() => new ClientAuthentication(this, _validator);

    public override void NotifyNewSessionTicket(NewSessionTicket newSessionTicket)
    {
        // Session tickets are deliberately ignored: this client never stores or resumes a session.
    }

    private sealed class ClientAuthentication : TlsAuthentication
    {
        private readonly Tls13Client _client;
        private readonly ServerCertificateValidator _validator;

        public ClientAuthentication(Tls13Client client, ServerCertificateValidator validator)
        {
            _client = client;
            _validator = validator;
        }

        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
            try
            {
                _validator.Validate(serverCertificate?.Certificate);
            }
            catch (AuthenticationException exception)
            {
                _client._authenticationFailure = exception;
                throw;
            }
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) => null!;
    }
}
