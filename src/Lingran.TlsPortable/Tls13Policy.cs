using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Text;
using Org.BouncyCastle.Tls;

namespace Lingran.TlsPortable;

/// <summary>TLS 1.3-only policy constants and validation helpers shared by the client, server and stream.</summary>
internal static class Tls13Policy
{
    /// <summary>The only protocol version accepted on either side of the connection.</summary>
    public static readonly ProtocolVersion[] SupportedVersions = [ProtocolVersion.TLSv13];

    /// <summary>The only cipher suites offered and accepted; all are TLS 1.3 AEAD suites.</summary>
    public static readonly int[] SupportedCipherSuites =
    [
        CipherSuite.TLS_AES_128_GCM_SHA256,
        CipherSuite.TLS_AES_256_GCM_SHA384,
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    ];

    public static readonly Version NegotiatedTlsVersion = new(1, 3);

    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    public static bool IsSupportedCipherSuite(int cipherSuite)
        => cipherSuite is CipherSuite.TLS_AES_128_GCM_SHA256
            or CipherSuite.TLS_AES_256_GCM_SHA384
            or CipherSuite.TLS_CHACHA20_POLY1305_SHA256;

    public static string GetCipherSuiteName(int cipherSuite) => cipherSuite switch
    {
        CipherSuite.TLS_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        CipherSuite.TLS_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        _ => "0x" + cipherSuite.ToString("X4", CultureInfo.InvariantCulture),
    };

    /// <summary>Validates and encodes an ALPN protocol identifier. Protocol names are ASCII and 1-255 bytes.</summary>
    public static byte[] EncodeAlpnProtocol(string? alpnProtocol, string parameterName = "alpnProtocol")
    {
        if (string.IsNullOrEmpty(alpnProtocol))
            throw new ArgumentException("An ALPN protocol identifier is required.", parameterName);
        if (alpnProtocol.Length > 255)
            throw new ArgumentException("The ALPN protocol identifier must be at most 255 bytes.", parameterName);
        foreach (char value in alpnProtocol)
        {
            if (value is < (char)0x20 or > (char)0x7E)
                throw new ArgumentException("The ALPN protocol identifier must contain ASCII characters 0x20-0x7E only.", parameterName);
        }
        return Encoding.ASCII.GetBytes(alpnProtocol);
    }

    /// <summary>Validates and encodes an ordered ALPN protocol list (1..16 unique identifiers).</summary>
    public static byte[][] EncodeAlpnProtocols(IReadOnlyList<string>? protocols, string parameterName = "alpnProtocols")
    {
        if (protocols is null || protocols.Count == 0)
            throw new ArgumentException("At least one ALPN protocol identifier is required.", parameterName);
        if (protocols.Count > 16)
            throw new ArgumentException("At most 16 ALPN protocol identifiers are supported.", parameterName);
        var encoded = new byte[protocols.Count][];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < protocols.Count; index++)
        {
            string? protocol = protocols[index];
            if (string.IsNullOrEmpty(protocol) || !seen.Add(protocol))
                throw new ArgumentException("ALPN protocol identifiers must be non-empty and unique.", parameterName);
            encoded[index] = EncodeAlpnProtocol(protocol, parameterName);
        }
        return encoded;
    }

    /// <summary>Normalizes a DNS name (IDN to ASCII, lower case, no trailing dot) or IP literal.</summary>
    public static string NormalizeTargetHost(string? targetHost)
    {
        if (string.IsNullOrWhiteSpace(targetHost))
            throw new ArgumentException("TargetHost must be a non-empty DNS name or IP address.", nameof(targetHost));
        foreach (char value in targetHost)
        {
            if (char.IsControl(value) || char.IsWhiteSpace(value))
                throw new ArgumentException("TargetHost must not contain whitespace or control characters.", nameof(targetHost));
        }

        string host = targetHost;
        if (host.Length >= 2 && host[0] == '[' && host[^1] == ']')
            host = host[1..^1];

        if (IPAddress.TryParse(host, out IPAddress? address))
            return address.ToString();

        if (host.EndsWith('.', StringComparison.Ordinal))
            host = host[..^1];
        if (host.Length == 0 || host.Contains('*') || host.Contains(':') || host.Contains('/'))
            throw new ArgumentException("TargetHost is not a valid DNS name or IP address.", nameof(targetHost));

        string ascii;
        try
        {
            ascii = new IdnMapping().GetAscii(host);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException("TargetHost is not a valid DNS name or IP address.", nameof(targetHost), exception);
        }

        if (ascii.EndsWith('.', StringComparison.Ordinal))
            ascii = ascii[..^1];
        if (ascii.Length is 0 or > 253 || Uri.CheckHostName(ascii) != UriHostNameType.Dns)
            throw new ArgumentException("TargetHost is not a valid DNS name or IP address.", nameof(targetHost));
        return ascii.ToLowerInvariant();
    }

    public static bool IsIpLiteral(string normalizedHost) => IPAddress.TryParse(normalizedHost, out _);

    public static TimeSpan ValidateHandshakeTimeout(TimeSpan handshakeTimeout)
    {
        if (handshakeTimeout <= TimeSpan.Zero || handshakeTimeout > PortableTls13.MaxHandshakeTimeout)
        {
            throw new ArgumentOutOfRangeException(
                nameof(handshakeTimeout),
                handshakeTimeout,
                $"HandshakeTimeout must be greater than zero and at most {PortableTls13.MaxHandshakeTimeout.TotalSeconds:0} seconds.");
        }
        return handshakeTimeout;
    }

    /// <summary>Checks the actual handshake result rather than trusting the offered extensions.</summary>
    public static void ValidateNegotiated(SecurityParameters securityParameters, byte[] expectedAlpn, bool isServer)
        => ValidateNegotiated(securityParameters, [expectedAlpn], allowNoApplicationProtocol: false, isServer);

    /// <summary>
    /// Checks the actual handshake result against the accepted ALPN list. When <paramref name="allowNoApplicationProtocol"/>
    /// is true a peer that offered no ALPN may finish without a selected protocol; a selected protocol must always be
    /// one of <paramref name="expectedAlpn"/> (an unsolicited selection is rejected even in that mode).
    /// </summary>
    public static void ValidateNegotiated(SecurityParameters securityParameters, IReadOnlyList<byte[]> expectedAlpn, bool allowNoApplicationProtocol, bool isServer)
    {
        if (securityParameters.NegotiatedVersion is null
            || !ProtocolVersion.TLSv13.Equals(securityParameters.NegotiatedVersion))
        {
            string version = securityParameters.NegotiatedVersion?.ToString() ?? "<none>";
            throw Failure(PortableTls13FailureKind.Tls13Required, $"The peer negotiated {version}; only TLS 1.3 is accepted.");
        }

        if (!IsSupportedCipherSuite(securityParameters.CipherSuite))
        {
            throw Failure(PortableTls13FailureKind.Tls13Required,
                $"The peer negotiated cipher suite {GetCipherSuiteName(securityParameters.CipherSuite)}; only TLS 1.3 cipher suites are accepted.");
        }

        if (securityParameters.IsResumedSession)
            throw new AuthenticationException("TLS session resumption is not supported.");
        if (securityParameters.PskIdentity is not null)
            throw new AuthenticationException("Pre-shared key authentication is not supported.");

        if (!securityParameters.IsApplicationProtocolSet || securityParameters.ApplicationProtocol is null)
        {
            if (!allowNoApplicationProtocol)
                throw Failure(PortableTls13FailureKind.AlpnMismatch, "The peer did not negotiate the required ALPN protocol.");
        }
        else
        {
            byte[] actualAlpn = securityParameters.ApplicationProtocol.GetBytes();
            bool matched = false;
            foreach (byte[] expected in expectedAlpn)
            {
                if (actualAlpn.AsSpan().SequenceEqual(expected)) { matched = true; break; }
            }
            if (!matched)
            {
                string expectedText = expectedAlpn.Count == 0
                    ? "<none>"
                    : string.Join(", ", expectedAlpn.Select(static item => Encoding.ASCII.GetString(item)));
                throw Failure(PortableTls13FailureKind.AlpnMismatch,
                    $"The peer negotiated ALPN protocol '{SanitizeProtocolName(actualAlpn)}'; accepted: {expectedText}.");
            }
        }

        if (!isServer && (securityParameters.PeerCertificate is null || securityParameters.PeerCertificate.IsEmpty))
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server did not present a certificate.");
    }

    private static AuthenticationException Failure(PortableTls13FailureKind kind, string message)
        => PortableTls13FailureInfo.CreateAuthenticationException(kind, message);

    /// <summary>Produces a short, key-material-free description of a handshake failure for diagnostics.</summary>
    public static string DescribeHandshakeFailure(Exception exception)
    {
        var parts = new List<string>();
        for (Exception? current = exception; current is not null && parts.Count < 4; current = current.InnerException)
        {
            string description = current switch
            {
                TlsFatalAlertReceived received =>
                    $"peer sent a fatal TLS alert {AlertDescription.GetName(received.AlertDescription)} ({received.AlertDescription}).",
                TlsFatalAlert fatal => DescribeFatalAlert(fatal),
                _ => string.IsNullOrWhiteSpace(current.Message)
                    ? current.GetType().Name
                    : Truncate(current.Message, 300),
            };
            if (!parts.Contains(description, StringComparer.Ordinal))
                parts.Add(description);
        }
        return parts.Count == 0 ? exception.GetType().Name : string.Join(" -> ", parts);
    }

    private static string DescribeFatalAlert(TlsFatalAlert fatal)
    {
        short description = fatal.AlertDescription;
        string name = AlertDescription.GetName(description);
        string prefix = $"TLS alert {name} ({description})";
        string? message = fatal.Message;
        if (string.IsNullOrWhiteSpace(message)
            || string.Equals(message, $"{name}({description})", StringComparison.OrdinalIgnoreCase)
            || string.Equals(message, $"{name} ({description})", StringComparison.OrdinalIgnoreCase))
        {
            return prefix + ".";
        }
        return prefix + ": " + Truncate(message, 200);
    }

    private static string SanitizeProtocolName(byte[] protocol)
    {
        var builder = new StringBuilder(Math.Min(protocol.Length, 64));
        int count = Math.Min(protocol.Length, 64);
        for (int index = 0; index < count; index++)
        {
            byte value = protocol[index];
            builder.Append(value is >= 0x20 and <= 0x7E ? (char)value : '?');
        }
        if (protocol.Length > count)
            builder.Append("...");
        return builder.Length == 0 ? "<empty>" : builder.ToString();
    }

    private static string Truncate(string value, int maximumLength)
    {
        string singleLine = value.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return singleLine.Length <= maximumLength ? singleLine : singleLine[..maximumLength] + "...";
    }
}
