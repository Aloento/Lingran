using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.Nodes;

namespace TsubasaSharp.V1.H3Client;

/// <summary>
/// Configuration for one standards-only HTTP/3 TS1 carrier. The bearer is sent only as the HTTP
/// Authorization credential of the extended CONNECT request and is never placed in process arguments or the environment.
/// </summary>
public sealed class H3ClientOptions
{
    /// <summary>The default TS1 packet payload size. It fits the default QUIC datagram payload capability.</summary>
    public const int DefaultMaxPacketSize = 1200;

    /// <summary>The largest TS1 packet payload accepted by this client adapter.</summary>
    public const int MaximumMaxPacketSize = 2048;

    /// <summary>The default explicitly configured QUIC initial UDP datagram size.</summary>
    public const int DefaultQuicInitialPacketSize = 1280;

    /// <summary>The smallest QUIC initial UDP datagram size accepted by quic-go v0.67.0.</summary>
    public const int MinimumQuicInitialPacketSize = 1200;

    /// <summary>The largest QUIC initial UDP datagram size accepted by quic-go v0.67.0.</summary>
    public const int MaximumQuicInitialPacketSize = 1452;

    /// <summary>Largest number of explicit trust-root certificates for one connection.</summary>
    public const int MaxTrustRoots = 64;

    /// <summary>
    /// The absolute HTTPS URL of the TS1 extended-CONNECT endpoint. It is also the HTTP :authority
    /// and :path target. Query strings, fragments and user information are rejected.
    /// </summary>
    public Uri Endpoint { get; init; } = new("https://example.com/api/stream");

    /// <summary>
    /// Explicit TLS server name used for SNI and hostname validation. Null uses the endpoint host.
    /// An override permits a loopback address to validate a DNS certificate without disabling hostname checks.
    /// </summary>
    public string? ServerName { get; init; }

    /// <summary>The canonical TS1 bearer token, sent only in the HTTP Authorization header. Required.</summary>
    public string? BearerToken { get; init; }

    /// <summary>
    /// Explicit certificate trust roots. Required: there is no platform trust-store default and no insecure mode.
    /// Each certificate is exported as PEM for one helper launch; hostname validation and TLS 1.3 remain mandatory.
    /// </summary>
    public IReadOnlyList<X509Certificate2>? TrustRoots { get; init; }

    /// <summary>The session-wide TS1 Mps in bytes. Defaults to 1200 and must not exceed the datagram payload capability.</summary>
    public int MaxPacketSize { get; init; } = DefaultMaxPacketSize;

    /// <summary>
    /// Explicit QUIC InitialPacketSize passed to quic-go. Defaults to 1280. quic-go v0.67.0 computes the
    /// payload estimate as InitialPacketSize - 37 and a datagram frame with length uses three more bytes;
    /// this client pins path MTU discovery off, giving the fixed capability InitialPacketSize - 40.
    /// </summary>
    public int QuicInitialPacketSize { get; init; } = DefaultQuicInitialPacketSize;

    /// <summary>The Go helper executable. Required and must be a fully qualified path to a regular file.</summary>
    public string? HelperExecutablePath { get; init; }

    /// <summary>Bound on helper process start, TLS handshake and CONNECT response; defaults to 10000 ms.</summary>
    public int StartupTimeoutMs { get; init; } = 10_000;

    /// <summary>Bound on clean helper shutdown before the process tree is terminated; defaults to 2000 ms.</summary>
    public int ShutdownTimeoutMs { get; init; } = 2_000;

    /// <summary>The QUIC handshake idle timeout passed to quic-go; defaults to 5000 ms.</summary>
    public int HandshakeTimeoutMs { get; init; } = 5_000;

    /// <summary>The QUIC connection idle timeout; defaults to 30000 ms and must exceed the keep-alive period.</summary>
    public int IdleTimeoutMs { get; init; } = 30_000;

    /// <summary>The QUIC keep-alive period; defaults to 15000 ms.</summary>
    public int KeepAliveMs { get; init; } = 15_000;

    /// <summary>The maximum HTTP/3 SETTINGS wait; defaults to 5000 ms.</summary>
    public int SettingsTimeoutMs { get; init; } = 5_000;

    /// <summary>The negotiated TS1 payload capability for a configured QUIC initial size.</summary>
    public static int GetDatagramPayloadCapability(int quicInitialPacketSize) => quicInitialPacketSize - 40;

    /// <summary>Returns a redacted description that never includes the bearer or trust-root contents.</summary>
    public override string ToString() =>
        $"H3ClientOptions {{ Endpoint = {Endpoint}, ServerName = {ServerName ?? "(endpoint host)"}, " +
        $"MaxPacketSize = {MaxPacketSize}, QuicInitialPacketSize = {QuicInitialPacketSize}, BearerToken = [redacted] }}";
}

internal sealed record H3ClientSettings(
    Uri Endpoint,
    string ServerName,
    string BearerToken,
    string[] TrustRootsPem,
    int MaxPacketSize,
    int QuicInitialPacketSize,
    string HelperExecutablePath,
    int StartupTimeoutMs,
    int ShutdownTimeoutMs,
    int HandshakeTimeoutMs,
    int IdleTimeoutMs,
    int KeepAliveMs,
    int SettingsTimeoutMs)
{
    public static H3ClientSettings Validate(H3ClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Endpoint is null || !options.Endpoint.IsAbsoluteUri ||
            !string.Equals(options.Endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw Configuration("endpoint_not_https", "H3ClientOptions.Endpoint must be an absolute HTTPS URI.");
        }
        Uri endpoint = options.Endpoint;
        if (endpoint.UserInfo.Length != 0 || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0)
        {
            throw Configuration("endpoint_unsafe", "H3ClientOptions.Endpoint must not contain user information, a query or a fragment.");
        }
        if (string.IsNullOrEmpty(endpoint.Host) || endpoint.Port is < 1 or > 65535 || endpoint.AbsolutePath.Length == 0 ||
            endpoint.AbsolutePath[0] != '/')
        {
            throw Configuration("endpoint_invalid", "H3ClientOptions.Endpoint must have a valid host, port and absolute path.");
        }
        if (endpoint.AbsolutePath.Contains('\\') || endpoint.AbsolutePath.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
            endpoint.AbsolutePath.Contains("%5c", StringComparison.OrdinalIgnoreCase) ||
            HasUnsafePath(endpoint.AbsolutePath))
        {
            throw Configuration("endpoint_path_unsafe", "H3ClientOptions.Endpoint path contains unsafe path syntax.");
        }

        string candidateName = options.ServerName ?? endpoint.IdnHost;
        if (string.IsNullOrWhiteSpace(candidateName) || candidateName.Length > 253 ||
            candidateName.Any(static c => c <= 0x20 || c >= 0x7f || c is '/' or '\\' or ':' or '[' or ']'))
        {
            throw Configuration("server_name_invalid", "The HTTP/3 server name is not a valid DNS hostname or IPv4 literal.");
        }
        string serverName;
        try
        {
            serverName = new IdnMapping().GetAscii(candidateName).TrimEnd('.');
        }
        catch (ArgumentException)
        {
            throw Configuration("server_name_invalid", "The HTTP/3 server name is not a valid DNS hostname or IPv4 literal.");
        }
        if (serverName.Length == 0)
        {
            throw Configuration("server_name_invalid", "The HTTP/3 server name is not a valid DNS hostname or IPv4 literal.");
        }

        if (string.IsNullOrEmpty(options.BearerToken) || !Ts1TokenFormat.IsValid(options.BearerToken))
        {
            throw Configuration("bearer_invalid", "H3ClientOptions.BearerToken must be a canonical TS1 bearer token.");
        }
        if (options.TrustRoots is null || options.TrustRoots.Count is < 1 or > H3ClientOptions.MaxTrustRoots)
        {
            throw Configuration("trust_roots_required", "H3ClientOptions.TrustRoots must explicitly contain between 1 and 64 certificates.");
        }
        string[] pems = new string[options.TrustRoots.Count];
        for (int i = 0; i < options.TrustRoots.Count; i++)
        {
            X509Certificate2? root = options.TrustRoots[i];
            if (root is null || root.RawData.Length == 0)
            {
                throw Configuration("trust_root_invalid", "H3ClientOptions.TrustRoots must not contain null or empty certificates.");
            }
            pems[i] = root.ExportCertificatePem();
        }

        if (options.MaxPacketSize is < 64 or > H3ClientOptions.MaximumMaxPacketSize)
        {
            throw Configuration("max_packet_size_invalid", "H3ClientOptions.MaxPacketSize must be between 64 and 2048 bytes.");
        }
        if (options.QuicInitialPacketSize is < H3ClientOptions.MinimumQuicInitialPacketSize or > H3ClientOptions.MaximumQuicInitialPacketSize)
        {
            throw Configuration("quic_initial_size_invalid", "H3ClientOptions.QuicInitialPacketSize must be between 1200 and 1452 bytes.");
        }
        int capability = H3ClientOptions.GetDatagramPayloadCapability(options.QuicInitialPacketSize);
        if (options.MaxPacketSize > capability)
        {
            throw new H3ClientConfigurationException(
                "datagram_capability_mismatch",
                $"H3ClientOptions.MaxPacketSize {options.MaxPacketSize} exceeds the fixed quic-go datagram payload capability {capability} for InitialPacketSize {options.QuicInitialPacketSize}.");
        }
        if (string.IsNullOrWhiteSpace(options.HelperExecutablePath) || !Path.IsPathFullyQualified(options.HelperExecutablePath))
        {
            throw Configuration("helper_path_invalid", "H3ClientOptions.HelperExecutablePath must be a fully qualified path.");
        }
        if (options.StartupTimeoutMs is < 100 or > 120_000 ||
            options.ShutdownTimeoutMs is < 50 or > 30_000 ||
            options.HandshakeTimeoutMs is < 100 or > 60_000 ||
            options.IdleTimeoutMs is < 1_000 or > 600_000 ||
            options.KeepAliveMs is < 1_000 or > 600_000 ||
            options.KeepAliveMs >= options.IdleTimeoutMs ||
            options.SettingsTimeoutMs is < 100 or > 60_000)
        {
            throw Configuration("timeout_invalid", "H3ClientOptions contains an out-of-range timeout; keep-alive must be shorter than the idle timeout.");
        }

        return new H3ClientSettings(
            new Uri(endpoint.AbsoluteUri, UriKind.Absolute),
            serverName,
            options.BearerToken,
            pems,
            options.MaxPacketSize,
            options.QuicInitialPacketSize,
            Path.GetFullPath(options.HelperExecutablePath),
            options.StartupTimeoutMs,
            options.ShutdownTimeoutMs,
            options.HandshakeTimeoutMs,
            options.IdleTimeoutMs,
            options.KeepAliveMs,
            options.SettingsTimeoutMs);
    }

    private static bool HasUnsafePath(string path)
    {
        foreach (char c in path)
        {
            if (char.IsControl(c) || c == '?')
                return true;
        }
        foreach (string segment in path.Split('/'))
        {
            if (segment is "." or "..")
                return true;
        }
        return false;
    }

    private static H3ClientConfigurationException Configuration(string code, string message) => new(code, message);
}
