using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using Lingran.FastTcp.Appearance;

namespace Lingran.ClientHost;

/// <summary>
/// Client-side FastTCP bootstrap configuration. The bearer credential is used only for the HTTPS request to the
/// cover front door; the returned short-lived bootstrap token is placed in the first appearance payload by
/// <see cref="FastTcpAppearanceClientOptions.BootstrapToken"/>. Raw carrier implementations receive the fully
/// populated appearance options through <see cref="IClientHostFastTcpCarrier"/>.
/// </summary>
public sealed class ClientHostFastTcpBootstrapOptions
{
    /// <summary>HTTPS base URI of the cover front door (for example https://cover.example/).</summary>
    public Uri CoverBaseUri { get; init; } = null!;

    /// <summary>Opaque Bearer credential accepted by the cover front door's bootstrap route.</summary>
    public string BearerToken { get; init; } = null!;

    /// <summary>FastTCP destination port the issued short-lived token will be bound to.</summary>
    public int TargetPort { get; init; }

    /// <summary>Absolute bootstrap route; defaults to /api/fasttcp/bootstrap.</summary>
    public string BootstrapPath { get; init; } = FastTcpBootstrapHttpClient.DefaultPath;

    /// <summary>Optional HTTP handler injection for tests or a custom TLS 1.3 transport. Null uses the built-in TLS 1.3-only handler.</summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>
    /// Optional caller-supplied certificate trust anchors for the built-in bootstrap HTTPS handler (for example the
    /// CLI --trust-root certificates). When non-empty, system trust is replaced by these roots and the server
    /// certificate must also match the CoverBaseUri host name and carry serverAuth usage. When empty, the built-in
    /// handler keeps system certificate validation. Cannot be combined with an injected <see cref="HttpHandler"/>.
    /// </summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <summary>Local address used by the future raw-packet FastTCP carrier.</summary>
    public IPAddress LocalAddress { get; init; } = null!;

    /// <summary>FastTCP remote endpoint (the independent FastTCP listener address).</summary>
    public IPEndPoint ServerEndPoint { get; init; } = null!;

    /// <summary>Shared FastTCP admission key used for the record-look mask (at least 16 bytes).</summary>
    public byte[] AdmissionKey { get; init; } = null!;

    /// <summary>Optional OS appearance template; null selects the current platform's template.</summary>
    public FastTcpAppearanceOsTemplate? OsTemplate { get; init; }

    /// <summary>Path MTU used by the appearance carrier.</summary>
    public int MtuBytes { get; init; } = FastTcpTlsRecordLook.StandardMtuBytes;

    /// <summary>Offer TCP timestamps in SYN and later segments (reduces the IPv6 record-look budget to 1396).</summary>
    public bool EnableTcpTimestamps { get; init; }

    /// <summary>Optional time source for appearance handshake timing (default system clock).</summary>
    public TimeProvider? TimeProvider { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(CoverBaseUri);
        if (!CoverBaseUri.IsAbsoluteUri || CoverBaseUri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("CoverBaseUri must be an absolute HTTPS URI.", nameof(CoverBaseUri));
        ArgumentException.ThrowIfNullOrWhiteSpace(BearerToken);
        if (TargetPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(TargetPort));
        if (string.IsNullOrWhiteSpace(BootstrapPath) || !BootstrapPath.StartsWith('/'))
            throw new ArgumentException("BootstrapPath must be absolute.", nameof(BootstrapPath));
        ArgumentNullException.ThrowIfNull(LocalAddress);
        ArgumentNullException.ThrowIfNull(ServerEndPoint);
        ArgumentNullException.ThrowIfNull(AdmissionKey);
        if (AdmissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(AdmissionKey));
        if (TrustRoots is null || TrustRoots.Count > FastTcpBootstrapHttpClient.MaxTrustRoots)
            throw new ArgumentException("TrustRoots must contain at most " + FastTcpBootstrapHttpClient.MaxTrustRoots + " certificates.", nameof(TrustRoots));
        foreach (X509Certificate2? root in TrustRoots)
        {
            if (root is null) throw new ArgumentException("TrustRoots must not contain null entries.", nameof(TrustRoots));
        }
        if (HttpHandler is not null && TrustRoots.Count > 0)
            throw new ArgumentException("TrustRoots applies only to the built-in TLS handler; configure certificate validation on HttpHandler instead.", nameof(TrustRoots));
        if (LocalAddress.AddressFamily != ServerEndPoint.Address.AddressFamily)
            throw new ArgumentException("LocalAddress and ServerEndPoint must use the same address family.");
        if (MtuBytes is < 576 or > 65535) throw new ArgumentOutOfRangeException(nameof(MtuBytes));
    }
}

/// <summary>One acquired bootstrap lease and the exact appearance client options that carry its token.</summary>
public sealed record ClientHostFastTcpBootstrapContext(
    FastTcpBootstrapLease Lease, FastTcpAppearanceClientOptions AppearanceOptions)
{
    /// <summary>The bootstrap source options (cover URI, bearer credential, endpoints/key). Carriers can retain
    /// this to acquire a fresh one-time bootstrap token per raw TCP flow without re-supplying credentials.</summary>
    public ClientHostFastTcpBootstrapOptions? BootstrapOptions { get; init; }
}

/// <summary>
/// Raw-packet carrier extension point. Implementations (WinDivert/TUN adapters) receive the acquired appearance
/// options before <see cref="IClientHostDirectTcpExit.StartAsync"/> runs and must use
/// <see cref="FastTcpAppearanceClientOptions.BootstrapToken"/> unchanged. ClientHost never opens a raw channel itself.
/// </summary>
public interface IClientHostFastTcpCarrier : IClientHostDirectTcpExit
{
    /// <summary>Applies the fetched bootstrap lease and appearance options before carrier startup.</summary>
    ValueTask ConfigureFastTcpAsync(ClientHostFastTcpBootstrapContext context, CancellationToken cancellationToken = default);
}

/// <summary>Acquires FastTCP bootstrap leases over the cover front door for ClientHost carriers.</summary>
public static class ClientHostFastTcpBootstrap
{
    /// <summary>Fetches a short-lived bootstrap token over TLS 1.3 + Bearer and builds the public-profile client options.</summary>
    public static async ValueTask<ClientHostFastTcpBootstrapContext> AcquireAsync(
        ClientHostFastTcpBootstrapOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        using var client = new FastTcpBootstrapHttpClient(options.CoverBaseUri, options.BearerToken, options.TargetPort,
            options.HttpHandler, options.BootstrapPath, options.TrustRoots);
        FastTcpBootstrapLease lease = await client.FetchAsync(cancellationToken).ConfigureAwait(false);
        FastTcpAppearanceClientOptions appearance = FastTcpAppearancePublicProfile.CreateClientOptions(
            options.LocalAddress, options.ServerEndPoint, options.AdmissionKey, options.OsTemplate,
            options.MtuBytes, options.EnableTcpTimestamps, options.TimeProvider, lease.Token);
        return new ClientHostFastTcpBootstrapContext(lease, appearance) { BootstrapOptions = options };
    }
}
