using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.L3;
using Lingran.L3.Quic;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;
using Lingran.Nodes;

namespace Lingran.Mobile.iOS.Core;

/// <summary>
/// Explicit file locations for the iOS client configuration inside the shared App Group container.
/// <see cref="DataPlaneConfigPath"/> is the optional mobile-private data-plane switch; when null the
/// loader looks for <c>data-plane.json</c> next to <see cref="ConfigPath"/>.
/// </summary>
public sealed record IosL3ConfigPaths(string ConfigPath, string SecretFileRoot, string TrustRootPemPath, string? DataPlaneConfigPath = null);

/// <summary>Non-secret validated profile shown in diagnostics and used to build the tunnel plan.</summary>
public sealed record IosL3Profile(
    string NodeId,
    string EndpointHost,
    string ServerName,
    int Port,
    int RequestedMtu,
    IosTunnelCapture Capture,
    int TrustRootCount)
{
    public override string ToString() =>
        $"node={NodeId} server={ServerName} port={Port} capture={Capture.Mode} mtu={RequestedMtu} trustRoots={TrustRootCount}";
}

/// <summary>Thrown when the iOS L3 configuration, trust roots, relay endpoint or credential cannot be used.</summary>
public sealed class IosL3ConfigurationException : Exception
{
    public IosL3ConfigurationException(IReadOnlyList<string> diagnostics)
        : base("iOS L3 configuration is invalid: " + string.Join("; ", diagnostics))
    {
        Diagnostics = diagnostics.ToArray();
    }

    public IReadOnlyList<string> Diagnostics { get; }
}

/// <summary>
/// Validated iOS L3 configuration. It owns resolved credential material and trust roots and creates the
/// real shared <see cref="L3QuicTunClient"/> (which wraps L3QuicClientSession with strict TLS 1.3 certificate
/// validation and StreamCore admission) plus the plan factory used in the beforeConfirm hook. The bearer token
/// is never included in ToString, diagnostics or exceptions.
/// </summary>
public sealed class IosL3Configuration : IDisposable
{
    private readonly ClientHostSecrets _secrets;
    private readonly LingranCredential _credential;
    private readonly X509Certificate2Collection _trustRoots;
    private readonly IPEndPoint _remoteEndPoint;
    private int _disposed;

    internal IosL3Configuration(IosL3Profile profile, ClientHostSecrets secrets, LingranCredential credential,
        X509Certificate2Collection trustRoots, IPEndPoint remoteEndPoint, MobileDataPlaneSettings dataPlane)
    {
        Profile = profile;
        _secrets = secrets;
        _credential = credential;
        _trustRoots = trustRoots;
        _remoteEndPoint = remoteEndPoint;
        DataPlane = dataPlane;
    }

    /// <summary>Validated non-secret profile.</summary>
    public IosL3Profile Profile { get; }

    /// <summary>Validated mobile-private data-plane selection (default l3-quic when data-plane.json is absent).</summary>
    public MobileDataPlaneSettings DataPlane { get; }

    /// <summary>The resolved relay endpoint used by the QUIC-L3 session.</summary>
    public IPEndPoint RemoteEndPoint => _remoteEndPoint;

    /// <summary>Builds the shared L3 adapter backed by a real L3QuicClientSession.</summary>
    public IL3TunClient CreateClient()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return new L3QuicTunClient(CreateClientOptions);
    }

    /// <summary>Builds the validated global IPv4+IPv6 TUN plan for the explicit ClientHost data plane using the configured MTU.</summary>
    public MobileGlobalTunPlan CreateGlobalTunPlan()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return MobileGlobalTunPlan.Create(Profile.RequestedMtu);
    }

    /// <summary>Builds the ClientHost TUN client over the injected shared dispatcher and global plan.</summary>
    public ClientHostTunClient CreateClientHostTunClient(IClientHostTunDispatcher dispatcher)
    {
        ArgumentNullException.ThrowIfNull(dispatcher);
        return new ClientHostTunClient(dispatcher, CreateGlobalTunPlan());
    }

    /// <summary>Builds one validated L3QuicClientOptions snapshot with the resolved credential and trust roots.</summary>
    public L3QuicClientOptions CreateClientOptions()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        string token = _credential.RevealToken();
        if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
            throw new IosL3ConfigurationException(["$.nodes.credential: the node credential is not a canonical 43-character 256-bit bearer token."]);
        return new L3QuicClientOptions
        {
            RemoteEndPoint = _remoteEndPoint,
            ServerName = Profile.ServerName,
            TrustRoots = _trustRoots.Cast<X509Certificate2>().ToArray(),
            BearerToken = token,
            OfferedFamilies = L3AddressFamilies.All,
            RequestedMtu = checked((ushort)Profile.RequestedMtu),
        };
    }

    /// <summary>Builds the tunnel plan for the negotiated lease using the configured full/split capture intent.</summary>
    public IosTunnelPlan CreateTunnelPlan(L3LeaseSnapshot lease) =>
        IosTunnelPlan.Create(lease, Profile.Capture, IosTunnelPlan.DefaultSessionName);

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        // ClientHostSecrets owns each LingranCredential and clears its secret on Dispose.
        _secrets.Dispose();
        foreach (X509Certificate2 certificate in _trustRoots) certificate.Dispose();
        _trustRoots.Clear();
    }
}

/// <summary>Strict loader for the operator-supplied iOS L3 configuration, trust root PEM and credential files.</summary>
public static class IosL3ConfigStore
{
    public const int MaxTrustRootBytes = 1024 * 1024;
    public const int MaxTrustRoots = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static async Task<IosL3Configuration> LoadAsync(
        IosL3ConfigPaths paths,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolveHost = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (string.IsNullOrWhiteSpace(paths.ConfigPath) || string.IsNullOrWhiteSpace(paths.SecretFileRoot) || string.IsNullOrWhiteSpace(paths.TrustRootPemPath))
            throw new IosL3ConfigurationException(["configuration, secret root and trust root paths are required."]);
        cancellationToken.ThrowIfCancellationRequested();

        string dataPlanePath;
        try
        {
            dataPlanePath = paths.DataPlaneConfigPath ?? Path.Combine(
                Path.GetDirectoryName(Path.GetFullPath(paths.ConfigPath)) ?? ".", MobileDataPlaneConfigLoader.FileName);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            throw new IosL3ConfigurationException(["mobile.data_plane.config_unreadable: the mobile data-plane switch path is invalid."]);
        }
        MobileDataPlaneLoadResult dataPlaneResult = await MobileDataPlaneConfigLoader.LoadAsync(dataPlanePath, cancellationToken).ConfigureAwait(false);
        if (!dataPlaneResult.IsValid || dataPlaneResult.Settings is null)
            throw new IosL3ConfigurationException([
                (dataPlaneResult.Code ?? "mobile.data_plane.config_invalid") + ": "
                + (dataPlaneResult.Message ?? "The mobile data-plane switch is invalid.")]);
        MobileDataPlaneSettings dataPlane = dataPlaneResult.Settings;

        byte[] configBytes = await ReadLimitedAsync(paths.ConfigPath, ConfigLimits.MaxDocumentBytes, "client configuration", cancellationToken).ConfigureAwait(false);
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(configBytes);
        if (!parsed.IsValid)
            throw new IosL3ConfigurationException(parsed.Diagnostics.Select(static d => $"{d.Code} at {d.Path}: {d.Message}").ToArray());
        ClientConfig config = parsed.GetDocumentOrThrow();
        ClientHostConfigResult mapped = ClientHostConfigLoader.FromClientConfig(config);
        if (!mapped.IsValid)
            throw new IosL3ConfigurationException(mapped.Diagnostics.Select(static d => $"{d.Code} at {d.Path}: {d.Message}").ToArray());
        ClientHostPlan plan = mapped.GetPlanOrThrow();
        ClientL3Config l3 = config.L3 ?? throw new IosL3ConfigurationException(["$.l3: the client configuration has no l3 section."]);
        ClientHostNode? node = plan.Nodes.FirstOrDefault(candidate => string.Equals(candidate.Id, l3.NodeId, StringComparison.Ordinal));
        if (node is null)
            throw new IosL3ConfigurationException(["$.l3.nodeId: the l3.nodeId does not reference a configured node."]);
        if (string.IsNullOrWhiteSpace(node.Endpoint.Host))
            throw new IosL3ConfigurationException(["$.l3.nodeId: the referenced node has no endpoint host."]);

        IosTunnelCapture capture = ParseCapture(l3.Capture);
        if (dataPlane.Kind == MobileDataPlaneKind.ClientHostTun && capture.Mode != IosTunnelCaptureMode.Full)
            throw new IosL3ConfigurationException(["mobile.data_plane.capture_invalid: the clienthost-tun data plane requires full capture; split capture is supported only on the existing L3 path."]);
        X509Certificate2Collection trustRoots = LoadTrustRoots(await ReadLimitedAsync(paths.TrustRootPemPath, MaxTrustRootBytes, "trust root PEM", cancellationToken).ConfigureAwait(false));
        try
        {
            string endpointHost = node.Endpoint.Host;
            string serverName = node.ServerName ?? endpointHost;
            if (string.IsNullOrWhiteSpace(serverName) || serverName.Length > 253 || serverName.Any(char.IsWhiteSpace))
                throw new IosL3ConfigurationException(["$.nodes.serverName: the TLS server name is invalid."]);
            IPAddress relay = await ResolveRelayAsync(endpointHost, resolveHost, cancellationToken).ConfigureAwait(false);
            var remote = new IPEndPoint(relay, l3.Port);

            using IosSecretResolver resolver = await IosSecretResolver.PrepareAsync(plan, paths.SecretFileRoot, cancellationToken).ConfigureAwait(false);
            if (!resolver.IsValid) throw new IosL3ConfigurationException(resolver.Diagnostics);
            ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
            if (!secretResult.IsValid || secretResult.Secrets is null)
                throw new IosL3ConfigurationException(secretResult.Diagnostics.Select(static d => $"{d.Code} at {d.Path}: {d.Message}").ToArray());
            ClientHostSecrets secrets = secretResult.Secrets;
            try
            {
                if (!secrets.TryGetCredential(l3.NodeId, out LingranCredential? credential))
                    throw new IosL3ConfigurationException(["$.l3.nodeId: the configured node has no resolved credential for QUIC-L3 admission."]);
                string token = credential.RevealToken();
                if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
                    throw new IosL3ConfigurationException(["$.nodes.credential: QUIC-L3 requires the node credential to be a canonical 43-character 256-bit bearer token."]);
                var profile = new IosL3Profile(l3.NodeId, endpointHost, serverName, l3.Port, l3.RequestedMtu, capture, trustRoots.Count);
                var configuration = new IosL3Configuration(profile, secrets, credential, trustRoots, remote, dataPlane);
                secrets = null!;
                trustRoots = null!;
                return configuration;
            }
            finally
            {
                secrets?.Dispose();
            }
        }
        catch
        {
            if (trustRoots is not null)
            {
                foreach (X509Certificate2 certificate in trustRoots) certificate.Dispose();
                trustRoots.Clear();
            }
            throw;
        }
    }

    public static IosTunnelCapture ParseCapture(L3ClientCaptureConfig capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        if (capture.Mode == L3ClientCaptureMode.Full)
        {
            if (capture.Routes.Length != 0)
                throw new IosL3ConfigurationException(["$.l3.capture.routes: full capture must not list routes."]);
            return IosTunnelCapture.Full;
        }
        if (capture.Mode != L3ClientCaptureMode.Split)
            throw new IosL3ConfigurationException(["$.l3.capture.mode: the capture mode is not supported."]);
        if (capture.Routes.Length == 0)
            throw new IosL3ConfigurationException(["$.l3.capture.routes: split capture requires at least one route."]);
        var routes = new List<IosTunnelRoute>(capture.Routes.Length);
        foreach (string? route in capture.Routes)
        {
            if (route is null || !TryParseCanonicalRoute(route, out IosTunnelRoute? parsed))
                throw new IosL3ConfigurationException(["$.l3.capture.routes: every route must be a canonical IPv4 or IPv6 CIDR prefix."]);
            routes.Add(parsed!);
        }
        return new IosTunnelCapture(IosTunnelCaptureMode.Split, routes);
    }

    private static bool TryParseCanonicalRoute(string text, out IosTunnelRoute? route)
    {
        route = null;
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash != text.LastIndexOf('/')) return false;
        if (!IPAddress.TryParse(text.AsSpan(0, slash), out IPAddress? address)) return false;
        if (!int.TryParse(text.AsSpan(slash + 1), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int prefix)) return false;
        string expected;
        int max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : address.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : -1;
        if (max < 0 || prefix < 0 || prefix > max) return false;
        byte[] bytes = address.GetAddressBytes();
        int fullBytes = prefix / 8;
        int remainingBits = prefix % 8;
        if (remainingBits != 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            if ((bytes[fullBytes] & mask) != bytes[fullBytes]) return false;
            fullBytes++;
        }
        for (int index = fullBytes; index < bytes.Length; index++) if (bytes[index] != 0) return false;
        expected = address.ToString() + "/" + prefix.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (!string.Equals(expected, text, StringComparison.Ordinal)) return false;
        route = new IosTunnelRoute(address.ToString(), prefix);
        return true;
    }

    private static X509Certificate2Collection LoadTrustRoots(byte[] pemBytes)
    {
        string pem;
        try { pem = StrictUtf8.GetString(pemBytes); }
        catch (DecoderFallbackException) { throw new IosL3ConfigurationException(["trust root PEM is not valid UTF-8."]); }
        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(pem);
            if (collection.Count is < 1 or > MaxTrustRoots)
                throw new IosL3ConfigurationException([$"trust root PEM must contain between 1 and {MaxTrustRoots} CA certificates."]);
            return collection;
        }
        catch (CryptographicException)
        {
            foreach (X509Certificate2 certificate in collection) certificate.Dispose();
            collection.Clear();
            throw new IosL3ConfigurationException(["trust root PEM could not be parsed as X.509 certificate anchors."]);
        }
        catch
        {
            foreach (X509Certificate2 certificate in collection) certificate.Dispose();
            collection.Clear();
            throw;
        }
    }

    private static async Task<IPAddress> ResolveRelayAsync(string endpointHost, Func<string, CancellationToken, Task<IPAddress[]>>? resolveHost, CancellationToken cancellationToken)
    {
        IPAddress? relay = null;
        if (IPAddress.TryParse(endpointHost, out IPAddress? literal)) relay = literal;
        else
        {
            Func<string, CancellationToken, Task<IPAddress[]>> resolver = resolveHost ?? new Func<string, CancellationToken, Task<IPAddress[]>>((host, token) => System.Net.Dns.GetHostAddressesAsync(host, token));
            try
            {
                IPAddress[] resolved = await resolver(endpointHost, cancellationToken).ConfigureAwait(false);
                relay = resolved.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetwork)
                    ?? resolved.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetworkV6);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception exception) when (exception is SocketException or IOException or ArgumentException)
            {
                throw new IosL3ConfigurationException(["$.l3.nodeId: the endpoint host could not be resolved to an IPv4 or IPv6 relay address (" + exception.GetType().Name + ")."]);
            }
        }
        if (relay is null || relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any) || relay.IsIPv6Multicast)
            throw new IosL3ConfigurationException(["$.l3.nodeId: the endpoint host did not resolve to a unicast relay address."]);
        if (relay.IsIPv4MappedToIPv6) relay = relay.MapToIPv4();
        if (relay.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new IosL3ConfigurationException(["$.l3.nodeId: the relay address family is not supported."]);
        return relay;
    }

    private static async Task<byte[]> ReadLimitedAsync(string path, int maxBytes, string label, CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > maxBytes) throw new IosL3ConfigurationException([$"The {label} exceeds the maximum file size."]);
            byte[] buffer = new byte[maxBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                total += read;
            }
            if (total > maxBytes) throw new IosL3ConfigurationException([$"The {label} exceeds the maximum file size."]);
            return buffer.AsSpan(0, total).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (IosL3ConfigurationException) { throw; }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            throw new IosL3ConfigurationException([$"The {label} file could not be read."]);
        }
    }
}
