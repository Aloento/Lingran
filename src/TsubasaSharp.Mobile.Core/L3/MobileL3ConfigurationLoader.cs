using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Core.L3;

/// <summary>A safe, caller-facing configuration diagnostic. Messages never contain secret values or reference names.</summary>
public sealed record MobileL3Diagnostic(string Code, string Path, string Message);

/// <summary>Result of loading and validating Android L3 client configuration.</summary>
public sealed record MobileL3LoadResult(MobileL3ClientConfiguration? Configuration, IReadOnlyList<MobileL3Diagnostic> Diagnostics)
{
    public bool IsValid => Configuration is not null;

    public static MobileL3LoadResult Failure(string code, string path, string message) =>
        new(null, [new MobileL3Diagnostic(code, path, message)]);

    internal static MobileL3LoadResult Failure(IReadOnlyList<MobileL3Diagnostic> diagnostics) => new(null, diagnostics);
}

/// <summary>
/// Validated Android L3 client configuration built from the shared client v1 document. Owns the
/// loaded CA trust anchors; dispose only after every client using <see cref="ClientOptions"/> has
/// stopped. The client options contain the bearer token and must never be logged or serialized.
/// </summary>
public sealed class MobileL3ClientConfiguration : IDisposable
{
    private readonly X509Certificate2[] _trustRoots;
    private int _disposed;

    internal MobileL3ClientConfiguration(ClientL3Config l3, VpnCapturePlan capturePlan, L3QuicClientOptions clientOptions, X509Certificate2[] trustRoots)
    {
        L3 = l3;
        CapturePlan = capturePlan;
        ClientOptions = clientOptions;
        _trustRoots = trustRoots;
    }

    public ClientL3Config L3 { get; }
    public VpnCapturePlan CapturePlan { get; }
    public L3QuicClientOptions ClientOptions { get; }
    public string NodeId => L3.NodeId;
    public IPEndPoint RemoteEndPoint => ClientOptions.RemoteEndPoint;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (X509Certificate2 root in _trustRoots) root.Dispose();
    }
}

/// <summary>
/// Loads the shared v1 client document from a mobile configuration directory:
/// client.json (shared client schema, must contain an l3 section), trust-roots.pem
/// (1..32 public PEM CERTIFICATE blocks used as the L3 TLS anchors), and optional
/// secrets/&lt;name&gt; files for SecretReferenceKind.File. Environment references read the
/// process environment (or an injected dictionary for tests). Store references are rejected
/// fail-closed until an Android Keystore-backed secret store exists. Only the L3-selected
/// node's credential is resolved, and diagnostics never include tokens, reference names or
/// file contents. Relay hostnames resolve to a unicast address (IPv4 preferred), matching
/// the desktop CLI L3 path.
/// </summary>
public static class MobileL3ConfigurationLoader
{
    public const string ConfigurationFileName = "client.json";
    public const string TrustRootFileName = "trust-roots.pem";
    public const string SecretDirectoryName = "secrets";
    public const int MaxTrustRootBytes = 1024 * 1024;
    public const int MaxTrustRoots = 32;
    public const int MaxSecretBytes = 4096;

    public static ValueTask<MobileL3LoadResult> LoadFromDirectoryAsync(string directory, CancellationToken cancellationToken = default) =>
        LoadFromDirectoryAsync(directory, environment: null, resolveHost: null, cancellationToken);

    public static async ValueTask<MobileL3LoadResult> LoadFromDirectoryAsync(
        string directory,
        IReadOnlyDictionary<string, string?>? environment,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolveHost = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        cancellationToken.ThrowIfCancellationRequested();
        string configPath, trustPath, secretDirectory;
        try
        {
            string root = Path.GetFullPath(directory);
            configPath = Path.Combine(root, ConfigurationFileName);
            trustPath = Path.Combine(root, TrustRootFileName);
            secretDirectory = Path.Combine(root, SecretDirectoryName);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return MobileL3LoadResult.Failure("mobile.l3.config_unreadable", "$", "The L3 client configuration directory is invalid.");
        }

        (byte[]? configBytes, string? configError) = await ReadBoundedFileAsync(configPath, ConfigLimits.MaxDocumentBytes, cancellationToken).ConfigureAwait(false);
        if (configBytes is null)
        {
            return configError == "missing"
                ? MobileL3LoadResult.Failure("mobile.l3.config_missing", "$", "No shared L3 client configuration was found; the Android VPN is fail-closed.")
                : configError == "too_large"
                    ? MobileL3LoadResult.Failure("mobile.l3.config_too_large", "$", "The client configuration exceeds the maximum document size.")
                    : MobileL3LoadResult.Failure("mobile.l3.config_unreadable", "$", "The client configuration file could not be read.");
        }

        string configText;
        try
        {
            configText = StrictUtf8.GetString(configBytes);
        }
        catch (DecoderFallbackException)
        {
            return MobileL3LoadResult.Failure("mobile.l3.config_invalid", "$", "The client configuration must be valid UTF-8.");
        }
        if (configText.Length > 0 && configText[0] == '\uFEFF') configText = configText[1..];

        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(configText);
        if (!parsed.IsValid)
        {
            return MobileL3LoadResult.Failure(parsed.Diagnostics
                .Select(static d => new MobileL3Diagnostic(d.Code, d.Path, d.Message)).ToArray());
        }
        ClientConfig config = parsed.GetDocumentOrThrow();
        IReadOnlyList<ConfigDiagnostic> validation = ConfigValidator.Validate(config);
        if (validation.Count != 0)
        {
            return MobileL3LoadResult.Failure(validation
                .Select(static d => new MobileL3Diagnostic(d.Code, d.Path, d.Message)).ToArray());
        }
        if (config.L3 is null)
        {
            return MobileL3LoadResult.Failure("mobile.l3.not_configured", "$.l3",
                "The client configuration has no l3 section; the Android VPN fails closed.");
        }

        ClientL3Config l3 = config.L3;
        int nodeIndex = -1;
        for (int index = 0; index < config.Nodes.Length; index++)
        {
            if (string.Equals(config.Nodes[index].Id, l3.NodeId, StringComparison.Ordinal)) { nodeIndex = index; break; }
        }
        if (nodeIndex < 0)
            return MobileL3LoadResult.Failure("mobile.l3.node_missing", "$.l3.nodeId", "The l3.nodeId does not reference a configured node.");
        NodeConfig node = config.Nodes[nodeIndex];
        if (!Uri.TryCreate(node.Endpoint, UriKind.Absolute, out Uri? endpoint) || endpoint is null
            || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return MobileL3LoadResult.Failure("mobile.l3.node_endpoint_invalid", $"$.nodes[{nodeIndex}].endpoint",
                "The L3 node endpoint must be an absolute HTTPS URL.");
        }
        string host = endpoint.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            return MobileL3LoadResult.Failure("mobile.l3.node_endpoint_invalid", $"$.nodes[{nodeIndex}].endpoint",
                "The L3 node endpoint must include a host.");
        }
        string serverName = string.IsNullOrEmpty(node.ServerName) ? host : node.ServerName;

        VpnCapturePlan capturePlan;
        if (l3.Capture.Mode == L3ClientCaptureMode.Full)
        {
            capturePlan = VpnCapturePlan.Full;
        }
        else
        {
            VpnRoute[] routes = new VpnRoute[l3.Capture.Routes.Length];
            for (int index = 0; index < routes.Length; index++)
            {
                try { routes[index] = VpnRoute.Parse(l3.Capture.Routes[index]); }
                catch (ArgumentException)
                {
                    return MobileL3LoadResult.Failure("mobile.l3.capture_invalid", $"$.l3.capture.routes[{index}]",
                        "An Android L3 split capture route must be a canonical IPv4 or IPv6 CIDR prefix.");
                }
            }
            try
            {
                capturePlan = new VpnCapturePlan { Mode = VpnCaptureMode.Split, Routes = routes }.Validate();
            }
            catch (ArgumentException exception)
            {
                return MobileL3LoadResult.Failure("mobile.l3.capture_unsupported", "$.l3.capture", exception.Message);
            }
        }

        string credentialPath = $"$.nodes[{nodeIndex}].credential";
        (string? token, MobileL3Diagnostic? credentialError) = await ResolveTokenAsync(node, secretDirectory, environment, credentialPath, cancellationToken).ConfigureAwait(false);
        if (token is null)
            return MobileL3LoadResult.Failure([credentialError!]);

        (X509Certificate2[]? roots, MobileL3Diagnostic? trustError) = await LoadTrustRootsAsync(trustPath, cancellationToken).ConfigureAwait(false);
        if (roots is null)
            return MobileL3LoadResult.Failure([trustError!]);

        IPAddress? relay = null;
        if (IPAddress.TryParse(host, out IPAddress? literal) && literal is not null)
        {
            relay = literal;
        }
        else
        {
            try
            {
                IPAddress[] resolved = resolveHost is null
                    ? await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false)
                    : await resolveHost(host, cancellationToken).ConfigureAwait(false);
                relay = resolved.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetwork)
                    ?? resolved.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetworkV6);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                DisposeAll(roots);
                throw;
            }
            catch (Exception exception) when (exception is SocketException or IOException or ArgumentException)
            {
                DisposeAll(roots);
                return MobileL3LoadResult.Failure("mobile.l3.relay_resolution_failed", "$.l3.nodeId",
                    "The referenced node host could not be resolved to an IPv4 or IPv6 relay address (" + exception.GetType().Name + ").");
            }
        }
        if (relay is not null && relay.IsIPv4MappedToIPv6) relay = relay.MapToIPv4();
        if (relay is null || relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any) || relay.IsIPv6Multicast
            || relay.Equals(IPAddress.Broadcast) || IsIPv4Multicast(relay))
        {
            DisposeAll(roots);
            return MobileL3LoadResult.Failure("mobile.l3.relay_invalid", "$.l3.nodeId",
                "The referenced node did not resolve to a unicast relay address.");
        }

        try
        {
            var options = new L3QuicClientOptions
            {
                RemoteEndPoint = new IPEndPoint(relay, l3.Port),
                ServerName = serverName,
                TrustRoots = roots,
                BearerToken = token,
                OfferedFamilies = capturePlan.RequiredFamilies,
                RequestedMtu = checked((ushort)l3.RequestedMtu),
            };
            return new MobileL3LoadResult(new MobileL3ClientConfiguration(l3, capturePlan, options, roots), []);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or OverflowException)
        {
            DisposeAll(roots);
            return MobileL3LoadResult.Failure("mobile.l3.options_invalid", "$.l3",
                "The Android L3 client options were rejected (" + exception.GetType().Name + ").");
        }
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static bool IsIPv4Multicast(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork && (address.GetAddressBytes()[0] & 0xF0) == 0xE0;

    private static async ValueTask<(byte[]? Bytes, string? Error)> ReadBoundedFileAsync(string path, int maxBytes, CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > maxBytes) return (null, "too_large");
            byte[] buffer = new byte[maxBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                total += read;
            }
            if (total > maxBytes) return (null, "too_large");
            if (total != buffer.Length) Array.Resize(ref buffer, total);
            return (buffer, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return (null, "missing");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            return (null, "unreadable");
        }
    }

    private static async ValueTask<(string? Token, MobileL3Diagnostic? Error)> ResolveTokenAsync(
        NodeConfig node, string secretDirectory, IReadOnlyDictionary<string, string?>? environment,
        string credentialPath, CancellationToken cancellationToken)
    {
        SecretReference? reference = node.Credential;
        if (reference is null || !reference.Name.HasValue)
            return (null, new MobileL3Diagnostic("mobile.l3.credential_missing", credentialPath,
                "The referenced L3 node has no credential reference."));
        string name;
        try { name = reference.Name.Reveal(); }
        catch (InvalidOperationException) { name = string.Empty; }
        if (string.IsNullOrEmpty(name))
            return (null, new MobileL3Diagnostic("mobile.l3.credential_missing", credentialPath,
                "The referenced L3 node has an empty credential reference."));

        string? token;
        if (reference.Kind == SecretReferenceKind.Environment)
        {
            try
            {
                if (environment is not null) environment.TryGetValue(name, out token);
                else token = Environment.GetEnvironmentVariable(name);
            }
            catch (Exception exception) when (exception is System.Security.SecurityException or InvalidOperationException or ArgumentException)
            {
                return (null, new MobileL3Diagnostic("mobile.l3.credential_environment_unavailable", credentialPath,
                    "The environment credential reference could not be read."));
            }
            if (string.IsNullOrEmpty(token))
                return (null, new MobileL3Diagnostic("mobile.l3.credential_environment_missing", credentialPath,
                    "The environment credential reference is not set."));
        }
        else if (reference.Kind == SecretReferenceKind.File)
        {
            (byte[]? secretBytes, string? error) = await ReadSecretFileAsync(secretDirectory, name, cancellationToken).ConfigureAwait(false);
            if (secretBytes is null)
            {
                string code = error switch
                {
                    "unsupported" => "mobile.l3.credential_unsupported",
                    "root" => "mobile.l3.credential_file_root_invalid",
                    _ => "mobile.l3.credential_file_invalid",
                };
                string message = error switch
                {
                    "unsupported" => "Credential file references must name a single file inside the secrets directory.",
                    "root" => "The L3 secrets directory is missing or not accessible.",
                    _ => "The file credential could not be resolved as a regular UTF-8 file of at most 4096 bytes inside the secrets directory.",
                };
                return (null, new MobileL3Diagnostic(code, credentialPath, message));
            }
            try
            {
                string text = StrictUtf8.GetString(secretBytes);
                token = text.TrimEnd('\r', '\n');
            }
            catch (DecoderFallbackException)
            {
                CryptographicOperations.ZeroMemory(secretBytes);
                return (null, new MobileL3Diagnostic("mobile.l3.credential_invalid", credentialPath,
                    "The file credential is not valid UTF-8."));
            }
            CryptographicOperations.ZeroMemory(secretBytes);
        }
        else
        {
            return (null, new MobileL3Diagnostic("mobile.l3.credential_unsupported", credentialPath,
                "Only environment and file credential references are supported on Android; the credential store is not implemented."));
        }
        if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
            return (null, new MobileL3Diagnostic("mobile.l3.credential_invalid", credentialPath,
                "The L3 node credential must be a canonical 43-character 256-bit bearer token."));
        return (token, null);
    }

    private static async ValueTask<(byte[]? Bytes, string? Error)> ReadSecretFileAsync(string secretDirectory, string name, CancellationToken cancellationToken)
    {
        if (!IsSingleFileName(name)) return (null, "unsupported");
        string root, rootPrefix, path;
        try
        {
            root = Path.GetFullPath(secretDirectory);
            rootPrefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
            if (!Directory.Exists(root)) return (null, "root");
            path = Path.GetFullPath(Path.Combine(root, name));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return (null, "root");
        }
        if (!path.StartsWith(rootPrefix, StringComparison.Ordinal)) return (null, "unsupported");
        try
        {
            if (!File.Exists(path)) return (null, "unreadable");
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return (null, "unreadable");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            return (null, "unreadable");
        }
        (byte[]? bytes, string? error) = await ReadBoundedFileAsync(path, MaxSecretBytes, cancellationToken).ConfigureAwait(false);
        return bytes is null ? (null, error) : (bytes, null);
    }

    private static bool IsSingleFileName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 255 || name is "." or "..") return false;
        if (name.IndexOfAny(['/', '\\', '\0']) >= 0) return false;
        foreach (char c in name) if (char.IsControl(c)) return false;
        try { return string.Equals(Path.GetFileName(name), name, StringComparison.Ordinal); }
        catch (ArgumentException) { return false; }
    }

    private static async ValueTask<(X509Certificate2[]? Roots, MobileL3Diagnostic? Error)> LoadTrustRootsAsync(string path, CancellationToken cancellationToken)
    {
        (byte[]? content, string? fileError) = await ReadBoundedFileAsync(path, MaxTrustRootBytes, cancellationToken).ConfigureAwait(false);
        if (content is null)
        {
            return fileError == "missing"
                ? (null, new MobileL3Diagnostic("mobile.l3.trust_root_missing", "$", "The L3 trust-roots.pem file is required and was not found."))
                : fileError == "too_large"
                    ? (null, new MobileL3Diagnostic("mobile.l3.trust_root_too_large", "$", "The trust-root file exceeds the 1 MiB limit."))
                    : (null, new MobileL3Diagnostic("mobile.l3.trust_root_unreadable", "$", "The trust-root file could not be opened or read."));
        }
        string text;
        try
        {
            text = StrictUtf8.GetString(content);
        }
        catch (DecoderFallbackException)
        {
            return (null, InvalidTrustRoot());
        }
        if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];
        if (!TryCountCertificateBlocks(text.AsSpan(), out int count))
            return (null, InvalidTrustRoot());
        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(text.AsSpan());
            if (collection.Count != count) return (null, InvalidTrustRoot());
            X509Certificate2[] certificates = collection.Cast<X509Certificate2>().ToArray();
            collection.Clear();
            return (certificates, null);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            return (null, InvalidTrustRoot());
        }
        finally
        {
            DisposeAll(collection);
        }
    }

    private static MobileL3Diagnostic InvalidTrustRoot() => new("mobile.l3.trust_root_invalid", "$",
        "The trust root must be a UTF-8 PEM file containing only 1 to 32 CERTIFICATE blocks with valid certificates.");

    private static bool TryCountCertificateBlocks(ReadOnlySpan<char> text, out int count)
    {
        count = 0;
        while (true)
        {
            while (!text.IsEmpty && char.IsWhiteSpace(text[0])) text = text[1..];
            if (text.IsEmpty) return count is >= 1 and <= MaxTrustRoots;
            if (!PemEncoding.TryFind(text, out PemFields fields) || fields.Location.Start.Value != 0) return false;
            if (!text[fields.Label].SequenceEqual("CERTIFICATE".AsSpan())) return false;
            count++;
            if (count > MaxTrustRoots) return false;
            text = text[fields.Location.End.Value..];
        }
    }

    private static void DisposeAll(X509Certificate2[] certificates)
    {
        foreach (X509Certificate2 certificate in certificates) certificate.Dispose();
    }

    private static void DisposeAll(X509Certificate2Collection certificates)
    {
        foreach (X509Certificate2 certificate in certificates) certificate.Dispose();
    }
}
