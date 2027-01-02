using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.FastTcp.Raw;
using Lingran.Mobile.Core.Import;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Proxy;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.Mobile.Core.Configuration;

/// <summary>A safe, non-secret configuration diagnostic. Messages never contain credential values.</summary>
public sealed record MobileClientDiagnostic(string Code, string Path, string Message);

/// <summary>File names and limits for the mobile client configuration directory.</summary>
public static class MobileClientFiles
{
    public const string ConfigurationFileName = "client.json";
    public const string TrustRootFileName = "trust-roots.pem";
    public const string SecretDirectoryName = "secrets";
    public const int MaxTrustRootBytes = 1024 * 1024;
    public const int MaxTrustRoots = 32;
    public const int MaxSecretBytes = 4096;
}

/// <summary>Exact file locations for the mobile client configuration.</summary>
public sealed record MobileClientConfigPaths(string ConfigPath, string SecretRoot, string TrustRootPath)
{
    /// <summary>Builds the standard paths inside a private configuration directory.</summary>
    public static MobileClientConfigPaths FromDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        string root = Path.GetFullPath(directory);
        return new MobileClientConfigPaths(
            Path.Combine(root, MobileClientFiles.ConfigurationFileName),
            Path.Combine(root, MobileClientFiles.SecretDirectoryName),
            Path.Combine(root, MobileClientFiles.TrustRootFileName));
    }
}

/// <summary>Carrier composition in effect after raw FastTCP availability is resolved.</summary>
public enum MobileCarrierMode
{
    /// <summary>StreamCore only.</summary>
    StreamCoreOnly,
    /// <summary>StreamCore with TLS-TCP fallback.</summary>
    StreamCoreTlsTcp,
    /// <summary>StreamCore, raw FastTCP in lossy networks, and TLS-TCP fallback.</summary>
    StreamCoreFastTcpTlsTcp,
    /// <summary>TLS-TCP only.</summary>
    TlsTcpOnly,
    /// <summary>Raw FastTCP only; fails closed when raw FastTCP is unavailable.</summary>
    FastTcpRawOnly,
}

/// <summary>Options for loading the mobile client configuration.</summary>
public sealed class MobileClientLoadOptions
{
    /// <summary>Environment variables used for environment credential references; null reads the process environment.</summary>
    public IReadOnlyDictionary<string, string?>? Environment { get; init; }

    /// <summary>Require owner-only permissions on Unix secret files.</summary>
    public bool RequireOwnerOnlySecretFiles { get; init; }

    internal Func<ClientHostPlan, ClientFastTcpRawConfig, bool, Func<string, string?>, CancellationToken, ValueTask<FastTcpRawClientResolution>>? RawResolver { get; init; }
    internal FastTcpRawPlatform? RawPlatform { get; init; }
    internal string? SysClassNetRoot { get; init; }
    internal IReadOnlyList<string>? WinDivertSearchRoots { get; init; }

    internal static MobileClientLoadOptions Default { get; } = new();
}

/// <summary>Result of validating a candidate standard client configuration document.</summary>
public sealed record MobileClientDocumentValidation(ClientConfig? Config, IReadOnlyList<MobileClientDiagnostic> Diagnostics)
{
    public bool IsValid => Config is not null && Diagnostics.Count == 0;
}

/// <summary>Result of loading the mobile client configuration; diagnostics and warnings never contain secrets.</summary>
public sealed record MobileClientLoadResult(
    MobileClientConfiguration? Configuration,
    IReadOnlyList<MobileClientDiagnostic> Diagnostics,
    IReadOnlyList<MobileClientDiagnostic> Warnings)
{
    public bool IsValid => Configuration is not null;

    public static MobileClientLoadResult Failure(string code, string path, string message) =>
        new(null, [new MobileClientDiagnostic(code, path, message)], []);

    internal static MobileClientLoadResult Failure(IReadOnlyList<MobileClientDiagnostic> diagnostics) =>
        new(null, diagnostics, []);
}

/// <summary>Thrown when a validated mobile client configuration cannot be composed; messages are non-secret.</summary>
public sealed class MobileClientConfigurationException : Exception
{
    public MobileClientConfigurationException(IReadOnlyList<MobileClientDiagnostic> diagnostics)
        : base("The VPN configuration cannot be used: " + string.Join("; ", diagnostics.Select(static d => d.Code + " at " + d.Path + ": " + d.Message)))
    {
        Diagnostics = diagnostics.ToArray();
    }

    public MobileClientConfigurationException(string code, string path, string message)
        : this([new MobileClientDiagnostic(code, path, message)])
    {
    }

    public IReadOnlyList<MobileClientDiagnostic> Diagnostics { get; }
}

/// <summary>
/// Validated mobile client configuration. It owns the loaded trust anchors and the optional raw
/// FastTCP admission key, composes the real client host with the selected carriers, and creates a
/// <see cref="ProxyTunClient"/> for the platform VPN service. Credentials are resolved afresh for
/// each host and are owned by that host.
/// </summary>
public sealed class MobileClientConfiguration : IDisposable
{
    private readonly ClientHostPlan _plan;
    private readonly CompiledPolicySnapshot _policy;
    private readonly ClientQuicStreamConfig _configured;
    private readonly ClientFastTcpRawConfig? _rawConfig;
    private readonly string _secretRoot;
    private readonly IReadOnlyDictionary<string, string?>? _environment;
    private readonly bool _requireOwnerOnlySecretFiles;
    private readonly IReadOnlyList<MobileClientDiagnostic> _warnings;
    private byte[]? _admissionKey;
    private X509Certificate2[] _trustRoots;
    private int _disposed;

    internal MobileClientConfiguration(
        MobileClientConfigPaths paths,
        ClientConfig config,
        ClientHostPlan plan,
        CompiledPolicySnapshot policy,
        ClientQuicStreamConfig configured,
        MobileCarrierMode carrierMode,
        ClientFastTcpRawConfig? rawConfig,
        byte[]? admissionKey,
        X509Certificate2[] trustRoots,
        IReadOnlyList<MobileClientDiagnostic> warnings,
        IReadOnlyDictionary<string, string?>? environment,
        bool requireOwnerOnlySecretFiles)
    {
        Paths = paths;
        Config = config;
        _plan = plan;
        _policy = policy;
        _configured = configured;
        CarrierMode = carrierMode;
        _rawConfig = rawConfig;
        _admissionKey = admissionKey;
        _trustRoots = trustRoots;
        _warnings = warnings;
        _secretRoot = paths.SecretRoot;
        _environment = environment;
        _requireOwnerOnlySecretFiles = requireOwnerOnlySecretFiles;
    }

    /// <summary>Exact configuration, secret and trust-root paths this configuration was loaded from.</summary>
    public MobileClientConfigPaths Paths { get; }

    /// <summary>The validated standard client document.</summary>
    public ClientConfig Config { get; }

    /// <summary>The mapped client host plan without local-proxy or TUN capture gates.</summary>
    public ClientHostPlan Plan => _plan;

    /// <summary>The compiled TCP/UDP/ICMP policy including the default route.</summary>
    public CompiledPolicySnapshot PolicySnapshot => _policy;

    /// <summary>Carrier composition in effect for this configuration.</summary>
    public MobileCarrierMode CarrierMode { get; }

    /// <summary>Non-fatal diagnostics, such as a raw FastTCP tier skipped because the platform cannot host it.</summary>
    public IReadOnlyList<MobileClientDiagnostic> Warnings => _warnings;

    /// <summary>Loaded trust anchors; cleared when the configuration is disposed.</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots => _trustRoots;

    /// <summary>Identifier of the primary configured node.</summary>
    public string PrimaryNodeId => _plan.Nodes[0].Id;

    /// <summary>Endpoint of the primary configured node.</summary>
    public Uri PrimaryEndpoint => _plan.Nodes[0].Endpoint;

    /// <summary>TLS server name of the primary configured node.</summary>
    public string ServerName => _plan.Nodes[0].ServerName is { Length: > 0 } serverName ? serverName : _plan.Nodes[0].Endpoint.Host;

    /// <summary>Creates a full-tunnel client that composes a fresh client host on every start.</summary>
    public IL3TunClient CreateClient(MobileProxyTunClientOptions? options = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return new ProxyTunClient(async cancellationToken =>
        {
            ClientHostType host = await CreateHostAsync(cancellationToken).ConfigureAwait(false);
            return new ClientHostProxyTunHost(host);
        }, options);
    }

    /// <summary>Composes one real client host with freshly resolved secrets. The caller owns the host.</summary>
    internal async ValueTask<ClientHostType> CreateHostAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        ClientHostSecrets secrets = await ResolveSecretsAsync().ConfigureAwait(false);
        bool transferred = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            MobileCarrierBinding binding = BindCarrier(secrets);
            ClientHostType host = ClientHostType.Create(_plan, _policy, binding.Exits, secrets, binding.HostOptions);
            transferred = true;
            return host;
        }
        catch (MobileClientConfigurationException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or ClientHostConfigException)
        {
            throw new MobileClientConfigurationException(
                "mobile.config.host_create_failed", "$", "The VPN client host could not be created from the validated configuration.");
        }
        finally
        {
            if (!transferred)
            {
                secrets.Dispose();
            }
        }
    }

    /// <summary>Binds the configured exits without starting the host or any network I/O; used by validation tests.</summary>
    internal async ValueTask<MobileBoundExits> BindExitsAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        ClientHostSecrets secrets = await ResolveSecretsAsync().ConfigureAwait(false);
        try
        {
            MobileCarrierBinding binding = BindCarrier(secrets);
            return new MobileBoundExits(secrets, binding.Exits, binding.HostOptions, binding.CarrierMode, binding.Warning);
        }
        catch
        {
            secrets.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (X509Certificate2 certificate in _trustRoots)
        {
            certificate.Dispose();
        }

        _trustRoots = [];
        if (_admissionKey is not null)
        {
            CryptographicOperations.ZeroMemory(_admissionKey);
            _admissionKey = null;
        }
    }

    private async ValueTask<ClientHostSecrets> ResolveSecretsAsync()
    {
        using var resolver = new MobileSecretResolver(_secretRoot, _environment, _requireOwnerOnlySecretFiles);
        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(_plan, resolver).ConfigureAwait(false);
        if (!result.IsValid || result.Secrets is null)
        {
            throw new MobileClientConfigurationException(result.Diagnostics
                .Select(static diagnostic => new MobileClientDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray());
        }

        return result.Secrets;
    }

    private MobileCarrierBinding BindCarrier(ClientHostSecrets secrets)
    {
        var trustRoots = _trustRoots.ToList();
        var hostOptions = new ClientHostOptions
        {
            PolicyContext = new PolicyEvaluationContext { Sticky = new ExitStickyState() },
            RelayBufferSize = 256 * 1024,
        };
        ClientHostCompositeExitOptions? compositeOptions = _configured.QualityFallback is { } quality
            ? new ClientHostCompositeExitOptions
            {
                InitialCarrierKindHint = ClientCarrierKind.StreamCore,
                Quality = ClientHostQualityPolicy.FromConfig(quality),
            }
            : null;
        var primaryOptions = new StreamCoreClientOptions
        {
            TrustRoots = trustRoots,
            TlsBackend = MapTlsBackend(_configured.TlsBackend),
        };
        var fallbackOptions = new TlsTcpClientOptions
        {
            TrustRoots = trustRoots,
            FlowReceiveWindowBytes = _configured.TlsTcpFlowWindowBytes,
            StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
        };

        try
        {
            switch (CarrierMode)
            {
                case MobileCarrierMode.StreamCoreFastTcpTlsTcp:
                {
                    ClientFastTcpRawConfig raw = _rawConfig!;
                    byte[] key = _admissionKey!;
                    try
                    {
                        IReadOnlyList<ClientHostExit> exits = StreamCoreFastTcpTcpFallbackClientHostComposer
                            .Bind(_plan, secrets, primaryOptions, raw, key, fallbackOptions, compositeOptions)
                            .Select(static binding => binding.Exit)
                            .ToArray();
                        ClientHostOptions options = StreamCoreFastTcpTcpFallbackClientHostComposer
                            .ConfigureHostOptions(_plan, secrets, primaryOptions, raw, key, hostOptions);
                        return new MobileCarrierBinding(exits, options, MobileCarrierMode.StreamCoreFastTcpTlsTcp, null);
                    }
                    catch (FastTcpRawClientHostBindingException exception)
                    {
                        var warning = new MobileClientDiagnostic(
                            "mobile.config.fasttcp_raw_skipped",
                            "$.quicStream.fastTcpRaw",
                            exception.Message);
                        return BindTwoTier(secrets, primaryOptions, fallbackOptions, compositeOptions, hostOptions, warning);
                    }
                }

                case MobileCarrierMode.StreamCoreTlsTcp:
                    return BindTwoTier(secrets, primaryOptions, fallbackOptions, compositeOptions, hostOptions, null);

                case MobileCarrierMode.StreamCoreOnly:
                {
                    IReadOnlyList<ClientHostExit> exits = StreamCoreClientHostComposer.BindExits(_plan, secrets, primaryOptions);
                    return new MobileCarrierBinding(exits, hostOptions, MobileCarrierMode.StreamCoreOnly, null);
                }

                case MobileCarrierMode.TlsTcpOnly:
                {
                    IReadOnlyList<ClientHostExit> exits = TlsTcpClientHostComposer.BindExits(_plan, secrets, fallbackOptions);
                    return new MobileCarrierBinding(exits, hostOptions, MobileCarrierMode.TlsTcpOnly, null);
                }

                case MobileCarrierMode.FastTcpRawOnly:
                {
                    ClientFastTcpRawConfig raw = _rawConfig!;
                    byte[] key = _admissionKey!;
                    FastTcpRawNodeBinding binding = FastTcpRawClientHostComposer.Bind(
                        _plan, secrets, trustRoots, raw, key, MapTlsBackend(_configured.TlsBackend), hostOptions);
                    ClientHostOptions options = FastTcpRawClientHostComposer.ConfigureHostOptions(hostOptions, binding.Bootstrap);
                    return new MobileCarrierBinding([binding.Exit], options, MobileCarrierMode.FastTcpRawOnly, null);
                }

                default:
                    throw new MobileClientConfigurationException(
                        "mobile.config.carrier_unsupported", "$.quicStream.profile", "The configured carrier profile is not supported on mobile.");
            }
        }
        catch (StreamCoreClientHostBindingException exception)
        {
            throw new MobileClientConfigurationException(exception.Code, "$.quicStream", exception.Message);
        }
        catch (FastTcpRawClientHostBindingException exception)
        {
            throw new MobileClientConfigurationException(exception.Code, "$.quicStream.fastTcpRaw", exception.Message);
        }
        catch (TlsTcpClientHostBindingException exception)
        {
            throw new MobileClientConfigurationException(exception.Code, "$.quicStream", exception.Message);
        }
        catch (ArgumentException)
        {
            throw new MobileClientConfigurationException(
                "mobile.config.carrier_binding_failed", "$.quicStream", "The validated carrier configuration was rejected during binding.");
        }
    }

    private MobileCarrierBinding BindTwoTier(
        ClientHostSecrets secrets,
        StreamCoreClientOptions primaryOptions,
        TlsTcpClientOptions fallbackOptions,
        ClientHostCompositeExitOptions? compositeOptions,
        ClientHostOptions hostOptions,
        MobileClientDiagnostic? warning)
    {
        IReadOnlyList<ClientHostExit> exits = StreamCoreTcpFallbackClientHostComposer
            .Bind(_plan, secrets, primaryOptions, fallbackOptions, compositeOptions)
            .Select(static binding => binding.Exit)
            .ToArray();
        return new MobileCarrierBinding(exits, hostOptions, MobileCarrierMode.StreamCoreTlsTcp, warning);
    }

    private static StreamCoreTlsBackend MapTlsBackend(QuicStreamTlsBackend backend) => backend switch
    {
        QuicStreamTlsBackend.Auto => StreamCoreTlsBackend.Auto,
        QuicStreamTlsBackend.Platform => StreamCoreTlsBackend.Platform,
        QuicStreamTlsBackend.Portable => StreamCoreTlsBackend.Portable,
        _ => throw new ArgumentOutOfRangeException(nameof(backend), backend, "Unknown StreamCore TLS backend."),
    };

    private sealed record MobileCarrierBinding(
        IReadOnlyList<ClientHostExit> Exits,
        ClientHostOptions HostOptions,
        MobileCarrierMode CarrierMode,
        MobileClientDiagnostic? Warning);
}

/// <summary>Bound exits and the credentials they reference; dispose to release the credentials.</summary>
internal sealed class MobileBoundExits : IDisposable
{
    public MobileBoundExits(
        ClientHostSecrets secrets,
        IReadOnlyList<ClientHostExit> exits,
        ClientHostOptions hostOptions,
        MobileCarrierMode carrierMode,
        MobileClientDiagnostic? warning)
    {
        Secrets = secrets;
        Exits = exits;
        HostOptions = hostOptions;
        CarrierMode = carrierMode;
        Warning = warning;
    }

    public ClientHostSecrets Secrets { get; }
    public IReadOnlyList<ClientHostExit> Exits { get; }
    public ClientHostOptions HostOptions { get; }
    public MobileCarrierMode CarrierMode { get; }
    public MobileClientDiagnostic? Warning { get; }

    public void Dispose() => Secrets.Dispose();
}

/// <summary>Strict loader for the mobile standard client configuration, trust roots and credential references.</summary>
public static class MobileClientConfigurationLoader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Loads the standard files from a private configuration directory.</summary>
    public static async ValueTask<MobileClientLoadResult> LoadFromDirectoryAsync(
        string directory,
        MobileClientLoadOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        MobileClientConfigPaths paths;
        try
        {
            paths = MobileClientConfigPaths.FromDirectory(directory);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return MobileClientLoadResult.Failure("mobile.config.directory_invalid", "$", "The configuration directory is invalid.");
        }

        return await LoadAsync(paths, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads and validates the standard client configuration, credentials and trust roots.</summary>
    public static async ValueTask<MobileClientLoadResult> LoadAsync(
        MobileClientConfigPaths paths,
        MobileClientLoadOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(paths);
        options ??= MobileClientLoadOptions.Default;
        if (string.IsNullOrWhiteSpace(paths.ConfigPath) || string.IsNullOrWhiteSpace(paths.SecretRoot) || string.IsNullOrWhiteSpace(paths.TrustRootPath))
        {
            return MobileClientLoadResult.Failure("mobile.config.paths_invalid", "$", "The configuration, secret and trust-root paths are required.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        (byte[]? configBytes, string? configError) = await ReadBoundedAsync(paths.ConfigPath, ConfigLimits.MaxDocumentBytes, cancellationToken).ConfigureAwait(false);
        if (configBytes is null)
        {
            return configError switch
            {
                "missing" => MobileClientLoadResult.Failure("mobile.config.config_missing", "$", "No client configuration was found; the mobile VPN fails closed."),
                "too_large" => MobileClientLoadResult.Failure("mobile.config.config_too_large", "$", "The client configuration exceeds the maximum document size."),
                _ => MobileClientLoadResult.Failure("mobile.config.config_unreadable", "$", "The client configuration file could not be read."),
            };
        }

        MobileClientDocumentValidation validation = ValidateConfig(configBytes);
        if (!validation.IsValid || validation.Config is null)
        {
            return MobileClientLoadResult.Failure(validation.Diagnostics);
        }

        ClientConfig config = validation.Config;
        ClientHostPlan plan;
        try
        {
            plan = CreatePlan(config);
        }
        catch (MobileClientConfigurationException exception)
        {
            return MobileClientLoadResult.Failure(exception.Diagnostics);
        }

        MobilePolicyBuild policyBuild = MobileRuntimePolicyBridge.Build(plan);
        if (!policyBuild.IsValid || policyBuild.Snapshot is null)
        {
            return MobileClientLoadResult.Failure(policyBuild.Errors.Count != 0
                ? policyBuild.Errors
                : [new MobileClientDiagnostic("mobile.config.policy_invalid", "$.policy", "The policy could not be compiled.")]);
        }

        var warnings = new List<MobileClientDiagnostic>(policyBuild.Warnings);
        ClientQuicStreamConfig configured = config.QuicStream ?? new ClientQuicStreamConfig();
        MobileCarrierMode carrierMode;
        ClientFastTcpRawConfig? rawConfig = null;
        byte[]? admissionKey = null;
        if (configured.Profile == QuicStreamProfile.TlsTcp)
        {
            carrierMode = MobileCarrierMode.TlsTcpOnly;
        }
        else if (configured.Profile == QuicStreamProfile.StreamCore)
        {
            bool rawOnly = configured.FastTcpRawOnlyEnabled;
            bool wantsThree = configured.FastTcpFallbackEnabled;
            if (wantsThree || rawOnly)
            {
                FastTcpRawClientResolution resolution;
                try
                {
                    resolution = await ResolveRawAsync(plan, configured.EffectiveFastTcpRaw, rawOnly, options, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    resolution = new FastTcpRawClientResolution(null, null, "Raw FastTCP prerequisites could not be resolved.", "mobile.config.fasttcp_raw_failed");
                }

                if (resolution.IsAvailable && resolution.Config is not null && resolution.AdmissionKey is not null)
                {
                    rawConfig = resolution.Config;
                    admissionKey = resolution.AdmissionKey;
                    carrierMode = rawOnly ? MobileCarrierMode.FastTcpRawOnly : MobileCarrierMode.StreamCoreFastTcpTlsTcp;
                }
                else if (rawOnly)
                {
                    string code = resolution.SkipCode == "fasttcp.raw.client.admission_key_invalid"
                        ? "mobile.config.fasttcp_admission_key_invalid"
                        : "mobile.config.fasttcp_raw_unavailable";
                    return MobileClientLoadResult.Failure(code, "$.quicStream.fastTcpRaw",
                        resolution.SkipReason ?? "Raw FastTCP is unavailable; the raw-only configuration fails closed.");
                }
                else
                {
                    string reason = resolution.SkipReason ?? "Raw FastTCP is unavailable.";
                    warnings.Add(new MobileClientDiagnostic("mobile.config.fasttcp_raw_skipped", "$.quicStream.fastTcpRaw", reason));
                    carrierMode = configured.TcpFallbackEnabled ? MobileCarrierMode.StreamCoreTlsTcp : MobileCarrierMode.StreamCoreOnly;
                }
            }
            else
            {
                carrierMode = configured.TcpFallbackEnabled ? MobileCarrierMode.StreamCoreTlsTcp : MobileCarrierMode.StreamCoreOnly;
            }
        }
        else
        {
            return MobileClientLoadResult.Failure("mobile.config.carrier_unsupported", "$.quicStream.profile",
                "The configured carrier profile is not supported on mobile; use streamCore or tlsTcp.");
        }

        try
        {
            ClientHostSecrets probeSecrets = await ResolveSecretsAsync(
                plan, paths.SecretRoot, options.Environment, options.RequireOwnerOnlySecretFiles, cancellationToken).ConfigureAwait(false);
            probeSecrets.Dispose();
        }
        catch (MobileClientConfigurationException exception)
        {
            return MobileClientLoadResult.Failure(exception.Diagnostics);
        }

        (byte[]? trustBytes, string? trustError) = await ReadBoundedAsync(paths.TrustRootPath, MobileClientFiles.MaxTrustRootBytes, cancellationToken).ConfigureAwait(false);
        if (trustBytes is null)
        {
            return trustError == "too_large"
                ? MobileClientLoadResult.Failure("mobile.trust_root_too_large", "$", "The trust-root file exceeds the 1 MiB limit.")
                : MobileClientLoadResult.Failure("mobile.trust_root_invalid", "$", "The trust-root PEM file is missing or could not be read.");
        }

        string pem;
        try
        {
            pem = StrictUtf8.GetString(trustBytes);
        }
        catch (DecoderFallbackException)
        {
            return MobileClientLoadResult.Failure("mobile.trust_root_invalid", "$", "The trust-root file must be valid UTF-8 PEM text.");
        }

        if (pem.Length > 0 && pem[0] == '\uFEFF')
        {
            pem = pem[1..];
        }

        if (!MobileTrustRootValidator.TryImport(pem, out X509Certificate2[]? trustRoots) || trustRoots is null)
        {
            return MobileClientLoadResult.Failure("mobile.trust_root_invalid", "$", "The trust-root file must contain 1 to 32 valid PEM CERTIFICATE blocks.");
        }

        MobileClientConfiguration? configuration = null;
        try
        {
            configuration = new MobileClientConfiguration(
                paths, config, plan, policyBuild.Snapshot, configured, carrierMode, rawConfig, admissionKey,
                trustRoots, warnings.AsReadOnly(), options.Environment, options.RequireOwnerOnlySecretFiles);
            trustRoots = null;
            admissionKey = null;
            return new MobileClientLoadResult(configuration, [], warnings.AsReadOnly());
        }
        finally
        {
            if (trustRoots is not null)
            {
                foreach (X509Certificate2 certificate in trustRoots)
                {
                    certificate.Dispose();
                }
            }

            if (admissionKey is not null)
            {
                CryptographicOperations.ZeroMemory(admissionKey);
            }
        }
    }

    /// <summary>Validates a standard client document for mobile: no legacy fields, valid configuration and mobile carrier capabilities.</summary>
    public static MobileClientDocumentValidation ValidateConfig(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > ConfigLimits.MaxDocumentBytes)
        {
            return Failure("mobile.config.too_large", "$", "The configuration exceeds the maximum document size.");
        }

        string text;
        try
        {
            text = StrictUtf8.GetString(utf8);
        }
        catch (DecoderFallbackException)
        {
            return Failure("mobile.config.not_utf8", "$", "The configuration must be valid UTF-8 text.");
        }

        if (text.Length > 0 && text[0] == '\uFEFF')
        {
            text = text[1..];
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            return Failure("mobile.config.empty", "$", "The configuration document is empty.");
        }

        var legacy = new List<MobileClientDiagnostic>();
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            ScanLegacy(document.RootElement, "$", legacy);
        }
        catch (JsonException)
        {
        }

        if (legacy.Count != 0)
        {
            return new MobileClientDocumentValidation(null, legacy.AsReadOnly());
        }

        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(text);
        if (!parsed.IsValid)
        {
            return new MobileClientDocumentValidation(null,
                parsed.Diagnostics.Select(static d => new MobileClientDiagnostic(d.Code, d.Path, d.Message)).ToArray());
        }

        ClientConfig config = parsed.GetDocumentOrThrow();
        IReadOnlyList<ConfigDiagnostic> validation = ConfigValidator.Validate(config);
        if (validation.Count != 0)
        {
            return new MobileClientDocumentValidation(null,
                validation.Select(static d => new MobileClientDiagnostic(d.Code, d.Path, d.Message)).ToArray());
        }

        var diagnostics = new List<MobileClientDiagnostic>();
        GateMobile(config, diagnostics);
        return diagnostics.Count == 0
            ? new MobileClientDocumentValidation(config, [])
            : new MobileClientDocumentValidation(null, diagnostics.AsReadOnly());
    }

    private static MobileClientDocumentValidation Failure(string code, string path, string message) =>
        new(null, [new MobileClientDiagnostic(code, path, message)]);

    private static void GateMobile(ClientConfig config, List<MobileClientDiagnostic> diagnostics)
    {
        void Add(string code, string path, string message) => diagnostics.Add(new MobileClientDiagnostic(code, path, message));

        if (config.Tun.Mode == TunMode.Split)
        {
            Add("mobile.config.tun_split_unsupported", "$.tun.mode",
                "Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.");
        }

        if (config.Dns.Mode != DnsMode.System)
        {
            Add("mobile.config.dns_unsupported", "$.dns.mode", "Custom DNS is not supported on mobile; set dns.mode to system.");
        }

        if (config.Dns.Pools.Length != 0)
        {
            Add("mobile.config.dns_unsupported", "$.dns.pools", "DNS pools are not supported on mobile; use system DNS.");
        }

        if (config.Dns.DefaultPool is not null)
        {
            Add("mobile.config.dns_unsupported", "$.dns.defaultPool", "A DNS default pool is not supported on mobile; use system DNS.");
        }

        if (config.Dns.FakeIp.Enabled || config.Dns.FakeIp.Prefixes.Length != 0)
        {
            Add("mobile.config.dns_unsupported", "$.dns.fakeIp", "Fake-IP DNS is not supported on mobile; use system DNS.");
        }

        if (config.SystemProxy.Enabled)
        {
            Add("mobile.config.system_proxy_unsupported", "$.systemProxy.enabled", "System proxy configuration is not supported on mobile; the VPN captures traffic at the TUN layer.");
        }

        if (config.LanShare.Enabled)
        {
            Add("mobile.config.lan_share_unsupported", "$.lanShare.enabled", "LAN sharing is not supported on mobile.");
        }

        for (int index = 0; index < config.Nodes.Length; index++)
        {
            NodeConfig node = config.Nodes[index];
            string path = $"$.nodes[{index}].credential";
            SecretReference? reference = node.Credential;
            if (reference is null)
            {
                Add("mobile.config.credential_missing", path, "Every configured node needs a credential reference.");
                continue;
            }

            string name;
            try
            {
                name = reference.Name.HasValue ? reference.Name.Reveal() : string.Empty;
            }
            catch (InvalidOperationException)
            {
                name = string.Empty;
            }

            if (string.IsNullOrEmpty(name))
            {
                Add("mobile.config.credential_missing", path, "The credential reference has no name.");
                continue;
            }

            if (reference.Kind is not (SecretReferenceKind.Environment or SecretReferenceKind.File))
            {
                Add("mobile.config.credential_unsupported", path, "Only environment and file credential references are supported on mobile.");
            }
        }

        if (config.QuicStream is { } carrier)
        {
            if (carrier.Profile != QuicStreamProfile.StreamCore && carrier.Profile != QuicStreamProfile.TlsTcp)
            {
                Add("mobile.config.carrier_unsupported", "$.quicStream.profile",
                    "The configured carrier profile is not supported on mobile; use streamCore or tlsTcp.");
            }

            if (carrier.FastTcpFallback == true && !carrier.FastTcpFallbackEnabled)
            {
                Add("mobile.config.fasttcp_fallback_invalid", "$.quicStream.fastTcpFallback",
                    "fastTcpFallback=true requires quicStream.profile=streamCore with tcpFallback enabled.");
            }
        }
    }

    private static void ScanLegacy(JsonElement element, string path, List<MobileClientDiagnostic> diagnostics)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty property in element.EnumerateObject())
            {
                string child = path + "." + property.Name;
                if (string.Equals(property.Name, "l3", StringComparison.Ordinal))
                {
                    diagnostics.Add(new MobileClientDiagnostic(
                        "mobile.config.legacy_field", child,
                        "The l3 section has been removed. Delete it from the configuration; the mobile VPN now uses the standard client configuration."));
                }
                else if (string.Equals(property.Name, "lookProfile", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(property.Name, "u2Look", StringComparison.OrdinalIgnoreCase))
                {
                    diagnostics.Add(new MobileClientDiagnostic(
                        "mobile.config.legacy_field", child, "This option has been removed. Delete it from the configuration."));
                }
                else if (string.Equals(property.Name, "http3Exit", StringComparison.OrdinalIgnoreCase))
                {
                    diagnostics.Add(new MobileClientDiagnostic(
                        "mobile.config.legacy_field", child, "The http3Exit carrier has been removed. Use streamCore or tlsTcp."));
                }
                else
                {
                    ScanLegacy(property.Value, child, diagnostics);
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            int index = 0;
            foreach (JsonElement item in element.EnumerateArray())
            {
                ScanLegacy(item, path + "[" + index.ToString(CultureInfo.InvariantCulture) + "]", diagnostics);
                index++;
            }
        }
        else if (element.ValueKind == JsonValueKind.String)
        {
            string? value = element.GetString();
            if (string.Equals(value, "http3Exit", StringComparison.OrdinalIgnoreCase))
            {
                diagnostics.Add(new MobileClientDiagnostic(
                    "mobile.config.legacy_field", path, "The http3Exit carrier has been removed. Use streamCore or tlsTcp."));
            }
            else if (string.Equals(value, "u2Look", StringComparison.OrdinalIgnoreCase))
            {
                diagnostics.Add(new MobileClientDiagnostic(
                    "mobile.config.legacy_field", path, "The u2Look option has been removed. Delete it from the configuration."));
            }
        }
    }

    private static ClientHostPlan CreatePlan(ClientConfig config)
    {
        ClientConfig hostConfig = config with
        {
            Tun = new TunConfig(),
            SystemProxy = new SystemProxyConfig(),
            LanShare = new LanShareConfig(),
        };
        ClientHostConfigResult mapped = ClientHostConfigLoader.FromClientConfig(hostConfig);
        if (!mapped.IsValid)
        {
            throw new MobileClientConfigurationException(mapped.Diagnostics
                .Select(static d => new MobileClientDiagnostic(d.Code, d.Path, d.Message))
                .ToArray());
        }

        ClientHostPlan plan = mapped.GetPlanOrThrow();
        return new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, 0),
            plan.Nodes,
            plan.Pools,
            plan.DefaultPoolId,
            plan.RuleSetIds,
            plan.Rules);
    }

    private static async ValueTask<FastTcpRawClientResolution> ResolveRawAsync(
        ClientHostPlan plan,
        ClientFastTcpRawConfig raw,
        bool rawOnly,
        MobileClientLoadOptions options,
        CancellationToken cancellationToken)
    {
        Func<string, string?> environment = options.Environment is null
            ? static name => Environment.GetEnvironmentVariable(name)
            : name => options.Environment.TryGetValue(name, out string? value) ? value : null;
        if (options.RawResolver is { } resolver)
        {
            return await resolver(plan, raw, rawOnly, environment, cancellationToken).ConfigureAwait(false);
        }

        return await FastTcpRawClientDefaults.ResolveAsync(
            plan,
            raw,
            rawOnly,
            environment,
            cancellationToken,
            options.RawPlatform,
            options.WinDivertSearchRoots,
            options.SysClassNetRoot).ConfigureAwait(false);
    }

    private static async ValueTask<ClientHostSecrets> ResolveSecretsAsync(
        ClientHostPlan plan,
        string secretRoot,
        IReadOnlyDictionary<string, string?>? environment,
        bool requireOwnerOnly,
        CancellationToken cancellationToken)
    {
        using var resolver = new MobileSecretResolver(secretRoot, environment, requireOwnerOnly);
        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!result.IsValid || result.Secrets is null)
        {
            throw new MobileClientConfigurationException(result.Diagnostics
                .Select(static diagnostic => new MobileClientDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray());
        }

        return result.Secrets;
    }

    private static async ValueTask<(byte[]? Bytes, string? Error)> ReadBoundedAsync(
        string path, int maxBytes, CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > maxBytes)
            {
                return (null, "too_large");
            }

            byte[] buffer = new byte[maxBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            if (total > maxBytes)
            {
                return (null, "too_large");
            }

            if (total != buffer.Length)
            {
                Array.Resize(ref buffer, total);
            }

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
}