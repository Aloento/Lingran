using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Policy;
using Lingran.Policy.RuleSets;
using Lingran.RuleSets.Feed;

namespace Lingran.Desktop.Runtime;

/// <summary>A fully validated configuration and its compiled policy. Never exposed as a public snapshot member.</summary>
internal sealed record DesktopLoadedConfig(
    ClientConfig Config,
    ClientHostPlan Plan,
    CompiledPolicySnapshot PolicySnapshot,
    DesktopRuntimeConfigSummary Summary,
    DesktopRuntimeLoadOptions Options,
    IReadOnlyList<DesktopRuntimeDiagnostic> Warnings);

internal sealed record DesktopConfigLoadResult(DesktopLoadedConfig? Config, IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics)
{
    internal bool IsValid => Config is not null;
}

/// <summary>Strict loader: ConfigCodec + ConfigValidator, explicit capability gates, real host mapping and real PolicyCompiler.</summary>
internal static class DesktopRuntimeConfigLoader
{
    internal const string DocumentTooLargeCode = "desktop_runtime.config_too_large";
    internal const string DocumentUnreadableCode = "desktop_runtime.config_unreadable";
    internal const string UnsupportedCode = "desktop_runtime.unsupported_capability";

    internal static async Task<DesktopConfigLoadResult> LoadFileAsync(
        string path, DesktopRuntimeLoadOptions options, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        byte[] content;
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > ConfigLimits.MaxDocumentBytes)
                return Failure(DocumentTooLargeCode, "$", "The client configuration exceeds the maximum document size.");
            byte[] buffer = new byte[ConfigLimits.MaxDocumentBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    break;
                total += read;
            }
            if (total > ConfigLimits.MaxDocumentBytes)
                return Failure(DocumentTooLargeCode, "$", "The client configuration exceeds the maximum document size.");
            content = buffer.AsSpan(0, total).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            return Failure(DocumentUnreadableCode, "$", "The client configuration file could not be read.");
        }

        return await LoadUtf8Async(content, options, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<DesktopConfigLoadResult> LoadUtf8Async(
        byte[] utf8, DesktopRuntimeLoadOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(utf8);
        options ??= new DesktopRuntimeLoadOptions();
        if (utf8.Length > ConfigLimits.MaxDocumentBytes)
            return Failure(DocumentTooLargeCode, "$", "The client configuration exceeds the maximum document size.");

        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(utf8);
        if (!parsed.IsValid)
            return new DesktopConfigLoadResult(null, parsed.Diagnostics.Select(ToRuntimeDiagnostic).ToArray());
        ClientConfig config = parsed.GetDocumentOrThrow();
        IReadOnlyList<ConfigDiagnostic> validation = ConfigValidator.Validate(config);
        if (validation.Count != 0)
            return new DesktopConfigLoadResult(null, validation.Select(ToRuntimeDiagnostic).ToArray());

        var diagnostics = new List<DesktopRuntimeDiagnostic>();
        if (config.SystemProxy.Enabled)
            diagnostics.Add(new DesktopRuntimeDiagnostic(UnsupportedCode, "$.systemProxy.enabled",
                "System proxy is not supported by the desktop runtime. No system setting is read or changed."));
        if (config.Tun.Mode != TunMode.Disabled)
        {
            if (options.EnableSystemDns)
                diagnostics.Add(new DesktopRuntimeDiagnostic(DesktopTunRuntime.SystemDnsConflictCode, "$.tun",
                    DesktopTunRuntime.SystemDnsConflictMessage));
            DesktopRuntimeDiagnostic? tunOptions = DesktopTunRuntime.ValidateOptions(options);
            if (tunOptions is not null)
                diagnostics.Add(tunOptions);
        }
        if (config.LanShare.Enabled)
            diagnostics.Add(new DesktopRuntimeDiagnostic(UnsupportedCode, "$.lanShare.enabled",
                "LAN sharing is not supported. The local entry is loopback only."));
        for (int index = 0; index < config.Nodes.Length; index++)
        {
            SecretReference? credential = config.Nodes[index].Credential;
            if (credential is not null && credential.Kind is not (SecretReferenceKind.Environment or SecretReferenceKind.File))
                diagnostics.Add(new DesktopRuntimeDiagnostic(UnsupportedCode, $"$.nodes[{index}].credential",
                    "Only environment and file credential references are supported by the desktop runtime."));
        }
        diagnostics.AddRange(DesktopDnsConfiguration.Validate(config.Dns, options.DnsTrustRootPath is not null));
        if (diagnostics.Count != 0)
            return new DesktopConfigLoadResult(null, diagnostics);

        ClientConfig hostConfig = config.Dns.Mode == DnsMode.Custom ? config with { Dns = new DnsConfig() } : config;
        // The host-plan mapper rejects capture it cannot own; the desktop runtime starts ProxyTunHost separately from the original Tun config.
        hostConfig = hostConfig with { SystemProxy = new SystemProxyConfig { Enabled = false }, Tun = new TunConfig() };
        ClientHostConfigResult mapped = ClientHostConfigLoader.FromClientConfig(hostConfig);
        if (!mapped.IsValid)
            return new DesktopConfigLoadResult(null, mapped.Diagnostics.Select(ToRuntimeDiagnostic).ToArray());
        ClientHostPlan plan = mapped.GetPlanOrThrow();
        if (!IPAddressLoopback(plan.LocalProxyEndPoint.Address))
            return Failure("desktop_runtime.non_loopback_entry", "$.localProxy.bind", "Only a loopback local proxy endpoint is safe for the desktop runtime.");

        IRuleSetCatalog? catalog = null;
        if (options.RuleSetStorePath is not null)
        {
            string? storeError = null;
            try
            {
                string full = Path.GetFullPath(options.RuleSetStorePath);
                if (!File.Exists(Path.Combine(full, "state.json")))
                {
                    storeError = "The explicit rule-set store has no state.json active bundle.";
                }
                else
                {
                    RuleSetFeedOptions feedOptions = new();
                    catalog = await ActiveBundlePolicyRuleSetCatalog.LoadReadOnlyAsync(
                        full, feedOptions.RuleSetLimits, feedOptions.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                storeError = "The explicit rule-set store could not be loaded as an active validated bundle.";
            }
            if (storeError is not null)
                return Failure("desktop_runtime.policy_rule_set_store_invalid", "$.ruleSetStore", storeError);
        }

        DesktopPolicyBuild built = DesktopRuntimePolicyBridge.Build(plan, catalog);
        if (!built.IsValid)
        {
            var errors = new List<DesktopRuntimeDiagnostic>(built.Errors.Count + built.Warnings.Count);
            errors.AddRange(built.Errors);
            errors.AddRange(built.Warnings);
            return new DesktopConfigLoadResult(null, errors);
        }

        DesktopRuntimeLoadOptions frozen = CloneOptions(options);
        var summary = new DesktopRuntimeConfigSummary
        {
            NodeCount = plan.Nodes.Count,
            PoolCount = plan.Pools.Count,
            DefaultPoolId = plan.DefaultPoolId,
            RuleSetIds = plan.RuleSetIds.ToArray(),
            Nodes = plan.Nodes.Select(static node => new DesktopRuntimeConfiguredNode(node.Id, node.Name)).ToArray(),
            LocalProxyPort = plan.LocalProxyEndPoint.Port,
            UsesCustomDns = config.Dns.Mode == DnsMode.Custom,
            HasPolicyRules = plan.Rules.Count != 0,
            Carrier = DesktopRuntimeCarrierPlan.From(config.QuicStream),
            TunMode = config.Tun.Mode,
            TunIncludeIpv6 = config.Tun.IncludeIpv6,
            TunRoutes = config.Tun.Routes.ToArray(),
            TunBypassLan = config.Tun.BypassLan,
            TunMtu = config.Tun.Mtu,
        };
        IReadOnlyList<DesktopRuntimeDiagnostic> systemDnsWarnings = DesktopSystemDns.ValidateForLoad(config.Dns, frozen);
        IReadOnlyList<DesktopRuntimeDiagnostic> warnings = built.Warnings.Count == 0
            ? systemDnsWarnings
            : systemDnsWarnings.Count == 0 ? built.Warnings : [.. built.Warnings, .. systemDnsWarnings];
        return new DesktopConfigLoadResult(
            new DesktopLoadedConfig(config, plan, built.Snapshot!, summary, frozen, warnings),
            []);
    }

    private static DesktopRuntimeLoadOptions CloneOptions(DesktopRuntimeLoadOptions options)
    {
        if (options.SecretEnvironment is null)
            return options;
        var copy = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, string?> pair in options.SecretEnvironment)
            copy[pair.Key] = pair.Value;
        return options with { SecretEnvironment = copy };
    }

    private static DesktopRuntimeDiagnostic ToRuntimeDiagnostic(ConfigDiagnostic diagnostic) =>
        new(diagnostic.Code, diagnostic.Path, diagnostic.Message);

    private static DesktopRuntimeDiagnostic ToRuntimeDiagnostic(ClientHostDiagnostic diagnostic) =>
        new(diagnostic.Code, diagnostic.Path, diagnostic.Message);

    private static bool IPAddressLoopback(System.Net.IPAddress address) => System.Net.IPAddress.IsLoopback(address);

    private static DesktopConfigLoadResult Failure(string code, string path, string message) =>
        new(null, [new DesktopRuntimeDiagnostic(code, path, message)]);
}
