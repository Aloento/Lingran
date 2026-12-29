using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Host;

namespace TsubasaSharp.Cli;

/// <summary>The validated, sanitized inputs for one explicit Windows TUN CLI run.</summary>
internal sealed record CliTunPlan(
    string AdapterName,
    bool CreateAdapter,
    string StateDirectory,
    string? WintunDllPath,
    CaptureConfiguration Capture);

/// <summary>Test seam for composing the existing QUIC-STREAM/1 client host and the Windows TUN host.</summary>
internal sealed class CliTunRuntime
{
    internal static CliTunRuntime Live { get; } = new();

    internal Func<ClientHostPlan, CliPolicyBuild, CliOptions, IReadOnlyList<X509Certificate2>?, CancellationToken, IClientHostDomainResolver?, ClientQuicStreamConfig?, Task<(TsubasaSharp.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>> ComposeHost { get; init; } =
        (plan, policy, options, trustRoots, cancellationToken, resolver, quic) =>
            CliCommandLine.ComposeHostAsync(plan, policy, options, trustRoots, cancellationToken, resolver, quic);

    internal Func<string, FilePlatformJournalStore> OpenJournalStore { get; init; } =
        static directory => FilePlatformJournalStore.Open(directory);

    internal Func<WindowsTunHostOptions, WindowsTunHost> CreateHost { get; init; } =
        static options => new WindowsTunHost(options);
}

/// <summary>
/// CLI-side fail-closed gates for the opt-in Windows TUN slice. The default run path never calls this;
/// configured TUN still requires explicit --tun-adapter and --tun-state-dir on every run. Custom DNS,
/// system-proxy management, rule-set feed stores and IPv6 capture are rejected rather than ignored.
/// </summary>
internal sealed record CliTunPreparation(CliTunPlan? Plan, IReadOnlyList<CliDiagnostic> Diagnostics)
{
    internal bool IsValid => Plan is not null;
}

internal static class CliTun
{
    internal const string ConfigRequiredCode = "cli.tun_config_required";
    internal const string SystemProxyUnsupportedCode = "cli.tun_system_proxy_unsupported";
    internal const string DnsUnsupportedCode = "cli.tun_dns_unsupported";
    internal const string RuleSetUnsupportedCode = "cli.tun_rule_set_unsupported";
    internal const string Ipv6UnsupportedCode = "cli.tun_ipv6_unsupported";
    internal const string RouteInvalidCode = "cli.tun_route_invalid";
    internal const string InvalidOptionsCode = "cli.tun_invalid_options";
    internal const string InvalidStateDirectoryCode = "cli.tun_invalid_state_directory";
    internal const string RelayUnavailableCode = "cli.tun_relay_unavailable";

    internal static CliTunPreparation Prepare(CliOptions options, CliLoadedConfig loaded)
    {
        var diagnostics = new List<CliDiagnostic>();
        if (options.TunAdapter is null || options.TunStateDirectory is null)
        {
            diagnostics.Add(new CliDiagnostic(ConfigRequiredCode, "$", "The TUN path requires --tun-adapter <name> and --tun-state-dir <directory>."));
            return new CliTunPreparation(null, diagnostics);
        }
        if (loaded.Tun is null)
        {
            diagnostics.Add(new CliDiagnostic(ConfigRequiredCode, "$.tun", "The TUN path was not enabled in the configuration loader; no host was started."));
            return new CliTunPreparation(null, diagnostics);
        }
        if (loaded.SystemProxyEnabled)
            diagnostics.Add(new CliDiagnostic(SystemProxyUnsupportedCode, "$.systemProxy", "systemProxy.enabled cannot be combined with the Windows TUN path; disable one of them."));
        if (loaded.HasCustomDns)
            diagnostics.Add(new CliDiagnostic(DnsUnsupportedCode, "$.dns", "Custom DNS cannot be combined with the Windows TUN path; the TUN data path carries numeric IPv4 TCP only."));
        if (options.RuleSetStorePath is not null)
            diagnostics.Add(new CliDiagnostic(RuleSetUnsupportedCode, "$.ruleSetStore", "--rule-set-store is not wired into the Windows TUN path; run without it or without TUN."));
        if (options.TunWintunDllPath is not null
            && (string.IsNullOrWhiteSpace(options.TunWintunDllPath) || options.TunWintunDllPath.Contains('\0') || !Path.IsPathFullyQualified(options.TunWintunDllPath)))
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.tun", "--tun-wintun-dll must be an absolute path or omitted."));
        string? adapter = options.TunAdapter;
        if (string.IsNullOrWhiteSpace(adapter) || adapter.Length > 127 || adapter != adapter.Trim()
            || adapter.Any(char.IsControl) || adapter.Contains('|', StringComparison.Ordinal))
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.tun.adapter", "--tun-adapter must be non-empty, trimmed, at most 127 characters, and contain no control characters or '|'."));
        if (!IsValidStateDirectory(options.TunStateDirectory))
            diagnostics.Add(new CliDiagnostic(InvalidStateDirectoryCode, "$.tun", "--tun-state-dir must be an absolute directory path of at most 1024 characters, not a filesystem root, without control characters."));

        CaptureConfiguration? capture = null;
        TunConfig tun = loaded.Tun;
        if (tun.Mode == TunMode.Disabled)
        {
            diagnostics.Add(new CliDiagnostic(ConfigRequiredCode, "$.tun", "The TUN CLI opt-in requires tun.mode split or full in the configuration; no route was changed."));
        }
        else if (tun.IncludeIpv6)
        {
            diagnostics.Add(new CliDiagnostic(Ipv6UnsupportedCode, "$.tun.includeIpv6", "The Windows TUN slice captures IPv4 only; tun.includeIpv6 must be false."));
        }
        else if (tun.Mode == TunMode.Full)
        {
            capture = CaptureConfiguration.Split(IpPrefix.IPv4All);
        }
        else if (tun.Mode == TunMode.Split)
        {
            IpPrefix[] routes = new IpPrefix[tun.Routes.Length];
            bool valid = true;
            for (int index = 0; index < tun.Routes.Length; index++)
            {
                if (!IpPrefix.TryParse(tun.Routes[index], out IpPrefix prefix) || !prefix.IsIPv4)
                {
                    diagnostics.Add(new CliDiagnostic(RouteInvalidCode, $"$.tun.routes[{index}]", "A split TUN route must be a valid IPv4 CIDR prefix."));
                    valid = false;
                }
                else
                {
                    routes[index] = prefix;
                }
            }
            if (tun.Routes.Length == 0)
            {
                diagnostics.Add(new CliDiagnostic(RouteInvalidCode, "$.tun.routes", "Split TUN mode requires at least one IPv4 route."));
                valid = false;
            }
            if (valid)
                capture = CaptureConfiguration.Split(routes);
        }
        else
        {
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.tun", "The configured TUN mode is not supported by this slice."));
        }
        if (diagnostics.Count != 0 || capture is null)
            return new CliTunPreparation(null, diagnostics);
        return new CliTunPreparation(
            new CliTunPlan(adapter!, options.TunCreate, options.TunStateDirectory!, options.TunWintunDllPath, capture),
            []);
    }

    internal static bool IsValidStateDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory) || directory.Length > 1024 || directory.Any(char.IsControl)
            || !Path.IsPathFullyQualified(directory))
            return false;
        try
        {
            string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
            string? root = Path.GetPathRoot(full) is { } value ? Path.TrimEndingDirectorySeparator(value) : null;
            return !string.IsNullOrEmpty(full) && !string.Equals(full, root, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    internal static void WriteHostFailure(TextWriter error, WindowsTunHostException exception)
    {
        string code = "cli." + exception.Code.Replace('.', '_');
        CliOutput.Error(error, code, "$", exception.Message);
    }

    internal static void WriteHostFailure(TextWriter error, string code, string path, string message)
    {
        CliOutput.Error(error, code, path, message);
    }
}
