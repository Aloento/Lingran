using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Routing;
using Lingran.Tun.Host;

namespace Lingran.Cli;

/// <summary>The validated, sanitized inputs for one TUN CLI run.</summary>
internal sealed record CliTunPlan(
    string? InterfaceName,
    bool CreateAdapter,
    string StateDirectory,
    string? WintunDllPath,
    CaptureConfiguration Capture,
    bool IncludeIpv6,
    TunMode Mode);

/// <summary>Test seam for composing the configured client host and the TUN host.</summary>
internal sealed class CliTunRuntime
{
    internal static CliTunRuntime Live { get; } = new();

    internal Func<ClientHostPlan, CliPolicyBuild, CliOptions, IReadOnlyList<X509Certificate2>?, CancellationToken, IClientHostDomainResolver?, ClientQuicStreamConfig?, Task<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>> ComposeHost { get; init; } =
        (plan, policy, options, trustRoots, cancellationToken, resolver, quic) =>
            CliCommandLine.ComposeHostAsync(plan, policy, options, trustRoots, cancellationToken, resolver, quic);

    internal Func<Lingran.ClientHost.ClientHost, ProxyTunHostOptions, ProxyTunHost> CreateHost { get; init; } =
        static (host, options) => new ProxyTunHost(host, options);
}

/// <summary>
/// CLI-side fail-closed gates for TUN. A configured tun.mode split/full enters the TUN path automatically;
/// absent or disabled TUN stays on the loopback SOCKS host. Custom DNS, managed system proxy, rule-set
/// stores, Wintun-only flags on other platforms and invalid routes are rejected before any device or route I/O.
/// </summary>
internal sealed record CliTunPreparation(CliTunPlan? Plan, IReadOnlyList<CliDiagnostic> Diagnostics)
{
    internal bool IsValid => Diagnostics.Count == 0;
}

internal static class CliTun
{
    internal const string DefaultAdapterName = "Lingran";
    internal const string ConfigRequiredCode = "cli.tun_config_required";
    internal const string SystemProxyUnsupportedCode = "cli.tun_system_proxy_unsupported";
    internal const string DnsUnsupportedCode = "cli.tun_dns_unsupported";
    internal const string RuleSetUnsupportedCode = "cli.tun_rule_set_unsupported";
    internal const string Ipv6UnsupportedCode = "cli.tun_ipv6_unsupported";
    internal const string RouteInvalidCode = "cli.tun_route_invalid";
    internal const string InvalidOptionsCode = "cli.tun_invalid_options";
    internal const string InvalidStateDirectoryCode = "cli.tun_invalid_state_directory";
    internal const string UnsupportedPlatformCode = "cli.tun_windows_only_option";
    internal const string RelayUnavailableCode = "cli.tun_relay_unavailable";

    internal static CliTunPreparation Prepare(CliOptions options, CliLoadedConfig loaded, bool? windows = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(loaded);
        bool isWindows = windows ?? OperatingSystem.IsWindows();
        var diagnostics = new List<CliDiagnostic>();
        TunConfig? tun = loaded.Tun;
        bool tunConfigured = tun is { Mode: not TunMode.Disabled };
        bool hasTunFlags = options.TunAdapter is not null || options.TunCreate
            || options.TunStateDirectory is not null || options.TunWintunDllPath is not null;
        if (!tunConfigured)
        {
            if (hasTunFlags)
                diagnostics.Add(new CliDiagnostic(ConfigRequiredCode, "$.tun",
                    "TUN options require tun.mode split or full in the configuration; no TUN adapter was opened and the run stays on loopback SOCKS only."));
            return new CliTunPreparation(null, diagnostics);
        }
        TunConfig config = tun!;
        if (loaded.SystemProxyEnabled)
            diagnostics.Add(new CliDiagnostic(SystemProxyUnsupportedCode, "$.systemProxy",
                "systemProxy.enabled cannot be combined with TUN mode; disable one of them."));
        if (loaded.HasCustomDns)
            diagnostics.Add(new CliDiagnostic(DnsUnsupportedCode, "$.dns",
                "Custom DNS cannot be combined with TUN mode; DNS sent to UDP/53 is carried as ordinary tunneled UDP payload."));
        if (options.RuleSetStorePath is not null)
            diagnostics.Add(new CliDiagnostic(RuleSetUnsupportedCode, "$.ruleSetStore",
                "--rule-set-store is not wired into the TUN path; run without it or without TUN."));
        if (!isWindows && (options.TunAdapter is not null || options.TunCreate || options.TunWintunDllPath is not null))
            diagnostics.Add(new CliDiagnostic(UnsupportedPlatformCode, "$.tun",
                "--tun-adapter, --tun-create and --tun-wintun-dll are Windows/Wintun-only; Linux and macOS select the platform TUN device automatically, so only --tun-state-dir may be used there."));

        string? interfaceName = null;
        if (isWindows)
        {
            interfaceName = options.TunAdapter ?? DefaultAdapterName;
            if (!IsValidAdapterName(interfaceName))
                diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.tun.adapter",
                    "--tun-adapter must be non-empty, trimmed, at most 127 characters, and contain no whitespace, control characters, '|' or '/'."));
        }
        if (options.TunWintunDllPath is not null
            && (string.IsNullOrWhiteSpace(options.TunWintunDllPath) || options.TunWintunDllPath.Contains('\0') || !Path.IsPathFullyQualified(options.TunWintunDllPath)))
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.tun", "--tun-wintun-dll must be an absolute path or omitted."));
        string? stateDirectory = options.TunStateDirectory ?? DefaultStateDirectory();
        if (!IsValidStateDirectory(stateDirectory))
            diagnostics.Add(new CliDiagnostic(InvalidStateDirectoryCode, "$.tun",
                "The TUN state directory must be an absolute directory path of at most 1024 characters, not a filesystem root, without control characters; pass --tun-state-dir <directory>."));

        CaptureConfiguration? capture = null;
        if (config.Mode == TunMode.Full)
        {
            capture = CaptureConfiguration.FullTunnel;
        }
        else if (config.Mode == TunMode.Split)
        {
            IpPrefix[] routes = new IpPrefix[config.Routes.Length];
            bool valid = config.Routes.Length != 0;
            if (!valid)
                diagnostics.Add(new CliDiagnostic(RouteInvalidCode, "$.tun.routes", "Split TUN mode requires at least one CIDR route."));
            for (int index = 0; index < config.Routes.Length; index++)
            {
                string route = config.Routes[index] ?? string.Empty;
                if (!IpPrefix.TryParse(route, out IpPrefix prefix))
                {
                    diagnostics.Add(new CliDiagnostic(RouteInvalidCode, $"$.tun.routes[{index}]", "A split TUN route must be a valid CIDR prefix."));
                    valid = false;
                }
                else if (prefix.IsIPv6 && !config.IncludeIpv6)
                {
                    diagnostics.Add(new CliDiagnostic(RouteInvalidCode, $"$.tun.routes[{index}]", "An IPv6 split TUN route requires tun.includeIpv6=true."));
                    valid = false;
                }
                else
                {
                    routes[index] = prefix;
                }
            }
            if (valid)
                capture = CaptureConfiguration.Split(routes);
        }
        else
        {
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.tun", "The configured TUN mode is not supported by this CLI."));
        }
        if (diagnostics.Count != 0 || capture is null)
            return new CliTunPreparation(null, diagnostics);
        return new CliTunPreparation(
            new CliTunPlan(interfaceName, options.TunCreate, stateDirectory!, options.TunWintunDllPath, capture, config.IncludeIpv6, config.Mode),
            []);
    }

    private static bool IsValidAdapterName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Length <= 127 && name == name.Trim()
        && !name.Any(char.IsControl) && !name.Any(char.IsWhiteSpace)
        && !name.Contains('|', StringComparison.Ordinal) && !name.Contains('/', StringComparison.Ordinal);

    internal static string DefaultStateDirectory()
    {
        string baseDirectory = string.Empty;
        try
        {
            baseDirectory = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        }
        catch (Exception)
        {
        }
        if (!IsValidStateDirectory(baseDirectory))
        {
            try
            {
                baseDirectory = Path.GetTempPath();
            }
            catch (Exception)
            {
                baseDirectory = string.Empty;
            }
        }
        if (string.IsNullOrWhiteSpace(baseDirectory))
            return string.Empty;
        try
        {
            return Path.GetFullPath(Path.Combine(baseDirectory, "Lingran", "tun"));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return string.Empty;
        }
    }

    internal static string ModeName(TunMode mode) => mode switch
    {
        TunMode.Full => "full",
        TunMode.Split => "split",
        _ => "disabled",
    };

    internal static string DataPlaneLine(CliTunPlan plan)
    {
        string ipv6 = plan.IncludeIpv6 ? "enabled" : "disabled";
        string icmp6 = plan.IncludeIpv6 ? "ICMPv6 echo" : "ICMPv6 echo inactive";
        return $"tun-data-path: TCP, UDP, DNS(UDP/53), ICMPv4 echo, {icmp6}; mode={ModeName(plan.Mode)}; IPv6={ipv6}; all flows via ClientHost carriers (StreamCore, FastTCP, TLS-TCP), no direct fallback";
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

    internal static void WriteHostFailure(TextWriter error, ProxyTunHostException exception)
    {
        string code = "cli." + exception.Code.Replace('.', '_');
        string path = "";
        string message = exception.Message;
        if (exception.Code == "tun.ipv6_unsupported")
        {
            path = "$.tun.includeIpv6";
            message = "IPv6 TUN capture is not available with the current Windows route backend; set tun.includeIpv6=false or run on Linux/macOS. (" + exception.Message + ")";
        }
        CliOutput.Error(error, code, path, message);
    }
}
