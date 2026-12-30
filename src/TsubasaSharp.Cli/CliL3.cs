using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Routing;

namespace TsubasaSharp.Cli;

/// <summary>Validated, sanitized inputs for one explicit QUIC-L3/1 client run.</summary>
internal sealed record CliL3Plan(
    string NodeId,
    string EndpointHost,
    string ServerName,
    int Port,
    CaptureConfiguration Capture,
    string? InterfaceName,
    int RequestedMtu,
    int CaptureTable,
    int BypassRuleBasePriority,
    int DispatchRulePriority,
    string StateDirectory);

internal sealed record CliL3Preparation(CliL3Plan? Plan, IReadOnlyList<CliDiagnostic> Diagnostics)
{
    internal bool IsValid => Plan is not null;
}

/// <summary>Test seam for composing the real L3TunHost with injected TUN/platform backends.</summary>
internal sealed class CliL3Runtime
{
    internal static CliL3Runtime Live { get; } = new();

    internal Func<string, CancellationToken, Task<IPAddress[]>> ResolveHost { get; init; } =
        static (host, cancellationToken) => System.Net.Dns.GetHostAddressesAsync(host, cancellationToken);

    internal Func<L3TunHostOptions, CancellationToken, Task<L3TunHost>> StartHost { get; init; } =
        static (options, cancellationToken) => L3TunHost.StartAsync(options, cancellationToken);

    internal Action<L3TunHost>? HostStarted { get; init; }
}

internal static class CliL3
{
    internal const string ConfigRequiredCode = "cli.l3_config_required";
    internal const string OptInRequiredCode = "cli.l3_opt_in_required";
    internal const string ConflictCode = "cli.l3_conflict";
    internal const string InvalidOptionsCode = "cli.l3_invalid_options";
    internal const string InvalidStateDirectoryCode = "cli.l3_invalid_state_directory";
    internal const string RouteInvalidCode = "cli.l3_route_invalid";
    internal const string TrustRootRequiredCode = "cli.l3_trust_root_required";
    internal const string TrustRootInvalidCode = "cli.l3_trust_root_invalid";
    internal const string AdmissionInvalidCode = "cli.l3_admission_invalid";
    internal const string RelayResolutionFailedCode = "cli.l3_relay_resolution_failed";
    internal const string PlatformUnsupportedCode = "cli.l3_platform_unsupported";
    internal const string HostFailedCode = "cli.l3_host_failed";

    internal static CliL3Preparation Prepare(CliOptions options, CliLoadedConfig loaded)
    {
        var diagnostics = new List<CliDiagnostic>();
        if (!options.L3)
        {
            diagnostics.Add(new CliDiagnostic(OptInRequiredCode, "$.l3",
                "The configured l3 section requires explicit --l3 --l3-state-dir; no fallback to another transport is performed."));
            return new CliL3Preparation(null, diagnostics);
        }
        if (options.L3StateDirectory is null)
        {
            diagnostics.Add(new CliDiagnostic(ConfigRequiredCode, "$.l3",
                "The QUIC-L3/1 path requires --l3-state-dir <directory>."));
            return new CliL3Preparation(null, diagnostics);
        }
        ClientL3Config? configured = loaded.L3;
        if (configured is null)
        {
            diagnostics.Add(new CliDiagnostic(ConfigRequiredCode, "$.l3",
                "--l3 requires an l3 section in the client configuration; no host was started."));
            return new CliL3Preparation(null, diagnostics);
        }
        if (options.TunAdapter is not null || options.TunCreate || options.TunStateDirectory is not null || options.TunWintunDllPath is not null)
            diagnostics.Add(new CliDiagnostic(ConflictCode, "$.l3", "--l3 cannot be combined with the legacy --tun-* options."));
        if (loaded.Tun is { Mode: not TunMode.Disabled })
            diagnostics.Add(new CliDiagnostic(ConflictCode, "$.tun", "The legacy tun section cannot be combined with l3."));
        if (loaded.SystemProxyEnabled)
            diagnostics.Add(new CliDiagnostic(ConflictCode, "$.systemProxy", "systemProxy.enabled cannot be combined with l3; the L3 host never changes OS proxy settings."));
        if (loaded.HasCustomDns)
            diagnostics.Add(new CliDiagnostic(ConflictCode, "$.dns", "Custom DNS cannot be combined with l3; the L3 host does not change DNS and refuses partial DNS ownership."));
        if (options.RuleSetStorePath is not null)
            diagnostics.Add(new CliDiagnostic(ConflictCode, "$.ruleSetStore", "--rule-set-store is not wired into the L3 client path."));
        if (!CliTun.IsValidStateDirectory(options.L3StateDirectory))
            diagnostics.Add(new CliDiagnostic(InvalidStateDirectoryCode, "$.l3",
                "--l3-state-dir must be an absolute directory path of at most 1024 characters, not a filesystem root, without control characters."));
        ClientHostNode? node = loaded.Plan.Nodes.FirstOrDefault(node => string.Equals(node.Id, configured.NodeId, StringComparison.Ordinal));
        if (node is null)
        {
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.l3.nodeId",
                "The l3.nodeId does not reference a configured node."));
        }
        CaptureConfiguration? capture = null;
        if (configured.Capture.Mode == L3ClientCaptureMode.Full)
        {
            capture = CaptureConfiguration.FullTunnel;
        }
        else if (configured.Capture.Mode == L3ClientCaptureMode.Split)
        {
            var routes = new IpPrefix[configured.Capture.Routes.Length];
            bool valid = configured.Capture.Routes.Length > 0;
            for (int index = 0; index < routes.Length; index++)
            {
                string text = configured.Capture.Routes[index];
                if (!IpPrefix.TryParse(text, out IpPrefix prefix) || !string.Equals(prefix.ToString(), text, StringComparison.Ordinal))
                {
                    diagnostics.Add(new CliDiagnostic(RouteInvalidCode, $"$.l3.capture.routes[{index}]",
                        "An L3 split capture route must be a canonical IPv4 or IPv6 CIDR prefix."));
                    valid = false;
                }
                else
                {
                    routes[index] = prefix;
                }
            }
            if (!valid)
                diagnostics.Add(new CliDiagnostic(RouteInvalidCode, "$.l3.capture.routes",
                    "L3 split capture requires at least one valid canonical CIDR route."));
            else
                capture = CaptureConfiguration.Split(routes);
        }
        else
        {
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.l3.capture.mode", "The configured L3 capture mode is not supported."));
        }
        if (node is not null && string.IsNullOrEmpty(node.Endpoint.Host))
            diagnostics.Add(new CliDiagnostic(InvalidOptionsCode, "$.l3.nodeId", "The referenced node has no endpoint host."));
        if (diagnostics.Count != 0 || capture is null || node is null)
            return new CliL3Preparation(null, diagnostics);
        return new CliL3Preparation(new CliL3Plan(
            configured.NodeId,
            node.Endpoint.Host,
            node.ServerName ?? node.Endpoint.Host,
            configured.Port,
            capture,
            configured.InterfaceName,
            configured.RequestedMtu,
            configured.CaptureTable,
            configured.BypassRuleBasePriority,
            configured.DispatchRulePriority,
            options.L3StateDirectory!), []);
    }

    internal static async Task<(string? Token, IReadOnlyList<CliDiagnostic> Diagnostics)> ResolveTokenAsync(
        CliOptions options, CliLoadedConfig loaded, string nodeId, CancellationToken cancellationToken)
    {
        using CliSecretResolver resolver = await CliSecretResolver.PrepareAsync(loaded.Plan, options.SecretFileRoot, cancellationToken).ConfigureAwait(false);
        if (!resolver.IsValid) return (null, resolver.Diagnostics);
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(loaded.Plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!secretResult.IsValid || secretResult.Secrets is null)
        {
            return (null, secretResult.Diagnostics
                .Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray());
        }
        using ClientHostSecrets secrets = secretResult.Secrets;
        if (!secrets.TryGetCredential(nodeId, out var credential))
        {
            return (null, [new CliDiagnostic(AdmissionInvalidCode, "$.l3.nodeId",
                "The configured node has no resolved credential for QUIC-L3/1 admission.")]);
        }
        string token = credential.RevealToken();
        if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
        {
            return (null, [new CliDiagnostic(AdmissionInvalidCode, "$.nodes.credential",
                "QUIC-L3/1 requires the node credential to be a canonical 43-character 256-bit bearer token.")]);
        }
        return (token, []);
    }

    internal static async Task<(L3TunHostOptions? Options, IReadOnlyList<CliDiagnostic> Diagnostics)> ResolveHostOptionsAsync(
        CliOptions options,
        CliLoadedConfig loaded,
        CliL3Plan plan,
        IReadOnlyList<X509Certificate2>? trustRoots,
        CliL3Runtime runtime,
        CancellationToken cancellationToken)
    {
        if (trustRoots is null || trustRoots.Count == 0)
            return (null, [new CliDiagnostic(TrustRootRequiredCode, "$",
                "QUIC-L3/1 requires --trust-root <file> with at least one PEM CA anchor.")]);
        if (trustRoots.Count > 32)
            return (null, [new CliDiagnostic(TrustRootInvalidCode, "$",
                "QUIC-L3/1 accepts at most 32 PEM trust anchors.")]);
        (string? token, IReadOnlyList<CliDiagnostic> tokenDiagnostics) = await ResolveTokenAsync(options, loaded, plan.NodeId, cancellationToken).ConfigureAwait(false);
        if (token is null) return (null, tokenDiagnostics);
        IPAddress? relay = null;
        if (IPAddress.TryParse(plan.EndpointHost, out IPAddress? literal) && literal is not null)
        {
            relay = literal;
        }
        else
        {
            try
            {
                IPAddress[] resolved = await runtime.ResolveHost(plan.EndpointHost, cancellationToken).ConfigureAwait(false);
                relay = resolved.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetwork)
                    ?? resolved.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetworkV6);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is SocketException or IOException or ArgumentException)
            {
                return (null, [new CliDiagnostic(RelayResolutionFailedCode, "$.l3.nodeId",
                    "The referenced node host could not be resolved to an IPv4 or IPv6 relay address (" + exception.GetType().Name + ").")]);
            }
        }
        if (relay is null || relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any) || relay.IsIPv6Multicast)
            return (null, [new CliDiagnostic(RelayResolutionFailedCode, "$.l3.nodeId",
                "The referenced node did not resolve to a unicast relay address.")]);
        if (relay.IsIPv4MappedToIPv6) relay = relay.MapToIPv4();
        return BuildOptions(plan, relay, token, trustRoots);
    }

    internal static (L3TunHostOptions? Options, IReadOnlyList<CliDiagnostic> Diagnostics) ValidateOffline(
        CliL3Plan plan, string token, IReadOnlyList<X509Certificate2>? trustRoots)
    {
        if (trustRoots is null || trustRoots.Count == 0)
            return (null, [new CliDiagnostic(TrustRootRequiredCode, "$",
                "QUIC-L3/1 requires --trust-root <file> with at least one PEM CA anchor.")]);
        if (trustRoots.Count > 32)
            return (null, [new CliDiagnostic(TrustRootInvalidCode, "$",
                "QUIC-L3/1 accepts at most 32 PEM trust anchors.")]);
        IPAddress placeholder = IPAddress.TryParse(plan.EndpointHost, out IPAddress? parsed) && parsed is not null
            ? parsed : IPAddress.Loopback;
        return BuildOptions(plan, placeholder, token, trustRoots);
    }

    private static (L3TunHostOptions? Options, IReadOnlyList<CliDiagnostic> Diagnostics) BuildOptions(
        CliL3Plan plan, IPAddress relay, string token, IReadOnlyList<X509Certificate2> trustRoots)
    {
        try
        {
            var hostOptions = new L3TunHostOptions
            {
                RemoteEndPoint = new IPEndPoint(relay, plan.Port),
                ServerName = plan.ServerName,
                TrustRoots = trustRoots,
                BearerToken = token,
                Capture = plan.Capture,
                StateDirectory = plan.StateDirectory,
                InterfaceName = plan.InterfaceName,
                RequestedMtu = checked((ushort)plan.RequestedMtu),
                CaptureTable = plan.CaptureTable,
                BypassRuleBasePriority = plan.BypassRuleBasePriority,
                DispatchRulePriority = plan.DispatchRulePriority,
            };
            hostOptions.Validate();
            return (hostOptions, []);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or OverflowException)
        {
            return (null, [new CliDiagnostic(InvalidOptionsCode, "$.l3",
                "The QUIC-L3/1 client host options were rejected (" + exception.GetType().Name + ").")]);
        }
    }

    internal static void WriteHostFailure(TextWriter error, Exception exception)
    {
        switch (exception)
        {
            case L3TunHostException hostException:
                CliOutput.Error(error, "cli." + hostException.Code.Replace('.', '_'), "$", hostException.Message);
                break;
            case PlatformNotSupportedException:
                CliOutput.Error(error, PlatformUnsupportedCode, "$.l3",
                    "The QUIC-L3/1 client TUN/route backend is not available on this platform; no partial tunnel was started.");
                break;
            case ArgumentException:
                CliOutput.Error(error, InvalidOptionsCode, "$.l3", "The QUIC-L3/1 client host options were rejected.");
                break;
            default:
                CliOutput.Error(error, HostFailedCode, "$", "The QUIC-L3/1 client host failed (" + exception.GetType().Name + ").");
                break;
        }
    }
}
