using System.Net;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.SplitTun.Addressing;

namespace TsubasaSharp.ServerHost;

/// <summary>Result of mapping the validated server l3 section into shared gateway and QUIC-L3/1 options.</summary>
internal sealed record L3ServerConfiguredOptions(
    IPEndPoint? ListenEndPoint,
    BearerTokenService? Authenticator,
    L3PolicyTable? Policy,
    L3LeaseOptions? LeaseOptions,
    L3LinuxGatewayOptions? GatewayOptions,
    L3MacOsGatewayOptions? MacOsGatewayOptions,
    L3WindowsGatewayOptions? WindowsGatewayOptions,
    IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Diagnostics.Count == 0 && ListenEndPoint is not null && Authenticator is not null
        && Policy is not null && LeaseOptions is not null
        && (GatewayOptions is not null || MacOsGatewayOptions is not null || WindowsGatewayOptions is not null);

    internal L3QuicServerOptions CreateQuicServerOptions(X509Certificate2 certificate)
    {
        if (!Succeeded) throw new InvalidOperationException("The L3 server configuration is not valid.");
        return new L3QuicServerOptions
        {
            ListenEndPoint = ListenEndPoint!,
            ServerCertificate = certificate,
            Authenticator = Authenticator!,
            Policy = Policy!,
            LeaseOptions = LeaseOptions!,
        };
    }
}

/// <summary>
/// Maps the explicit server l3 section to the kernel gateway and QUIC-L3/1 listener using one shared lease and
/// policy instance so the kernel allowlist and user-space admission can never drift. Value-free diagnostics.
/// </summary>
internal static class L3ServerConfiguration
{
    internal const string CarrierName = "QUIC-L3/1";
    internal const string AlpnText = "ts1-quic-l3/1";

    internal static async Task<L3ServerConfiguredOptions> CreateAsync(
        ServerConfig configuration, ServerHostOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        ServerL3Config? configured = configuration.L3;
        if (configured is null)
            return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3", "An l3 server configuration section is required.");
        if (configuration.QuicStream is not null)
            return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3", "l3 and quicStream listeners cannot be enabled in the same host process.");
        if (options.AllowTls12Compatibility)
            return Failure(HostErrorCodes.L3Tls12Conflict, "$.l3", "QUIC-L3/1 requires TLS 1.3; disable AllowTls12Compatibility or omit l3.");
        int factoryCount = (options.L3GatewayBackendFactory is not null ? 1 : 0)
            + (options.L3MacOsGatewayBackendFactory is not null ? 1 : 0)
            + (options.L3WindowsGatewayBackendFactory is not null ? 1 : 0);
        if (factoryCount > 1)
            return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3",
                "Specify at most one L3 gateway backend factory; Linux, macOS and Windows gateway seams cannot be combined.");
        bool useMacOs = false;
        bool useWindows = false;
        if (options.L3WindowsGatewayBackendFactory is not null)
        {
            useWindows = true;
        }
        else if (options.L3MacOsGatewayBackendFactory is not null)
        {
            useMacOs = true;
        }
        else if (options.L3GatewayBackendFactory is not null)
        {
            useMacOs = false;
        }
        else if (OperatingSystem.IsLinux())
        {
            useMacOs = false;
        }
        else if (OperatingSystem.IsMacOS())
        {
            if (!OperatingSystem.IsMacOSVersionAtLeast(14))
                return Failure(HostErrorCodes.L3PlatformUnsupported, "$.l3",
                    "The macOS L3 gateway backend requires macOS 14 (Sonoma) or newer; no listener was started.");
            useMacOs = true;
        }
        else if (OperatingSystem.IsWindows())
        {
            useWindows = true;
        }
        else
        {
            return Failure(HostErrorCodes.L3PlatformUnsupported, "$.l3",
                "The kernel L3 gateway backend is available only on Linux, macOS 14+ and Windows in this build; no listener was started on this platform.");
        }
        if (useWindows)
        {
            string? dllDirectory = configured.WinDivertDllDirectory;
            if (string.IsNullOrWhiteSpace(dllDirectory) || !Path.IsPathFullyQualified(dllDirectory)
                || dllDirectory.EndsWith(Path.DirectorySeparatorChar) || dllDirectory.EndsWith(Path.AltDirectorySeparatorChar))
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertDllDirectory",
                    "The Windows L3 gateway requires winDivertDllDirectory to be an existing operator-supplied absolute directory without a trailing separator; the pinned WinDivert files are never vendored or downloaded implicitly.");
        }

        JsonFileBearerTokenStore store;
        try
        {
            string directory = configured.TokenStoreDirectory;
            if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory))
            {
                return Failure(HostErrorCodes.L3CredentialStoreUnavailable, "$.l3.tokenStoreDirectory",
                    "The configured bearer credential store directory must already exist; no directory was created.");
            }
            store = new JsonFileBearerTokenStore(directory);
            await store.ListAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return Failure(HostErrorCodes.L3CredentialStoreUnavailable, "$.l3.tokenStoreDirectory",
                "The configured bearer credential store could not be opened or read (" + exception.GetType().Name + ").");
        }

        try
        {
            if (!IPAddress.TryParse(configured.Bind, out IPAddress? bind) || bind is null)
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.bind", "The QUIC-L3/1 listener address must be an IP literal.");
            if (!TryParseCidr(configured.Ipv4Pool, out IPAddress? ipv4Network, out int ipv4Bits) || ipv4Network is null)
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.ipv4Pool", "The IPv4 lease pool must be a canonical CIDR prefix.");
            if (!IPAddress.TryParse(configured.Ipv4Gateway, out IPAddress? ipv4Gateway) || ipv4Gateway is null)
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.ipv4Gateway", "The IPv4 gateway must be an IP address.");
            if (useMacOs && configured.IncludeIpv6)
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.includeIpv6",
                    "The macOS L3 gateway is IPv4-only in this build and rejects includeIpv6 fail-closed; use the Linux gateway for dual-stack or set includeIpv6 false for macOS.");
            L3IpPrefix? ipv6Pool = null;
            IPAddress? ipv6Gateway = null;
            if (configured.IncludeIpv6)
            {
                if (!TryParseCidr(configured.Ipv6Pool, out IPAddress? ipv6Network, out int ipv6Bits) || ipv6Network is null)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.ipv6Pool", "IPv6 is enabled but the IPv6 lease pool is not a canonical CIDR prefix.");
                if (!IPAddress.TryParse(configured.Ipv6Gateway, out ipv6Gateway) || ipv6Gateway is null)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.ipv6Gateway", "IPv6 is enabled but the IPv6 gateway is not an IP address.");
                ipv6Pool = new L3IpPrefix(ipv6Network, ipv6Bits);
            }
            var lease = new L3LeaseOptions
            {
                EnabledFamilies = !useMacOs && configured.IncludeIpv6 ? L3AddressFamilies.All : L3AddressFamilies.IPv4,
                Ipv4Pool = new L3IpPrefix(ipv4Network, ipv4Bits),
                Ipv4Gateway = ipv4Gateway,
                Ipv6Pool = ipv6Pool,
                Ipv6Gateway = ipv6Gateway,
                MaxSessions = configured.MaxSessions,
                Mtu = checked((ushort)configured.Mtu),
                TtlSeconds = checked((ushort)configured.TtlSeconds),
            };
            var rules = new List<L3PolicyRule>();
            foreach (L3AllowRuleConfig allow in configured.Allow)
            {
                if (!TryParseCidr(allow.Cidr, out IPAddress? network, out int bits) || network is null)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.allow", "An L3 allow rule has an invalid destination prefix.");
                L3TransportProtocols protocols = L3TransportProtocols.None;
                foreach (string name in allow.Protocols)
                {
                    protocols |= name switch
                    {
                        "tcp" => L3TransportProtocols.Tcp,
                        "udp" => L3TransportProtocols.Udp,
                        "icmp" => L3TransportProtocols.Icmp,
                        "icmpv6" => L3TransportProtocols.Icmpv6,
                        _ => L3TransportProtocols.None,
                    };
                }
                var destination = new L3IpPrefix(network, bits);
                bool portCapable = (protocols & (L3TransportProtocols.Tcp | L3TransportProtocols.Udp)) != 0;
                if (!portCapable)
                {
                    rules.Add(new L3PolicyRule(destination, protocols, null));
                }
                else if (allow.AnyPorts)
                {
                    rules.Add(new L3PolicyRule(destination, protocols, L3PortRange.Any));
                }
                else if (allow.Ports.Length == 0)
                {
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.allow", "TCP/UDP allow rules must set anyPorts or explicit destination ports.");
                }
                else
                {
                    foreach (int port in allow.Ports)
                        rules.Add(new L3PolicyRule(destination, protocols, new L3PortRange((ushort)port, (ushort)port)));
                }
                if (rules.Count > L3Protocol.MaxPolicyRules)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.allow",
                        "The expanded L3 policy table exceeds the fixed 256-rule limit.");
            }
            L3PolicyTable policy = L3PolicyTable.Create(rules);
            var endpoint = new IPEndPoint(bind, options.UseEphemeralPortsForTesting ? 0 : configured.Port);
            var authenticator = new BearerTokenService(store);
            if (useWindows)
            {
                if (configured.PfAnchorName is not null || configured.NftTableName != "tsl3" || configured.RouteTable != 4242
                    || configured.RulePriority != 4240 || configured.IpCommandPath is not null || configured.NftCommandPath is not null)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3",
                        "pfAnchorName, nftTableName, routeTable, rulePriority, ipCommandPath and nftCommandPath are Linux/macOS gateway-only options and cannot be set with the Windows gateway.");
                IPAddress? winDivertExternalV4 = null;
                IPAddress? winDivertExternalV6 = null;
                if (configured.WinDivertExternalIpv4 is not null)
                {
                    if (!IPAddress.TryParse(configured.WinDivertExternalIpv4, out winDivertExternalV4)
                        || winDivertExternalV4.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                        return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertExternalIpv4",
                            "winDivertExternalIpv4 must be an IPv4 address literal.");
                }
                if (configured.WinDivertExternalIpv6 is not null)
                {
                    if (!configured.IncludeIpv6)
                        return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertExternalIpv6",
                            "winDivertExternalIpv6 requires includeIpv6 to be true.");
                    if (!IPAddress.TryParse(configured.WinDivertExternalIpv6, out winDivertExternalV6)
                        || winDivertExternalV6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
                        return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertExternalIpv6",
                            "winDivertExternalIpv6 must be an IPv6 address literal.");
                }
                var windowsGateway = new L3WindowsGatewayOptions
                {
                    StateDirectory = configured.StateDirectory,
                    EgressInterface = configured.EgressInterface,
                    TunName = configured.TunName ?? "tsl3s0",
                    WinDivertDllDirectory = configured.WinDivertDllDirectory,
                    WinDivertExternalIpv4 = winDivertExternalV4,
                    WinDivertExternalIpv6 = winDivertExternalV6,
                    WinDivertWfpSublayerWeight = checked((ushort)configured.WinDivertWfpSublayerWeight),
                    WinDivertUdpIdleSeconds = configured.WinDivertUdpIdleSeconds,
                    WinDivertTcpIdleSeconds = configured.WinDivertTcpIdleSeconds,
                    WinDivertIcmpIdleSeconds = configured.WinDivertIcmpIdleSeconds,
                    WinDivertPortRangeStart = checked((ushort)configured.WinDivertPortRangeStart),
                    WinDivertPortRangeEnd = checked((ushort)configured.WinDivertPortRangeEnd),
                    LeaseOptions = lease,
                    Policy = policy,
                };
                // Same validation the backend repeats on construction; no listener or adapter is created during mapping.
                windowsGateway.Validate();
                return new L3ServerConfiguredOptions(endpoint, authenticator, policy, lease, null, null, windowsGateway, []);
            }
            if (useMacOs)
            {
                if (configured.NftTableName != "tsl3" || configured.RouteTable != 4242 || configured.RulePriority != 4240
                    || configured.IpCommandPath is not null || configured.NftCommandPath is not null)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3",
                        "nftTableName, routeTable, rulePriority, ipCommandPath and nftCommandPath are Linux gateway-only options and cannot be set with the macOS gateway.");
                if (configured.WinDivertDllDirectory is not null || configured.WinDivertExternalIpv4 is not null
                    || configured.WinDivertExternalIpv6 is not null)
                    return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3",
                        "winDivertDllDirectory, winDivertExternalIpv4 and winDivertExternalIpv6 are Windows gateway-only options; omit them with the macOS gateway.");
                var macGateway = new L3MacOsGatewayOptions
                {
                    StateDirectory = configured.StateDirectory,
                    EgressInterface = configured.EgressInterface,
                    TunName = configured.TunName ?? "auto",
                    PfAnchorName = configured.PfAnchorName ?? "tsl3gw",
                    LeaseOptions = lease,
                    Policy = policy,
                };
                // Validate before a listener or socket is bound; do not construct the macOS backend here so the
                // embedding factory seam remains usable for tests on any host OS.
                macGateway.Validate();
                return new L3ServerConfiguredOptions(endpoint, authenticator, policy, lease, null, macGateway, null, []);
            }
            if (configured.PfAnchorName is not null)
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3.pfAnchorName",
                    "pfAnchorName is a macOS gateway-only option; omit it on Linux.");
            if (configured.WinDivertDllDirectory is not null || configured.WinDivertExternalIpv4 is not null
                || configured.WinDivertExternalIpv6 is not null)
                return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3",
                    "winDivertDllDirectory, winDivertExternalIpv4 and winDivertExternalIpv6 are Windows gateway-only options; omit them with the Linux gateway.");
            var gateway = new L3LinuxGatewayOptions
            {
                StateDirectory = configured.StateDirectory,
                EgressInterface = configured.EgressInterface,
                LeaseOptions = lease,
                Policy = policy,
                TunName = configured.TunName ?? "tsl3s0",
                NftTableName = configured.NftTableName,
                RouteTable = configured.RouteTable,
                RulePriority = configured.RulePriority,
                IpCommandPath = configured.IpCommandPath ?? "/usr/sbin/ip",
                NftCommandPath = configured.NftCommandPath ?? "/usr/sbin/nft",
            };
            // Validate the same invariants the gateway validates now, before a listener or socket is bound.
            // Do not construct the Linux backend here: an injected backend factory is the supported embedding seam
            // on other platforms and must not be forced through a Linux-only constructor.
            gateway.Validate();
            return new L3ServerConfiguredOptions(endpoint, authenticator, policy, lease, gateway, null, null, []);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or PlatformNotSupportedException)
        {
            return Failure(HostErrorCodes.L3OptionsInvalid, "$.l3",
                "The QUIC-L3/1 server/gateway options were rejected (" + exception.GetType().Name + ").");
        }
    }

    private static L3ServerConfiguredOptions Failure(string code, string path, string message) =>
        new(null, null, null, null, null, null, null, [new HostDiagnostic(code, path, message)]);

    private static bool TryParseCidr(string? text, out IPAddress? network, out int prefixLength)
    {
        network = null;
        prefixLength = 0;
        if (!IpPrefix.TryParse(text, out IpPrefix prefix) || prefix.Network is null) return false;
        if (!string.Equals(prefix.ToString(), text, StringComparison.Ordinal)) return false;
        network = prefix.Network;
        prefixLength = prefix.PrefixLength;
        return true;
    }
}
