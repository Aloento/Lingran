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
    IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Diagnostics.Count == 0 && ListenEndPoint is not null && Authenticator is not null
        && Policy is not null && LeaseOptions is not null && GatewayOptions is not null;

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
        if (options.L3GatewayBackendFactory is null && !OperatingSystem.IsLinux())
            return Failure(HostErrorCodes.L3PlatformUnsupported, "$.l3",
                "The kernel L3 gateway backend is available only on Linux in this build; no listener was started on this platform.");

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
                EnabledFamilies = configured.IncludeIpv6 ? L3AddressFamilies.All : L3AddressFamilies.IPv4,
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
            var gateway = new L3LinuxGatewayOptions
            {
                StateDirectory = configured.StateDirectory,
                EgressInterface = configured.EgressInterface,
                LeaseOptions = lease,
                Policy = policy,
                TunName = configured.TunName,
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
            var endpoint = new IPEndPoint(bind, options.UseEphemeralPortsForTesting ? 0 : configured.Port);
            return new L3ServerConfiguredOptions(endpoint, new BearerTokenService(store), policy, lease, gateway, []);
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
        new(null, null, null, null, null, [new HostDiagnostic(code, path, message)]);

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
