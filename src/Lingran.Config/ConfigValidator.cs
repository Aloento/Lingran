using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Lingran.Config;

/// <summary>
/// Semantic validation for the high-level v1 configuration models. Diagnostics
/// never include values from the document. Parsed documents are additionally
/// checked for unknown, duplicate and wrongly typed fields by <see cref="ConfigCodec"/>.
/// </summary>
public static class ConfigValidator
{
    public static IReadOnlyList<ConfigDiagnostic> Validate(ServerConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var bag = new DiagnosticBag();
        ValidateVersion(config.Version, bag);
        ValidateServer(config, bag);
        return bag.ToArray();
    }

    public static IReadOnlyList<ConfigDiagnostic> Validate(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var bag = new DiagnosticBag();
        ValidateVersion(config.Version, bag);
        ValidateClient(config, bag);
        return bag.ToArray();
    }

    private static void ValidateVersion(int version, DiagnosticBag bag)
    {
        if (version == ConfigDefaults.SchemaVersion)
        {
            return;
        }

        bag.Add(version == 0 ? ConfigErrorCodes.LegacyVersion : ConfigErrorCodes.UnsupportedVersion, "$.version");
    }

    private static int Count<T>(ImmutableArray<T> items) => items.IsDefault ? 0 : items.Length;

    private static IEnumerable<T> Enumerate<T>(ImmutableArray<T> items) => items.IsDefault ? Array.Empty<T>() : items;

    private static void AddIfError(string? code, string path, DiagnosticBag bag)
    {
        if (code is not null)
        {
            bag.Add(code, path);
        }
    }

    private static bool ValidateId(string? value, string path, DiagnosticBag bag)
    {
        if (ConfigRules.IsValidId(value))
        {
            return true;
        }

        bag.Add(ConfigErrorCodes.InvalidIdentifier, path);
        return false;
    }

    private static void ValidateServer(ServerConfig config, DiagnosticBag bag)
    {
        ValidateDomains(config.Domains, bag);
        ValidateListeners(config.Listeners, bag);

        if (config.Certificate is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.certificate");
        }
        else
        {
            ValidateCertificate(config.Certificate, bag);
        }

        if (config.Cover is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.cover");
        }
        else
        {
            ValidateCover(config.Cover, bag);
        }

        if (config.QuicStream is not null)
        {
            ValidateQuicStream(config.QuicStream, config.Listeners, bag);
        }
        if (config.L3 is not null)
        {
            if (config.QuicStream is not null) bag.Add(ConfigErrorCodes.L3Conflict, "$.l3");
            ValidateServerL3(config.L3, bag);
        }
    }

    private static void ValidateServerL3(ServerL3Config l3, DiagnosticBag bag)
    {
        const string path = "$.l3";
        if (!ConfigRules.TryParseIp(l3.Bind, out _)) bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".bind");
        if (l3.Port is < 1 or > 65535) bag.Add(ConfigErrorCodes.InvalidPort, path + ".port");
        ValidatePath(l3.TokenStoreDirectory, path + ".tokenStoreDirectory", bag);
        ValidatePath(l3.StateDirectory, path + ".stateDirectory", bag);
        var allowCount = Count(l3.Allow);
        if (allowCount == 0) bag.Add(ConfigErrorCodes.ListTooShort, path + ".allow");
        if (allowCount > ConfigLimits.MaxL3AllowRules) bag.Add(ConfigErrorCodes.ListTooLong, path + ".allow");
        var allowIndex = 0;
        foreach (var rule in Enumerate(l3.Allow))
        {
            var rulePath = $"{path}.allow[{allowIndex}]";
            if (rule is null)
            {
                bag.Add(ConfigErrorCodes.InvalidType, rulePath);
                allowIndex++;
                continue;
            }
            if (!ConfigRules.TryParseCidr(rule.Cidr, out var network, out var prefixLength)
                || network is null || prefixLength < 0 || HasHostBitsSet(network, prefixLength))
            {
                bag.Add(ConfigErrorCodes.InvalidCidr, rulePath + ".cidr");
            }
            var protocolCount = Count(rule.Protocols);
            if (protocolCount == 0) bag.Add(ConfigErrorCodes.L3ProtocolsRequired, rulePath + ".protocols");
            if (protocolCount > 4) bag.Add(ConfigErrorCodes.ListTooLong, rulePath + ".protocols");
            var seenProtocols = new HashSet<string>(StringComparer.Ordinal);
            bool tcpOrUdp = false;
            var protocolIndex = 0;
            foreach (var protocol in Enumerate(rule.Protocols))
            {
                if (protocol is not ("tcp" or "udp" or "icmp" or "icmpv6"))
                {
                    bag.Add(ConfigErrorCodes.InvalidEnum, $"{rulePath}.protocols[{protocolIndex}]");
                }
                else
                {
                    if (!seenProtocols.Add(protocol)) bag.Add(ConfigErrorCodes.DuplicateValue, $"{rulePath}.protocols[{protocolIndex}]");
                    if (protocol is "tcp" or "udp") tcpOrUdp = true;
                }
                protocolIndex++;
            }
            var portCount = Count(rule.Ports);
            if (portCount > 0 && !tcpOrUdp) bag.Add(ConfigErrorCodes.OptionNotAllowed, rulePath + ".ports");
            if (rule.AnyPorts && portCount > 0) bag.Add(ConfigErrorCodes.OptionNotAllowed, rulePath + ".ports");
            if (tcpOrUdp && !rule.AnyPorts && portCount == 0) bag.Add(ConfigErrorCodes.L3PortsRequired, rulePath + ".ports");
            if (portCount > ConfigLimits.MaxL3AllowPorts) bag.Add(ConfigErrorCodes.ListTooLong, rulePath + ".ports");
            var seenPorts = new HashSet<int>();
            var portIndex = 0;
            foreach (var port in Enumerate(rule.Ports))
            {
                if (port is < 1 or > 65535) bag.Add(ConfigErrorCodes.InvalidPort, $"{rulePath}.ports[{portIndex}]");
                else if (!seenPorts.Add(port)) bag.Add(ConfigErrorCodes.DuplicateValue, $"{rulePath}.ports[{portIndex}]");
                portIndex++;
            }
            allowIndex++;
        }
        if (!IsL3InterfaceToken(l3.EgressInterface) && !IsWindowsL3InterfaceAlias(l3.EgressInterface))
            bag.Add(ConfigErrorCodes.InvalidText, path + ".egressInterface");
        if (l3.TunName is not null) ValidateL3InterfaceToken(l3.TunName, path + ".tunName", bag);
        if (l3.PfAnchorName is not null
            && (l3.PfAnchorName.Length > 19 || !l3.PfAnchorName.All(static c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_')
                || l3.PfAnchorName[0] is < 'a' or > 'z'))
            bag.Add(ConfigErrorCodes.InvalidText, path + ".pfAnchorName");
        if (string.IsNullOrEmpty(l3.NftTableName) || l3.NftTableName.Length > 21
            || !l3.NftTableName.All(static c => c is >= 'a' and <= 'z' || c is >= '0' and <= '9' || c == '_')
            || l3.NftTableName[0] is < 'a' or > 'z')
            bag.Add(ConfigErrorCodes.InvalidText, path + ".nftTableName");
        if (l3.RouteTable is < 1 or > 2_000_000_000 || l3.RouteTable is 253 or 254 or 255)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".routeTable");
        if (l3.RulePriority is < 1 or > 32765) bag.Add(ConfigErrorCodes.OutOfRange, path + ".rulePriority");
        if (!ConfigRules.TryParseCidr(l3.Ipv4Pool, out var v4Pool, out var v4Prefix)
            || v4Pool is null || v4Pool.AddressFamily != AddressFamily.InterNetwork || HasHostBitsSet(v4Pool, v4Prefix))
            bag.Add(ConfigErrorCodes.InvalidCidr, path + ".ipv4Pool");
        if (!ConfigRules.TryParseIp(l3.Ipv4Gateway, out var v4Gateway) || v4Gateway is null
            || v4Gateway.AddressFamily != AddressFamily.InterNetwork)
            bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".ipv4Gateway");
        if (l3.IncludeIpv6)
        {
            if (string.IsNullOrEmpty(l3.Ipv6Pool)
                || !ConfigRules.TryParseCidr(l3.Ipv6Pool, out var v6Pool, out var v6Prefix)
                || v6Pool is null || v6Pool.AddressFamily != AddressFamily.InterNetworkV6 || HasHostBitsSet(v6Pool, v6Prefix))
                bag.Add(ConfigErrorCodes.InvalidCidr, path + ".ipv6Pool");
            if (string.IsNullOrEmpty(l3.Ipv6Gateway) || !ConfigRules.TryParseIp(l3.Ipv6Gateway, out var v6Gateway)
                || v6Gateway is null || v6Gateway.AddressFamily != AddressFamily.InterNetworkV6)
                bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".ipv6Gateway");
        }
        else
        {
            if (l3.Ipv6Pool is not null) bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".ipv6Pool");
            if (l3.Ipv6Gateway is not null) bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".ipv6Gateway");
        }
        if (l3.MaxSessions is < 1 or > 32) bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxSessions");
        if (l3.Mtu is < 1280 or > 1500) bag.Add(ConfigErrorCodes.OutOfRange, path + ".mtu");
        if (l3.TtlSeconds is < 1 or > 300) bag.Add(ConfigErrorCodes.OutOfRange, path + ".ttlSeconds");
        if (l3.IpCommandPath is not null) ValidatePath(l3.IpCommandPath, path + ".ipCommandPath", bag);
        if (l3.NftCommandPath is not null) ValidatePath(l3.NftCommandPath, path + ".nftCommandPath", bag);
        if (l3.WinDivertDllDirectory is not null)
        {
            ValidatePath(l3.WinDivertDllDirectory, path + ".winDivertDllDirectory", bag);
            if (l3.WinDivertDllDirectory.EndsWith(Path.DirectorySeparatorChar) || l3.WinDivertDllDirectory.EndsWith(Path.AltDirectorySeparatorChar))
                bag.Add(ConfigErrorCodes.InvalidText, path + ".winDivertDllDirectory");
            if (l3.PfAnchorName is not null)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".pfAnchorName");
        }
        if (l3.WinDivertExternalIpv4 is not null
            && (!ConfigRules.TryParseIp(l3.WinDivertExternalIpv4, out var winExternalV4) || winExternalV4 is null || winExternalV4.AddressFamily != AddressFamily.InterNetwork))
            bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".winDivertExternalIpv4");
        if (l3.WinDivertExternalIpv6 is not null)
        {
            if (!ConfigRules.TryParseIp(l3.WinDivertExternalIpv6, out var winExternalV6) || winExternalV6 is null || winExternalV6.AddressFamily != AddressFamily.InterNetworkV6)
                bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".winDivertExternalIpv6");
            if (!l3.IncludeIpv6) bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".winDivertExternalIpv6");
        }
        if (l3.WinDivertUdpIdleSeconds is < 1 or > 3600) bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertUdpIdleSeconds");
        if (l3.WinDivertTcpIdleSeconds is < 1 or > 3600) bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertTcpIdleSeconds");
        if (l3.WinDivertIcmpIdleSeconds is < 1 or > 3600) bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertIcmpIdleSeconds");
        if (l3.WinDivertPortRangeStart is < 1024 or > 65535) bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertPortRangeStart");
        if (l3.WinDivertPortRangeEnd is < 1024 or > 65535) bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertPortRangeEnd");
        if (l3.WinDivertPortRangeStart is >= 1024 and <= 65535 && l3.WinDivertPortRangeEnd is >= 1024 and <= 65535
            && l3.WinDivertPortRangeStart > l3.WinDivertPortRangeEnd)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertPortRangeStart");
        if (l3.WinDivertWfpSublayerWeight is < 1 or > 65534) bag.Add(ConfigErrorCodes.OutOfRange, path + ".winDivertWfpSublayerWeight");
    }

    private static void ValidateL3InterfaceToken(string? value, string path, DiagnosticBag bag)
    {
        if (!IsL3InterfaceToken(value))
            bag.Add(ConfigErrorCodes.InvalidText, path);
    }

    private static bool IsL3InterfaceToken(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 15 && value is not "." and not ".."
        && value.All(static c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '.' or '-');

    // Windows adapter aliases are single-line Unicode strings (for example "Ethernet 3" or localized names), while
    // Linux/macOS interface names use the stricter IsL3InterfaceToken rule and are re-validated by those gateway options.
    private static bool IsWindowsL3InterfaceAlias(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 128 && !value.Any(char.IsControl)
        && Regex.IsMatch(value, "^[\\p{L}\\p{N}][\\p{L}\\p{N} _().#+@&*,-]{0,127}$", RegexOptions.CultureInvariant);

    private static void ValidateQuicStream(ServerQuicStreamConfig quicStream, ImmutableArray<ListenerConfig> listeners, DiagnosticBag bag)
    {
        const string path = "$.quicStream";
        ValidateQuicStreamProfile(quicStream.Profile, path + ".profile", bag);
        ValidateQuicStreamTlsBackend(quicStream.Profile, quicStream.TlsBackend, path + ".tlsBackend", bag);
        var streamCore = quicStream.Profile == QuicStreamProfile.StreamCoreV1;
        var tlsTcp = quicStream.Profile == QuicStreamProfile.TlsTcpV1;
        if (quicStream.TcpFallback && quicStream.Profile != QuicStreamProfile.LegacyV0)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".tcpFallback");
        bool tlsTcpActive = tlsTcp || (quicStream.Profile == QuicStreamProfile.LegacyV0 && quicStream.TcpFallback);
        if (tlsTcpActive)
            ValidateBoundedInt(quicStream.TlsTcpFlowWindowBytes, ConfigLimits.MinTlsTcpFlowWindowBytes,
                ConfigLimits.MaxTlsTcpFlowWindowBytes, path + ".tlsTcpFlowWindowBytes", bag);
        if (quicStream.Profile == QuicStreamProfile.Http3Exit && quicStream.UdpExit is not null)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpExit");
        if (streamCore && quicStream.UdpExit is not null)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpExit");
        if (tlsTcp && quicStream.UdpExit is not null)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpExit");
        if (quicStream.Profile == QuicStreamProfile.Http3Exit)
        {
            bool matched = false;
            if (ConfigRules.TryParseIp(quicStream.Bind, out IPAddress? bindAddress) && bindAddress is not null)
            {
                foreach (ListenerConfig listener in Enumerate(listeners))
                {
                    if (listener.Port == quicStream.Port
                        && ConfigRules.TryParseIp(listener.Bind, out IPAddress? listenerAddress)
                        && listenerAddress is not null
                        && bindAddress.Equals(listenerAddress))
                    {
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched)
                bag.Add(ConfigErrorCodes.QuicStreamListenerMismatch, path);
        }
        if (!ConfigRules.TryParseIp(quicStream.Bind, out _))
        {
            bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".bind");
        }

        if (quicStream.Port is < 1 or > 65535)
        {
            bag.Add(ConfigErrorCodes.InvalidPort, path + ".port");
        }

        ValidatePath(quicStream.TokenStoreDirectory, path + ".tokenStoreDirectory", bag);
        ValidateExitAllowlist(quicStream.Allow, path, bag);
        if (!streamCore && quicStream.UdpExit is not null)
        {
            ValidateExitAllowlist(quicStream.UdpExit.Allow, path + ".udpExit", bag);
            ValidateBoundedInt(quicStream.UdpExit.SocketReceiveBufferBytes,
                ConfigLimits.MinUdpExitSocketReceiveBufferBytes, ConfigLimits.MaxUdpExitSocketReceiveBufferBytes,
                path + ".udpExit.socketReceiveBufferBytes", bag);
        }
        ValidateQuicStreamReceiveSettings(
            quicStream.StreamReceiveWindowBytes, quicStream.StreamReceiveBufferBytes,
            quicStream.ConnectionFlowControlWindowBytes, quicStream.ReceiveWindowBudgetBytes,
            quicStream.MaxConcurrentSessions, path, bag);
        ValidateQuicStreamCongestion(quicStream.CongestionControl, path + ".congestionControl", bag);
        ValidateQuicStreamBbrInflightGain(quicStream.BbrInflightGain, quicStream.Profile, quicStream.CongestionControl, path + ".bbrInflightGain", bag);
        if (quicStream.Profile == QuicStreamProfile.Http3Exit)
        {
            // Http3Exit serves the tunnel from the cover Kestrel HTTP/3 listener, which owns its
            // QUIC transport settings. Reject thin-QUIC tuning instead of accepting values that
            // the listener never applies.
            if (quicStream.StreamReceiveWindowBytes != ConfigDefaults.QuicStreamStreamReceiveWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveWindowBytes");
            if (quicStream.StreamReceiveBufferBytes != ConfigDefaults.QuicStreamStreamReceiveBufferBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveBufferBytes");
            if (quicStream.ConnectionFlowControlWindowBytes != ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".connectionFlowControlWindowBytes");
            if (quicStream.CongestionControl != QuicStreamCongestionControl.Cubic)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".congestionControl");
        }
        if (streamCore || tlsTcp)
        {
            if (quicStream.Fec is null)
                bag.Add(ConfigErrorCodes.InvalidType, path + ".fec");
            else if (!quicStream.Fec.Equals(new QuicStreamFecConfig()))
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".fec");
            if (quicStream.UdpFec is null)
                bag.Add(ConfigErrorCodes.InvalidType, path + ".udpFec");
            else if (!quicStream.UdpFec.Equals(new QuicStreamUdpFecConfig()))
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
        }
        else
        {
            ValidateQuicStreamFec(quicStream.Fec, path + ".fec", bag);
            ValidateQuicStreamUdpFec(quicStream.UdpFec, path + ".udpFec", bag);
            if (quicStream.UdpFec.Enabled && quicStream.Profile == QuicStreamProfile.Http3Exit)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
            if (quicStream.UdpFec.Enabled && quicStream.Fec.Enabled)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
            if (quicStream.Fec.Enabled
                && quicStream.MaxConcurrentSessions is >= ConfigLimits.MinQuicStreamConcurrentSessions and <= ConfigLimits.MaxQuicStreamConcurrentSessions
                && quicStream.ReceiveWindowBudgetBytes is >= ConfigLimits.MinQuicStreamReceiveWindowBudgetBytes and <= ConfigLimits.MaxQuicStreamReceiveWindowBudgetBytes
                && (long)quicStream.MaxConcurrentSessions * quicStream.Fec.ConnectionWindowBytes > quicStream.ReceiveWindowBudgetBytes)
            {
                bag.Add(ConfigErrorCodes.OutOfRange, path + ".fec.connectionWindowBytes");
            }
            if (quicStream.UdpFec.Enabled
                && quicStream.MaxConcurrentSessions is >= ConfigLimits.MinQuicStreamConcurrentSessions and <= ConfigLimits.MaxQuicStreamConcurrentSessions
                && quicStream.ReceiveWindowBudgetBytes is >= ConfigLimits.MinQuicStreamReceiveWindowBudgetBytes and <= ConfigLimits.MaxQuicStreamReceiveWindowBudgetBytes
                && (long)quicStream.MaxConcurrentSessions * quicStream.UdpFec.ConnectionWindowBytes > quicStream.ReceiveWindowBudgetBytes)
            {
                bag.Add(ConfigErrorCodes.OutOfRange, path + ".udpFec.connectionWindowBytes");
            }
        }
        if (tlsTcpActive
            && quicStream.MaxConcurrentSessions is >= ConfigLimits.MinQuicStreamConcurrentSessions and <= ConfigLimits.MaxQuicStreamConcurrentSessions
            && quicStream.MaxConcurrentFlowsPerConnection is >= ConfigLimits.MinQuicStreamFlowsPerConnection and <= ConfigLimits.MaxQuicStreamFlowsPerConnection
            && quicStream.MaxConcurrentFlows is >= ConfigLimits.MinQuicStreamFlows and <= ConfigLimits.MaxQuicStreamFlows
            && quicStream.TlsTcpFlowWindowBytes is >= ConfigLimits.MinTlsTcpFlowWindowBytes and <= ConfigLimits.MaxTlsTcpFlowWindowBytes
            && quicStream.ReceiveWindowBudgetBytes is >= ConfigLimits.MinQuicStreamReceiveWindowBudgetBytes and <= ConfigLimits.MaxQuicStreamReceiveWindowBudgetBytes
            && Math.Min(quicStream.MaxConcurrentFlows, (long)quicStream.MaxConcurrentSessions * quicStream.MaxConcurrentFlowsPerConnection) * quicStream.TlsTcpFlowWindowBytes > quicStream.ReceiveWindowBudgetBytes)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".receiveWindowBudgetBytes");
        }
        if (tlsTcp)
        {
            // T1 uses the kernel TCP congestion control and the platform TLS 1.3 stack; QUIC receive windows,
            // QUIC connection flow control and QUIC congestion-control tuning are not consumed by this profile.
            if (quicStream.StreamReceiveWindowBytes != ConfigDefaults.QuicStreamStreamReceiveWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveWindowBytes");
            if (quicStream.ConnectionFlowControlWindowBytes != ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".connectionFlowControlWindowBytes");
            if (quicStream.CongestionControl != QuicStreamCongestionControl.Cubic)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".congestionControl");
            if (quicStream.StreamReceiveBufferBytes != ConfigDefaults.QuicStreamStreamReceiveBufferBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveBufferBytes");
        }
        ValidateBoundedInt(quicStream.MaxConcurrentFlowsPerConnection,
            ConfigLimits.MinQuicStreamFlowsPerConnection, ConfigLimits.MaxQuicStreamFlowsPerConnection,
            path + ".maxConcurrentFlowsPerConnection", bag);
        ValidateBoundedInt(quicStream.MaxConcurrentFlows,
            ConfigLimits.MinQuicStreamFlows, ConfigLimits.MaxQuicStreamFlows,
            path + ".maxConcurrentFlows", bag);
        // StreamCoreV1 maps each admitted transport session to exactly one proxied TCP flow; the
        // shared UDP listener's engine-owned session table is bounded to 1024 entries.
        if (streamCore && quicStream.MaxConcurrentFlows > 1024)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxConcurrentFlows");
    }

    private static void ValidateQuicStreamTlsBackend(
        QuicStreamProfile profile, QuicStreamTlsBackend backend, string path, DiagnosticBag bag)
    {
        if (!Enum.IsDefined(backend))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return;
        }
        if (backend != QuicStreamTlsBackend.Auto && profile != QuicStreamProfile.StreamCoreV1)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path);
    }

    private static void ValidateClientQuicStream(ClientQuicStreamConfig? quicStream, DiagnosticBag bag)
    {
        if (quicStream is null)
            return;

        const string path = "$.quicStream";
        if (!Enum.IsDefined(quicStream.LookProfile))
            bag.Add(ConfigErrorCodes.InvalidEnum, path + ".lookProfile");
        ValidateQuicStreamProfile(quicStream.Profile, path + ".profile", bag);
        ValidateQuicStreamTlsBackend(quicStream.Profile, quicStream.TlsBackend, path + ".tlsBackend", bag);
        if (quicStream.TcpFallback && quicStream.Profile != QuicStreamProfile.LegacyV0)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".tcpFallback");
        ValidateQuicStreamBbrInflightGain(quicStream.BbrInflightGain, quicStream.Profile, quicStream.CongestionControl, path + ".bbrInflightGain", bag);
        if (quicStream.Profile == QuicStreamProfile.StreamCoreV1)
        {
            ValidateClientStreamCoreQuicStream(quicStream, path, bag);
            return;
        }
        if (quicStream.Profile == QuicStreamProfile.TlsTcpV1)
        {
            ValidateClientTlsTcpQuicStream(quicStream, path, bag);
            return;
        }
        if (quicStream.Profile == QuicStreamProfile.Http3Exit && quicStream.EnableDatagrams)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".enableDatagrams");
        if (quicStream.LookProfile == QuicStreamLookProfile.U2Look)
        {
            if (quicStream.Profile != QuicStreamProfile.Http3Exit)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".lookProfile");
            if (quicStream.StreamReceiveWindowBytes != ConfigDefaults.QuicStreamStreamReceiveWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveWindowBytes");
            if (quicStream.StreamReceiveBufferBytes != ConfigDefaults.QuicStreamStreamReceiveBufferBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveBufferBytes");
            if (quicStream.ConnectionFlowControlWindowBytes != ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".connectionFlowControlWindowBytes");
            // BBR is only a valid knob for the MsQuic Http3Exit carrier; when the profile itself is
            // wrong, the lookProfile diagnostic above is the single actionable error.
            if (quicStream.Profile == QuicStreamProfile.Http3Exit
                && quicStream.CongestionControl != QuicStreamCongestionControl.Cubic)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".congestionControl");
        }
        else if (quicStream.Profile == QuicStreamProfile.Http3Exit)
        {
            // The default Http3Exit client is the platform HTTP/3 stack. It does not consume
            // thin-QUIC receive-window or congestion-control settings; reject them instead of
            // silently running the platform defaults.
            if (quicStream.StreamReceiveWindowBytes != ConfigDefaults.QuicStreamStreamReceiveWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveWindowBytes");
            if (quicStream.StreamReceiveBufferBytes != ConfigDefaults.QuicStreamStreamReceiveBufferBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveBufferBytes");
            if (quicStream.ConnectionFlowControlWindowBytes != ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".connectionFlowControlWindowBytes");
            if (quicStream.CongestionControl != QuicStreamCongestionControl.Cubic)
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".congestionControl");
            ValidateQuicStreamCongestion(quicStream.CongestionControl, path + ".congestionControl", bag);
        }
        else
        {
            ValidateQuicStreamReceiveSettings(
                quicStream.StreamReceiveWindowBytes, quicStream.StreamReceiveBufferBytes,
                quicStream.ConnectionFlowControlWindowBytes, ConfigDefaults.QuicStreamReceiveWindowBudgetBytes,
                maxConcurrentSessions: 1, path, bag);
            if (quicStream.TcpFallback)
                ValidateBoundedInt(quicStream.TlsTcpFlowWindowBytes, ConfigLimits.MinTlsTcpFlowWindowBytes,
                    ConfigLimits.MaxTlsTcpFlowWindowBytes, path + ".tlsTcpFlowWindowBytes", bag);
            ValidateQuicStreamCongestion(quicStream.CongestionControl, path + ".congestionControl", bag);
        }
        ValidateQuicStreamFec(quicStream.Fec, path + ".fec", bag);
        if (quicStream.Fec.Enabled && !quicStream.EnableDatagrams)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".enableDatagrams");
        ValidateQuicStreamUdpFec(quicStream.UdpFec, path + ".udpFec", bag);
        if (quicStream.UdpFec.Enabled && quicStream.Profile == QuicStreamProfile.Http3Exit)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
        if (quicStream.UdpFec.Enabled && quicStream.Fec.Enabled)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
        if (quicStream.UdpFec.Enabled && !quicStream.EnableDatagrams)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".enableDatagrams");
    }

    private static void ValidateClientStreamCoreQuicStream(ClientQuicStreamConfig quicStream, string path, DiagnosticBag bag)
    {
        if (quicStream.LookProfile != QuicStreamLookProfile.Default
            && Enum.IsDefined(quicStream.LookProfile))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".lookProfile");
        if (quicStream.EnableDatagrams)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".enableDatagrams");
        if (quicStream.Fec is null)
            bag.Add(ConfigErrorCodes.InvalidType, path + ".fec");
        else if (!quicStream.Fec.Equals(new QuicStreamFecConfig()))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".fec");
        if (quicStream.UdpFec is null)
            bag.Add(ConfigErrorCodes.InvalidType, path + ".udpFec");
        else if (!quicStream.UdpFec.Equals(new QuicStreamUdpFecConfig()))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
        ValidateQuicStreamReceiveSettings(
            quicStream.StreamReceiveWindowBytes, quicStream.StreamReceiveBufferBytes,
            quicStream.ConnectionFlowControlWindowBytes, ConfigDefaults.QuicStreamReceiveWindowBudgetBytes,
            maxConcurrentSessions: 1, path, bag);
        ValidateQuicStreamCongestion(quicStream.CongestionControl, path + ".congestionControl", bag);
    }

    private static void ValidateClientTlsTcpQuicStream(ClientQuicStreamConfig quicStream, string path, DiagnosticBag bag)
    {
        if (quicStream.LookProfile != QuicStreamLookProfile.Default && Enum.IsDefined(quicStream.LookProfile))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".lookProfile");
        if (quicStream.EnableDatagrams)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".enableDatagrams");
        if (quicStream.Fec is null)
            bag.Add(ConfigErrorCodes.InvalidType, path + ".fec");
        else if (!quicStream.Fec.Equals(new QuicStreamFecConfig()))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".fec");
        if (quicStream.UdpFec is null)
            bag.Add(ConfigErrorCodes.InvalidType, path + ".udpFec");
        else if (!quicStream.UdpFec.Equals(new QuicStreamUdpFecConfig()))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".udpFec");
        ValidateQuicStreamReceiveSettings(
            quicStream.StreamReceiveWindowBytes, quicStream.StreamReceiveBufferBytes,
            quicStream.ConnectionFlowControlWindowBytes, ConfigDefaults.QuicStreamReceiveWindowBudgetBytes,
            maxConcurrentSessions: 1, path, bag);
        ValidateBoundedInt(quicStream.TlsTcpFlowWindowBytes, ConfigLimits.MinTlsTcpFlowWindowBytes,
            ConfigLimits.MaxTlsTcpFlowWindowBytes, path + ".tlsTcpFlowWindowBytes", bag);
        if (quicStream.StreamReceiveBufferBytes != ConfigDefaults.QuicStreamStreamReceiveBufferBytes)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveBufferBytes");
        if (quicStream.StreamReceiveWindowBytes != ConfigDefaults.QuicStreamStreamReceiveWindowBytes)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveWindowBytes");
        if (quicStream.ConnectionFlowControlWindowBytes != ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".connectionFlowControlWindowBytes");
        if (quicStream.CongestionControl != QuicStreamCongestionControl.Cubic)
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".congestionControl");
    }

    private static void ValidateQuicStreamUdpFec(QuicStreamUdpFecConfig? udpFec, string path, DiagnosticBag bag)
    {
        if (udpFec is null)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return;
        }
        if (!Enum.IsDefined(udpFec.Mode))
            bag.Add(ConfigErrorCodes.InvalidEnum, path + ".mode");
        if (udpFec.SmallDatagramBytes is < 0 or > 1400)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".smallDatagramBytes");
        if (udpFec.SmallMaxPacketsPerSecond is < 1 or > 10000)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".smallMaxPacketsPerSecond");
        if (!double.IsFinite(udpFec.TailMinLoss) || udpFec.TailMinLoss is < 0 or > 0.2)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".tailMinLoss");
        if (udpFec.MaxBlockK is < 8 or > 64)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxBlockK");
        if (udpFec.MaxParityR is < 0 or > 96)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxParityR");
        if (udpFec.MaxBlockK is >= 8 and <= 64 && udpFec.MaxParityR is >= 0 and <= 96 && udpFec.MaxBlockK + udpFec.MaxParityR > 255)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxParityR");
        if (udpFec.MaxSymbolBytes is < 64 or > 1400)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxSymbolBytes");
        if (udpFec.BlockFlushMs is < 1 or > 20)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".blockFlushMs");
        if (!double.IsFinite(udpFec.TargetResidual) || udpFec.TargetResidual is < 0.0001 or > 0.05)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".targetResidual");
        if (!double.IsFinite(udpFec.MaxOverheadRatio) || udpFec.MaxOverheadRatio is < 0 or > 1.25)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxOverheadRatio");
        if (udpFec.ReportIntervalMs is < 20 or > 200)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".reportIntervalMs");
        if (udpFec.FlowWindowBytes is < 256 * 1024 or > 16 * 1024 * 1024)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".flowWindowBytes");
        if (udpFec.ConnectionWindowBytes is < 1024 * 1024 or > 64 * 1024 * 1024
            || udpFec.ConnectionWindowBytes < udpFec.FlowWindowBytes)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".connectionWindowBytes");
        if (udpFec.MaxBlocksAhead is < 1 or > 32)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxBlocksAhead");
    }

    private static void ValidateQuicStreamBbrInflightGain(
        double? gain, QuicStreamProfile profile, QuicStreamCongestionControl congestionControl, string path, DiagnosticBag bag)
    {
        if (gain is null)
            return;
        if (!double.IsFinite(gain.Value)
            || (gain.Value != 0
                && (gain.Value < ConfigDefaults.MinQuicStreamBbrInflightGain || gain.Value > ConfigDefaults.MaxQuicStreamBbrInflightGain)))
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path);
            return;
        }
        if (gain.Value != 0
            && (profile != QuicStreamProfile.LegacyV0 || congestionControl != QuicStreamCongestionControl.Bbr))
            bag.Add(ConfigErrorCodes.OptionNotAllowed, path);
    }

    private static void ValidateQuicStreamFec(QuicStreamFecConfig? fec, string path, DiagnosticBag bag)
    {
        if (fec is null)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return;
        }
        if (fec.MaxBlockK is < 8 or > 64) bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxBlockK");
        if (!fec.TcpFec) bag.Add(ConfigErrorCodes.OutOfRange, path + ".tcpFec");
        if (fec.UdpFec) bag.Add(ConfigErrorCodes.OutOfRange, path + ".udpFec");
        if (fec.MaxParityR is < 0 or > 96) bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxParityR");
        if (fec.MaxSymbolBytes is < 64 or > 1400) bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxSymbolBytes");
        if (fec.BlockFlushMs is < 1 or > 50) bag.Add(ConfigErrorCodes.OutOfRange, path + ".blockFlushMs");
        if (double.IsNaN(fec.TargetResidual) || fec.TargetResidual is < 0.0001 or > 0.05) bag.Add(ConfigErrorCodes.OutOfRange, path + ".targetResidual");
        if (double.IsNaN(fec.MaxOverheadRatio) || fec.MaxOverheadRatio is < 0 or > 1.5) bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxOverheadRatio");
        if (fec.ReportIntervalMs is < 5 or > 100) bag.Add(ConfigErrorCodes.OutOfRange, path + ".reportIntervalMs");
        if (fec.FlowWindowBytes is < 1 * 1024 * 1024 or > 64 * 1024 * 1024) bag.Add(ConfigErrorCodes.OutOfRange, path + ".flowWindowBytes");
        if (fec.ConnectionWindowBytes < fec.FlowWindowBytes || fec.ConnectionWindowBytes > 256 * 1024 * 1024) bag.Add(ConfigErrorCodes.OutOfRange, path + ".connectionWindowBytes");
        if (fec.MaxBlocksAhead is < 1 or > 512) bag.Add(ConfigErrorCodes.OutOfRange, path + ".maxBlocksAhead");
    }

    private static void ValidateClientL3(ClientL3Config? l3, HashSet<string> nodeIds, ClientConfig config, DiagnosticBag bag)
    {
        if (l3 is null) return;
        const string path = "$.l3";
        if (config.Tun is { Mode: not TunMode.Disabled }) bag.Add(ConfigErrorCodes.L3Conflict, "$.tun");
        if (config.SystemProxy is { Enabled: true }) bag.Add(ConfigErrorCodes.L3Conflict, "$.systemProxy");
        if (config.Dns is { Mode: not DnsMode.System }) bag.Add(ConfigErrorCodes.L3Conflict, "$.dns");
        if (config.Dns?.FakeIp is { Enabled: true } || Count(config.Dns?.FakeIp?.Prefixes ?? []) > 0)
            bag.Add(ConfigErrorCodes.L3Conflict, "$.dns.fakeIp");
        if (ValidateId(l3.NodeId, path + ".nodeId", bag) && !nodeIds.Contains(l3.NodeId))
            bag.Add(ConfigErrorCodes.ReferenceNotFound, path + ".nodeId");
        if (l3.Port is < 1 or > 65535) bag.Add(ConfigErrorCodes.InvalidPort, path + ".port");
        if (!Enum.IsDefined(l3.Capture.Mode)) bag.Add(ConfigErrorCodes.InvalidEnum, path + ".capture.mode");
        var routeCount = Count(l3.Capture.Routes);
        if (l3.Capture.Mode == L3ClientCaptureMode.Full)
        {
            if (routeCount > 0) bag.Add(ConfigErrorCodes.L3RoutesNotAllowed, path + ".capture.routes");
        }
        else if (l3.Capture.Mode == L3ClientCaptureMode.Split)
        {
            if (routeCount == 0) bag.Add(ConfigErrorCodes.L3RoutesRequired, path + ".capture.routes");
            if (routeCount > ConfigLimits.MaxL3Routes) bag.Add(ConfigErrorCodes.ListTooLong, path + ".capture.routes");
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var index = 0;
            foreach (var route in Enumerate(l3.Capture.Routes))
            {
                var itemPath = $"{path}.capture.routes[{index}]";
                if (route is null || !ConfigRules.TryParseCidr(route, out var address, out var prefixLength)
                    || address is null || HasHostBitsSet(address, prefixLength))
                    bag.Add(ConfigErrorCodes.InvalidCidr, itemPath);
                else if (!seen.Add(route)) bag.Add(ConfigErrorCodes.DuplicateValue, itemPath);
                index++;
            }
        }
        if (l3.InterfaceName is not null)
        {
            if (string.IsNullOrWhiteSpace(l3.InterfaceName) || l3.InterfaceName.Length > 127
                || l3.InterfaceName != l3.InterfaceName.Trim() || l3.InterfaceName.Any(char.IsControl)
                || l3.InterfaceName.Contains('|'))
                bag.Add(ConfigErrorCodes.InvalidText, path + ".interfaceName");
        }
        if (l3.RequestedMtu is < 1280 or > 1500) bag.Add(ConfigErrorCodes.OutOfRange, path + ".requestedMtu");
        if (l3.CaptureTable is < 1 or > 2_000_000_000 || l3.CaptureTable is 253 or 254 or 255)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".captureTable");
        if (l3.BypassRuleBasePriority is < 1 or > 32765 || l3.DispatchRulePriority is < 1 or > 32765
            || l3.BypassRuleBasePriority >= l3.DispatchRulePriority)
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".dispatchRulePriority");
    }

    private static void ValidateQuicStreamReceiveSettings(
        int streamReceiveWindowBytes, int streamReceiveBufferBytes, int connectionFlowControlWindowBytes,
        long receiveWindowBudgetBytes, int maxConcurrentSessions, string path, DiagnosticBag bag)
    {
        if (!IsPowerOfTwo(streamReceiveWindowBytes)
            || streamReceiveWindowBytes < ConfigLimits.MinQuicStreamReceiveWindowBytes
            || streamReceiveWindowBytes > ConfigLimits.MaxQuicStreamReceiveWindowBytes)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".streamReceiveWindowBytes");
        }

        if (streamReceiveBufferBytes < ConfigLimits.MinQuicStreamReceiveBufferBytes
            || streamReceiveBufferBytes > ConfigLimits.MaxQuicStreamReceiveBufferBytes)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".streamReceiveBufferBytes");
        }

        if (!IsPowerOfTwo(connectionFlowControlWindowBytes)
            || connectionFlowControlWindowBytes < ConfigLimits.MinQuicStreamConnectionFlowControlWindowBytes
            || connectionFlowControlWindowBytes > ConfigLimits.MaxQuicStreamConnectionFlowControlWindowBytes
            || connectionFlowControlWindowBytes < streamReceiveWindowBytes)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".connectionFlowControlWindowBytes");
        }

        if (receiveWindowBudgetBytes < ConfigLimits.MinQuicStreamReceiveWindowBudgetBytes
            || receiveWindowBudgetBytes > ConfigLimits.MaxQuicStreamReceiveWindowBudgetBytes)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".receiveWindowBudgetBytes");
        }

        ValidateBoundedInt(maxConcurrentSessions,
            ConfigLimits.MinQuicStreamConcurrentSessions, ConfigLimits.MaxQuicStreamConcurrentSessions,
            path + ".maxConcurrentSessions", bag);

        if (maxConcurrentSessions is >= ConfigLimits.MinQuicStreamConcurrentSessions and <= ConfigLimits.MaxQuicStreamConcurrentSessions
            && connectionFlowControlWindowBytes is >= ConfigLimits.MinQuicStreamConnectionFlowControlWindowBytes and <= ConfigLimits.MaxQuicStreamConnectionFlowControlWindowBytes
            && receiveWindowBudgetBytes is >= ConfigLimits.MinQuicStreamReceiveWindowBudgetBytes and <= ConfigLimits.MaxQuicStreamReceiveWindowBudgetBytes
            && (long)maxConcurrentSessions * connectionFlowControlWindowBytes > receiveWindowBudgetBytes)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".receiveWindowBudgetBytes");
        }
    }

    private static bool IsPowerOfTwo(int value) => value > 0 && (value & (value - 1)) == 0;

    private static void ValidateQuicStreamCongestion(QuicStreamCongestionControl algorithm, string path, DiagnosticBag bag)
    {
        if (!Enum.IsDefined(algorithm))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
        }
    }

    private static void ValidateQuicStreamProfile(QuicStreamProfile profile, string path, DiagnosticBag bag)
    {
        if (!Enum.IsDefined(profile))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
        }
    }

    private static void ValidateBoundedInt(int value, int minimum, int maximum, string path, DiagnosticBag bag)
    {
        if (value < minimum || value > maximum)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path);
        }
    }

    private static void ValidateExitAllowlist(ImmutableArray<ExitAllowRuleConfig> allow, string path, DiagnosticBag bag)
    {
        var ruleCount = Count(allow);
        if (ruleCount == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, path + ".allow");
        }

        if (ruleCount > ConfigLimits.MaxExitAllowRules)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, path + ".allow");
        }

        var seenCidrs = new HashSet<string>(StringComparer.Ordinal);
        var ruleIndex = 0;
        foreach (var rule in Enumerate(allow))
        {
            var rulePath = $"{path}.allow[{ruleIndex}]";
            if (rule is null)
            {
                bag.Add(ConfigErrorCodes.RequiredField, rulePath);
                ruleIndex++;
                continue;
            }

            if (!ConfigRules.TryParseCidr(rule.Cidr, out var network, out var prefixLength)
                || prefixLength == 0
                || HasHostBitsSet(network!, prefixLength))
            {
                // A /0 catch-all would turn the explicit allowlist into an arbitrary relay.
                bag.Add(ConfigErrorCodes.InvalidCidr, rulePath + ".cidr");
            }
            else if (!seenCidrs.Add(Convert.ToHexString(network!.GetAddressBytes()) + "/" + prefixLength))
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, rulePath + ".cidr");
            }

            var portCount = Count(rule.Ports);
            if (portCount == 0)
            {
                bag.Add(ConfigErrorCodes.ListTooShort, rulePath + ".ports");
            }

            if (portCount > ConfigLimits.MaxExitAllowPorts)
            {
                bag.Add(ConfigErrorCodes.ListTooLong, rulePath + ".ports");
            }

            var seenPorts = new HashSet<int>();
            var portIndex = 0;
            foreach (var port in Enumerate(rule.Ports))
            {
                var portPath = $"{rulePath}.ports[{portIndex}]";
                if (port is < 1 or > 65535)
                {
                    bag.Add(ConfigErrorCodes.InvalidPort, portPath);
                }
                else if (!seenPorts.Add(port))
                {
                    bag.Add(ConfigErrorCodes.DuplicateValue, portPath);
                }

                portIndex++;
            }

            ruleIndex++;
        }
    }

    private static bool HasHostBitsSet(IPAddress network, int prefixLength)
    {
        // CIDR is an explicit network, not a shorthand that silently widens to an unrelated subnet.
        // Reject non-canonical forms instead of masking away the operator's mistake.
        var bytes = network.GetAddressBytes();
        var fullBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;
        if (remainingBits != 0 && (bytes[fullBytes] & (byte)(0xFF << (8 - remainingBits))) != 0)
        {
            return true;
        }

        for (var index = fullBytes + (remainingBits == 0 ? 0 : 1); index < bytes.Length; index++)
        {
            if (bytes[index] != 0) return true;
        }

        return false;
    }

    private static void ValidateDomains(ImmutableArray<string> domains, DiagnosticBag bag)
    {
        var count = Count(domains);
        if (count == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, "$.domains");
        }

        if (count > ConfigLimits.MaxDomains)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.domains");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var domain in Enumerate(domains))
        {
            var path = $"$.domains[{index}]";
            if (domain is null)
            {
                bag.Add(ConfigErrorCodes.InvalidHostname, path);
            }
            else
            {
                if (!ConfigRules.IsValidHostname(domain, lowercaseOnly: true))
                {
                    bag.Add(ConfigErrorCodes.InvalidHostname, path);
                }

                if (!seen.Add(domain))
                {
                    bag.Add(ConfigErrorCodes.DuplicateValue, path);
                }
            }

            index++;
        }
    }

    private static void ValidateListeners(ImmutableArray<ListenerConfig> listeners, DiagnosticBag bag)
    {
        var count = Count(listeners);
        if (count == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, "$.listeners");
        }

        if (count > ConfigLimits.MaxListeners)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.listeners");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var accepted = new List<(IPAddress Address, int Port)>();
        var index = 0;
        foreach (var listener in Enumerate(listeners))
        {
            var path = $"$.listeners[{index}]";
            if (listener is null)
            {
                bag.Add(ConfigErrorCodes.InvalidType, path);
                index++;
                continue;
            }

            if (ValidateId(listener.Id, path + ".id", bag) && !ids.Add(listener.Id))
            {
                bag.Add(ConfigErrorCodes.DuplicateId, path + ".id");
            }

            var hasAddress = ConfigRules.TryParseIp(listener.Bind, out var address);
            if (!hasAddress)
            {
                bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".bind");
            }

            var portValid = listener.Port is >= 1 and <= 65535;
            if (!portValid)
            {
                bag.Add(ConfigErrorCodes.InvalidPort, path + ".port");
            }

            if (hasAddress && address is not null && portValid)
            {
                foreach (var existing in accepted)
                {
                    if (existing.Port == listener.Port && ConfigRules.AddressesOverlap(existing.Address, address))
                    {
                        bag.Add(ConfigErrorCodes.ListenPortConflict, path + ".port");
                        break;
                    }
                }

                accepted.Add((address, listener.Port));
            }

            index++;
        }
    }

    private static void ValidateCertificate(CertificateConfig certificate, DiagnosticBag bag)
    {
        const string path = "$.certificate";
        switch (certificate)
        {
            case ManualPemCertificateConfig pem:
                ValidateExternalReference(pem.Certificate, path + ".certificate", bag);
                ValidateExternalReference(pem.PrivateKey, path + ".privateKey", bag);
                if (pem.PrivateKeyPassword is not null)
                {
                    ValidateSecretReference(pem.PrivateKeyPassword, path + ".privateKeyPassword", bag);
                }
                break;
            case ManualPfxCertificateConfig pfx:
                ValidateExternalReference(pfx.File, path + ".file", bag);
                if (pfx.Password is not null)
                {
                    ValidateSecretReference(pfx.Password, path + ".password", bag);
                }
                break;
            case SelfSignedCertificateConfig selfSigned:
                if (!selfSigned.AcknowledgeRisk)
                {
                    bag.Add(ConfigErrorCodes.SelfSignedRiskNotAcknowledged, path + ".acknowledgeRisk");
                }
                break;
            case AcmeCertificateConfig acme:
                ValidateAcmeCertificate(acme, path, bag);
                break;
            default:
                bag.Add(ConfigErrorCodes.InvalidEnum, path + ".kind");
                break;
        }
    }

    private static void ValidateAcmeCertificate(AcmeCertificateConfig acme, string path, DiagnosticBag bag)
    {
        if (acme.Account is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path + ".account");
        }
        else
        {
            ValidateSecretReference(acme.Account, path + ".account", bag);
        }

        if (acme.DirectoryUrl is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path + ".directoryUrl");
        }
        else
        {
            AddIfError(ConfigRules.CheckHttpsUrl(acme.DirectoryUrl), path + ".directoryUrl", bag);
        }

        if (acme.ContactEmail is not null && !ConfigRules.IsValidEmail(acme.ContactEmail))
        {
            bag.Add(ConfigErrorCodes.InvalidEmail, path + ".contactEmail");
        }

        if (!acme.TermsOfServiceAgreed)
        {
            bag.Add(ConfigErrorCodes.AcmeTermsNotAgreed, path + ".termsOfServiceAgreed");
        }

        if (!acme.AllowIssuance)
        {
            bag.Add(ConfigErrorCodes.AcmeIssuanceNotEnabled, path + ".allowIssuance");
        }

        if (acme.StateDirectory is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path + ".stateDirectory");
        }
        else
        {
            ValidatePath(acme.StateDirectory, path + ".stateDirectory", bag);
        }

        if (acme.Challenges is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path + ".challenges");
        }
        else
        {
            ValidateAcmeChallenges(acme.Challenges, path + ".challenges", bag);
        }

        if (acme.Renewal is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path + ".renewal");
        }
        else
        {
            ValidateAcmeRenewal(acme.Renewal, path + ".renewal", bag);
        }
    }

    private static void ValidateAcmeChallenges(AcmeChallengeConfig challenges, string path, DiagnosticBag bag)
    {
        if (challenges.Http01 is null && challenges.TlsAlpn01 is null && challenges.Dns01 is null)
        {
            bag.Add(ConfigErrorCodes.AcmeChallengeRequired, path);
        }

        if (challenges.Http01 is not null)
        {
            ValidateAcmePortBinding(challenges.Http01.Bind, challenges.Http01.Port, path + ".http01", bag);
        }

        if (challenges.TlsAlpn01 is not null)
        {
            ValidateAcmePortBinding(challenges.TlsAlpn01.Bind, challenges.TlsAlpn01.Port, path + ".tlsAlpn01", bag);
        }

        if (challenges.Dns01 is not null)
        {
            var dnsPath = path + ".dns01";
            if (!Enum.IsDefined(challenges.Dns01.Provider))
            {
                bag.Add(ConfigErrorCodes.InvalidEnum, dnsPath + ".provider");
            }
            else if (challenges.Dns01.Provider == AcmeDnsProviderKind.Cloudflare)
            {
                if (challenges.Dns01.Credential is null)
                {
                    bag.Add(ConfigErrorCodes.AcmeDnsCredentialRequired, dnsPath + ".credential");
                }
                else
                {
                    ValidateSecretReference(challenges.Dns01.Credential, dnsPath + ".credential", bag);
                }
            }
            else if (challenges.Dns01.Credential is not null)
            {
                bag.Add(ConfigErrorCodes.OptionNotAllowed, dnsPath + ".credential");
            }
        }
    }

    private static void ValidateAcmePortBinding(string? bind, int port, string path, DiagnosticBag bag)
    {
        if (bind is null || !ConfigRules.TryParseIp(bind, out _))
        {
            bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".bind");
        }

        if (port is < 1 or > 65535)
        {
            bag.Add(ConfigErrorCodes.InvalidPort, path + ".port");
        }
    }

    private static void ValidateAcmeRenewal(AcmeRenewalConfig renewal, string path, DiagnosticBag bag)
    {
        if (renewal.CheckIntervalSeconds is < 1 or > 86_400)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".checkIntervalSeconds");
        }

        if (!double.IsFinite(renewal.RenewBeforeFraction)
            || renewal.RenewBeforeFraction is < 0.05 or > 0.9)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path + ".renewBeforeFraction");
        }
    }

    private static void ValidateExternalReference(ExternalReference? reference, string path, DiagnosticBag bag)
    {
        if (reference is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path);
            return;
        }

        var hasPath = reference.Path is not null;
        var hasSecret = reference.Secret is not null;
        if (!hasPath && !hasSecret)
        {
            bag.Add(ConfigErrorCodes.ExternalReferenceRequired, path);
            return;
        }

        if (hasPath && hasSecret)
        {
            bag.Add(ConfigErrorCodes.ExternalReferenceConflict, path);
        }

        if (hasPath)
        {
            ValidatePath(reference.Path, path + ".path", bag);
        }

        if (hasSecret)
        {
            ValidateSecretReference(reference.Secret, path + ".secret", bag);
        }
    }

    private static void ValidateSecretReference(SecretReference? reference, string path, DiagnosticBag bag)
    {
        if (reference is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path);
            return;
        }

        if (!Enum.IsDefined(reference.Kind))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path + ".kind");
        }

        var name = reference.Name;
        if (!name.HasValue || !ConfigRules.IsValidSecretName(name.Reveal()))
        {
            bag.Add(ConfigErrorCodes.InvalidSecretName, path + ".name");
        }
    }

    private static void ValidatePath(string? value, string path, DiagnosticBag bag)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxPathLength || value.Any(char.IsControl))
        {
            bag.Add(ConfigErrorCodes.InvalidPath, path);
            return;
        }

        if (!ConfigRules.IsAbsolutePath(value))
        {
            bag.Add(ConfigErrorCodes.PathNotAbsolute, path);
        }
    }

    private static void ValidateCover(CoverConfig cover, DiagnosticBag bag)
    {
        if (!Enum.IsDefined(cover.Mode))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, "$.cover.mode");
            return;
        }

        if (cover.Mode != CoverMode.Welcome && cover.Welcome is not null)
        {
            bag.Add(ConfigErrorCodes.CoverSectionNotAllowed, "$.cover.welcome");
        }

        if (cover.Mode != CoverMode.Static && cover.Static is not null)
        {
            bag.Add(ConfigErrorCodes.CoverSectionNotAllowed, "$.cover.static");
        }

        if (cover.Mode != CoverMode.Mirror && cover.Mirror is not null)
        {
            bag.Add(ConfigErrorCodes.CoverSectionNotAllowed, "$.cover.mirror");
        }

        switch (cover.Mode)
        {
            case CoverMode.Welcome:
                if (cover.Welcome is null)
                {
                    bag.Add(ConfigErrorCodes.CoverSectionRequired, "$.cover.welcome");
                }
                else
                {
                    ValidateWelcome(cover.Welcome, bag);
                }
                break;
            case CoverMode.Static:
                if (cover.Static is null)
                {
                    bag.Add(ConfigErrorCodes.CoverSectionRequired, "$.cover.static");
                }
                else
                {
                    ValidateStaticCover(cover.Static, bag);
                }
                break;
            case CoverMode.Mirror:
                if (cover.Mirror is null)
                {
                    bag.Add(ConfigErrorCodes.CoverSectionRequired, "$.cover.mirror");
                }
                else
                {
                    ValidateMirrorCover(cover.Mirror, bag);
                }
                break;
        }
    }

    private static void ValidateWelcome(WelcomeCoverConfig welcome, DiagnosticBag bag)
    {
        if (welcome.BrandName is not null)
        {
            AddIfError(ConfigRules.CheckText(welcome.BrandName), "$.cover.welcome.brandName", bag);
        }

        if (welcome.Tagline is not null)
        {
            AddIfError(ConfigRules.CheckText(welcome.Tagline), "$.cover.welcome.tagline", bag);
        }

        if (welcome.Description is not null)
        {
            AddIfError(ConfigRules.CheckText(welcome.Description), "$.cover.welcome.description", bag);
        }

        if (welcome.ContactEmail is not null && !ConfigRules.IsValidEmail(welcome.ContactEmail))
        {
            bag.Add(ConfigErrorCodes.InvalidEmail, "$.cover.welcome.contactEmail");
        }

        if (welcome.Language is not null && !ConfigRules.IsValidLanguageTag(welcome.Language))
        {
            bag.Add(ConfigErrorCodes.InvalidLanguage, "$.cover.welcome.language");
        }
    }

    private static void ValidateStaticCover(StaticCoverConfig cover, DiagnosticBag bag)
    {
        if (cover.RootDirectory is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.cover.static.rootDirectory");
            return;
        }

        ValidatePath(cover.RootDirectory, "$.cover.static.rootDirectory", bag);
    }

    private static void ValidateMirrorCover(MirrorCoverConfig cover, DiagnosticBag bag)
    {
        if (cover.UpstreamUrl is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.cover.mirror.upstreamUrl");
            return;
        }

        AddIfError(ConfigRules.CheckMirrorUrl(cover.UpstreamUrl), "$.cover.mirror.upstreamUrl", bag);
    }

    private static void ValidateClient(ClientConfig config, DiagnosticBag bag)
    {
        ValidateLocalProxy(config.LocalProxy, bag);
        var nodeIds = ValidateNodes(config.Nodes, bag);
        var poolIds = ValidatePools(config.Pools, nodeIds, bag);
        ValidatePolicy(config.Policy, poolIds, bag);
        ValidateDns(config.Dns, bag);
        ValidateTun(config.Tun, bag);

        if (config.SystemProxy is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.systemProxy");
        }

        ValidateLanShare(config.LanShare, config.LocalProxy, bag);
        ValidateClientQuicStream(config.QuicStream, bag);
        ValidateClientL3(config.L3, nodeIds, config, bag);
    }

    private static void ValidateLocalProxy(LocalProxyConfig? localProxy, DiagnosticBag bag)
    {
        if (localProxy is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.localProxy");
            return;
        }

        if (!ConfigRules.TryParseIp(localProxy.Bind, out var address))
        {
            bag.Add(ConfigErrorCodes.InvalidIpAddress, "$.localProxy.bind");
        }
        else if (!ConfigRules.IsLoopbackAddress(address))
        {
            bag.Add(ConfigErrorCodes.LocalProxyBindNotLoopback, "$.localProxy.bind");
        }

        if (localProxy.Port is < 1 or > 65535)
        {
            bag.Add(ConfigErrorCodes.InvalidPort, "$.localProxy.port");
        }
    }

    private static HashSet<string> ValidateNodes(ImmutableArray<NodeConfig> nodes, DiagnosticBag bag)
    {
        var nodeIds = new HashSet<string>(StringComparer.Ordinal);
        var count = Count(nodes);
        if (count == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, "$.nodes");
        }

        if (count > ConfigLimits.MaxNodes)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.nodes");
        }

        var index = 0;
        foreach (var node in Enumerate(nodes))
        {
            var path = $"$.nodes[{index}]";
            if (node is null)
            {
                bag.Add(ConfigErrorCodes.InvalidType, path);
                index++;
                continue;
            }

            if (ValidateId(node.Id, path + ".id", bag) && !nodeIds.Add(node.Id))
            {
                bag.Add(ConfigErrorCodes.DuplicateId, path + ".id");
            }

            if (node.Name is not null)
            {
                AddIfError(ConfigRules.CheckText(node.Name), path + ".name", bag);
            }

            if (string.IsNullOrEmpty(node.Endpoint))
            {
                bag.Add(ConfigErrorCodes.RequiredField, path + ".endpoint");
            }
            else
            {
                AddIfError(ConfigRules.CheckHttpsUrl(node.Endpoint), path + ".endpoint", bag);
            }

            if (node.ServerName is not null && !ConfigRules.IsValidHostname(node.ServerName, lowercaseOnly: false))
            {
                bag.Add(ConfigErrorCodes.InvalidHostname, path + ".serverName");
            }

            if (node.Credential is not null)
            {
                ValidateSecretReference(node.Credential, path + ".credential", bag);
            }

            index++;
        }

        return nodeIds;
    }

    private static HashSet<string> ValidatePools(ImmutableArray<ExitPoolConfig> pools, HashSet<string> nodeIds, DiagnosticBag bag)
    {
        var poolIds = new HashSet<string>(StringComparer.Ordinal);
        var count = Count(pools);
        if (count == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, "$.pools");
        }

        if (count > ConfigLimits.MaxPools)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.pools");
        }

        var index = 0;
        foreach (var pool in Enumerate(pools))
        {
            var path = $"$.pools[{index}]";
            if (pool is null)
            {
                bag.Add(ConfigErrorCodes.InvalidType, path);
                index++;
                continue;
            }

            if (ValidateId(pool.Id, path + ".id", bag) && !poolIds.Add(pool.Id))
            {
                bag.Add(ConfigErrorCodes.DuplicateId, path + ".id");
            }

            var memberCount = Count(pool.Members);
            if (memberCount == 0)
            {
                bag.Add(ConfigErrorCodes.ListTooShort, path + ".members");
            }

            if (memberCount > ConfigLimits.MaxPoolMembers)
            {
                bag.Add(ConfigErrorCodes.ListTooLong, path + ".members");
            }

            var members = new HashSet<string>(StringComparer.Ordinal);
            var memberIndex = 0;
            foreach (var member in Enumerate(pool.Members))
            {
                var memberPath = $"{path}.members[{memberIndex}]";
                if (member is null || !nodeIds.Contains(member))
                {
                    bag.Add(ConfigErrorCodes.ReferenceNotFound, memberPath);
                }
                else if (!members.Add(member))
                {
                    bag.Add(ConfigErrorCodes.DuplicateValue, memberPath);
                }

                memberIndex++;
            }

            if (!Enum.IsDefined(pool.Selector))
            {
                bag.Add(ConfigErrorCodes.InvalidEnum, path + ".selector");
            }
            else if (pool.Selector == ExitSelectorKind.Manual)
            {
                if (pool.ManualNodeId is null)
                {
                    bag.Add(ConfigErrorCodes.ManualSelectorRequired, path + ".manualNodeId");
                }
                else if (!members.Contains(pool.ManualNodeId))
                {
                    bag.Add(ConfigErrorCodes.ReferenceNotFound, path + ".manualNodeId");
                }
            }
            else if (pool.ManualNodeId is not null)
            {
                bag.Add(ConfigErrorCodes.ManualSelectorNotAllowed, path + ".manualNodeId");
            }

            index++;
        }

        return poolIds;
    }

    private static void ValidatePolicy(ClientPolicyConfig? policy, HashSet<string> poolIds, DiagnosticBag bag)
    {
        if (policy is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.policy");
            return;
        }

        if (string.IsNullOrEmpty(policy.DefaultPool))
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.policy.defaultPool");
        }
        else if (!poolIds.Contains(policy.DefaultPool))
        {
            bag.Add(ConfigErrorCodes.ReferenceNotFound, "$.policy.defaultPool");
        }

        var count = Count(policy.RuleSetIds);
        if (count > ConfigLimits.MaxRuleSetReferences)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.policy.ruleSetIds");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var ruleSetId in Enumerate(policy.RuleSetIds))
        {
            var path = $"$.policy.ruleSetIds[{index}]";
            if (ruleSetId is null)
            {
                bag.Add(ConfigErrorCodes.InvalidIdentifier, path);
                index++;
                continue;
            }

            if (ValidateId(ruleSetId, path, bag) && !seen.Add(ruleSetId))
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, path);
            }

            index++;
        }

        ValidatePolicyRules(policy, poolIds, seen, bag);
    }

    private static void ValidatePolicyRules(
        ClientPolicyConfig policy,
        HashSet<string> poolIds,
        HashSet<string> ruleSetIds,
        DiagnosticBag bag)
    {
        if (policy.RulesVersion is { } rulesVersion)
        {
            if (rulesVersion != 1)
            {
                bag.Add(ConfigErrorCodes.UnsupportedVersion, "$.policy.rulesVersion");
            }
        }
        else if (Count(policy.Rules) > 0)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.policy.rulesVersion");
        }

        var count = Count(policy.Rules);
        if (count > ConfigLimits.MaxPolicyRules)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.policy.rules");
        }

        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var rule in Enumerate(policy.Rules))
        {
            var path = $"$.policy.rules[{index}]";
            if (rule is null)
            {
                bag.Add(ConfigErrorCodes.InvalidType, path);
                index++;
                continue;
            }

            ValidatePolicyRule(rule, path, poolIds, ruleSetIds, seenIds, bag);
            index++;
        }
    }

    private static void ValidatePolicyRule(
        ClientPolicyRuleConfig rule,
        string path,
        HashSet<string> poolIds,
        HashSet<string> ruleSetIds,
        HashSet<string> seenIds,
        DiagnosticBag bag)
    {
        if (ValidateId(rule.Id, path + ".id", bag) && !seenIds.Add(rule.Id))
        {
            bag.Add(ConfigErrorCodes.DuplicateValue, path + ".id");
        }

        switch (rule.Action)
        {
            case ClientPolicyRuleAction.Block:
            case ClientPolicyRuleAction.Reject:
                if (rule.Pool is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".pool");
                }

                break;
            case ClientPolicyRuleAction.Route:
                if (string.IsNullOrEmpty(rule.Pool))
                {
                    bag.Add(ConfigErrorCodes.RequiredField, path + ".pool");
                }
                else if (!poolIds.Contains(rule.Pool))
                {
                    bag.Add(ConfigErrorCodes.ReferenceNotFound, path + ".pool");
                }

                break;
            default:
                bag.Add(ConfigErrorCodes.InvalidEnum, path + ".action");
                break;
        }

        if (rule.Match is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path + ".match");
            return;
        }

        ValidatePolicyRuleMatch(rule.Match, path + ".match", ruleSetIds, bag);
    }

    private static void ValidatePolicyRuleMatch(
        ClientPolicyRuleMatchConfig match,
        string path,
        HashSet<string> ruleSetIds,
        DiagnosticBag bag)
    {
        var conditionCount = 0;
        conditionCount += ValidateRuleDomains(match.DomainExact, path + ".domainExact", bag);
        conditionCount += ValidateRuleDomains(match.DomainSuffix, path + ".domainSuffix", bag);
        conditionCount += ValidateRuleCidrs(match.DestinationCidr, path + ".destinationCidr", bag);
        conditionCount += ValidateRulePorts(match.DestinationPorts, path + ".destinationPorts", bag);

        if (match.Transport is { } transport)
        {
            if (!Enum.IsDefined(transport))
            {
                bag.Add(ConfigErrorCodes.InvalidEnum, path + ".transport");
            }

            conditionCount++;
        }

        if (match.RuleSet is { } ruleSet)
        {
            conditionCount++;
            if (ValidateId(ruleSet, path + ".ruleSet", bag) && !ruleSetIds.Contains(ruleSet))
            {
                bag.Add(ConfigErrorCodes.ReferenceNotFound, path + ".ruleSet");
            }
        }

        if (match.RuleSetVersion is { } ruleSetVersion)
        {
            if (match.RuleSet is null)
            {
                bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".ruleSetVersion");
            }
            else if (string.IsNullOrWhiteSpace(ruleSetVersion))
            {
                bag.Add(ConfigErrorCodes.EmptyString, path + ".ruleSetVersion");
            }
            else if (ruleSetVersion.Length > ConfigLimits.MaxStringLength)
            {
                bag.Add(ConfigErrorCodes.StringTooLong, path + ".ruleSetVersion");
            }
        }

        if (conditionCount == 0)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path);
        }
    }

    private static int ValidateRuleDomains(
        ImmutableArray<string> domains,
        string path,
        DiagnosticBag bag)
    {
        if (!ValidateRuleMatchList(domains, path, bag))
        {
            return 0;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var domain in domains)
        {
            var itemPath = $"{path}[{index}]";
            if (domain is null || !ConfigRules.IsValidHostname(domain, lowercaseOnly: false))
            {
                bag.Add(ConfigErrorCodes.InvalidHostname, itemPath);
            }
            else if (!seen.Add(domain))
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, itemPath);
            }

            index++;
        }

        return domains.Length;
    }

    private static int ValidateRuleCidrs(ImmutableArray<string> cidrs, string path, DiagnosticBag bag)
    {
        if (!ValidateRuleMatchList(cidrs, path, bag))
        {
            return 0;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var cidr in cidrs)
        {
            var itemPath = $"{path}[{index}]";
            if (cidr is null
                || !ConfigRules.TryParseCidr(cidr, out var address, out var prefixLength)
                || HasHostBitsSet(address, prefixLength))
            {
                bag.Add(ConfigErrorCodes.InvalidCidr, itemPath);
            }
            else if (!seen.Add(cidr))
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, itemPath);
            }

            index++;
        }

        return cidrs.Length;
    }

    private static int ValidateRulePorts(ImmutableArray<int> ports, string path, DiagnosticBag bag)
    {
        if (!ValidateRuleMatchList(ports, path, bag))
        {
            return 0;
        }

        var seen = new HashSet<int>();
        var index = 0;
        foreach (var port in ports)
        {
            var itemPath = $"{path}[{index}]";
            if (port is < 1 or > 65535)
            {
                bag.Add(ConfigErrorCodes.InvalidPort, itemPath);
            }
            else if (!seen.Add(port))
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, itemPath);
            }

            index++;
        }

        return ports.Length;
    }

    private static bool ValidateRuleMatchList<T>(ImmutableArray<T> items, string path, DiagnosticBag bag)
    {
        if (items.IsDefault)
        {
            return false;
        }

        if (items.Length == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, path);
            return false;
        }

        if (items.Length > ConfigLimits.MaxRuleMatchValues)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, path);
        }

        return true;
    }

    private static void ValidateDns(DnsConfig? dns, DiagnosticBag bag)
    {
        if (dns is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.dns");
            return;
        }

        if (!Enum.IsDefined(dns.Mode))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, "$.dns.mode");
            return;
        }

        if (dns.Mode == DnsMode.System)
        {
            if (Count(dns.Pools) > 0)
            {
                bag.Add(ConfigErrorCodes.DnsCustomSettingsNotAllowed, "$.dns.pools");
            }

            if (dns.DefaultPool is not null)
            {
                bag.Add(ConfigErrorCodes.DnsCustomSettingsNotAllowed, "$.dns.defaultPool");
            }

            if (dns.FakeIp is not null && (dns.FakeIp.Enabled || Count(dns.FakeIp.Prefixes) > 0))
            {
                bag.Add(ConfigErrorCodes.DnsCustomSettingsNotAllowed, "$.dns.fakeIp");
            }

            return;
        }

        var poolIds = new HashSet<string>(StringComparer.Ordinal);
        var poolCount = Count(dns.Pools);
        if (poolCount == 0)
        {
            bag.Add(ConfigErrorCodes.ListTooShort, "$.dns.pools");
        }

        if (poolCount > ConfigLimits.MaxDnsPools)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.dns.pools");
        }

        var index = 0;
        foreach (var pool in Enumerate(dns.Pools))
        {
            var path = $"$.dns.pools[{index}]";
            if (pool is null)
            {
                bag.Add(ConfigErrorCodes.InvalidType, path);
                index++;
                continue;
            }

            if (ValidateId(pool.Id, path + ".id", bag) && !poolIds.Add(pool.Id))
            {
                bag.Add(ConfigErrorCodes.DuplicateId, path + ".id");
            }

            var upstreamCount = Count(pool.Upstreams);
            if (upstreamCount == 0)
            {
                bag.Add(ConfigErrorCodes.ListTooShort, path + ".upstreams");
            }

            if (upstreamCount > ConfigLimits.MaxDnsUpstreams)
            {
                bag.Add(ConfigErrorCodes.ListTooLong, path + ".upstreams");
            }

            var upstreamIndex = 0;
            foreach (var upstream in Enumerate(pool.Upstreams))
            {
                var upstreamPath = $"{path}.upstreams[{upstreamIndex}]";
                if (upstream is null)
                {
                    bag.Add(ConfigErrorCodes.InvalidType, upstreamPath);
                }
                else
                {
                    ValidateDnsUpstream(upstream, upstreamPath, bag);
                }

                upstreamIndex++;
            }

            index++;
        }

        if (string.IsNullOrEmpty(dns.DefaultPool))
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.dns.defaultPool");
        }
        else if (!poolIds.Contains(dns.DefaultPool))
        {
            bag.Add(ConfigErrorCodes.ReferenceNotFound, "$.dns.defaultPool");
        }

        ValidateFakeIp(dns.FakeIp, bag);
    }

    private static void ValidateDnsUpstream(DnsUpstreamConfig upstream, string path, DiagnosticBag bag)
    {
        if (!Enum.IsDefined(upstream.Type))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path + ".type");
            return;
        }

        switch (upstream.Type)
        {
            case DnsUpstreamKind.Doh:
                if (string.IsNullOrEmpty(upstream.Url))
                {
                    bag.Add(ConfigErrorCodes.RequiredField, path + ".url");
                }
                else
                {
                    AddIfError(ConfigRules.CheckHttpsUrl(upstream.Url), path + ".url", bag);
                }

                if (upstream.Host is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".host");
                }

                if (upstream.Address is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".address");
                }

                if (upstream.Port is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".port");
                }
                break;
            case DnsUpstreamKind.Dot:
                if (string.IsNullOrEmpty(upstream.Host))
                {
                    bag.Add(ConfigErrorCodes.RequiredField, path + ".host");
                }
                else if (!ConfigRules.IsValidHostnameOrIpAddress(upstream.Host))
                {
                    bag.Add(ConfigErrorCodes.InvalidHostname, path + ".host");
                }

                if (upstream.Url is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".url");
                }

                if (upstream.Address is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".address");
                }

                if (upstream.Port is not null)
                {
                    ValidateOptionalPort(upstream.Port.Value, path + ".port", bag);
                }
                break;
            case DnsUpstreamKind.Udp:
            case DnsUpstreamKind.Tcp:
                if (string.IsNullOrEmpty(upstream.Address))
                {
                    bag.Add(ConfigErrorCodes.RequiredField, path + ".address");
                }
                else if (!ConfigRules.TryParseIp(upstream.Address, out _))
                {
                    bag.Add(ConfigErrorCodes.InvalidIpAddress, path + ".address");
                }

                if (upstream.Url is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".url");
                }

                if (upstream.Host is not null)
                {
                    bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".host");
                }

                if (upstream.Port is not null)
                {
                    ValidateOptionalPort(upstream.Port.Value, path + ".port", bag);
                }
                break;
        }
    }

    private static void ValidateOptionalPort(int port, string path, DiagnosticBag bag)
    {
        if (port is < 1 or > 65535)
        {
            bag.Add(ConfigErrorCodes.InvalidPort, path);
        }
    }

    private static void ValidateFakeIp(FakeIpConfig? fakeIp, DiagnosticBag bag)
    {
        const string path = "$.dns.fakeIp";
        if (fakeIp is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, path);
            return;
        }

        var count = Count(fakeIp.Prefixes);
        if (fakeIp.Enabled && count == 0)
        {
            bag.Add(ConfigErrorCodes.FakeIpPrefixesRequired, path + ".prefixes");
        }

        if (!fakeIp.Enabled && count > 0)
        {
            bag.Add(ConfigErrorCodes.FakeIpPrefixesNotAllowed, path + ".prefixes");
        }

        if (count > ConfigLimits.MaxFakeIpPrefixes)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, path + ".prefixes");
        }

        var accepted = new List<(IPAddress Address, int PrefixLength)>();
        var index = 0;
        foreach (var prefix in Enumerate(fakeIp.Prefixes))
        {
            var prefixPath = $"{path}.prefixes[{index}]";
            if (prefix is null || !ConfigRules.TryParseCidr(prefix, out var address, out var prefixLength))
            {
                bag.Add(ConfigErrorCodes.InvalidCidr, prefixPath);
                index++;
                continue;
            }

            var overlap = false;
            foreach (var existing in accepted)
            {
                if (ConfigRules.CidrsOverlap(existing.Address, existing.PrefixLength, address, prefixLength))
                {
                    overlap = true;
                    break;
                }
            }

            if (overlap)
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, prefixPath);
            }
            else
            {
                accepted.Add((address, prefixLength));
            }

            index++;
        }
    }

    private static void ValidateTun(TunConfig? tun, DiagnosticBag bag)
    {
        if (tun is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.tun");
            return;
        }

        if (!Enum.IsDefined(tun.Mode))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, "$.tun.mode");
            return;
        }

        var count = Count(tun.Routes);
        if (tun.Mode == TunMode.Disabled)
        {
            if (tun.IncludeIpv6)
            {
                bag.Add(ConfigErrorCodes.OptionNotAllowed, "$.tun.includeIpv6");
            }

            if (count > 0)
            {
                bag.Add(ConfigErrorCodes.TunRoutesNotAllowed, "$.tun.routes");
            }

            return;
        }

        if (tun.Mode == TunMode.Full)
        {
            if (count > 0)
            {
                bag.Add(ConfigErrorCodes.TunRoutesNotAllowed, "$.tun.routes");
            }

            return;
        }

        if (count == 0)
        {
            bag.Add(ConfigErrorCodes.TunRoutesRequired, "$.tun.routes");
        }

        if (count > ConfigLimits.MaxTunRoutes)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.tun.routes");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var route in Enumerate(tun.Routes))
        {
            var path = $"$.tun.routes[{index}]";
            if (route is null || !ConfigRules.TryParseCidr(route, out var address, out _))
            {
                bag.Add(ConfigErrorCodes.InvalidCidr, path);
            }
            else
            {
                if (address.AddressFamily == AddressFamily.InterNetworkV6 && !tun.IncludeIpv6)
                {
                    bag.Add(ConfigErrorCodes.TunIpv6RouteRequiresIpv6, path);
                }

                if (!seen.Add(route))
                {
                    bag.Add(ConfigErrorCodes.DuplicateValue, path);
                }
            }

            index++;
        }
    }

    private static void ValidateLanShare(LanShareConfig? lanShare, LocalProxyConfig? localProxy, DiagnosticBag bag)
    {
        if (lanShare is null)
        {
            bag.Add(ConfigErrorCodes.RequiredField, "$.lanShare");
            return;
        }

        var bindValid = ConfigRules.TryParseIp(lanShare.Bind, out var bindAddress) && bindAddress is not null;
        if (!bindValid)
        {
            bag.Add(ConfigErrorCodes.InvalidIpAddress, "$.lanShare.bind");
        }

        var portValid = lanShare.Port is >= 1 and <= 65535;
        if (!portValid)
        {
            bag.Add(ConfigErrorCodes.InvalidPort, "$.lanShare.port");
        }

        if (!Enum.IsDefined(lanShare.Authentication))
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, "$.lanShare.authentication");
        }

        if (lanShare.MaxConnections is < 1 or > 4096)
        {
            bag.Add(ConfigErrorCodes.OutOfRange, "$.lanShare.maxConnections");
        }

        if (lanShare.MaxBytesPerSecond is not null && (lanShare.MaxBytesPerSecond < 1 || lanShare.MaxBytesPerSecond > 1000000000L))
        {
            bag.Add(ConfigErrorCodes.OutOfRange, "$.lanShare.maxBytesPerSecond");
        }

        var sourceCount = Count(lanShare.AllowedSources);
        if (sourceCount > ConfigLimits.MaxAllowedSources)
        {
            bag.Add(ConfigErrorCodes.ListTooLong, "$.lanShare.allowedSources");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var index = 0;
        foreach (var source in Enumerate(lanShare.AllowedSources))
        {
            var path = $"$.lanShare.allowedSources[{index}]";
            if (source is null || !ConfigRules.TryParseCidr(source, out _, out _))
            {
                bag.Add(ConfigErrorCodes.InvalidCidr, path);
            }
            else if (!seen.Add(source))
            {
                bag.Add(ConfigErrorCodes.DuplicateValue, path);
            }

            index++;
        }

        if (!lanShare.Enabled)
        {
            return;
        }

        if (Enum.IsDefined(lanShare.Authentication) && lanShare.Authentication == LanShareAuthentication.None && !lanShare.AcknowledgeUnauthenticatedRisk)
        {
            bag.Add(ConfigErrorCodes.LanShareUnauthenticatedRiskNotAcknowledged, "$.lanShare.acknowledgeUnauthenticatedRisk");
        }

        if (bindValid && bindAddress is not null && !ConfigRules.IsLoopbackAddress(bindAddress) && sourceCount == 0)
        {
            bag.Add(ConfigErrorCodes.LanShareSourcesRequired, "$.lanShare.allowedSources");
        }

        if (bindValid && bindAddress is not null && portValid && localProxy is not null &&
            ConfigRules.TryParseIp(localProxy.Bind, out var localProxyAddress) && localProxyAddress is not null &&
            localProxy.Port == lanShare.Port && ConfigRules.AddressesOverlap(bindAddress, localProxyAddress))
        {
            bag.Add(ConfigErrorCodes.PortConflict, "$.lanShare.port");
        }
    }
}
