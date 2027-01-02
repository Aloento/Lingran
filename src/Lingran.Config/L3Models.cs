using System.Collections.Immutable;

namespace Lingran.Config;

/// <summary>How the opt-in client L3 host captures traffic into its TUN interface.</summary>
public enum L3ClientCaptureMode
{
    /// <summary>Only the explicitly listed CIDR prefixes are captured.</summary>
    Split = 0,

    /// <summary>Dual-stack full capture (0.0.0.0/0 and ::/0). Both families must be offered by the server.</summary>
    Full = 1,
}

/// <summary>Explicit capture intent for the QUIC-L3 client host. Routes are canonical CIDR text.</summary>
public sealed record L3ClientCaptureConfig
{
    public L3ClientCaptureMode Mode { get; init; } = L3ClientCaptureMode.Split;
    public ImmutableArray<string> Routes { get; init; } = [];

    public bool Equals(L3ClientCaptureConfig? other) =>
        other is not null
        && Mode == other.Mode
        && ConfigModelEquality.SequenceEqual(Routes, other.Routes);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Mode);
        hash.Add(ConfigModelEquality.SequenceHash(Routes));
        return hash.ToHashCode();
    }
}

/// <summary>
/// Opt-in client QUIC-L3 (standard ALPN h3) host configuration. Omitting this section keeps the ordinary
/// client carrier paths unchanged. The referenced node supplies the remote host,
/// server name and bearer-token credential; <see cref="Port"/> is the dedicated L3 UDP port. The L3 host never
/// changes OS DNS or system-proxy settings.
/// </summary>
public sealed record ClientL3Config
{
    public string NodeId { get; init; } = string.Empty;
    public int Port { get; init; }
    public L3ClientCaptureConfig Capture { get; init; } = new();
    public string? InterfaceName { get; init; }
    public int RequestedMtu { get; init; } = 1500;
    public int CaptureTable { get; init; } = 51820;
    public int BypassRuleBasePriority { get; init; } = 16000;
    public int DispatchRulePriority { get; init; } = 17000;

    public bool Equals(ClientL3Config? other) =>
        other is not null
        && string.Equals(NodeId, other.NodeId, StringComparison.Ordinal)
        && Port == other.Port
        && Equals(Capture, other.Capture)
        && string.Equals(InterfaceName, other.InterfaceName, StringComparison.Ordinal)
        && RequestedMtu == other.RequestedMtu
        && CaptureTable == other.CaptureTable
        && BypassRuleBasePriority == other.BypassRuleBasePriority
        && DispatchRulePriority == other.DispatchRulePriority;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(NodeId, StringComparer.Ordinal);
        hash.Add(Port);
        hash.Add(Capture);
        hash.Add(InterfaceName, StringComparer.Ordinal);
        hash.Add(RequestedMtu);
        hash.Add(CaptureTable);
        hash.Add(BypassRuleBasePriority);
        hash.Add(DispatchRulePriority);
        return hash.ToHashCode();
    }
}

/// <summary>
/// One server-side QUIC-L3 destination allow rule. Protocols are a non-empty subset of
/// tcp, udp, icmp and icmpv6. Ports and <see cref="AnyPorts"/> are only valid for rules that include
/// tcp or udp; ICMP-only rules must leave both unset. TCP/UDP rules must either set
/// <see cref="AnyPorts"/> or supply explicit destination ports.
/// </summary>
public sealed record L3AllowRuleConfig
{
    public string Cidr { get; init; } = string.Empty;
    public ImmutableArray<string> Protocols { get; init; } = [];
    public ImmutableArray<int> Ports { get; init; } = [];
    public bool AnyPorts { get; init; }

    public bool Equals(L3AllowRuleConfig? other) =>
        other is not null
        && string.Equals(Cidr, other.Cidr, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Protocols, other.Protocols)
        && ConfigModelEquality.SequenceEqual(Ports, other.Ports)
        && AnyPorts == other.AnyPorts;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Cidr, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Protocols));
        hash.Add(ConfigModelEquality.SequenceHash(Ports));
        hash.Add(AnyPorts);
        return hash.ToHashCode();
    }
}

/// <summary>
/// Opt-in server QUIC-L3 listener plus Linux kernel gateway deployment. Omitting this section leaves the cover
/// host unchanged. The listener requires a real bearer token store, explicit public-only destination allow rules,
/// explicit leases/pools and an explicit egress interface. It never shares configuration with quicStream.
/// </summary>
public sealed record ServerL3Config
{
    public string Bind { get; init; } = string.Empty;
    public int Port { get; init; }
    public string TokenStoreDirectory { get; init; } = string.Empty;
    public ImmutableArray<L3AllowRuleConfig> Allow { get; init; } = [];
    public string EgressInterface { get; init; } = string.Empty;
    public string StateDirectory { get; init; } = string.Empty;
    /// <summary>Optional explicit TUN name: Linux defaults to "tsl3s0", macOS defaults to "auto" (kernel utunN).</summary>
    public string? TunName { get; init; }
    /// <summary>macOS-only PF filter anchor (the NAT anchor is this name plus "_nat"); default "tsl3gw".</summary>
    public string? PfAnchorName { get; init; }
    public string NftTableName { get; init; } = "tsl3";
    public int RouteTable { get; init; } = 4242;
    public int RulePriority { get; init; } = 4240;
    public bool IncludeIpv6 { get; init; } = true;
    public string Ipv4Pool { get; init; } = string.Empty;
    public string Ipv4Gateway { get; init; } = string.Empty;
    public string? Ipv6Pool { get; init; }
    public string? Ipv6Gateway { get; init; }
    public int MaxSessions { get; init; } = 8;
    public int Mtu { get; init; } = 1500;
    public int TtlSeconds { get; init; } = 60;
    public string? IpCommandPath { get; init; }
    public string? NftCommandPath { get; init; }
    /// <summary>Windows WinDivert gateway: absolute directory holding the pinned WinDivert 2.2.2 x64 binaries (required on Windows; the Windows archive stages them in its server directory and validation fails closed when absent or mismatched).</summary>
    public string? WinDivertDllDirectory { get; init; }
    /// <summary>Windows gateway: optional explicit external NAT IPv4 address on the egress interface (null = first usable egress address).</summary>
    public string? WinDivertExternalIpv4 { get; init; }
    /// <summary>Windows gateway: optional explicit external NAT IPv6 address on the egress interface (null = first usable egress address).</summary>
    public string? WinDivertExternalIpv6 { get; init; }
    public int WinDivertUdpIdleSeconds { get; init; } = 60;
    public int WinDivertTcpIdleSeconds { get; init; } = 300;
    public int WinDivertIcmpIdleSeconds { get; init; } = 60;
    public int WinDivertPortRangeStart { get; init; } = 49152;
    public int WinDivertPortRangeEnd { get; init; } = 65535;
    public int WinDivertWfpSublayerWeight { get; init; } = 32768;

    public bool Equals(ServerL3Config? other) =>
        other is not null
        && string.Equals(Bind, other.Bind, StringComparison.Ordinal)
        && Port == other.Port
        && string.Equals(TokenStoreDirectory, other.TokenStoreDirectory, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Allow, other.Allow)
        && string.Equals(EgressInterface, other.EgressInterface, StringComparison.Ordinal)
        && string.Equals(StateDirectory, other.StateDirectory, StringComparison.Ordinal)
        && string.Equals(TunName, other.TunName, StringComparison.Ordinal)
        && string.Equals(PfAnchorName, other.PfAnchorName, StringComparison.Ordinal)
        && string.Equals(NftTableName, other.NftTableName, StringComparison.Ordinal)
        && RouteTable == other.RouteTable
        && RulePriority == other.RulePriority
        && IncludeIpv6 == other.IncludeIpv6
        && string.Equals(Ipv4Pool, other.Ipv4Pool, StringComparison.Ordinal)
        && string.Equals(Ipv4Gateway, other.Ipv4Gateway, StringComparison.Ordinal)
        && string.Equals(Ipv6Pool, other.Ipv6Pool, StringComparison.Ordinal)
        && string.Equals(Ipv6Gateway, other.Ipv6Gateway, StringComparison.Ordinal)
        && MaxSessions == other.MaxSessions
        && Mtu == other.Mtu
        && TtlSeconds == other.TtlSeconds
        && string.Equals(IpCommandPath, other.IpCommandPath, StringComparison.Ordinal)
        && string.Equals(NftCommandPath, other.NftCommandPath, StringComparison.Ordinal)
        && string.Equals(WinDivertDllDirectory, other.WinDivertDllDirectory, StringComparison.Ordinal)
        && string.Equals(WinDivertExternalIpv4, other.WinDivertExternalIpv4, StringComparison.Ordinal)
        && string.Equals(WinDivertExternalIpv6, other.WinDivertExternalIpv6, StringComparison.Ordinal)
        && WinDivertUdpIdleSeconds == other.WinDivertUdpIdleSeconds
        && WinDivertTcpIdleSeconds == other.WinDivertTcpIdleSeconds
        && WinDivertIcmpIdleSeconds == other.WinDivertIcmpIdleSeconds
        && WinDivertPortRangeStart == other.WinDivertPortRangeStart
        && WinDivertPortRangeEnd == other.WinDivertPortRangeEnd
        && WinDivertWfpSublayerWeight == other.WinDivertWfpSublayerWeight;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Bind, StringComparer.Ordinal);
        hash.Add(Port);
        hash.Add(TokenStoreDirectory, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Allow));
        hash.Add(EgressInterface, StringComparer.Ordinal);
        hash.Add(StateDirectory, StringComparer.Ordinal);
        hash.Add(TunName, StringComparer.Ordinal);
        hash.Add(PfAnchorName, StringComparer.Ordinal);
        hash.Add(NftTableName, StringComparer.Ordinal);
        hash.Add(RouteTable);
        hash.Add(RulePriority);
        hash.Add(IncludeIpv6);
        hash.Add(Ipv4Pool, StringComparer.Ordinal);
        hash.Add(Ipv4Gateway, StringComparer.Ordinal);
        hash.Add(Ipv6Pool, StringComparer.Ordinal);
        hash.Add(Ipv6Gateway, StringComparer.Ordinal);
        hash.Add(MaxSessions);
        hash.Add(Mtu);
        hash.Add(TtlSeconds);
        hash.Add(IpCommandPath, StringComparer.Ordinal);
        hash.Add(NftCommandPath, StringComparer.Ordinal);
        hash.Add(WinDivertDllDirectory, StringComparer.Ordinal);
        hash.Add(WinDivertExternalIpv4, StringComparer.Ordinal);
        hash.Add(WinDivertExternalIpv6, StringComparer.Ordinal);
        hash.Add(WinDivertUdpIdleSeconds);
        hash.Add(WinDivertTcpIdleSeconds);
        hash.Add(WinDivertIcmpIdleSeconds);
        hash.Add(WinDivertPortRangeStart);
        hash.Add(WinDivertPortRangeEnd);
        hash.Add(WinDivertWfpSublayerWeight);
        return hash.ToHashCode();
    }
}
