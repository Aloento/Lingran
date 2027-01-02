using System.Net;
using Lingran.Client.Net;
using Lingran.Entry;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;
using Lingran.TcpStack;
using Lingran.Tun.Windows;
using ClientTunDevice = Lingran.Client.Net.ITunDevice;

namespace Lingran.Tun.Host;

/// <summary>Lifecycle of one <see cref="ProxyTunHost"/>. A host is single-use.</summary>
public enum ProxyTunHostState
{
    Created,
    Starting,
    Running,
    Stopping,
    Stopped,
    Faulted,
}

/// <summary>Typed, sanitized failure from a proxy TUN host. <see cref="Exception.Message"/> contains no secrets or paths.</summary>
public sealed class ProxyTunHostException : Exception
{
    public ProxyTunHostException(string code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    public string Code { get; }
}

/// <summary>Inputs for opening one platform TUN device. Passed to an injectable device opener.</summary>
public sealed record ProxyTunOpenOptions
{
    /// <summary>Requested interface name, or null to let the platform choose its default.</summary>
    public string? InterfaceName { get; init; }

    /// <summary>Interface MTU, 1280..1500. Defaults to 1400 to leave headroom for native FastTCP datagram encapsulation.</summary>
    public int Mtu { get; init; } = 1400;

    /// <summary>Windows only: open an existing Wintun adapter or create one.</summary>
    public WindowsTunAdapterMode AdapterMode { get; init; } = WindowsTunAdapterMode.OpenExisting;

    /// <summary>Windows only: optional absolute path to wintun.dll; null searches only next to the process.</summary>
    public string? WintunDllPath { get; init; }
}

/// <summary>Counters for the UDP proxy adapter. Every value is cumulative since construction unless noted.</summary>
public sealed record ProxyUdpTransportSnapshot
{
    public int ActiveFlows { get; init; }
    public int PeakFlows { get; init; }
    public long FlowsOpened { get; init; }
    public long FlowsClosed { get; init; }
    public long FlowOpenFailures { get; init; }
    public long SendFailures { get; init; }
    public long ReceiveFailures { get; init; }
    public long DisposeFailures { get; init; }
    public long OutboundDatagrams { get; init; }
    public long OutboundBytes { get; init; }
    public long InboundDatagrams { get; init; }
    public long InboundBytes { get; init; }
    public long Released { get; init; }
    public long DroppedTableFull { get; init; }
    public long DroppedQueueFull { get; init; }
    public long DroppedUnknownPort { get; init; }
}

/// <summary>Counters for the ICMP echo proxy adapter. Every value is cumulative since construction unless noted.</summary>
public sealed record ProxyIcmpTransportSnapshot
{
    public int ActiveEchoes { get; init; }
    public long Requests { get; init; }
    public long Replies { get; init; }
    public long NullReplies { get; init; }
    public long Timeouts { get; init; }
    public long Cancellations { get; init; }
    public long BusyRejected { get; init; }
    public long BlockedDestinations { get; init; }
    public long OpenFailures { get; init; }
    public long EchoFailures { get; init; }
    public long DisposeFailures { get; init; }
    public long FlowsDisposed { get; init; }
}

/// <summary>A point-in-time status snapshot; nullable members are populated once the stage is active.</summary>
public sealed record ProxyTunHostStatus(
    ProxyTunHostState State,
    string? InterfaceName,
    int? Mtu,
    string? TransactionId,
    IReadOnlyList<IpPrefix> CaptureRoutes,
    IReadOnlyList<IpPrefix> BypassRoutes,
    PipelineSnapshot? Pipeline,
    TcpTerminatorStatistics? Tcp,
    ProxyTcpAdapterSnapshot? TcpAdapter,
    ProxyUdpTransportSnapshot? Udp,
    ProxyIcmpTransportSnapshot? Icmp,
    UdpNatSnapshot? Nat,
    string? LastErrorCode);

/// <summary>
/// Inputs for the cross-platform, dual-stack-capable TUN host. Device, platform backend, journal store and
/// flow openers are injectable so the whole host can be exercised without administrator privileges.
/// Defaults open the platform TUN device, use the platform route backend and a non-durable in-memory journal.
/// </summary>
public sealed record ProxyTunHostOptions
{
    /// <summary>
    /// Interface name. Null selects the platform default: "Lingran" on Windows, a kernel-assigned name on
    /// Linux and utunN on macOS. On Linux or macOS an explicit name must be usable by the platform device.
    /// </summary>
    public string? InterfaceName { get; init; }

    /// <summary>MTU applied to the interface and used as the packet boundary. Must be 1280..1500; defaults to 1400 so full-size captured UDP and ICMP packets fit native FastTCP datagrams without fragmentation.</summary>
    public int Mtu { get; init; } = 1400;

    /// <summary>IPv4 address assigned to the TUN interface by the journaled route transaction.</summary>
    public IPAddress IPv4Address { get; init; } = IPAddress.Parse("10.77.0.1");

    /// <summary>
    /// Assign and capture IPv6. Enabled by default on every platform; set to false for an IPv4-only host.
    /// </summary>
    public bool EnableIpv6 { get; init; } = true;

    /// <summary>IPv6 address assigned when <see cref="EnableIpv6"/> is true. Null uses fd00::1.</summary>
    public IPAddress? IPv6Address { get; init; }

    /// <summary>
    /// Capture configuration. Default/FullTunnel capture 0.0.0.0/0 and ::/0; Split uses the explicit
    /// routes. IPv6 routes are ignored when IPv6 is disabled.
    /// </summary>
    public CaptureConfiguration Capture { get; init; } = CaptureConfiguration.Default;

    /// <summary>Actual tunnel relay endpoints. They are always bypassed and at least one is required before Start.</summary>
    public IReadOnlyList<IPAddress> RelayEndpoints { get; init; } = [];

    /// <summary>
    /// When true (the default), private LAN ranges (RFC1918, CGNAT and IPv6 ULA) stay outside TUN
    /// capture in every mode: full/default does not opt them in as remote-private destinations and
    /// split routes covering them are dropped by protection. Set false to explicitly opt private
    /// ranges into capture (legacy behaviour). Never-proxy ranges (loopback, link-local, multicast,
    /// broadcast, local hosts and relay endpoints) stay excluded either way.
    /// </summary>
    public bool BypassLan { get; init; } = true;

    /// <summary>Additional local interfaces to protect when the platform cannot enumerate them.</summary>
    public IReadOnlyList<LocalInterface> LocalInterfaces { get; init; } = [];

    /// <summary>OS-reserved prefixes that must stay outside TUN; never opt-in and never captured.</summary>
    public IReadOnlyList<IpPrefix> PlatformReservedPrefixes { get; init; } = [];

    /// <summary>Optional platform route backend. Null uses the backend for the current operating system.</summary>
    public ITunPlatformBackend? Backend { get; init; }

    /// <summary>Optional TUN device opener. Null opens the platform device for the current operating system.</summary>
    public Func<ProxyTunOpenOptions, ClientTunDevice>? OpenDevice { get; init; }

    /// <summary>Journal store for crash recovery and normal-exit rollback. Null and no StateDirectory uses an in-memory store.</summary>
    public IPlatformJournalStore? JournalStore { get; init; }

    /// <summary>
    /// Optional absolute state directory for a durable file journal store owned by the host. Mutually
    /// exclusive with <see cref="JournalStore"/>.
    /// </summary>
    public string? StateDirectory { get; init; }

    /// <summary>Opens the policy-approved upstream flow for one TCP flow accepted from TUN. Required at Start.</summary>
    public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>>? OpenTcpFlow { get; init; }

    /// <summary>Opens the policy-approved upstream flow for one UDP destination. Required at Start.</summary>
    public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>>? OpenUdpFlow { get; init; }

    /// <summary>Opens the policy-approved upstream flow for one ICMP echo destination. Required at Start.</summary>
    public Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>>? OpenIcmpFlow { get; init; }

    /// <summary>Bounded TCP terminator options; null uses the terminator defaults.</summary>
    public VpnHoodTcpTerminatorOptions? TcpOptions { get; init; }

    /// <summary>UDP NAT options; null uses the NAT defaults.</summary>
    public UdpNatOptions? NatOptions { get; init; }

    /// <summary>End-to-end timeout for one ICMP echo request, including flow establishment.</summary>
    public TimeSpan IcmpTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum ICMP echo requests handled concurrently; further requests are rejected fail-closed.</summary>
    public int MaxConcurrentIcmpEchoes { get; init; } = 64;

    /// <summary>Maximum UDP flows the proxy adapter keeps bound at once.</summary>
    public int MaxUdpFlows { get; init; } = 1024;

    /// <summary>Capacity of the upstream UDP reply queue. Full queues drop the newest reply and count it.</summary>
    public int UdpReceiveQueueCapacity { get; init; } = 1024;

    /// <summary>Timeout for opening one TCP, UDP or ICMP upstream flow.</summary>
    public TimeSpan FlowOpenTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Windows only: open an existing Wintun adapter (default) or create one.</summary>
    public WindowsTunAdapterMode AdapterMode { get; init; } = WindowsTunAdapterMode.OpenExisting;

    /// <summary>Windows only: optional absolute path to wintun.dll; null searches only next to the process.</summary>
    public string? WintunDllPath { get; init; }

    /// <summary>Windows only: interface and route metrics for the default NetTCPIP backend; null uses its defaults.</summary>
    public WindowsPlatformOptions? WindowsOptions { get; init; }
}
