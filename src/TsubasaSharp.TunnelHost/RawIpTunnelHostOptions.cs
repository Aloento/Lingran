using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Tun;

namespace TsubasaSharp.TunnelHost;

/// <summary>User-facing IPv6 policy. <see cref="Auto"/> activates IPv6 only after gateway reachability is proven.</summary>
public enum TunnelIpv6Policy
{
    /// <summary>Do not use IPv6; install IPv6 block routes and drop every IPv6 packet locally.</summary>
    Off = 0,
    /// <summary>Try IPv6 after applying OS state; fall back to IPv6 block routes when the gateway does not answer.</summary>
    Auto = 1,
    /// <summary>Require IPv6 reachability; startup fails and OS state is restored when the gateway does not answer.</summary>
    Require = 2,
}

/// <summary>Truthful state of the IPv6 data path after startup.</summary>
public enum TunnelIpv6Status
{
    /// <summary>IPv6 is disabled with leak-protection block routes; no IPv6 packet is sent.</summary>
    Disabled = 0,
    /// <summary>The gateway answered the reachability probe; IPv6 is active.</summary>
    Active = 1,
    /// <summary>Auto mode could not confirm IPv6 reachability and rolled back to block routes.</summary>
    Blocked = 2,
}

/// <summary>Configuration for a latest-only raw-IP desktop TUN session.</summary>
public sealed class RawIpTunnelHostOptions
{
    public const int DefaultMtu = 1380;
    public const int MinimumMtu = 576;
    public const int MaximumMtu = 1380;
    public const int MinimumIpv6Mtu = 1280;
    public const int DefaultPrefixLength = 30;
    public const int DefaultIpv6PrefixLength = 64;
    public const string DefaultInterfaceName = "tsubasa0";
    public const string DefaultIpv6Address = "fd74:7375:6261::1";

    /// <summary>Interface name shared by the TUN device and OS configuration tools.</summary>
    public string InterfaceName { get; init; } = DefaultInterfaceName;

    /// <summary>Local IPv4 address assigned to the TUN interface.</summary>
    public IPAddress TunnelAddress { get; init; } = IPAddress.Parse("10.111.222.1");

    /// <summary>Prefix length for <see cref="TunnelAddress"/> in 1..30.</summary>
    public int PrefixLength { get; init; } = DefaultPrefixLength;

    /// <summary>TUN MTU. The latest engine data budget is 1380 bytes for the default transport options.</summary>
    public int Mtu { get; init; } = DefaultMtu;

    /// <summary>IPv6 activation policy. Defaults to <see cref="TunnelIpv6Policy.Auto"/>.</summary>
    public TunnelIpv6Policy Ipv6Policy { get; init; } = TunnelIpv6Policy.Auto;

    /// <summary>Local IPv6 address offered to the OS while IPv6 reachability is being confirmed.</summary>
    public IPAddress Ipv6TunnelAddress { get; init; } = IPAddress.Parse(DefaultIpv6Address);

    /// <summary>Prefix length for <see cref="Ipv6TunnelAddress"/> in 1..127.</summary>
    public int Ipv6PrefixLength { get; init; } = DefaultIpv6PrefixLength;

    /// <summary>DNS servers written to the TUN interface. IPv6 servers are omitted from blocked IPv6 requests.</summary>
    public IReadOnlyList<IPAddress> DnsServers { get; init; } =
    [
        IPAddress.Parse("1.1.1.1"),
        IPAddress.Parse("9.9.9.9"),
    ];

    /// <summary>Non-tunnel unicast addresses (for example the relay endpoint) that keep their captured route.</summary>
    public IReadOnlyList<IPAddress> BypassAddresses { get; init; } = Array.Empty<IPAddress>();

    /// <summary>
    /// Explicit destinations to route through the TUN interface, in CIDR form. Null or empty keeps the
    /// historical full-tunnel defaults (IPv4, plus IPv6 when IPv6 is enabled or blocked). A non-empty list
    /// is split tunnel: only those CIDRs enter the tunnel, with 0.0.0.0/0 or ::/0 meaning all of that family.
    /// </summary>
    public IReadOnlyList<TunnelCidr> Routes { get; init; } = Array.Empty<TunnelCidr>();

    /// <summary>Linux DNS ownership backend used by the TUN platform adapter.</summary>
    public LinuxDnsBackend LinuxDnsBackend { get; init; } = LinuxDnsBackend.Resolvectl;

    /// <summary>Optional recovery journal path; the default path is the per-user tunnel-host journal.</summary>
    public string? JournalPath { get; init; }

    /// <summary>Platform device options. <see cref="TunDeviceOptions.InterfaceName"/> must be null or equal <see cref="InterfaceName"/>.</summary>
    public TunDeviceOptions DeviceOptions { get; init; } = new();

    /// <summary>On Windows, try to create the Wintun adapter and open it when it already exists. Defaults to true.</summary>
    public bool AutoCreateWindowsAdapter { get; init; } = true;

    /// <summary>Test seam for OS address/route/DNS ownership; defaults to the platform selected for this OS.</summary>
    public ITunnelPlatform? Platform { get; init; }

    /// <summary>Test seam for OS command execution.</summary>
    public ITunnelProcessRunner? ProcessRunner { get; init; }

    /// <summary>Test seam for the TUN device; defaults to <see cref="TunDeviceFactory.Create"/>.</summary>
    public Func<TunDeviceOptions, ITunDevice>? DeviceFactory { get; init; }

    /// <summary>Total time allowed for the IPv6 reachability probe before auto falls back or require fails.</summary>
    public TimeSpan Ipv6ProbeTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Number of ICMPv6 echo requests sent during <see cref="Ipv6ProbeTimeout"/>.</summary>
    public int Ipv6ProbeAttempts { get; init; } = 4;

    /// <summary>Maximum number of received raw-IP packets queued for the TUN device.</summary>
    public int DownloadQueueCapacity { get; init; } = 512;

    /// <summary>Reconnect and network-roaming policy; active only when the transport implements <see cref="IRawIpTransportRecovery"/>.</summary>
    public TunnelReconnectOptions Reconnect { get; init; } = new();

    /// <summary>Validates every option before any OS or device state is touched.</summary>
    public void Validate()
    {
        if (!Enum.IsDefined(Ipv6Policy)) throw new ArgumentOutOfRangeException(nameof(Ipv6Policy), Ipv6Policy, "Unknown IPv6 policy.");
        TunnelHostValidation.ValidateInterfaceName(InterfaceName, nameof(InterfaceName));
        TunnelHostValidation.ValidateTunnelAddress(TunnelAddress, nameof(TunnelAddress));
        if (PrefixLength is < 1 or > 30) throw new ArgumentOutOfRangeException(nameof(PrefixLength), "PrefixLength must be in 1..30.");
        if (Mtu is < MinimumMtu or > MaximumMtu) throw new ArgumentOutOfRangeException(nameof(Mtu), $"Mtu must be in {MinimumMtu}..{MaximumMtu}.");
        TunnelHostValidation.ValidateIpv6TunnelAddress(Ipv6TunnelAddress, nameof(Ipv6TunnelAddress));
        if (Ipv6PrefixLength is < 1 or > 127) throw new ArgumentOutOfRangeException(nameof(Ipv6PrefixLength), "Ipv6PrefixLength must be in 1..127.");
        if (TunnelHostOptions.GetTunnelPeerAddress(Ipv6TunnelAddress, Ipv6PrefixLength) is null)
            throw new ArgumentException("Ipv6TunnelAddress and Ipv6PrefixLength have no usable peer gateway address.", nameof(Ipv6PrefixLength));
        if (Ipv6Policy != TunnelIpv6Policy.Off && Mtu < MinimumIpv6Mtu)
            throw new ArgumentOutOfRangeException(nameof(Mtu), $"IPv6 requires Mtu >= {MinimumIpv6Mtu}; use TunnelIpv6Policy.Off or raise Mtu.");
        TunnelHostValidation.ValidateDnsServers(DnsServers, nameof(DnsServers));
        TunnelHostValidation.ValidateBypassAddresses(BypassAddresses, nameof(BypassAddresses));
        if (Routes is null)
            throw new ArgumentException("Routes must not be null.", nameof(Routes));
        if (Routes.Count > 256)
            throw new ArgumentException("At most 256 tunnel routes are supported.", nameof(Routes));
        try
        {
            _ = TunnelInterfacePlanner.NormalizeRoutePrefixes(Routes);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("Routes must contain valid IPv4 or IPv6 CIDR prefixes: " + ex.Message, nameof(Routes), ex);
        }
        if (Ipv6Policy == TunnelIpv6Policy.Off && Routes.Any(static r => r.AddressFamily == AddressFamily.InterNetworkV6))
            throw new ArgumentException("IPv6 routes cannot be used when IPv6 is disabled.", nameof(Routes));
        if (Ipv6Policy == TunnelIpv6Policy.Off && BypassAddresses.Any(static a => a.AddressFamily == AddressFamily.InterNetworkV6))
            throw new ArgumentException("IPv6 bypass addresses cannot be preserved when IPv6 is disabled.", nameof(BypassAddresses));
        ArgumentNullException.ThrowIfNull(DeviceOptions);
        DeviceOptions.Validate();
        if (DeviceOptions.InterfaceName is not null && !string.Equals(DeviceOptions.InterfaceName, InterfaceName, StringComparison.Ordinal))
            throw new ArgumentException("DeviceOptions.InterfaceName must be null or equal InterfaceName.", nameof(DeviceOptions));
        if (!Enum.IsDefined(LinuxDnsBackend)) throw new ArgumentOutOfRangeException(nameof(LinuxDnsBackend), LinuxDnsBackend, "Unknown Linux DNS backend.");
        if (Ipv6ProbeTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(Ipv6ProbeTimeout), "Ipv6ProbeTimeout must be positive.");
        if (Ipv6ProbeAttempts is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(Ipv6ProbeAttempts), "Ipv6ProbeAttempts must be in 1..100.");
        if (DownloadQueueCapacity is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(DownloadQueueCapacity), "DownloadQueueCapacity must be in 1..65536.");
        ArgumentNullException.ThrowIfNull(Reconnect);
        Reconnect.Validate();
        TunnelHostValidation.ResolveJournalPath(JournalPath);
    }
}
