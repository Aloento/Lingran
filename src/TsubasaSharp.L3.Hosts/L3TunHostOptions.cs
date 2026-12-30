using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.SplitTun;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Explicit client QUIC-L3/1 host options. Relay, trust roots and capture are operator-selected; the lease
/// addresses and MTU come only from the accepted OFFER. DNS and system proxy are never modified.
/// </summary>
public sealed class L3TunHostOptions
{
    public required IPEndPoint RemoteEndPoint { get; init; }
    public required string ServerName { get; init; }
    public required IReadOnlyList<X509Certificate2> TrustRoots { get; init; }
    public required string BearerToken { get; init; }
    public required CaptureConfiguration Capture { get; init; }
    public required string StateDirectory { get; init; }
    public string? InterfaceName { get; init; }
    public ushort RequestedMtu { get; init; } = L3Protocol.DefaultMtu;
    public string IpCommandPath { get; init; } = "/usr/sbin/ip";
    public int CaptureTable { get; init; } = 51820;
    public int BypassRuleBasePriority { get; init; } = 16000;
    public int DispatchRulePriority { get; init; } = 17000;
    public IReadOnlyList<IPAddress> LocalAddresses { get; init; } = [];
    public IReadOnlyList<LocalInterface>? LocalInterfaces { get; init; }
    public IReadOnlyList<IpPrefix>? PlatformReservedPrefixes { get; init; }
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ControlTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public WintunAdapterMode WindowsWintunMode { get; init; } = WintunAdapterMode.OpenExisting;
    public string? WintunDllPath { get; init; }
    /// <summary>Test/embedding seam; null uses the real platform TUN device from TunDeviceFactory.</summary>
    public Func<TunDeviceOptions, ITunDevice>? OpenTunDevice { get; init; }
    /// <summary>Test/embedding seam; null uses the platform route/address backend (Linux or macOS) and fails closed elsewhere.</summary>
    public Func<L3ClientPlatformRequest, IL3ClientTunPlatform>? CreatePlatform { get; init; }

    public byte OfferedFamilies => GetRequiredFamilies(Capture);

    public static byte GetRequiredFamilies(CaptureConfiguration capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        if (capture.Mode == CaptureMode.FullTunnel)
        {
            if (capture.IncludedRoutes is { Count: > 0 })
                throw new ArgumentException("A full-tunnel capture cannot carry an explicit include route list.", nameof(capture));
            return L3AddressFamilies.All;
        }
        if (capture.Mode != CaptureMode.SplitTunnel || capture.IncludedRoutes is not { Count: > 0 })
            throw new ArgumentException("QUIC-L3/1 capture must be an explicit full tunnel or a non-empty split route list.", nameof(capture));
        byte families = 0;
        foreach (IpPrefix prefix in capture.IncludedRoutes)
        {
            families |= prefix.Family switch
            {
                AddressFamily.InterNetwork => L3AddressFamilies.IPv4,
                AddressFamily.InterNetworkV6 => L3AddressFamilies.IPv6,
                _ => throw new ArgumentException("Capture routes must be IPv4 or IPv6 prefixes.", nameof(capture)),
            };
        }
        return families;
    }

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(RemoteEndPoint);
        if (RemoteEndPoint.Port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(RemoteEndPoint), "Remote L3 UDP port must be 1..65535.");
        IPAddress relay = RemoteEndPoint.Address;
        if (relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any) || relay.IsIPv6Multicast)
            throw new ArgumentException("A unicast relay endpoint address is required.", nameof(RemoteEndPoint));
        ArgumentException.ThrowIfNullOrWhiteSpace(ServerName);
        if (TrustRoots is null || TrustRoots.Count is < 1 or > 32 || TrustRoots.Any(static root => root is null))
            throw new ArgumentException("Between 1 and 32 trust roots are required.", nameof(TrustRoots));
        if (string.IsNullOrEmpty(BearerToken) || !TsubasaSharp.Auth.BearerTokenFormat.IsWellFormed(BearerToken.AsSpan()))
            throw new ArgumentException("BearerToken must be a canonical 43-character bearer token.", nameof(BearerToken));
        ArgumentNullException.ThrowIfNull(Capture);
        _ = GetRequiredFamilies(Capture);
        if (string.IsNullOrEmpty(StateDirectory) || StateDirectory.Length > 1024 || StateDirectory.Any(char.IsControl))
            throw new ArgumentException("A valid StateDirectory is required.", nameof(StateDirectory));
        if (!Path.IsPathFullyQualified(StateDirectory))
            throw new ArgumentException("StateDirectory must be an absolute path.", nameof(StateDirectory));
        if (InterfaceName is not null && (string.IsNullOrWhiteSpace(InterfaceName) || InterfaceName.Length > 127
            || InterfaceName.Any(char.IsControl) || InterfaceName.Contains('|')))
            throw new ArgumentException("InterfaceName must be a non-empty safe interface name.", nameof(InterfaceName));
        if (RequestedMtu < L3Protocol.MinMtu || RequestedMtu > L3Protocol.MaxMtu)
            throw new ArgumentOutOfRangeException(nameof(RequestedMtu));
        if (CaptureTable is < 1 or 253 or 254 or 255)
            throw new ArgumentOutOfRangeException(nameof(CaptureTable));
        if (BypassRuleBasePriority is < 1 or >= 32766 || DispatchRulePriority is < 1 or >= 32766
            || BypassRuleBasePriority >= DispatchRulePriority)
            throw new ArgumentOutOfRangeException(nameof(DispatchRulePriority));
        if (string.IsNullOrWhiteSpace(IpCommandPath) || !IsAbsoluteToolPath(IpCommandPath)
            || IpCommandPath.Any(char.IsControl))
            throw new ArgumentException("IpCommandPath must be an absolute path.", nameof(IpCommandPath));
        if (LocalAddresses is null || LocalAddresses.Any(static address => address is null || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)))
            throw new ArgumentException("LocalAddresses must contain only IPv4 or IPv6 addresses.", nameof(LocalAddresses));
        if (PlatformReservedPrefixes is not null && PlatformReservedPrefixes.Any(static prefix => prefix.Network is null))
            throw new ArgumentException("PlatformReservedPrefixes must contain initialized prefixes.", nameof(PlatformReservedPrefixes));
        if (WindowsWintunMode is not (WintunAdapterMode.OpenExisting or WintunAdapterMode.Create))
            throw new ArgumentOutOfRangeException(nameof(WindowsWintunMode));
        RequirePositive(HandshakeTimeout, nameof(HandshakeTimeout));
        RequirePositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        RequirePositive(ControlTimeout, nameof(ControlTimeout));
        RequirePositive(ShutdownTimeout, nameof(ShutdownTimeout));
        RequirePositive(IdleTimeout, nameof(IdleTimeout));
    }

    private static void RequirePositive(TimeSpan value, string name)
    {
        if (value <= TimeSpan.Zero || value > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(name, value, "The timeout must be positive and at most 10 minutes.");
    }

    private static bool IsAbsoluteToolPath(string path) =>
        path.StartsWith('/') ? path.Length > 1 && path[1] != '/' || path.StartsWith("//", StringComparison.Ordinal)
            : Path.IsPathFullyQualified(path);

    public string ResolveRequestedInterfaceName()
    {
        if (InterfaceName is not null) return InterfaceName;
        return OperatingSystem.IsMacOS() ? "auto" : "tsl3c0";
    }

    public IReadOnlyList<LocalInterface> ResolveLocalInterfaces()
    {
        if (LocalInterfaces is not null) return LocalInterfaces;
        var interfaces = new List<LocalInterface>();
        if (LocalAddresses.Count != 0)
        {
            foreach (IPAddress address in LocalAddresses)
                interfaces.Add(new LocalInterface(address, address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128));
            return interfaces;
        }
        foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    interfaces.Add(new LocalInterface(unicast.Address, unicast.PrefixLength));
            }
        }
        return interfaces;
    }

    public L3QuicClientOptions CreateQuicClientOptions() => new()
    {
        RemoteEndPoint = RemoteEndPoint,
        ServerName = ServerName,
        TrustRoots = TrustRoots,
        BearerToken = BearerToken,
        OfferedFamilies = OfferedFamilies,
        RequestedMtu = RequestedMtu,
        Clock = Clock,
        HandshakeTimeout = HandshakeTimeout,
        AuthenticationTimeout = AuthenticationTimeout,
        ControlTimeout = ControlTimeout,
        ShutdownTimeout = ShutdownTimeout,
        IdleTimeout = IdleTimeout,
    };
}
