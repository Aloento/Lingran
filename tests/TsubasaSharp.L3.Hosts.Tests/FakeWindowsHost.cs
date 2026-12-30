// privacy-scan: allow-file ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Net;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// In-memory model of the Windows networking objects the gateway owns. Every mutation records a call string and can
/// be failed through <see cref="FailWhen"/>; Wintun adapter creation/removal is simulated by the TUN opener below.
/// </summary>
internal sealed class FakeWindowsHost : IL3WindowsHostSystem
{
    public const uint EgressIndex = 7;
    public List<L3WindowsAdapterInfo> Adapters { get; } = [];
    public List<L3WindowsIpInterfaceInfo> Interfaces { get; } = [];
    public List<L3WindowsAddressInfo> Addresses { get; } = [];
    public List<L3WindowsRouteInfo> RoutesV4 { get; } = [];
    public List<L3WindowsRouteInfo> RoutesV6 { get; } = [];
    public List<L3WindowsNatInfo> Nats { get; } = [];
    public List<L3WindowsNatSessionInfo> NatSessions { get; } = [];
    public List<string> Calls { get; } = [];
    public Func<string, Exception?>? FailWhen { get; set; }
    public bool RejectIpv6Nat { get; set; }
    public uint NextWintunIndex { get; set; } = 42;
    public bool TunAdapterAppears { get; set; } = true;
    public List<FakePlatformTun> Tuns { get; } = [];

    public static FakeWindowsHost CreateDefault()
    {
        var host = new FakeWindowsHost();
        host.Adapters.Add(new L3WindowsAdapterInfo("Ethernet", EgressIndex, 0x7000000UL, "Contoso Gigabit Ethernet Adapter", "Up", new Guid("11111111-2222-3333-4444-555555555555")));
        host.Adapters.Add(new L3WindowsAdapterInfo("Loopback Pseudo-Interface 1", 1, 0x1000000UL, "Software Loopback Interface 1", "Up", new Guid("22222222-2222-3333-4444-555555555555")));
        host.Interfaces.Add(new L3WindowsIpInterfaceInfo(EgressIndex, "Ethernet", false, "Connected", "Disabled", "Enabled", null, null, null, 1500));
        host.Interfaces.Add(new L3WindowsIpInterfaceInfo(EgressIndex, "Ethernet", true, "Connected", "Disabled", null, "Enabled", "Enabled", "Enabled", 1500));
        host.Addresses.Add(new L3WindowsAddressInfo(EgressIndex, "Ethernet", IPAddress.Parse("10.20.0.5"), 24, false));
        host.Addresses.Add(new L3WindowsAddressInfo(EgressIndex, "Ethernet", IPAddress.Parse("2001:4860:4860::2"), 64, true));
        host.RoutesV4.Add(new L3WindowsRouteInfo(false, "0.0.0.0/0", EgressIndex, "Ethernet", IPAddress.Parse("10.20.0.1"), 0, "NetMgmt", "Alive"));
        host.RoutesV4.Add(new L3WindowsRouteInfo(false, "10.20.0.0/24", EgressIndex, "Ethernet", IPAddress.Parse("10.20.0.5"), 0, "NetMgmt", "Alive"));
        host.RoutesV6.Add(new L3WindowsRouteInfo(true, "::/0", EgressIndex, "Ethernet", IPAddress.Parse("fe80::1"), 0, "NetMgmt", "Alive"));
        host.RoutesV6.Add(new L3WindowsRouteInfo(true, "2001:4860:4860::/64", EgressIndex, "Ethernet", IPAddress.Parse("2001:4860:4860::2"), 0, "NetMgmt", "Alive"));
        return host;
    }

    public FakeWindowsHost Clone()
    {
        var copy = new FakeWindowsHost
        {
            FailWhen = FailWhen,
            RejectIpv6Nat = RejectIpv6Nat,
            NextWintunIndex = NextWintunIndex,
            TunAdapterAppears = TunAdapterAppears,
        };
        copy.Adapters.AddRange(Adapters);
        copy.Interfaces.AddRange(Interfaces);
        copy.Addresses.AddRange(Addresses);
        copy.RoutesV4.AddRange(RoutesV4);
        copy.RoutesV6.AddRange(RoutesV6);
        copy.Nats.AddRange(Nats);
        copy.NatSessions.AddRange(NatSessions);
        copy.Calls.AddRange(Calls);
        return copy;
    }

    /// <summary>Models OS cleanup when a process dies: Wintun removes its adapters and routes when the last handle closes.</summary>
    public void SimulateTunAdapterGoneWithProcess()
    {
        var tunIndexes = Adapters.Where(a => a.InterfaceDescription.Contains("Wintun", StringComparison.OrdinalIgnoreCase)).Select(a => a.InterfaceIndex).ToHashSet();
        Adapters.RemoveAll(a => tunIndexes.Contains(a.InterfaceIndex));
        Interfaces.RemoveAll(i => tunIndexes.Contains(i.InterfaceIndex));
        Addresses.RemoveAll(a => tunIndexes.Contains(a.InterfaceIndex));
        RoutesV4.RemoveAll(r => tunIndexes.Contains(r.InterfaceIndex));
        RoutesV6.RemoveAll(r => tunIndexes.Contains(r.InterfaceIndex));
    }

    public Func<L3WindowsGatewayOptions, ITunDevice> CreateTunOpener(string description = "Wintun Userspace Tunnel")
    {
        return options =>
        {
            if (Adapters.Any(a => string.Equals(a.Name, options.TunName, StringComparison.OrdinalIgnoreCase)))
                throw new L3GatewayException("WintunCreateAdapter failed: ERROR_ALREADY_EXISTS");
            uint index = NextWintunIndex++;
            Guid guid = new($"aaaaaaaa-bbbb-cccc-dddd-{index:D12}");
            if (TunAdapterAppears)
            {
                Adapters.Add(new L3WindowsAdapterInfo(options.TunName, index, ((ulong)index << 48) | 0x1234UL, description, "Up", guid));
                Interfaces.Add(new L3WindowsIpInterfaceInfo(index, options.TunName, false, "Connected", "Disabled", "Enabled", null, null, null, 1280));
                Interfaces.Add(new L3WindowsIpInterfaceInfo(index, options.TunName, true, "Connected", "Disabled", null, "Enabled", "Enabled", "Enabled", 1280));
            }
            var tun = new FakePlatformTun { InterfaceName = options.TunName };
            tun.OnDispose = () =>
            {
                Adapters.RemoveAll(a => a.InterfaceIndex == index);
                Interfaces.RemoveAll(i => i.InterfaceIndex == index);
                Addresses.RemoveAll(a => a.InterfaceIndex == index);
                RoutesV4.RemoveAll(r => r.InterfaceIndex == index);
                RoutesV6.RemoveAll(r => r.InterfaceIndex == index);
            };
            Tuns.Add(tun);
            return tun;
        };
    }

    private void Check(string operation)
    {
        Calls.Add(operation);
        Exception? failure = FailWhen?.Invoke(operation);
        if (failure is not null) throw failure;
    }

    public ValueTask<IReadOnlyList<L3WindowsAdapterInfo>> GetAdaptersAsync(CancellationToken cancellationToken = default)
    {
        Check("GetAdapters");
        return ValueTask.FromResult<IReadOnlyList<L3WindowsAdapterInfo>>(Adapters.ToList());
    }

    public ValueTask<IReadOnlyList<L3WindowsIpInterfaceInfo>> GetIpInterfacesAsync(CancellationToken cancellationToken = default)
    {
        Check("GetIpInterfaces");
        return ValueTask.FromResult<IReadOnlyList<L3WindowsIpInterfaceInfo>>(Interfaces.ToList());
    }

    public ValueTask<IReadOnlyList<L3WindowsAddressInfo>> GetAddressesAsync(CancellationToken cancellationToken = default)
    {
        Check("GetAddresses");
        return ValueTask.FromResult<IReadOnlyList<L3WindowsAddressInfo>>(Addresses.ToList());
    }

    public ValueTask<IReadOnlyList<L3WindowsRouteInfo>> GetRoutesAsync(bool ipv6, CancellationToken cancellationToken = default)
    {
        Check("GetRoutes:" + (ipv6 ? "v6" : "v4"));
        return ValueTask.FromResult<IReadOnlyList<L3WindowsRouteInfo>>((ipv6 ? RoutesV6 : RoutesV4).ToList());
    }

    public ValueTask<IReadOnlyList<L3WindowsNatInfo>> GetNatsAsync(CancellationToken cancellationToken = default)
    {
        Check("GetNats");
        return ValueTask.FromResult<IReadOnlyList<L3WindowsNatInfo>>(Nats.ToList());
    }

    public ValueTask<IReadOnlyList<L3WindowsNatSessionInfo>> GetNatSessionsAsync(CancellationToken cancellationToken = default)
    {
        Check("GetNatSessions");
        return ValueTask.FromResult<IReadOnlyList<L3WindowsNatSessionInfo>>(NatSessions.ToList());
    }

    public ValueTask SetForwardingAsync(uint interfaceIndex, bool ipv6, bool enabled, CancellationToken cancellationToken = default)
    {
        Check("SetForwarding:" + interfaceIndex + ":" + (ipv6 ? "v6" : "v4") + ":" + (enabled ? "Enabled" : "Disabled"));
        int i = Interfaces.FindIndex(x => x.InterfaceIndex == interfaceIndex && x.Ipv6 == ipv6);
        if (i < 0) throw new L3GatewayException("Set-NetIPInterface failed: interface not found.");
        Interfaces[i] = Interfaces[i] with { Forwarding = enabled ? "Enabled" : "Disabled" };
        return ValueTask.CompletedTask;
    }

    public ValueTask SetMtuAsync(uint interfaceIndex, bool ipv6, uint mtu, CancellationToken cancellationToken = default)
    {
        Check("SetMtu:" + interfaceIndex + ":" + (ipv6 ? "v6" : "v4") + ":" + mtu);
        int i = Interfaces.FindIndex(x => x.InterfaceIndex == interfaceIndex && x.Ipv6 == ipv6);
        if (i < 0) throw new L3GatewayException("Set-NetIPInterface MTU failed: interface not found.");
        Interfaces[i] = Interfaces[i] with { NlMtu = mtu };
        return ValueTask.CompletedTask;
    }

    public ValueTask DisableAutoconfigAsync(uint interfaceIndex, bool ipv6, CancellationToken cancellationToken = default)
    {
        Check("DisableAutoconfig:" + interfaceIndex + ":" + (ipv6 ? "v6" : "v4"));
        int i = Interfaces.FindIndex(x => x.InterfaceIndex == interfaceIndex && x.Ipv6 == ipv6);
        if (i < 0) throw new L3GatewayException("Set-NetIPInterface autoconfig failed: interface not found.");
        Interfaces[i] = ipv6
            ? Interfaces[i] with { RouterDiscovery = "Disabled", ManagedAddressConfiguration = "Disabled", OtherStatefulConfiguration = "Disabled" }
            : Interfaces[i] with { Dhcp = "Disabled" };
        return ValueTask.CompletedTask;
    }

    public ValueTask AddAddressAsync(uint interfaceIndex, IPAddress address, int prefixLength, CancellationToken cancellationToken = default)
    {
        Check("AddAddress:" + interfaceIndex + ":" + address + "/" + prefixLength);
        L3WindowsAdapterInfo? adapter = Adapters.FirstOrDefault(a => a.InterfaceIndex == interfaceIndex);
        if (adapter is null) throw new L3GatewayException("New-NetIPAddress failed: interface not found.");
        if (Addresses.Any(a => a.InterfaceIndex == interfaceIndex && a.Address.Equals(address) && a.PrefixLength == prefixLength))
            throw new L3GatewayException("New-NetIPAddress failed: address already exists.");
        Addresses.Add(new L3WindowsAddressInfo(interfaceIndex, adapter.Name, address, prefixLength, address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6));
        return ValueTask.CompletedTask;
    }

    public ValueTask AddRouteAsync(uint interfaceIndex, L3IpPrefix destination, IPAddress nextHop, int metric, CancellationToken cancellationToken = default)
    {
        Check("AddRoute:" + interfaceIndex + ":" + destination + ":" + nextHop + ":" + metric);
        L3WindowsAdapterInfo? adapter = Adapters.FirstOrDefault(a => a.InterfaceIndex == interfaceIndex);
        if (adapter is null) throw new L3GatewayException("New-NetRoute failed: interface not found.");
        bool ipv6 = destination.Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        List<L3WindowsRouteInfo> routes = ipv6 ? RoutesV6 : RoutesV4;
        if (routes.Any(r => r.InterfaceIndex == interfaceIndex && string.Equals(r.DestinationPrefix, destination.ToString(), StringComparison.OrdinalIgnoreCase)))
            throw new L3GatewayException("New-NetRoute failed: route already exists.");
        routes.Add(new L3WindowsRouteInfo(ipv6, destination.ToString(), interfaceIndex, adapter.Name, nextHop, metric, "NetMgmt", "Alive"));
        return ValueTask.CompletedTask;
    }

    public ValueTask RemoveRouteAsync(uint interfaceIndex, L3IpPrefix destination, IPAddress nextHop, CancellationToken cancellationToken = default)
    {
        Check("RemoveRoute:" + interfaceIndex + ":" + destination + ":" + nextHop);
        bool ipv6 = destination.Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        List<L3WindowsRouteInfo> routes = ipv6 ? RoutesV6 : RoutesV4;
        int removed = routes.RemoveAll(r => r.InterfaceIndex == interfaceIndex && string.Equals(r.DestinationPrefix, destination.ToString(), StringComparison.OrdinalIgnoreCase) && r.NextHop.Equals(nextHop));
        if (removed == 0) throw new L3GatewayException("Remove-NetRoute failed: route not found.");
        return ValueTask.CompletedTask;
    }

    public ValueTask AddNatAsync(string name, string internalPrefix, CancellationToken cancellationToken = default)
    {
        Check("AddNat:" + name + ":" + internalPrefix);
        if (RejectIpv6Nat && internalPrefix.Contains(':'))
            throw new InvalidOperationException("New-NetNat : The given IPv6 internal prefix is not supported by WinNAT on this host.");
        if (Nats.Any(n => string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase)))
            throw new L3GatewayException("New-NetNat failed: an instance with this name already exists.");
        Nats.Add(new L3WindowsNatInfo(name, internalPrefix, null));
        return ValueTask.CompletedTask;
    }

    public ValueTask RemoveNatAsync(string name, CancellationToken cancellationToken = default)
    {
        Check("RemoveNat:" + name);
        int removed = Nats.RemoveAll(n => string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase));
        if (removed == 0) throw new L3GatewayException("Remove-NetNat failed: instance not found.");
        NatSessions.RemoveAll(s => string.Equals(s.NatName, name, StringComparison.OrdinalIgnoreCase));
        return ValueTask.CompletedTask;
    }
}
