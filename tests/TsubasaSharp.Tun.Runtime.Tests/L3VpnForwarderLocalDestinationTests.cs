using System.Reflection;
using TsubasaSharp.L3Vpn;

namespace TsubasaSharp.Tun.Runtime.Tests;

public sealed class L3VpnForwarderLocalDestinationTests
{
    [Fact]
    public async Task LocalAddressInsideClientNetworks_RemainsGatewayOwned_AndAlwaysBlockedStillWins()
    {
        await using var forwarder = new L3VpnUserspaceForwarder(new L3VpnUserspaceForwarderOptions
        {
            AllowedNetworks = [L3VpnCidr.Parse("0.0.0.0/0")],
            ClientNetworks = [L3VpnCidr.Parse("10.111.222.0/24")],
            LocalAddresses = [IPAddress.Parse("10.111.222.2"), IPAddress.Parse("127.0.0.1")],
            DnsUpstream = null,
        });
        MethodInfo method = typeof(L3VpnUserspaceForwarder).GetMethod("IsBlockedDestination", BindingFlags.Instance | BindingFlags.NonPublic)!;

        // The documented default layout overlaps clientNetworks and localAddresses. The DNS sink must
        // still receive 10.111.222.2/53 while other client overlay addresses stay blocked locally.
        Assert.False((bool)method.Invoke(forwarder, [IPAddress.Parse("10.111.222.2")])!);
        Assert.True((bool)method.Invoke(forwarder, [IPAddress.Parse("10.111.222.50")])!);
        // AlwaysBlocked is a safety floor even when an address is also declared gateway-local.
        Assert.True((bool)method.Invoke(forwarder, [IPAddress.Parse("127.0.0.1")])!);
    }
}
