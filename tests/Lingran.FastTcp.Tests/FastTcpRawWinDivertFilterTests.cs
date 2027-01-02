using System.Net;
using Lingran.FastTcp.Raw;
using Xunit;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpRawWinDivertFilterTests
{
    [Fact]
    public void ClientFilter_IPv4_IsNarrowBidirectionalTcp()
    {
        string filter = FastTcpRawWinDivertFilter.BuildClient(IPAddress.Parse("10.77.0.1"), IPAddress.Parse("10.77.0.2"), 18443);
        Assert.Equal("tcp and ((ip and ip.SrcAddr == 10.77.0.1 and ip.DstAddr == 10.77.0.2 and tcp.DstPort == 18443) or (ip and ip.SrcAddr == 10.77.0.2 and ip.DstAddr == 10.77.0.1 and tcp.SrcPort == 18443))", filter);
    }

    [Fact]
    public void ClientFilter_IPv6_UsesIpv6AddressFields()
    {
        string filter = FastTcpRawWinDivertFilter.BuildClient(IPAddress.Parse("2001:db8::1"), IPAddress.Parse("2001:db8::2"), 18443);
        Assert.Equal("tcp and ((ipv6 and ipv6.SrcAddr == 2001:db8::1 and ipv6.DstAddr == 2001:db8::2 and tcp.DstPort == 18443) or (ipv6 and ipv6.SrcAddr == 2001:db8::2 and ipv6.DstAddr == 2001:db8::1 and tcp.SrcPort == 18443))", filter);
    }

    [Fact]
    public void ClientFilter_AllowsLoopbackPair_AndRejectsNonConcreteOrInvalidEndpoints()
    {
        string loopback = FastTcpRawWinDivertFilter.BuildClient(IPAddress.Loopback, IPAddress.Loopback, 18443);
        Assert.Contains("ip.SrcAddr == 127.0.0.1", loopback, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => FastTcpRawWinDivertFilter.BuildClient(IPAddress.Any, IPAddress.Parse("10.77.0.2"), 18443));
        Assert.Throws<ArgumentException>(() => FastTcpRawWinDivertFilter.BuildClient(IPAddress.Parse("10.77.0.1"), IPAddress.Parse("2001:db8::2"), 18443));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpRawWinDivertFilter.BuildClient(IPAddress.Parse("10.77.0.1"), IPAddress.Parse("10.77.0.2"), 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpRawWinDivertFilter.BuildClient(IPAddress.Parse("10.77.0.1"), IPAddress.Parse("10.77.0.2"), 65536));
    }

    [Fact]
    public void ServerFilter_UsesListenAddressOrFamilyAndPortOnlyForWildcard()
    {
        Assert.Equal("tcp and ((ip and ip.DstAddr == 10.77.0.2 and tcp.DstPort == 18443) or (ip and ip.SrcAddr == 10.77.0.2 and tcp.SrcPort == 18443))",
            FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse("10.77.0.2"), 18443));
        Assert.Equal("tcp and ((ipv6 and ipv6.DstAddr == 2001:db8::2 and tcp.DstPort == 18443) or (ipv6 and ipv6.SrcAddr == 2001:db8::2 and tcp.SrcPort == 18443))",
            FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse("2001:db8::2"), 18443));
        Assert.Equal("tcp and ip and (tcp.DstPort == 18443 or tcp.SrcPort == 18443)",
            FastTcpRawWinDivertFilter.BuildServer(IPAddress.Any, 18443));
        Assert.Equal("tcp and ipv6 and (tcp.DstPort == 18443 or tcp.SrcPort == 18443)",
            FastTcpRawWinDivertFilter.BuildServer(IPAddress.IPv6Any, 18443));
    }

    [Fact]
    public void ServerFilter_RejectsInvalidAddressesAndPorts()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse("10.77.0.2"), 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse("10.77.0.2"), 65536));
        Assert.Throws<ArgumentException>(() => FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse("224.0.0.1"), 18443));
        Assert.Throws<ArgumentException>(() => FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse("ff02::1"), 18443));
    }
}
