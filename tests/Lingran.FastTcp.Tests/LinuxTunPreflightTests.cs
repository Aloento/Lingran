using System.Net;
using Lingran.FastTcp.Linux;

namespace Lingran.FastTcp.Tests;

public sealed class LinuxTunPreflightTests
{
    [Fact]
    public void ValidDedicatedIpv4Configuration_IsAccepted()
    {
        LinuxTunPreflight.ValidateConfiguration("lingran-tun", IPAddress.Parse("198.18.0.1"), IPAddress.Parse("198.18.0.2"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("two words")]
    [InlineData("bad/slash")]
    [InlineData("bad;cmd")]
    [InlineData("toolonginterface1")]
    [InlineData("十六字接口名字测试")]
    public void InvalidInterfaceNames_AreRejected(string name)
    {
        Assert.Throws<ArgumentException>(() => LinuxTunPreflight.ValidateConfiguration(name, IPAddress.Parse("198.18.0.1"), IPAddress.Parse("198.18.0.2")));
    }

    [Fact]
    public void EqualLocalAndTarget_IsRejected()
    {
        Assert.Throws<ArgumentException>(() => LinuxTunPreflight.ValidateConfiguration("lingran-tun", IPAddress.Parse("198.18.0.2"), IPAddress.Parse("198.18.0.2")));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("224.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    public void LoopbackMulticastOrUnspecifiedAddresses_AreRejected(string address)
    {
        Assert.Throws<ArgumentException>(() => LinuxTunPreflight.ValidateConfiguration("lingran-tun", IPAddress.Parse(address), IPAddress.Parse("198.18.0.2")));
        Assert.Throws<ArgumentException>(() => LinuxTunPreflight.ValidateConfiguration("lingran-tun", IPAddress.Parse("198.18.0.1"), IPAddress.Parse(address)));
    }

    [Fact]
    public void Ipv6Addresses_AreRejectedForPreparedIpv4Setup()
    {
        Assert.Throws<ArgumentException>(() => LinuxTunPreflight.ValidateConfiguration("lingran-tun", IPAddress.Parse("fd00::1"), IPAddress.Parse("fd00::2")));
    }
}
