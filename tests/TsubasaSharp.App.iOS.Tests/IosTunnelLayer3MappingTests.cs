using TsubasaSharp.App.Avalonia.Platforms.iOS;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Carrier;
using Xunit;

namespace TsubasaSharp.App.iOS.Tests;

public sealed class IosTunnelLayer3MappingTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static ClientProfile CreateProfile() => new()
    {
        Name = "Tokyo relay",
        ServerHost = "relay.example.com",
        ServerPort = 8443,
        PasswordEnvironmentVariable = "TSUBASA_PASSWORD",
        FecGeneration = 16,
        FecRepairs = 8,
        Harq = true,
        Reorder = true,
        ObfsPrefix = ObfsPrefix.Tls,
    };

    private static ClientTunnelStatus CreateStatus(bool ipv6Enabled = true, bool active = true) => new(
        "10.111.222.1",
        30,
        ipv6Enabled ? "fd74:7375:6261::1" : null,
        ipv6Enabled ? 64 : 0,
        ipv6Enabled,
        1380,
        11,
        7,
        2200,
        5600,
        3,
        active);

    [Fact]
    public void Map_ConnectedCarriesTheAdapterStatusAndItsByteCounters()
    {
        ClientTunnelStatus tunnel = CreateStatus();

        ClientSessionSnapshot snapshot = IosTunnelSessionMapping.Map(
            IosTunnelPhase.Connected, 4, CreateProfile(), Now, Now, tunnel: tunnel);

        Assert.Same(tunnel, snapshot.TunnelStatus);
        Assert.Equal(2200, snapshot.BytesUp);
        Assert.Equal(5600, snapshot.BytesDown);
        Assert.Equal(ClientCaptureMode.Tun, snapshot.CaptureMode);
        Assert.Null(snapshot.ProxyHost);
        Assert.Null(snapshot.ProxyPort);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void Map_NonRunningPhasesDoNotPublishStaleTunnelStatusOrBytes(int phaseValue)
    {
        ClientSessionSnapshot snapshot = IosTunnelSessionMapping.Map(
            (IosTunnelPhase)phaseValue, 4, CreateProfile(), Now, Now, tunnel: CreateStatus());

        Assert.Null(snapshot.TunnelStatus);
        Assert.Equal(0, snapshot.BytesUp);
        Assert.Equal(0, snapshot.BytesDown);
    }

    [Fact]
    public void CreateConfiguration_CarriesTheNeutralLocalInterfaceAndRejectsUnsupportedProfileFeatures()
    {
        IosTunnelConfiguration configuration = IosTunnelSessionMapping.CreateConfiguration(CreateProfile(), "profile-1");

        Assert.Equal("10.111.222.1/30,fd74:7375:6261::1/64", configuration.TunAddr);
        Assert.True(configuration.Ipv6Enabled);
        Assert.Equal(1380, configuration.Mtu);
        Assert.True(configuration.Validate(out string? error), error);

        TunnelInterfacePlan dualStack = configuration.CreatePlan(Array.Empty<System.Net.IPAddress>());
        Assert.Equal(new[] { System.Net.IPAddress.Parse("10.111.222.2"), System.Net.IPAddress.Parse("fd74:7375:6261::2") }, dualStack.DnsServers);
        Assert.Equal(System.Net.IPAddress.Parse("fd74:7375:6261::2"), TunnelSubnetPeer.Find(dualStack.Ipv6Address!.Value));

        IosTunnelConfiguration withoutIpv6 = configuration with { Ipv6Enabled = false };
        TunnelInterfacePlan v4Only = withoutIpv6.CreatePlan(Array.Empty<System.Net.IPAddress>());
        Assert.False(v4Only.Ipv6Enabled);
        Assert.True(v4Only.Ipv6BlockedLocally);
        Assert.Equal(new[] { System.Net.IPAddress.Parse("10.111.222.2") }, v4Only.DnsServers);

        IosTunnelConfiguration fakeTcp = configuration with { Carrier = 1 };
        Assert.False(fakeTcp.Validate(out _));
    }

    [Fact]
    public void CustomIpv6Address_UsesTheConfiguredGatewayForDnsAndProbeDerivation()
    {
        IosTunnelConfiguration configuration = IosTunnelSessionMapping.CreateConfiguration(CreateProfile(), "profile-1") with
        {
            TunAddr = "10.44.0.1/30,fd00:1234::1/64",
        };
        Assert.True(configuration.Validate(out string? error), error);
        TunnelInterfacePlan plan = configuration.CreatePlan(Array.Empty<System.Net.IPAddress>());

        Assert.Equal(new[] { System.Net.IPAddress.Parse("10.44.0.2"), System.Net.IPAddress.Parse("fd00:1234::2") }, plan.DnsServers);
        Assert.Equal(System.Net.IPAddress.Parse("fd00:1234::2"), TunnelSubnetPeer.Find(plan.Ipv6Address!.Value));
        Assert.NotEqual(System.Net.IPAddress.Parse("fd74:7375:6261::2"), TunnelSubnetPeer.Find(plan.Ipv6Address!.Value));
    }
}
