using System.Net;
using System.Net.Sockets;
using TsubasaSharp.KernelGateway;
using Xunit;

namespace TsubasaSharp.V1.Gateway.Tests;

public class GatewayL3PolicyTests
{
    private static readonly IPAddress Client = IPAddress.Parse("10.111.222.7");
    private static readonly IPAddress OtherClient = IPAddress.Parse("10.111.223.7");
    private static readonly IPAddress AllowedV4 = IPAddress.Parse("198.51.100.20");
    private static readonly IPAddress OtherV4 = IPAddress.Parse("203.0.113.9");
    private static readonly IPAddress AllowedV6 = IPAddress.Parse("2001:db8:2::20");
    private static readonly IPAddress OtherV6 = IPAddress.Parse("2001:db8:9999::20");

    private static KernelGatewayNetworks Networks(bool enableIpv6 = true, bool clientToClient = false) => new()
    {
        AllowedNetworks = [KernelGatewayCidr.Parse("198.51.100.0/24"), KernelGatewayCidr.Parse("2001:db8:2::/48")],
        ClientNetworks = [KernelGatewayCidr.Parse("10.111.222.0/24")],
        LocalAddresses = [],
        EnableIpv6 = enableIpv6,
        ClientToClient = clientToClient,
    };

    [Fact]
    public void NetworksPolicy_UsesOneDestinationAndFamilyGate()
    {
        var policy = new KernelGatewayNetworksPolicy(Networks());

        Assert.True(policy.IsAddressFamilyEnabled(AddressFamily.InterNetwork));
        Assert.True(policy.IsAddressFamilyEnabled(AddressFamily.InterNetworkV6));
        Assert.True(policy.IsClientAddressAllowed(Client));
        Assert.False(policy.IsClientAddressAllowed(OtherClient));
        Assert.True(policy.IsDestinationAllowed(AllowedV4, GatewayIpProtocol.Tcp));
        Assert.True(policy.IsDestinationAllowed(AllowedV6, GatewayIpProtocol.Tcp));
        Assert.False(policy.IsDestinationAllowed(OtherV4, GatewayIpProtocol.Tcp));
        Assert.False(policy.IsDestinationAllowed(IPAddress.Loopback, GatewayIpProtocol.Tcp));
        Assert.True(policy.IsDestinationAllowed(AllowedV4, GatewayIpProtocol.Icmp));
        Assert.False(policy.IsDestinationAllowed(Client, GatewayIpProtocol.Tcp));
    }

    [Fact]
    public void NetworksPolicy_DisablesIpv6AtTheSamePolicyPoint()
    {
        var policy = new KernelGatewayNetworksPolicy(Networks(enableIpv6: false));

        Assert.False(policy.IsAddressFamilyEnabled(AddressFamily.InterNetworkV6));
        Assert.False(policy.IsDestinationAllowed(AllowedV6, GatewayIpProtocol.Tcp));
        Assert.True(policy.IsDestinationAllowed(AllowedV4, GatewayIpProtocol.Tcp));
    }

    [Fact]
    public void NetworksPolicy_ClientToClientAndFullConeAreExplicitFlags()
    {
        var isolated = new KernelGatewayNetworksPolicy(Networks(clientToClient: false));
        Assert.False(isolated.IsDestinationAllowed(Client, GatewayIpProtocol.Tcp));
        var hairpinned = new KernelGatewayNetworksPolicy(Networks(clientToClient: true));
        Assert.True(hairpinned.IsDestinationAllowed(Client, GatewayIpProtocol.Tcp));

        var normal = new KernelGatewayNetworksPolicy(Networks());
        Assert.False(normal.IsDestinationAllowed(OtherV4, GatewayIpProtocol.Udp));
        var fullCone = new KernelGatewayNetworksPolicy(Networks(), udpFullCone: true);
        Assert.True(fullCone.IsDestinationAllowed(OtherV4, GatewayIpProtocol.Udp));
        Assert.False(fullCone.IsDestinationAllowed(OtherV4, GatewayIpProtocol.Tcp));
        Assert.False(fullCone.IsDestinationAllowed(IPAddress.Loopback, GatewayIpProtocol.Udp));
        Assert.False(fullCone.IsDestinationAllowed(OtherV6, GatewayIpProtocol.Udp));
    }

    [Fact]
    public void NetworksPolicy_RejectsInvalidNetworks()
    {
        var invalid = new KernelGatewayNetworks
        {
            AllowedNetworks = [],
            ClientNetworks = [KernelGatewayCidr.Parse("10.111.222.0/24")],
            LocalAddresses = [],
            EnableIpv6 = false,
            ClientToClient = false,
        };
        Assert.Throws<ArgumentException>(() => new KernelGatewayNetworksPolicy(invalid));
    }

    [Fact]
    public void Mtu_IsTheSmallerOfConfiguredAndNegotiatedSize()
    {
        Assert.Equal(1280, GatewayL3Mtu.EffectiveMtu(1500, 1280));
        Assert.Equal(1400, GatewayL3Mtu.EffectiveMtu(1400, 1500));
        Assert.Equal(1500, GatewayL3Mtu.EffectiveMtu(1500, 1500));
        Assert.True(GatewayL3Mtu.SupportsIpv6(1280));
        Assert.False(GatewayL3Mtu.SupportsIpv6(1279));
        Assert.Throws<ArgumentOutOfRangeException>(() => GatewayL3Mtu.EffectiveMtu(67, 1280));
        Assert.Throws<ArgumentOutOfRangeException>(() => GatewayL3Mtu.EffectiveMtu(1500, 0));
    }

    [Fact]
    public void Options_RejectsOutOfRangeLimits()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewayL3Options { Mtu = 67 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewayL3Options { Mtu = 65536 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewayL3Options { MaxBoundFlows = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewayL3Options { MaxBoundFlowsPerClient = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewayL3Options { MaxPacketsPerPump = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewayL3Options { MaxPacketsPerFlowPerPump = 0 }.Validate());
        new GatewayL3Options().Validate();
    }

    [Fact]
    public void Binding_RejectsSpoofingShapesAndMixedFamilies()
    {
        var valid = new GatewayL3FlowBinding("client-a", Client, 40000, AllowedV4, 443, GatewayIpProtocol.Tcp);
        Assert.Equal(Client, valid.ForwardTuple.SourceAddress);
        Assert.Equal(AllowedV4, valid.ReplyTuple.SourceAddress);
        Assert.Equal((ushort)443, valid.ReplyTuple.SourcePort);
        Assert.NotEqual(valid.ForwardTuple, valid.ReplyTuple);

        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding(" ", Client, 1, AllowedV4, 2, GatewayIpProtocol.Tcp));
        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding("a", Client, 0, AllowedV4, 2, GatewayIpProtocol.Tcp));
        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding("a", Client, 1, AllowedV4, 2, GatewayIpProtocol.Icmp));
        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding("a", Client, 1, AllowedV6, 2, GatewayIpProtocol.Tcp));
        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding("a", IPAddress.Any, 1, AllowedV4, 2, GatewayIpProtocol.Tcp));
        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding("a", IPAddress.Parse("224.0.0.1"), 1, AllowedV4, 2, GatewayIpProtocol.Tcp));
        Assert.Throws<ArgumentException>(() => new GatewayL3FlowBinding("a", IPAddress.Parse("::ffff:10.111.222.7"), 1, IPAddress.Parse("::ffff:198.51.100.20"), 2, GatewayIpProtocol.Tcp));
    }

    [Fact]
    public async Task KernelGatewayPacketSink_DelegatesToTheExistingRuntimeSeam()
    {
        var runtime = new StubRuntime();
        var sink = new KernelGatewayPacketSink(runtime);
        byte[] packet = TestPackets.TcpV4(Client, AllowedV4, 40000, 443);
        await sink.WritePacketAsync(packet);
        Assert.Single(runtime.Written);
        Assert.Equal(packet, runtime.Written[0]);
    }

    private sealed class StubRuntime : IKernelGatewayRuntime
    {
        public string InterfaceName => "testgw0";
        public string NftTableName => "testgw_table";
        public KernelGatewayPlan? ActivePlan => null;
        public KernelGatewayRecoveryReport? Recovery => null;
        public Task<Exception> RuntimeFailure => new TaskCompletionSource<Exception>().Task;
        public long PacketsWritten => 0;
        public long PacketsRead => 0;
        public List<byte[]> Written { get; } = [];

        public Task StartAsync(Func<ReadOnlyMemory<byte>, ValueTask> onPacket, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            Written.Add(packet.ToArray());
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
