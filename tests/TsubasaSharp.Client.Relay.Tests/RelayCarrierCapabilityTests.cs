using TsubasaSharp.Carrier;
using TsubasaSharp.Crypto;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.Client.Relay.Tests;

public sealed class RelayCarrierCapabilityTests
{
    private const ulong PublicStreams = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap312;

    [Theory]
    [InlineData(CarrierKind.Udp)]
    [InlineData(CarrierKind.FakeTcp)]
    public void Default_UsesOnlyPublicUpstreamStreamCapabilities(CarrierKind carrier)
    {
        var options = new RelayStreamClientOptions();
        ulong offered = RelayStreamClient.OfferedCapabilities(options, carrier);
        Assert.Equal(ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap312, RelayStreamClient.RequiredCapabilities(options, carrier));
        Assert.Equal(PublicStreams, offered);
        Assert.Equal(0UL, offered & ProtocolV2.CapTsm);
        Assert.Equal(0UL, offered & RelayDatagramProtocol.Capability);
        Assert.Equal(0UL, offered & L3VpnProtocol.Capability);
        Assert.Equal(0UL, offered & TunnelDatagramProtocol.Capability);
        Assert.Equal(0UL, offered & RelayLiveCarrierProtocol.Capability);
    }

    [Theory]
    [InlineData(CarrierKind.Udp)]
    [InlineData(CarrierKind.FakeTcp)]
    public void ExplicitL3OptIn_SelectsPrivateTsmRailWithoutPublicUpstreamStreams(CarrierKind carrier)
    {
        var options = new RelayStreamClientOptions
        {
            L3Datagrams = new TunnelDatagramRailOptions(),
        };
        ulong offered = RelayStreamClient.OfferedCapabilities(options, carrier);
        Assert.Equal(ProtocolV2.CapTsm | ProtocolV2.Cap312, RelayStreamClient.RequiredCapabilities(options, carrier));
        Assert.Equal(ProtocolV2.CapPq | ProtocolV2.Cap312, offered & 0xffffUL);
        Assert.NotEqual(0UL, offered & ProtocolV2.CapTsm);
        Assert.NotEqual(0UL, offered & RelayDatagramProtocol.Capability);
        Assert.NotEqual(0UL, offered & L3VpnProtocol.Capability);
        Assert.NotEqual(0UL, offered & TunnelDatagramProtocol.Capability);
        Assert.Equal(0UL, offered & (ProtocolV2.CapStream | ProtocolV2.CapDatagram));
    }

    [Fact]
    public void AutoExplicitL3OptIn_MayAlsoOfferLiveCarrierButDefaultsNeverDo()
    {
        var defaults = new RelayStreamClientOptions();
        var l3 = new RelayStreamClientOptions { L3Datagrams = new TunnelDatagramRailOptions(), Carrier = CarrierSelectionMode.Auto };
        Assert.Equal(0UL, RelayStreamClient.OfferedCapabilities(defaults, CarrierKind.FakeTcp, autoSelection: true) & RelayLiveCarrierProtocol.Capability);
        ulong autoOffered = RelayStreamClient.OfferedCapabilities(l3, CarrierKind.FakeTcp, autoSelection: true);
        Assert.NotEqual(0UL, autoOffered & RelayLiveCarrierProtocol.Capability);
        Assert.Equal(0UL, RelayStreamClient.OfferedCapabilities(l3, CarrierKind.FakeTcp, autoSelection: false) & RelayLiveCarrierProtocol.Capability);
    }

    [Fact]
    public void PrivateCapabilities_StayAboveUpstream312Bits_InEveryCarrierMode()
    {
        const ulong upstreamLowBits = 0xffffUL;
        Assert.Equal(0UL, (ProtocolV2.CapTsm | RelayDatagramProtocol.Capability | L3VpnProtocol.Capability | TunnelDatagramProtocol.Capability | RelayLiveCarrierProtocol.Capability) & upstreamLowBits);
        var modes = new[]
        {
            new RelayStreamClientOptions(),
            new RelayStreamClientOptions { L3Datagrams = new TunnelDatagramRailOptions() },
        };
        foreach (RelayStreamClientOptions options in modes)
        {
            foreach (CarrierKind carrier in new[] { CarrierKind.Udp, CarrierKind.FakeTcp })
            {
                bool upstream = (RelayStreamClient.RequiredCapabilities(options, carrier) & ProtocolV2.CapStream) != 0;
                ulong expectedPublic = ProtocolV2.CapPq | ProtocolV2.Cap312 | (upstream ? ProtocolV2.CapStream | ProtocolV2.CapDatagram : 0UL);
                Assert.Equal(expectedPublic, RelayStreamClient.OfferedCapabilities(options, carrier) & upstreamLowBits);
                ulong autoOffered = RelayStreamClient.OfferedCapabilities(options, carrier, autoSelection: options.Carrier == CarrierSelectionMode.Auto);
                Assert.Equal(expectedPublic, autoOffered & upstreamLowBits);
                Assert.Equal(0UL, autoOffered & ~upstreamLowBits & ~(RelayLiveCarrierProtocol.Capability | ProtocolV2.CapTsm | RelayDatagramProtocol.Capability | L3VpnProtocol.Capability | TunnelDatagramProtocol.Capability));
            }
        }
    }

    [Fact]
    public void Cap312_IsOfferedAndRequiredInEveryMode_AndNeverAdvertisesCap310CapBack()
    {
        var options = new[]
        {
            new RelayStreamClientOptions(),
            new RelayStreamClientOptions { L3Datagrams = new TunnelDatagramRailOptions() },
        };
        foreach (RelayStreamClientOptions option in options)
        {
            foreach (CarrierKind carrier in new[] { CarrierKind.Udp, CarrierKind.FakeTcp })
            {
                foreach (bool auto in new[] { false, true })
                {
                    ulong offered = RelayStreamClient.OfferedCapabilities(option, carrier, auto);
                    Assert.Equal(ProtocolV2.Cap312, offered & ProtocolV2.Cap312);
                    if (option.L3Datagrams is null)
                        Assert.Equal(0UL, offered & ProtocolV2.PrivateCapabilitiesMask);
                    else
                        Assert.NotEqual(0UL, offered & ProtocolV2.CapTsm);
                    Assert.Equal(0UL, offered & (ProtocolV2.Cap310 | ProtocolV2.CapBack));
                    Assert.Equal(ProtocolV2.Cap312, RelayStreamClient.RequiredCapabilities(option, carrier) & ProtocolV2.Cap312);
                }
            }
        }
    }
}
