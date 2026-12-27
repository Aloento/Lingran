using System.Reflection;
using TsubasaSharp.L3Vpn;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CapabilityGuardTests
{
    private const ulong OptInOrUnimplemented =
        ProtocolV2.CapCarry | ProtocolV2.CapHops | ProtocolV2.CapAlong | ProtocolV2.CapDatagramPacket | ProtocolV2.UnimplementedUpstreamCapabilities;

    [Fact]
    public void UpstreamCapabilityConstants_MatchProtocol310To313()
    {
        Assert.Equal(1UL << 0, ProtocolV2.CapPq);
        Assert.Equal(1UL << 3, ProtocolV2.CapStream);
        Assert.Equal(1UL << 4, ProtocolV2.CapDatagram);
        Assert.Equal(1UL << 5, ProtocolV2.CapCarry);
        Assert.Equal(1UL << 6, ProtocolV2.CapHops);
        Assert.Equal((1UL << 7) | (1UL << 8), ProtocolV2.Cap310);
        Assert.Equal(1UL << 12, ProtocolV2.CapBack);
        Assert.Equal(1UL << 15, ProtocolV2.Cap312);
        // v313.05 public bits 16..21: CapWaits and CapProbed are implemented by Transport,
        // CapTwoKeys and CapAnyCut by Look, and CapAlong/CapDatagramPacket are opt-ins.
        Assert.Equal(1UL << 16, ProtocolV2.CapTwoKeys);
        Assert.Equal(1UL << 17, ProtocolV2.CapAlong);
        Assert.Equal(1UL << 18, ProtocolV2.CapWaits);
        Assert.Equal(1UL << 19, ProtocolV2.CapDatagramPacket);
        Assert.Equal(1UL << 20, ProtocolV2.CapAnyCut);
        Assert.Equal(1UL << 21, ProtocolV2.CapProbed);
        Assert.Equal(0x3F0000UL, ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(0x6E06UL, ProtocolV2.GivenUpCapabilities);
        Assert.Equal(0x3F_FFFFUL, ProtocolV2.UpstreamCapabilitySpaceMask);
        Assert.Equal(0x3F_FFFFUL, ProtocolV2.UpstreamDefinedCapabilities);
        Assert.Equal(0xFFFFUL | ProtocolV2.UpstreamV313Capabilities, ProtocolV2.UpstreamDefinedCapabilities);
        Assert.Equal(0x91F9UL, ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram |
            ProtocolV2.CapCarry | ProtocolV2.CapHops | ProtocolV2.Cap310 | ProtocolV2.CapBack | ProtocolV2.Cap312);
        // Cap310 is one two-bit suite: neither half alone is the suite.
        Assert.NotEqual(0UL, ProtocolV2.Cap310 & (1UL << 7));
        Assert.NotEqual(0UL, ProtocolV2.Cap310 & (1UL << 8));
    }

    [Fact]
    public void GivenUpBits_AreDisjointFromImplementedAndUnimplemented()
    {
        Assert.Equal(0UL, ProtocolV2.GivenUpCapabilities & (ProtocolV2.LookImplementedCapabilities | ProtocolV2.MiddleImplementedCapabilities));
        Assert.Equal(0UL, ProtocolV2.GivenUpCapabilities & ProtocolV2.UnimplementedUpstreamCapabilities);
        Assert.Equal(0UL, (ProtocolV2.LookImplementedCapabilities | ProtocolV2.MiddleImplementedCapabilities) & ProtocolV2.UnimplementedUpstreamCapabilities);
        Assert.Equal(ProtocolV2.UpstreamDefinedCapabilities,
            ProtocolV2.GivenUpCapabilities | ProtocolV2.LookImplementedCapabilities | ProtocolV2.MiddleImplementedCapabilities | ProtocolV2.CapAlong | ProtocolV2.CapDatagramPacket | ProtocolV2.UnimplementedUpstreamCapabilities);
        Assert.Equal(ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312 | ProtocolV2.CapWaits | ProtocolV2.CapProbed,
            ProtocolV2.UpstreamImplementedCapabilities);
        Assert.Equal(0UL, ProtocolV2.UnimplementedUpstreamCapabilities);
        Assert.Equal(ProtocolV2.UpstreamV313Capabilities & ~(ProtocolV2.CapWaits | ProtocolV2.CapProbed | ProtocolV2.CapTwoKeys | ProtocolV2.CapAlong | ProtocolV2.CapDatagramPacket | ProtocolV2.CapAnyCut), ProtocolV2.UnimplementedUpstreamCapabilities);
        Assert.Equal(ProtocolV2.CapWaits | ProtocolV2.CapProbed, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(0UL, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.CapAlong);
        Assert.Equal(0UL, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.CapDatagramPacket);
        Assert.Equal(ProtocolV2.CapAlong, ProtocolV2.UpstreamDefinedCapabilities & ProtocolV2.CapAlong);
        Assert.Equal(ProtocolV2.CapWaits | ProtocolV2.CapProbed | ProtocolV2.CapTwoKeys | ProtocolV2.CapAnyCut, ProtocolV2.LookImplementedCapabilities & ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(0UL, ProtocolV2.LookImplementedCapabilities & (ProtocolV2.UpstreamV313Capabilities & ~(ProtocolV2.CapTwoKeys | ProtocolV2.CapAnyCut | ProtocolV2.CapWaits | ProtocolV2.CapProbed)));
        Assert.Equal(ProtocolV2.CapWaits | ProtocolV2.CapProbed, ProtocolV2.MiddleImplementedCapabilities & ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(0UL, ProtocolV2.CarryOuterCapabilities & ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(0x2481F9UL, ProtocolV2.MiddleImplementedCapabilities);
        Assert.Equal(ProtocolV2.CapHops, ProtocolV2.MiddleImplementedCapabilities & ProtocolV2.CapHops);
        Assert.Equal(ProtocolV2.CapCarry, ProtocolV2.MiddleImplementedCapabilities & ProtocolV2.CapCarry);
        Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapHops | ProtocolV2.CapCarry, ProtocolV2.MiddleImplementedCapabilities);
        Assert.Equal(0x8021UL, ProtocolV2.CarryOuterCapabilities);
        Assert.Equal(ProtocolV2.CapPq | ProtocolV2.CapCarry | ProtocolV2.Cap312, ProtocolV2.CarryOuterCapabilities);
        Assert.Equal(0UL, ProtocolV2.CarryOuterCapabilities & (ProtocolV2.CapStream | ProtocolV2.CapHops | ProtocolV2.CapBack));
        Assert.Equal(0x359199UL, ProtocolV2.LookImplementedCapabilities);
        Assert.Equal(ProtocolV2.CapBack, ProtocolV2.LookImplementedCapabilities & ProtocolV2.CapBack);
        Assert.Equal(ProtocolV2.CapTwoKeys, ProtocolV2.LookImplementedCapabilities & ProtocolV2.CapTwoKeys);
        Assert.Equal(ProtocolV2.CapAnyCut, ProtocolV2.LookImplementedCapabilities & ProtocolV2.CapAnyCut);
        Assert.Equal(ProtocolV2.CapPq | ProtocolV2.CapStream, ProtocolV2.BaselineCapabilities);
        Assert.NotEqual(ProtocolV2.UpstreamImplementedCapabilities, ProtocolV2.BaselineCapabilities);
        Assert.Equal(0UL, ProtocolV2.BaselineCapabilities & OptInOrUnimplemented);
    }

    [Fact]
    public void PrivateCapabilitySpace_IsOnlyBits32To63_AndOwnerConstantsMatch()
    {
        Assert.Equal(0xFFFFFFFF00000000UL, ProtocolV2.PrivateCapabilitiesMask);
        Assert.Equal(0UL, ProtocolV2.PrivateCapabilitiesMask & 0x00000000FFFFFFFFUL);
        Assert.Equal(0UL, ProtocolV2.PrivateCapabilitiesMask & ProtocolV2.UpstreamDefinedCapabilities);
        Assert.Equal((1UL << 32) | (1UL << 33) | (1UL << 34) | (1UL << 35), ProtocolV2.LocalPrivateCapabilities);
        Assert.Equal(ProtocolV2.PrivateCapabilitiesMask,
            ProtocolV2.LocalPrivateCapabilities | ProtocolV2.ReservedPrivateCapabilitiesMask);
        Assert.Equal(0UL, ProtocolV2.LocalPrivateCapabilities & ProtocolV2.ReservedPrivateCapabilitiesMask);
        Assert.Equal(0UL, ProtocolV2.LocalPrivateCapabilities & ~ProtocolV2.PrivateCapabilitiesMask);
        Assert.Equal(1UL << 32, ProtocolV2.CapTsm);
        Assert.Equal(1UL << 33, ProtocolV2.CapRelayDatagram);
        Assert.Equal(1UL << 34, ProtocolV2.CapL3Vpn);
        Assert.Equal(1UL << 35, ProtocolV2.CapTunnelDatagram);
        Assert.Equal(ProtocolV2.CapRelayDatagram, RelayDatagramProtocol.Capability);
        Assert.Equal(ProtocolV2.CapL3Vpn, L3VpnProtocol.Capability);
        Assert.Equal(ProtocolV2.CapTunnelDatagram, TunnelDatagramProtocol.Capability);
        Assert.Equal(ProtocolV2.UpstreamDefinedCapabilities | ProtocolV2.LocalPrivateCapabilities,
            ProtocolV2.RecognizedCapabilitiesMask);
        Assert.Equal(ProtocolV2.UpstreamV313Capabilities,
            ProtocolV2.RecognizedCapabilitiesMask & ProtocolV2.UpstreamV313Capabilities);
        // The v313.05 public bits 16..21 stay below the private space; bits 22..31 remain unassigned.
        Assert.Equal(0UL, ProtocolV2.UpstreamCapabilitySpaceMask & ProtocolV2.PrivateCapabilitiesMask);
        Assert.Equal(0UL, ProtocolV2.PrivateCapabilitiesMask & 0x003F0000UL);
        Assert.Equal(0UL, ProtocolV2.RecognizedCapabilitiesMask & 0xFFC00000UL);
    }

    [Fact]
    public void Defaults_DoNotAdvertiseOptInOrUnimplementedBits()
    {
        ulong defaultsChecked = 0;
        foreach (FieldInfo field in typeof(ProtocolV2).GetFields(BindingFlags.Public | BindingFlags.Static))
        {
            if (!field.IsLiteral || field.FieldType != typeof(ulong)) continue;
            if (!field.Name.Contains("Default", StringComparison.Ordinal) &&
                !field.Name.StartsWith("Baseline", StringComparison.Ordinal)) continue;
            ulong value = (ulong)field.GetRawConstantValue()!;
            Assert.Equal(0UL, value & OptInOrUnimplemented);
            defaultsChecked++;
        }
        Assert.True(defaultsChecked >= 1, "expected BaselineCapabilities to be covered");
        // Cap312, Cap310 and datagram-on-streams are ordinary; CapBack is look-only; CapHops/CapCarry are explicit middle/chain profiles.
        Assert.Equal(ProtocolV2.Cap312, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.Cap312);
        Assert.Equal(ProtocolV2.Cap310, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.Cap310);
        Assert.Equal(ProtocolV2.CapDatagram, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.CapDatagram);
        Assert.Equal(0UL, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.CapBack);
        Assert.Equal(ProtocolV2.CapBack, ProtocolV2.LookImplementedCapabilities & ProtocolV2.CapBack);
        Assert.Equal(0UL, ProtocolV2.LookImplementedCapabilities & (ProtocolV2.CapCarry | ProtocolV2.CapHops));
        Assert.Equal(0UL, ProtocolV2.UpstreamImplementedCapabilities & (ProtocolV2.CapCarry | ProtocolV2.CapHops));
        Assert.Equal(ProtocolV2.CapWaits | ProtocolV2.CapProbed, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(0UL, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.CapTwoKeys);
        Assert.Equal(ProtocolV2.CapTwoKeys, ProtocolV2.LookImplementedCapabilities & ProtocolV2.CapTwoKeys);
        Assert.Equal(ProtocolV2.CapAnyCut, ProtocolV2.LookImplementedCapabilities & ProtocolV2.CapAnyCut);
        Assert.Equal(0UL, ProtocolV2.UpstreamImplementedCapabilities & ProtocolV2.CapAnyCut);
        Assert.Equal(0UL, ProtocolV2.MiddleImplementedCapabilities & ProtocolV2.CapAnyCut);
        Assert.Equal(0UL, ProtocolV2.MiddleImplementedCapabilities & ProtocolV2.CapTwoKeys);
        Assert.Equal(0UL, ProtocolV2.BaselineCapabilities & ProtocolV2.UpstreamV313Capabilities);
        Assert.Equal(ProtocolV2.CapHops | ProtocolV2.CapCarry, ProtocolV2.MiddleImplementedCapabilities & (ProtocolV2.CapCarry | ProtocolV2.CapHops));
        Assert.Equal(ProtocolV2.CapCarry, ProtocolV2.CarryOuterCapabilities & ProtocolV2.CapCarry);
    }

    [Fact]
    public void BaselineNegotiation_NeverEnablesCap312OrOtherUnimplementedBits()
    {
        byte[] c2s = TestData.Fill(0x11, 32);
        byte[] s2c = TestData.Fill(0x22, 32);
        using var a = Session.CreateFromKeys(1, true, 2, ProtocolV2.BaselineCapabilities, ProtocolV2.BaselineCapabilities, c2s, s2c);
        using var b = Session.CreateFromKeys(1, false, 2, ProtocolV2.BaselineCapabilities, ProtocolV2.BaselineCapabilities, c2s, s2c);
        Assert.False(a.UsesShortHeaders);
        Assert.False(b.UsesShortHeaders);
        Assert.Equal(0UL, a.NegotiatedCapabilities & OptInOrUnimplemented);
        Assert.Equal(0UL, a.LocalCapabilities & (ProtocolV2.Cap310 | ProtocolV2.CapBack | ProtocolV2.Cap312));
        Assert.Equal(0UL, a.PeerCapabilities & OptInOrUnimplemented);
        Assert.Equal(ProtocolConstants.DataHeaderSize, a.HeaderSize);
        Assert.Equal(ProtocolConstants.DataOverhead, a.Overhead);
    }
}
