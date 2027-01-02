// privacy-scan: allow-file ip.cgnat,ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Lingran.L3;
using Lingran.L3.Hosts;
using Xunit;

namespace Lingran.L3.Hosts.Tests;

public sealed class WindowsWinDivertEngineTests
{
    private static L3WinDivertEngineOptions Options(L3PolicyTable? policy = null, IReadOnlyList<L3IpPrefix>? pools = null)
    {
        policy ??= L3PolicyTable.Create(new[]
        {
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::"), 48), L3TransportProtocols.Icmpv6),
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Icmp),
        });
        pools ??= new[] { new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24), new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64) };
        return new L3WinDivertEngineOptions(
            "C:\\windivert", pools,
            new[] { IPAddress.Parse("10.20.0.5"), IPAddress.Parse("fd00:10::1") },
            IPAddress.Parse("198.18.1.1"), IPAddress.Parse("2606:4700:4700::1"), 14, 42, policy);
    }

    [Fact]
    public void ForwardFilter_SelectsPoolSourcesOnEgressOnly_AndExcludesImpostors()
    {
        string filter = L3WindowsWinDivertEngine.BuildForwardFilter(Options());
        Assert.Contains("ifIdx == 14", filter, StringComparison.Ordinal);
        Assert.Contains("!impostor", filter, StringComparison.Ordinal);
        Assert.Contains("(ip and ip.SrcAddr >= 100.64.10.0 and ip.SrcAddr <= 100.64.10.255)", filter, StringComparison.Ordinal);
        Assert.Contains("(ipv6 and ipv6.SrcAddr >= fd00:10:: and ipv6.SrcAddr <= fd00:10::ffff:ffff:ffff:ffff)", filter, StringComparison.Ordinal);
    }

    [Fact]
    public void InboundFilter_SelectsInboundExternalAddressesOnly_AndExcludesImpostors()
    {
        string filter = L3WindowsWinDivertEngine.BuildInboundFilter(Options());
        Assert.Equal("inbound and !impostor and ((ip and ip.DstAddr == 198.18.1.1) or (ipv6 and ipv6.DstAddr == 2606:4700:4700::1))", filter);
        var v4Only = Options() with { ExternalV6 = null, PoolPrefixes = new[] { new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24) } };
        Assert.Equal("inbound and !impostor and ((ip and ip.DstAddr == 198.18.1.1))", L3WindowsWinDivertEngine.BuildInboundFilter(v4Only));
        var none = v4Only with { ExternalV4 = null, PoolPrefixes = Array.Empty<L3IpPrefix>() };
        Assert.Equal("false", L3WindowsWinDivertEngine.BuildInboundFilter(none));
        Assert.Equal("false", L3WindowsWinDivertEngine.BuildForwardFilter(none));
    }

    [Fact]
    public void LastAddress_ComputesPrefixBroadcastOrUpperBound()
    {
        Assert.Equal(IPAddress.Parse("100.64.10.255"), L3WindowsWinDivertEngine.LastAddress(new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)));
        Assert.Equal(IPAddress.Parse("fd00:10::ffff:ffff:ffff:ffff"), L3WindowsWinDivertEngine.LastAddress(new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64)));
        Assert.Equal(IPAddress.Parse("1.1.1.1"), L3WindowsWinDivertEngine.LastAddress(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32)));
    }

    [Fact]
    public void ForwardSendAddress_TargetsTunInterface()
    {
        L3WinDivertAddress v4 = L3WindowsWinDivertEngine.ForwardSendAddress(42, ipv6: false);
        Assert.Equal(42u, v4.IfIdx);
        Assert.False(v4.IPv6);
        Assert.True(v4.Outbound);
        L3WinDivertAddress v6 = L3WindowsWinDivertEngine.ForwardSendAddress(42, ipv6: true);
        Assert.Equal(42u, v6.IfIdx);
        Assert.True(v6.IPv6);
    }

    [Fact]
    public void MandatoryDenies_PrecedeAllowlist()
    {
        L3WinDivertEngineOptions options = Options();
        Assert.True(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("10.20.0.5")));
        Assert.True(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("100.64.10.5")));
        Assert.True(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("fd00:10::5")));
        Assert.True(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("192.168.1.1")));
        Assert.True(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("224.0.0.1")));
        Assert.True(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("fe80::1")));
        Assert.False(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("1.1.1.1")));
        Assert.False(L3WindowsWinDivertEngine.IsMandatoryDeniedCore(options, IPAddress.Parse("2606:4700:4700::2")));
    }

    [Fact]
    public void PolicyAllowlist_RequiresDestinationPrefixAndMatchingProtocol()
    {
        L3WinDivertEngineOptions options = Options();
        Assert.True(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(options, IPAddress.Parse("2606:4700:4700::2"), true));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(options, IPAddress.Parse("2606:4700:4700::2"), false));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(options, IPAddress.Parse("2606:4700:4701::2"), true));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(options, IPAddress.Parse("1.1.1.1"), false));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(options, IPAddress.Parse("8.8.8.8"), false));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(options, IPAddress.Parse("1.1.1.1"), true));
        // TCP/UDP-only rule must not authorize ICMP.
        var tcpPolicy = L3PolicyTable.Create(new[] { new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp, L3PortRange.Any) });
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsIcmpCore(Options(tcpPolicy), IPAddress.Parse("8.8.8.8"), false));
    }

    private static byte[] BuildIpv6Echo(IPAddress source, IPAddress destination, byte type, ushort id, byte[] payload)
    {
        byte[] packet = new byte[40 + 8 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + payload.Length));
        packet[6] = 58;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        packet[40] = type;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), id);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46, 2), 7);
        payload.CopyTo(packet, 48);
        L3WindowsWinDivertEngine.WriteIcmpv6Checksum(packet, 40);
        return packet;
    }

    private static byte[] BuildIpv4Echo(IPAddress source, IPAddress destination, byte type, ushort id, byte[] payload)
    {
        byte[] packet = new byte[20 + 8 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 1;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        packet[20] = type;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(24, 2), id);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(26, 2), 3);
        payload.CopyTo(packet, 28);
        L3WindowsWinDivertEngine.WriteIcmpv4Checksums(packet, 20);
        return packet;
    }

    [Fact]
    public void ParseIcmp_AcceptsEchoPackets_AndRejectsFragmentsAndExtensionHeaders()
    {
        byte[] payload = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] v6 = BuildIpv6Echo(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 128, 0x1234, payload);
        Assert.True(L3WindowsWinDivertEngine.TryParseIcmp(v6, v6.Length, out bool ipv6, out IPAddress s6, out IPAddress d6, out int off6, out byte t6, out ushort id6));
        Assert.True(ipv6); Assert.Equal(IPAddress.Parse("fd00:10::2"), s6); Assert.Equal(IPAddress.Parse("2606:4700:4700::2"), d6);
        Assert.Equal(40, off6); Assert.Equal(128, t6); Assert.Equal(0x1234, id6);
        Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(v6, 40));
        byte[] ext = (byte[])v6.Clone(); ext[6] = 0; // hop-by-hop extension header
        Assert.False(L3WindowsWinDivertEngine.TryParseIcmp(ext, ext.Length, out _, out _, out _, out _, out _, out _));
        byte[] v6Frag = (byte[])v6.Clone(); v6Frag[6] = 44;
        Assert.False(L3WindowsWinDivertEngine.TryParseIcmp(v6Frag, v6Frag.Length, out _, out _, out _, out _, out _, out _));
        byte[] v6Reply = BuildIpv6Echo(IPAddress.Parse("2606:4700:4700::2"), IPAddress.Parse("2606:4700:4700::1"), 129, 0x8000, payload);
        Assert.True(L3WindowsWinDivertEngine.TryParseIcmp(v6Reply, v6Reply.Length, out _, out _, out _, out _, out byte tr, out ushort idr));
        Assert.Equal(129, tr); Assert.Equal(0x8000, idr);

        byte[] v4 = BuildIpv4Echo(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.1.1.1"), 8, 0x2345, payload);
        Assert.True(L3WindowsWinDivertEngine.TryParseIcmp(v4, v4.Length, out ipv6, out IPAddress s4, out IPAddress d4, out int off4, out byte t4, out ushort id4));
        Assert.False(ipv6); Assert.Equal(IPAddress.Parse("100.64.10.2"), s4); Assert.Equal(IPAddress.Parse("1.1.1.1"), d4);
        Assert.Equal(20, off4); Assert.Equal(8, t4); Assert.Equal(0x2345, id4);
        Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(v4, 20));
        byte[] v4Mf = (byte[])v4.Clone(); v4Mf[6] = 0x20;
        Assert.False(L3WindowsWinDivertEngine.TryParseIcmp(v4Mf, v4Mf.Length, out _, out _, out _, out _, out _, out _));
        byte[] v4FragOff = (byte[])v4.Clone(); v4FragOff[7] = 0x01;
        Assert.False(L3WindowsWinDivertEngine.TryParseIcmp(v4FragOff, v4FragOff.Length, out _, out _, out _, out _, out _, out _));
        byte[] tcp = (byte[])v4.Clone(); tcp[9] = 6;
        Assert.False(L3WindowsWinDivertEngine.TryParseIcmp(tcp, tcp.Length, out _, out _, out _, out _, out _, out _));
    }

    [Fact]
    public void Checksums_DetectAddressAndIdentifierChanges_AndPassAfterRecompute()
    {
        byte[] payload = [9, 8, 7, 6, 5, 4, 3, 2, 1];
        byte[] v6 = BuildIpv6Echo(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 128, 0x1234, payload);
        Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(v6, 40));
        IPAddress.Parse("2606:4700:4700::1").GetAddressBytes().CopyTo(v6, 8);
        BinaryPrimitives.WriteUInt16BigEndian(v6.AsSpan(44, 2), 0x8000);
        Assert.False(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(v6, 40));
        L3WindowsWinDivertEngine.WriteIcmpv6Checksum(v6, 40);
        Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(v6, 40));
        IPAddress.Parse("2606:4700:4700::3").GetAddressBytes().CopyTo(v6, 24);
        Assert.False(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(v6, 40));

        byte[] v4 = BuildIpv4Echo(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.1.1.1"), 8, 0x2345, payload);
        Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(v4, 20));
        IPAddress.Parse("198.18.1.1").GetAddressBytes().CopyTo(v4, 12);
        BinaryPrimitives.WriteUInt16BigEndian(v4.AsSpan(24, 2), 0x9000);
        Assert.False(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(v4, 20));
        L3WindowsWinDivertEngine.WriteIcmpv4Checksums(v4, 20);
        Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(v4, 20));
        v4[20] = 0;
        Assert.False(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(v4, 20));
    }

    [Fact]
    public async Task SupplyValidation_RejectsMissingAndTamperedFiles_BeforeSignatureCheck()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-sup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            await Assert.ThrowsAsync<L3GatewayException>(() => L3WinDivertSupply.ValidateAsync(dir, CancellationToken.None).AsTask());
            await Assert.ThrowsAsync<L3GatewayException>(() => L3WinDivertSupply.ValidateAsync(Path.Combine(dir, "missing"), CancellationToken.None).AsTask());
            await File.WriteAllBytesAsync(Path.Combine(dir, "WinDivert.dll"), new byte[] { 1, 2, 3, 4 });
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => L3WinDivertSupply.ValidateAsync(dir, CancellationToken.None).AsTask());
            Assert.Contains("WinDivert.dll SHA-256 mismatch", ex.Message, StringComparison.Ordinal);
            await File.WriteAllTextAsync(Path.Combine(dir, "WinDivert64.sys"), "tampered");
            ex = await Assert.ThrowsAsync<L3GatewayException>(() => L3WinDivertSupply.ValidateAsync(dir, CancellationToken.None).AsTask());
            Assert.Contains("WinDivert.dll SHA-256 mismatch", ex.Message, StringComparison.Ordinal);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void SupplyManifest_PinsTwoNativeFiles_AndApprovesBundledDistribution()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "global.json"))) directory = directory.Parent;
        Assert.NotNull(directory);
        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory!.FullName, "src", "Lingran.L3.Hosts", "WinDivertNativeSupply.json")));
        JsonElement root = manifest.RootElement;
        Assert.Equal("2.2.2", root.GetProperty("version").GetString());
        Assert.True(root.GetProperty("vendored").GetBoolean());
        Assert.True(root.GetProperty("releaseApproved").GetBoolean());
        Assert.Equal(2, root.GetProperty("usedNativeFileCount").GetInt32());
        Assert.Equal(L3WinDivertSupply.ArchiveSha256, root.GetProperty("archive").GetProperty("sha256").GetString());
        Assert.Equal("LGPL-3.0-only", root.GetProperty("license").GetProperty("selected").GetString());
        JsonElement files = root.GetProperty("usedNativeFiles");
        Assert.Equal(2, files.GetArrayLength());
        Assert.Equal(L3WinDivertSupply.DllSha256, files[0].GetProperty("sha256").GetString());
        Assert.Equal(L3WinDivertSupply.SysSha256, files[1].GetProperty("sha256").GetString());
        Assert.Equal("Valid", files[1].GetProperty("authenticodeStatus").GetString());
        string bundled = Path.Combine(directory!.FullName, "native", "win-x64", "windivert");
        Assert.True(File.Exists(Path.Combine(bundled, "WinDivert.dll")));
        Assert.True(File.Exists(Path.Combine(bundled, "WinDivert64.sys")));
        Assert.True(File.Exists(Path.Combine(bundled, "LICENSE.txt")));
        Assert.True(File.Exists(Path.Combine(bundled, "NOTICE.txt")));
        Assert.True(File.Exists(Path.Combine(bundled, "PROVENANCE.txt")));
        Assert.True(File.Exists(Path.Combine(bundled, "SHA256SUMS")));
    }

    [Fact]
    public void WfpPlan_StaticGateAppliesUnlessEngineEnforcesPolicy_AndPlanStaysDenyOnly()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-wfpplan-" + Guid.NewGuid().ToString("N"));
        try
        {
            L3PolicyTable policy = L3PolicyTable.Create(new[] { new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.0.0.2"), 32), L3TransportProtocols.Icmp) });
            L3WindowsGatewayOptions options = WindowsHostTestOptions.Create(dir, L3AddressFamilies.All, policy);
            IPAddress[] locals = [IPAddress.Parse("1.0.0.1"), IPAddress.Parse("2606:4700:4700::1")];
            Assert.Throws<L3GatewayException>(() => L3WindowsWfpPlan.Build(options, 42, 7, 0x2A0000001234UL, locals));
            L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(options, 42, 7, 0x2A0000001234UL, locals, policyEnforcedByEngine: true);
            Assert.NotEmpty(plan.Filters);
            Assert.All(plan.Filters, filter => Assert.Equal(L3WindowsWfpFilterAction.Block, filter.Action));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Journal_WinDivertMode_HasNoNatEntries_AndRoundTrips()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-wdjournal-" + Guid.NewGuid().ToString("N"));
        try
        {
            L3WindowsGatewayOptions options = WindowsHostTestOptions.Create(dir, L3AddressFamilies.All);
            L3WindowsGatewayJournal legacy = L3WindowsGatewayJournal.Create(options, 1500);
            Assert.False(legacy.WinDivert);
            Assert.Equal(2, legacy.Nats.Count);
            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Create(options, 1500, winDivert: true);
            Assert.True(journal.WinDivert);
            Assert.Empty(journal.Nats);
            L3WindowsGatewayJournal roundTrip = L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(journal));
            Assert.True(roundTrip.WinDivert);
            Assert.Empty(roundTrip.Nats);
            journal.Nats.Add(legacy.Nats[0]);
            Assert.False(journal.TryValidate(out string? error));
            Assert.Contains("WinDivert journal", error ?? string.Empty, StringComparison.Ordinal);
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Options_WinDivertFields_AreValidated()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-win-wdopts-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var options = WindowsHostTestOptions.Create(dir) with
            {
                WinDivertDllDirectory = Path.Combine(dir, "windivert"),
                WinDivertExternalIpv4 = IPAddress.Parse("198.18.1.1"),
                WinDivertExternalIpv6 = IPAddress.Parse("2606:4700:4700::1"),
            };
            options.Validate();
            Assert.Equal(32768, options.WinDivertWfpSublayerWeight);
            Assert.Equal(65535, options.WfpSublayerWeight);
            Assert.Throws<ArgumentException>(() => (options with { WinDivertDllDirectory = "relative" }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertWfpSublayerWeight = 0 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertWfpSublayerWeight = 65535 }).Validate());
            Assert.Throws<ArgumentException>(() => (options with { WinDivertExternalIpv4 = IPAddress.Parse("2606:4700:4700::1") }).Validate());
            Assert.Throws<ArgumentException>(() => (options with { WinDivertExternalIpv6 = IPAddress.Parse("198.18.1.1") }).Validate());
            Assert.Throws<ArgumentException>(() => (options with { WinDivertExternalIpv4 = IPAddress.Loopback }).Validate());
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void ForwardFilter_IncludesKernelPmtuCaptureTermsForTunBoundIcmpErrors()
    {
        string filter = L3WindowsWinDivertEngine.BuildForwardFilter(Options());
        Assert.Contains("ifIdx == 14) and ((ip and ip.SrcAddr >= 100.64.10.0", filter, StringComparison.Ordinal);
        Assert.Contains("ifIdx == 42", filter, StringComparison.Ordinal);
        Assert.Contains("icmp.Type == 3 and icmp.Code == 4 and ip.DstAddr >= 100.64.10.0", filter, StringComparison.Ordinal);
        Assert.Contains("icmpv6.Type == 2 and ipv6.DstAddr >= fd00:10::", filter, StringComparison.Ordinal);
        Assert.StartsWith("!impostor and ", filter, StringComparison.Ordinal);
    }
}
