// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Net;
using System.Net.Sockets;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text.Json;
using TsubasaSharp.L3.Hosts;
using Xunit;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class WindowsGatewayUnitTests
{
    private static string NewTempDirectory()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-win-unit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void Options_Default_AreValid()
    {
        string dir = NewTempDirectory();
        try
        {
            var options = WindowsHostTestOptions.Create(dir);
            options.Validate();
            Assert.Equal("tsl3s0", options.TunName);
            Assert.Equal("TsubasaSharp-L3-Gateway", options.NatName);
            Assert.Equal("TsubasaSharp-L3-Gateway-v4", options.NatNameFor(false));
            Assert.Equal("TsubasaSharp-L3-Gateway-v6", options.NatNameFor(true));
            Assert.NotEqual(L3WindowsGatewayOptions.DefaultWfpProviderKey, L3WindowsGatewayOptions.DefaultWfpSublayerKey);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Theory]
    [InlineData("relative/path")]
    [InlineData("")]
    public void Options_StateDirectory_MustBeAbsolute(string value)
    {
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { StateDirectory = value };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad name")]
    [InlineData("tun\"x")]
    public void Options_TunName_MustBeSafeAlias(string value)
    {
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { TunName = value };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Fact]
    public void Options_EgressMustDifferFromTun_CaseInsensitive()
    {
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { TunName = "Ethernet", EgressInterface = "ethernet" };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Theory]
    [InlineData("Ethernet 3")]
    [InlineData("vEthernet (WSL (Hyper-V firewall))")]
    [InlineData("Local Area Connection* 8")]
    [InlineData("以太网")]
    public void Options_EgressInterface_AcceptsRealWindowsAliases(string value)
    {
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { EgressInterface = value };
        options.Validate();
        var journal = L3WindowsGatewayJournal.Create(options, 1500);
        Assert.True(journal.Matches(options));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("bad\nname")]
    [InlineData("bad'name")]
    [InlineData(" leading")]
    public void Options_EgressInterface_RejectsUnsafeAliases(string value)
    {
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { EgressInterface = value };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Theory]
    [InlineData("wintun.dll")]
    [InlineData("native\\wintun.dll")]
    public void Options_WintunDllPath_MustBeAbsolute(string value)
    {
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { WintunDllPath = value };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Fact]
    public void Options_WintunDllPath_MustNotEndWithSeparator()
    {
        string value = Path.Combine(Path.GetTempPath(), "wintun") + Path.DirectorySeparatorChar;
        var options = WindowsHostTestOptions.Create(Path.GetTempPath()) with { WintunDllPath = value };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Fact]
    public void Options_RejectConflictingOrOutOfRangeFields()
    {
        string dir = NewTempDirectory();
        try
        {
            var baseline = WindowsHostTestOptions.Create(dir);
            Assert.Throws<ArgumentException>(() => (baseline with { WfpProviderKey = Guid.Empty }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { WfpSublayerKey = baseline.WfpProviderKey }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { WfpSublayerWeight = 0 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { RouteMetric = 0 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { RouteMetric = 65_536 }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { NatName = "bad name" }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { NatName = new string('a', 42) }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { LockFileName = ".." }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { LockFileName = "a/b" }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { JournalFileName = baseline.LockFileName }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { WfpProviderName = "" }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { PowerShellPath = "relative/powershell.exe" }).Validate());
            Assert.Throws<ArgumentException>(() => (baseline with { LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4) with { Ipv4Pool = null } }).Validate());
            var invalidFamilies = baseline with { LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All) with { EnabledFamilies = 0 } };
            Assert.Throws<ArgumentOutOfRangeException>(() => invalidFamilies.Validate());
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Journal_Create_PrepopulatesNats_AndRoundTrips()
    {
        string dir = NewTempDirectory();
        try
        {
            var options = WindowsHostTestOptions.Create(dir, L3AddressFamilies.All);
            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Create(options, 1500);
            Assert.Equal(L3WindowsGatewayJournal.CurrentVersion, journal.Version);
            Assert.Equal(1, journal.Version);
            Assert.Equal("windows", journal.Platform);
            Assert.Equal(2, journal.Nats.Count);
            Assert.Contains(journal.Nats, n => n.Name == "TsubasaSharp-L3-Gateway-v4" && n.InternalPrefix == "100.64.10.0/24" && n.AddressFamily == "IPv4");
            Assert.Contains(journal.Nats, n => n.Name == "TsubasaSharp-L3-Gateway-v6" && n.InternalPrefix == "fd00:10::/64" && n.AddressFamily == "IPv6");
            Assert.True(journal.Matches(options));
            Assert.False(journal.Matches(options with { EgressInterface = "Other" }));
            Assert.False(journal.Matches(options with { TunName = "tsl3s1" }));
            Assert.False(journal.Matches(options with { NatName = "OtherNat" }));
            Assert.False(journal.Matches(options with { RouteMetric = 1 }));
            Assert.False(journal.Matches(options with { WfpProviderKey = Guid.NewGuid() }));
            Assert.False(journal.Matches(options with { LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4) }));
            journal.TunInterfaceIndex = 42;
            journal.TunNetLuid = 0xABCDEFUL;
            journal.TunAdapterGuid = new Guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
            journal.Filters.Add(new L3WindowsJournalFilterEntry { Tag = "tsl3w:v1:test", Key = Guid.NewGuid(), FilterId = 99 });
            journal.Interfaces.Add(new L3WindowsJournalInterfaceEntry { InterfaceAlias = "Ethernet", InterfaceIndex = 7, AddressFamily = "IPv4", OriginalForwarding = false, AppliedForwarding = true, Changed = true });
            string json = JsonSerializer.Serialize(journal);
            L3WindowsGatewayJournal restored = L3WindowsGatewayJournal.Deserialize(json);
            Assert.True(restored.Matches(options));
            Assert.Equal(42u, restored.TunInterfaceIndex);
            Assert.Equal(0xABCDEFUL, restored.TunNetLuid);
            Assert.Single(restored.Filters);
            Assert.Single(restored.Interfaces);
            Assert.Equal(2, restored.Nats.Count);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Journal_RejectsWrongPlatformVersionAndTampering()
    {
        string dir = NewTempDirectory();
        try
        {
            var options = WindowsHostTestOptions.Create(dir);
            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Create(options, 1500);
            string good = JsonSerializer.Serialize(journal);

            var wrongVersion = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            wrongVersion.Version = 2;
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(wrongVersion)));

            var wrongPlatform = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            wrongPlatform.Platform = "linux";
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(wrongPlatform)));

            var badPrefix = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            badPrefix.Nats[0].InternalPrefix = "100.64.11.0/24";
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(badPrefix)));

            var missingNat = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            missingNat.Nats.Clear();
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(missingNat)));

            var duplicateFilter = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            Guid key = Guid.NewGuid();
            duplicateFilter.Filters.Add(new L3WindowsJournalFilterEntry { Tag = "a", Key = key, FilterId = 1 });
            duplicateFilter.Filters.Add(new L3WindowsJournalFilterEntry { Tag = "b", Key = key, FilterId = 2 });
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(duplicateFilter)));

            var foreignInterface = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            foreignInterface.Interfaces.Add(new L3WindowsJournalInterfaceEntry { InterfaceAlias = "Foreign", InterfaceIndex = 9, AddressFamily = "IPv4", OriginalForwarding = false, AppliedForwarding = true, Changed = true });
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(foreignInterface)));

            var badTimestamp = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(good)!;
            badTimestamp.UpdatedAtUtc = DateTimeOffset.UtcNow.AddHours(1);
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize(JsonSerializer.Serialize(badTimestamp)));

            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize("{not json"));
            Assert.Throws<L3GatewayException>(() => L3WindowsGatewayJournal.Deserialize("null"));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void PowerShellScript_BuildArguments_UsesEncodedCommandAndRoundTrips()
    {
        string script = L3WindowsPowerShellScript.GetNats();
        IReadOnlyList<string> args = L3WindowsPowerShellScript.BuildArguments(script);
        Assert.Equal(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"], args.Take(6));
        Assert.Equal(7, args.Count);
        Assert.Equal(script, L3WindowsPowerShellScript.Decode(args[6]));
        Assert.Contains("$ErrorActionPreference = 'Stop'", script);
        Assert.Contains("ConvertTo-Json -InputObject $r -Compress -Depth 5", script);
    }

    [Fact]
    public void PowerShellScript_MutationsQuoteAndTargetActiveStore()
    {
        string addNat = L3WindowsPowerShellScript.AddNat("it's a nat", "100.64.10.0/24");
        Assert.Contains("New-NetNat -Name 'it''s a nat' -InternalIPInterfaceAddressPrefix '100.64.10.0/24'", addNat);
        Assert.Contains("Remove-NetNat -Name 'it''s a nat' -Confirm:$false", L3WindowsPowerShellScript.RemoveNat("it's a nat"));
        Assert.Contains("-Forwarding Enabled -PolicyStore ActiveStore", L3WindowsPowerShellScript.SetForwarding(42, false, true));
        Assert.Contains("-Forwarding Disabled -PolicyStore ActiveStore", L3WindowsPowerShellScript.SetForwarding(42, true, false));
        Assert.Contains("Set-NetIPInterface -InterfaceIndex 42 -AddressFamily IPv6 -NlMtuBytes 1400 -PolicyStore ActiveStore", L3WindowsPowerShellScript.SetMtu(42, true, 1400));
        Assert.Contains("-Dhcp Disabled -PolicyStore ActiveStore", L3WindowsPowerShellScript.DisableAutoconfig(42, false));
        string v6Auto = L3WindowsPowerShellScript.DisableAutoconfig(42, true);
        Assert.Contains("-RouterDiscovery Disabled -ManagedAddressConfiguration Disabled -OtherStatefulConfiguration Disabled", v6Auto);
        Assert.Contains("New-NetIPAddress -InterfaceIndex 42 -IPAddress '100.64.10.1' -PrefixLength 32 -PolicyStore ActiveStore", L3WindowsPowerShellScript.AddAddress(42, "100.64.10.1", 32));
        Assert.Contains("New-NetRoute -DestinationPrefix '100.64.10.0/24' -InterfaceIndex 42 -NextHop '0.0.0.0' -RouteMetric 4242 -PolicyStore ActiveStore", L3WindowsPowerShellScript.AddRoute(42, "100.64.10.0/24", "0.0.0.0", 4242));
        Assert.Contains("Remove-NetRoute -DestinationPrefix '100.64.10.0/24' -InterfaceIndex 42 -NextHop '0.0.0.0' -PolicyStore ActiveStore -Confirm:$false", L3WindowsPowerShellScript.RemoveRoute(42, "100.64.10.0/24", "0.0.0.0"));
        Assert.Contains("Get-NetAdapter -IncludeHidden -ErrorAction Stop", L3WindowsPowerShellScript.GetAdapters());
        Assert.Contains("Get-NetNatSession -ErrorAction Stop", L3WindowsPowerShellScript.GetNatSessions());
    }

    [Fact]
    public void WfpPlan_EmptyPolicy_IsDenyOnlyWithMandatoryBlocksForSpecialPoolLocalAddresses()
    {
        string dir = NewTempDirectory();
        try
        {
            var options = WindowsHostTestOptions.Create(dir, L3AddressFamilies.All);
            IPAddress[] locals = [IPAddress.Parse("10.20.0.5"), IPAddress.Parse("2001:4860:4860::2"), IPAddress.Parse("169.254.169.254")];
            L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(options, tunInterfaceIndex: 42, egressInterfaceIndex: 7, tunLuid: 0x2A0000001234UL, locals);
            Assert.All(plan.Filters, f => Assert.Equal(L3WindowsWfpFilterAction.Block, f.Action));
            Assert.DoesNotContain(plan.Filters, f => f.Action == L3WindowsWfpFilterAction.Permit || f.Tag.Contains("return", StringComparison.Ordinal));
            Assert.Equal(10, plan.TunDenyCount);
            Assert.Equal(plan.Filters.Count, plan.TunDenyCount + plan.MandatoryBlockCount);
            Assert.Equal(plan.Filters.Count, plan.Filters.Select(f => f.Tag).Distinct(StringComparer.Ordinal).Count());
            Assert.Equal(plan.Filters.Count, plan.Filters.Select(f => L3WindowsWfpPlan.ComputeFilterKey(options.WfpProviderKey, f.Tag)).Distinct().Count());

            // Deterministic per-family deny filters (both families are always blocked, even when one is disabled).
            foreach (string label in new[] { "v4", "v6" })
            {
                L3WindowsWfpFilterSpec denyTun = Assert.Single(plan.Filters, f => f.Tag == "tsl3w:v1:ipforward-" + label + ":deny-tun");
                L3WindowsWfpCondition source = Assert.Single(denyTun.Conditions);
                Assert.Equal(L3WindowsWfpFields.ConditionSourceInterfaceIndex, source.FieldKey);
                Assert.Equal(L3WindowsWfpValueType.UInt32, source.ValueType);
                Assert.Equal(42UL, source.Integer);
                Assert.Equal(label == "v6" ? L3WindowsWfpFields.LayerIpForwardV6 : L3WindowsWfpFields.LayerIpForwardV4, L3WindowsWfpFields.Layer(denyTun.Layer));

                L3WindowsWfpFilterSpec destTun = Assert.Single(plan.Filters, f => f.Tag == "tsl3w:v1:ipforward-" + label + ":block-dest-tun");
                L3WindowsWfpCondition destinationInterface = Assert.Single(destTun.Conditions);
                Assert.Equal(L3WindowsWfpFields.ConditionDestinationInterfaceIndex, destinationInterface.FieldKey);
                Assert.Equal(42UL, destinationInterface.Integer);

                L3WindowsWfpFilterSpec ale = Assert.Single(plan.Filters, f => f.Tag == "tsl3w:v1:ale-recv-" + label + ":block-tun");
                L3WindowsWfpCondition arrival = Assert.Single(ale.Conditions);
                Assert.Equal(L3WindowsWfpFields.ConditionIpArrivalInterface, arrival.FieldKey);
                Assert.Equal(L3WindowsWfpValueType.UInt64, arrival.ValueType);
                Assert.Equal(0x2A0000001234UL, arrival.Integer);

                L3WindowsWfpFilterSpec transport = Assert.Single(plan.Filters, f => f.Tag == "tsl3w:v1:inbound-transport-" + label + ":block-icmp-tun");
                Assert.Equal(2, transport.Conditions.Count);
                Assert.Contains(transport.Conditions, c => c.FieldKey == L3WindowsWfpFields.ConditionIpLocalInterface && c.ValueType == L3WindowsWfpValueType.UInt64 && c.Integer == 0x2A0000001234UL);
                Assert.Contains(transport.Conditions, c => c.FieldKey == L3WindowsWfpFields.ConditionIpProtocol && c.ValueType == L3WindowsWfpValueType.UInt8 && c.Integer == (label == "v6" ? 58UL : 1UL));

                L3WindowsWfpFilterSpec icmpError = Assert.Single(plan.Filters, f => f.Tag == "tsl3w:v1:inbound-icmp-error-" + label + ":block-tun");
                Assert.Equal(L3WindowsWfpFields.ConditionIpArrivalInterface, Assert.Single(icmpError.Conditions).FieldKey);
            }

            // Mandatory blocks equal special prefixes + pool + gateway + local addresses per family.
            HashSet<string> expected = ExpectedMandatoryPrefixes(options, locals);
            List<string> actual = plan.Filters
                .Where(f => f.Tag.Contains(":block-", StringComparison.Ordinal) && !f.Tag.EndsWith(":block-dest-tun", StringComparison.Ordinal) && !f.Tag.EndsWith(":block-tun", StringComparison.Ordinal))
                .SelectMany(f => f.Conditions.Where(c => c.Prefix is not null).Select(c => c.Prefix!.ToString()))
                .OrderBy(x => x, StringComparer.Ordinal).ToList();
            Assert.Equal(expected.OrderBy(x => x, StringComparer.Ordinal).ToList(), actual);
            Assert.Equal(expected.Count, plan.MandatoryBlockCount);

            foreach (L3WindowsWfpFilterSpec filter in plan.Filters.Where(f => f.Conditions.Any(c => c.Prefix is not null)))
            {
                Assert.Equal(2, filter.Conditions.Count);
                Assert.Equal(L3WindowsWfpFields.ConditionSourceInterfaceIndex, filter.Conditions[0].FieldKey);
                Assert.Equal(42UL, filter.Conditions[0].Integer);
                L3WindowsWfpCondition mask = filter.Conditions[1];
                Assert.Equal(L3WindowsWfpFields.ConditionIpDestinationAddress, mask.FieldKey);
                Assert.NotNull(mask.Prefix);
                Assert.InRange(mask.Prefix!.PrefixLength, 1, mask.Prefix.Network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
                if (mask.Prefix.Network.AddressFamily == AddressFamily.InterNetwork)
                {
                    Assert.Equal(L3WindowsWfpValueType.V4AddrMask, mask.ValueType);
                    Assert.Equal(L3WindowsWfpLayer.IpForwardV4, filter.Layer);
                }
                else
                {
                    Assert.Equal(L3WindowsWfpValueType.V6AddrMask, mask.ValueType);
                    Assert.Equal(L3WindowsWfpLayer.IpForwardV6, filter.Layer);
                }
                Assert.StartsWith("tsl3w:v1:ipforward-", filter.Tag, StringComparison.Ordinal);
            }
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void WfpPlan_IPv4Only_AddsNoIPv6AddressBlocksAndRejectsNonEmptyPolicy()
    {
        string dir = NewTempDirectory();
        try
        {
            var options = WindowsHostTestOptions.Create(dir, L3AddressFamilies.IPv4);
            IPAddress[] locals = [IPAddress.Parse("10.20.0.5"), IPAddress.Parse("2001:4860:4860::2")];
            L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(options, 42, 7, 0x2A0000001234UL, locals);
            Assert.Equal(10, plan.TunDenyCount);
            Assert.DoesNotContain(plan.Filters, f => f.Tag.Contains("ipforward-v6:block-", StringComparison.Ordinal) && char.IsAsciiDigit(f.Tag[^1]));
            Assert.Equal(ExpectedMandatoryPrefixes(options, locals).Count, plan.MandatoryBlockCount);
            Assert.DoesNotContain(plan.Filters.SelectMany(f => f.Conditions).Where(c => c.Prefix is not null), c => c.Prefix!.Network.AddressFamily == AddressFamily.InterNetworkV6);

            var rule = new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Tcp, new L3PortRange(443, 443));
            var withPolicy = options with { Policy = L3PolicyTable.Create([rule]) };
            L3GatewayException ex = Assert.Throws<L3GatewayException>(() => L3WindowsWfpPlan.Build(withPolicy, 42, 7, 0x2A0000001234UL, locals));
            Assert.Contains("IPFORWARD", ex.Message, StringComparison.Ordinal);
            Assert.Contains("protocol/port", ex.Message, StringComparison.Ordinal);
            Assert.Contains("1.1.1.1/32", ex.Message, StringComparison.Ordinal);
            Assert.Throws<L3GatewayException>(() => L3WindowsPolicyGate.EnsureEnforceable(withPolicy.Policy));
            L3WindowsPolicyGate.EnsureEnforceable(L3PolicyTable.Create([]));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void WfpPlan_ArgumentValidation_AndDeterministicFilterKey()
    {
        string dir = NewTempDirectory();
        try
        {
            var options = WindowsHostTestOptions.Create(dir);
            Assert.Throws<ArgumentOutOfRangeException>(() => L3WindowsWfpPlan.Build(options, 0, 7, 1, []));
            Assert.Throws<ArgumentOutOfRangeException>(() => L3WindowsWfpPlan.Build(options, 42, 0, 1, []));
            Assert.Throws<ArgumentException>(() => L3WindowsWfpPlan.Build(options, 42, 42, 1, []));
            Assert.Throws<ArgumentOutOfRangeException>(() => L3WindowsWfpPlan.Build(options, 42, 7, 0, []));
            Guid a = L3WindowsWfpPlan.ComputeFilterKey(options.WfpProviderKey, "tag-a");
            Guid b = L3WindowsWfpPlan.ComputeFilterKey(options.WfpProviderKey, "tag-a");
            Guid c = L3WindowsWfpPlan.ComputeFilterKey(options.WfpProviderKey, "tag-b");
            Guid d = L3WindowsWfpPlan.ComputeFilterKey(Guid.NewGuid(), "tag-a");
            Assert.Equal(a, b);
            Assert.NotEqual(a, c);
            Assert.NotEqual(a, d);
            Assert.NotEqual(Guid.Empty, a);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void WfpFieldsAndNativeLayouts_MatchWindowsSdk()
    {
        Assert.Equal(new Guid("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4"), L3WindowsWfpFields.LayerIpForwardV4);
        Assert.Equal(new Guid("7b964818-19c7-493a-b71f-832c3684d28c"), L3WindowsWfpFields.LayerIpForwardV6);
        Assert.Equal(new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), L3WindowsWfpFields.LayerAleAuthRecvAcceptV4);
        Assert.Equal(new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f"), L3WindowsWfpFields.LayerAleAuthRecvAcceptV6);
        Assert.Equal(new Guid("5926dfc8-e3cf-4426-a283-dc393f5d0f9d"), L3WindowsWfpFields.LayerInboundTransportV4);
        Assert.Equal(new Guid("634a869f-fc23-4b90-b0c1-bf620a36ae6f"), L3WindowsWfpFields.LayerInboundTransportV6);
        Assert.Equal(new Guid("61499990-3cb6-4e84-b950-53b94b6964f3"), L3WindowsWfpFields.LayerInboundIcmpErrorV4);
        Assert.Equal(new Guid("65f9bdff-3b2d-4e5d-b8c6-c720651fe898"), L3WindowsWfpFields.LayerInboundIcmpErrorV6);
        Assert.Equal(new Guid("2d79133b-b390-45c6-8699-acaceaafed33"), L3WindowsWfpFields.ConditionIpDestinationAddress);
        Assert.Equal(new Guid("2311334d-c92d-45bf-9496-edf447820e2d"), L3WindowsWfpFields.ConditionSourceInterfaceIndex);
        Assert.Equal(new Guid("35cf6522-4139-45ee-a0d5-67b80949d879"), L3WindowsWfpFields.ConditionDestinationInterfaceIndex);
        Assert.Equal(new Guid("618a9b6d-386b-4136-ad6e-b51587cfb1cd"), L3WindowsWfpFields.ConditionIpArrivalInterface);
        Assert.Equal(new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4"), L3WindowsWfpFields.ConditionIpLocalInterface);
        Assert.Equal(new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"), L3WindowsWfpFields.ConditionIpProtocol);
        Assert.Equal(200, L3WindowsWfpNative.FilterStructSize);
        Assert.Equal(40, L3WindowsWfpNative.ConditionStructSize);
        Assert.Equal(72, L3WindowsWfpNative.SessionStructSize);
        Assert.Equal(64, L3WindowsWfpNative.ProviderStructSize);
        Assert.Equal(72, L3WindowsWfpNative.SublayerStructSize);
        Assert.Equal(0x1001u, L3WindowsWfpNative.ActionBlockValue);
        Assert.Equal(0x1002u, L3WindowsWfpNative.ActionPermitValue);
        Assert.Contains("0x80320003", L3WindowsWfpNative.ErrorText(L3WindowsWfpNative.FwpEFilterNotFound), StringComparison.Ordinal);
    }

    [Fact]
    public void WinDivertAddress_MatchesOfficialStructSize()
    {
        Assert.Equal(80, Marshal.SizeOf<L3WinDivertAddress>());
    }

    [Fact]
    public void WinDivertNat66Checksum_DetectsAddressAndIdentifierChanges()
    {
        byte[] packet = new byte[40 + 8 + 4];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 12);
        packet[6] = 58;
        IPAddress.Parse("fd00:10::2").GetAddressBytes().CopyTo(packet, 8);
        IPAddress.Parse("2606:4700:4700::2").GetAddressBytes().CopyTo(packet, 24);
        packet[40] = 128;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), 0x1234);
        packet[48] = 0xaa; packet[49] = 0xbb; packet[50] = 0xcc; packet[51] = 0xdd;
        L3WinDivertNat66Engine.WriteIcmpv6Checksum(packet);
        Assert.True(L3WinDivertNat66Engine.VerifyIcmpv6Checksum(packet));
        ushort original = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(42, 2));
        packet[45] ^= 0x01;
        Assert.False(L3WinDivertNat66Engine.VerifyIcmpv6Checksum(packet));
        packet[45] ^= 0x01;
        IPAddress.Parse("2606:4700:4700::1000").GetAddressBytes().CopyTo(packet, 8);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), 0x8000);
        L3WinDivertNat66Engine.WriteIcmpv6Checksum(packet);
        Assert.True(L3WinDivertNat66Engine.VerifyIcmpv6Checksum(packet));
        Assert.NotEqual(original, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(42, 2)));
    }

    private static HashSet<string> ExpectedMandatoryPrefixes(L3WindowsGatewayOptions options, IPAddress[] locals)
    {
        var expected = new HashSet<string>(StringComparer.Ordinal);
        foreach (L3IpPrefix prefix in L3SpecialAddresses.GetSpecialPrefixes())
        {
            bool v6 = prefix.Network.AddressFamily == AddressFamily.InterNetworkV6;
            if (v6 ? !options.HasIpv6 : !options.HasIpv4) continue;
            if (prefix.PrefixLength > 0) expected.Add(prefix.ToString());
        }
        if (options.HasIpv4)
        {
            expected.Add(options.LeaseOptions.Ipv4Pool!.ToString());
            expected.Add(new L3IpPrefix(options.LeaseOptions.Ipv4Gateway!, 32).ToString());
        }
        if (options.HasIpv6)
        {
            expected.Add(options.LeaseOptions.Ipv6Pool!.ToString());
            expected.Add(new L3IpPrefix(options.LeaseOptions.Ipv6Gateway!, 128).ToString());
        }
        foreach (IPAddress local in locals)
        {
            if (local.AddressFamily == AddressFamily.InterNetwork && options.HasIpv4) expected.Add(new L3IpPrefix(local, 32).ToString());
            if (local.AddressFamily == AddressFamily.InterNetworkV6 && options.HasIpv6) expected.Add(new L3IpPrefix(local, 128).ToString());
        }
        return expected;
    }
}
