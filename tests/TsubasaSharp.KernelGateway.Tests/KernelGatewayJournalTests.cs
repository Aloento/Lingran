using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.KernelGateway;
using Xunit;

namespace TsubasaSharp.KernelGateway.Tests;

public sealed class KernelGatewayJournalTests
{
    private static string Mutate(string json, Action<JsonObject> mutate)
    {
        JsonObject root = JsonNode.Parse(json)!.AsObject();
        mutate(root);
        return root.ToJsonString();
    }

    private static void AssertInvalid(Action<JsonObject> mutate)
    {
        string json = KernelGatewayJournalCodec.Serialize(KernelGatewayPlannerTests.Journal());
        string changed = Mutate(json, mutate);
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Deserialize(changed));
    }

    [Fact]
    public void Journal_RoundTripsPlanWithFullConeAndFirewallRules()
    {
        KernelGatewayJournal original = KernelGatewayPlannerTests.Journal(new KernelGatewaySettings { UdpFullCone = true }) with
        {
            CreatedFilterTables = [AddressFamily.InterNetwork, AddressFamily.InterNetworkV6],
        };
        string json = KernelGatewayJournalCodec.Serialize(original);
        KernelGatewayJournal loaded = KernelGatewayJournalCodec.Deserialize(json);

        Assert.Equal(original.TransactionId, loaded.TransactionId);
        Assert.Equal(original.CreatedAtUtc, loaded.CreatedAtUtc);
        Assert.Equal(original.InterfaceName, loaded.InterfaceName);
        Assert.Equal(original.NftTableName, loaded.NftTableName);
        Assert.Equal(original.OwnershipMarker, loaded.OwnershipMarker);
        Assert.Equal(original.RouteTable, loaded.RouteTable);
        Assert.Equal(original.RulePriority, loaded.RulePriority);
        Assert.True(loaded.UdpFullCone);
        Assert.Equal(original.Sysctls, loaded.Sysctls);
        Assert.Equal(original.Rules, loaded.Rules);
        Assert.Equal(original.Routes, loaded.Routes);
        Assert.Equal(original.FirewallRules, loaded.FirewallRules);
        Assert.Equal(original.CreatedFilterTables, loaded.CreatedFilterTables);
        Assert.Equal(json, KernelGatewayJournalCodec.Serialize(loaded));
        Assert.Contains(@"""createdFilterTables""", json);
        string legacy = Mutate(json, root => root.Remove("createdFilterTables"));
        Assert.Empty(KernelGatewayJournalCodec.Deserialize(legacy).CreatedFilterTables);
        Assert.Contains(@"""schema"": ""tsubasa-sharp.kernel-gateway.journal""", json);
        Assert.Contains(@"""version"": 1", json);
        Assert.Contains(@"""createdAtUtc"": ""2026-12-27T12:34:56", json);
        Assert.Contains(@"""firewallRules""", json);
    }

    [Fact]
    public void Journal_RejectsUnknownDuplicateAndMissingFields()
    {
        AssertInvalid(root => root["unknown"] = true);
        AssertInvalid(root => root.Remove("nftTableName"));
        AssertInvalid(root => root.Remove("firewallRules"));
        AssertInvalid(root => root.Remove("udpFullCone"));
        string json = KernelGatewayJournalCodec.Serialize(KernelGatewayPlannerTests.Journal());
        string replaced = json.Replace("\"version\": 1,", "\"version\": 1,\n  \"version\": 1,", StringComparison.Ordinal);
        Assert.NotEqual(json, replaced);
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Deserialize(replaced));
        AssertInvalid(root => root["version"] = 2);
        AssertInvalid(root => root["schema"] = "other");
        AssertInvalid(root => root["udpFullCone"] = "false");
    }

    [Fact]
    public void Journal_RejectsInconsistentOrTamperedPlanIdentity()
    {
        AssertInvalid(root => root["transactionId"] = "not-a-guid");
        AssertInvalid(root => root["createdAtUtc"] = "yesterday");
        AssertInvalid(root => root["interfaceName"] = "tsubasa9");
        AssertInvalid(root => root["ownershipMarker"] = "tsubasa-gateway:other");
        AssertInvalid(root => root["routeTable"] = 65001);
        AssertInvalid(root => root["rulePriority"] = 0);
        AssertInvalid(root => root["routeTable"] = 253);
    }

    [Fact]
    public void Journal_RejectsTamperedRulesRoutesSysctlsAndFirewallRules()
    {
        AssertInvalid(root => root["sysctls"]!.AsArray().RemoveAt(0));
        AssertInvalid(root => root["sysctls"]![0]!["previousValue"] = "2");
        AssertInvalid(root => root["sysctls"]![0]!["name"] = "net.ipv4.conf.all.rp_filter");
        AssertInvalid(root => root["rules"]![0]!["table"] = 65001);
        AssertInvalid(root => root["rules"]![0]!["priority"] = 101);
        AssertInvalid(root => root["rules"]![0]!["destination"] = "10.111.222.1/24");
        AssertInvalid(root => root["rules"]![0]!["family"] = "ipv5");
        AssertInvalid(root => root["routes"]![0]!["table"] = 65001);
        AssertInvalid(root => root["routes"]![0]!["destination"] = "10.111.222.1/24");
        AssertInvalid(root => root["firewallRules"]![0]!["direction"] = "sideways");
        AssertInvalid(root => root["firewallRules"]![0]!["interfaceName"] = "other0");
        AssertInvalid(root => root["firewallRules"]![0]!["family"] = "ipv5");
        AssertInvalid(root => root["firewallRules"]!.AsArray().Add(JsonNode.Parse(root["firewallRules"]![0]!.ToJsonString())));
        AssertInvalid(root => root["createdFilterTables"] = "ipv4");
        AssertInvalid(root => root["createdFilterTables"] = new JsonArray("ipv5"));
        AssertInvalid(root => root["createdFilterTables"] = new JsonArray("ipv4", "ipv4"));
        AssertInvalid(root => root["createdFilterTables"] = new JsonArray("ipv4", "ipv6", "ipv4"));
    }

    [Fact]
    public void Validate_RejectsDuplicateOwnedDestinationsAndMalformedEntries()
    {
        KernelGatewayJournal baseline = KernelGatewayPlannerTests.Journal();
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Validate(baseline with { Rules = [baseline.Rules[0], baseline.Rules[0]] }));
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Validate(baseline with { Routes = [baseline.Routes[0], baseline.Routes[0]] }));
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Validate(baseline with { Rules = [null!] }));
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Validate(baseline with { FirewallRules = [null!] }));
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Validate(baseline with { Sysctls = [null!] }));
        Assert.Throws<FormatException>(() => KernelGatewayJournalCodec.Validate(baseline with { TransactionId = "" }));
        Assert.Throws<ArgumentNullException>(() => KernelGatewayJournalCodec.Serialize(null!));
        Assert.Throws<ArgumentNullException>(() => KernelGatewayJournalCodec.Deserialize(null!));
    }

    [Fact]
    public void Store_AtomicallyWritesReadsDeletesAndHoldsExclusiveLock()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-gw-journal-" + Guid.NewGuid().ToString("N"));
        try
        {
            string path = Path.Combine(directory, "nested", "journal.json");
            var store = new KernelGatewayJournalStore(path);
            var other = new KernelGatewayJournalStore(path);
            Assert.False(store.Exists);
            Assert.Null(store.Read());
            using (KernelGatewayJournalLock held = store.AcquireLock())
            {
                Assert.True(File.Exists(store.LockPath));
                KernelGatewayException conflict = Assert.Throws<KernelGatewayException>(() => other.AcquireLock());
                Assert.Contains("Another kernel gateway appears to be running", conflict.Message);
                KernelGatewayJournal first = KernelGatewayPlannerTests.Journal();
                store.Write(first);
                Assert.True(store.Exists);
                Assert.Equal(KernelGatewayJournalCodec.Serialize(first), File.ReadAllText(store.FilePath));
                Assert.Empty(Directory.GetFiles(store.DirectoryPath, "*.tmp"));
                KernelGatewayJournal second = KernelGatewayPlannerTests.Journal(new KernelGatewaySettings { InterfaceName = "tsubasa1" });
                other.Write(second);
                Assert.Equal(second.TransactionId, store.Read()!.TransactionId);
                Assert.DoesNotContain(first.TransactionId, File.ReadAllText(store.FilePath), StringComparison.Ordinal);
            }
            using (KernelGatewayJournalLock reacquired = other.AcquireLock())
            {
                Assert.NotNull(reacquired);
                store.Delete();
                Assert.False(store.Exists);
                Assert.Null(store.Read());
                store.Delete();
            }
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Store_ReadRejectsCorruptOversizedAndWriteRejectsInvalidRecords()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-gw-journal-bad-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new KernelGatewayJournalStore(Path.Combine(directory, "journal.json"));
            using KernelGatewayJournalLock held = store.AcquireLock();
            File.WriteAllText(store.FilePath, "{not-json");
            KernelGatewayException corrupt = Assert.Throws<KernelGatewayException>(() => store.Read());
            Assert.Contains("Failed to read kernel gateway journal", corrupt.Message);
            File.WriteAllText(store.FilePath, new string('x', checked((int)KernelGatewayJournalStore.MaxJournalBytes + 1)));
            KernelGatewayException oversized = Assert.Throws<KernelGatewayException>(() => store.Read());
            Assert.Contains("larger than", oversized.Message);
            store.Delete();

            KernelGatewayJournal invalid = KernelGatewayPlannerTests.Journal();
            invalid = invalid with { Rules = [invalid.Rules[0], invalid.Rules[0]] };
            KernelGatewayException refused = Assert.Throws<KernelGatewayException>(() => store.Write(invalid));
            Assert.Contains("Refusing to write an invalid kernel gateway journal", refused.Message);
            Assert.False(store.Exists);
            Assert.Empty(Directory.GetFiles(store.DirectoryPath, "*.tmp"));
            Assert.Throws<ArgumentException>(() => new KernelGatewayJournalStore(" "));
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }
}
