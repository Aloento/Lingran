using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.RuleSets;

namespace TsubasaSharp.V1.RuleSets.Builtin.Tests;

public class FailClosedTests
{
    [Fact]
    public void InjectionSeam_LoadsAnUntamperedCloneOfTheEntireRelease()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        BuiltinRuleSetCatalog catalog = TestAssets.LoadResources(resources);

        Assert.Equal(ReleaseContract.ReleaseId, catalog.ReleaseId);
        Assert.Equal(16, catalog.Count);
        Assert.Equal(ReleaseContract.SetIds, catalog.Sets.Select(static set => set.Id).ToArray());
    }

    [Fact]
    public void MissingManifest_IsRejectedAsManifestMissing()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        Assert.True(resources.Remove(TestAssets.ManifestResourceName));

        BuiltinRuleSetLoadException ex = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources, ReleaseContract.ManifestSha256));
        AssertRejected(ex, BuiltinRuleSetErrorCode.ManifestMissing, null, "manifest", "missing manifest");
    }

    [Fact]
    public void ManifestPinnedHashMismatch_IsRejectedBeforeParsing()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        string unexpectedPin = new('0', 64);
        BuiltinRuleSetLoadException wrongPin = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources, unexpectedPin));
        AssertRejected(
            wrongPin,
            BuiltinRuleSetErrorCode.ManifestHashMismatch,
            null,
            "manifest.sha256",
            "wrong pinned manifest hash");

        byte[] manifest = resources[TestAssets.ManifestResourceName];
        manifest[manifest.Length / 2] ^= 0x01;
        BuiltinRuleSetLoadException changedManifest = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources, ReleaseContract.ManifestSha256));
        AssertRejected(
            changedManifest,
            BuiltinRuleSetErrorCode.ManifestHashMismatch,
            null,
            "manifest.sha256",
            "changed manifest with original pin");
    }

    public static TheoryData<string> ProtectedResourceNames()
    {
        TheoryData<string> data = new();
        foreach (string id in ReleaseContract.SetIds)
        {
            data.Add(TestAssets.ResourceNameFor(id));
        }

        data.Add(TestAssets.LicenseResourceName);
        data.Add(TestAssets.NoticeResourceName);
        return data;
    }

    [Theory]
    [MemberData(nameof(ProtectedResourceNames))]
    public void MissingProtectedResource_IsRejected(string resourceName)
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        Assert.True(resources.Remove(resourceName));
        (string? id, string field) = ExpectedOwner(resourceName);

        BuiltinRuleSetLoadException ex = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources));
        AssertRejected(ex, BuiltinRuleSetErrorCode.ResourceMissing, id, field, "missing " + resourceName);
    }

    [Theory]
    [MemberData(nameof(ProtectedResourceNames))]
    public void ChangedOrTruncatedProtectedResource_IsRejectedWithoutTouchingEmbeddedAssets(string resourceName)
    {
        byte[] original = TestAssets.ReadEmbedded(resourceName);
        (string? id, string field) = ExpectedOwner(resourceName);

        Dictionary<string, byte[]> hashResources = TestAssets.CloneResources();
        byte[] changed = hashResources[resourceName];
        changed[changed.Length / 2] ^= 0x40;
        BuiltinRuleSetLoadException hashEx = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(hashResources));
        AssertRejected(hashEx, BuiltinRuleSetErrorCode.ResourceHashMismatch, id, field, "changed " + resourceName);

        Dictionary<string, byte[]> sizeResources = TestAssets.CloneResources();
        sizeResources[resourceName] = original[..^1];
        BuiltinRuleSetLoadException sizeEx = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(sizeResources));
        AssertRejected(sizeEx, BuiltinRuleSetErrorCode.ResourceSizeMismatch, id, field, "truncated " + resourceName);

        byte[] after = TestAssets.ReadEmbedded(resourceName);
        Assert.Equal(original.Length, after.Length);
        Assert.Equal(TestAssets.Sha256Hex(original), TestAssets.Sha256Hex(after));
    }

    [Fact]
    public void MalformedManifest_IsRejectedAsManifestMalformed()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        resources[TestAssets.ManifestResourceName] = Encoding.UTF8.GetBytes("{ not a valid canonical manifest ]");
        BuiltinRuleSetLoadException ex = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources));

        AssertRejected(ex, BuiltinRuleSetErrorCode.ManifestMalformed, null, "manifest", "malformed manifest JSON");
        Assert.IsAssignableFrom<JsonException>(ex.InnerException);
    }

    [Fact]
    public void SemanticallyInvalidManifest_IsRejectedAsManifestInvalidWithFieldDiagnostics()
    {
        (string Name, Action<JsonObject> Mutate, string Field)[] cases =
        [
            ("root format version", static manifest => manifest["formatVersion"] = 2, "formatVersion"),
            ("release label", static manifest => manifest["source"]!["releaseLabel"] = "v20261228", "source.releaseLabel"),
            ("license path", static manifest => manifest["source"]!["license"]!["path"] = "NOTICE.md", "source.license.path"),
            ("total rules", static manifest => manifest["totals"]!["rules"] = 39, "totals.rules"),
            ("set count", static manifest => manifest["sets"]!.AsArray().RemoveAt(15), "sets"),
            ("set id", static manifest => manifest["sets"]!.AsArray()[0]!["id"] = "airlane-other", "sets[0].id"),
            ("output format version", static manifest => manifest["sets"]!.AsArray()[0]!["output"]!["formatVersion"] = 4, "sets[0].output.formatVersion"),
            ("output encoding profile", static manifest => manifest["sets"]!.AsArray()[0]!["output"]!["encodingProfile"] = "legacy-profile", "sets[0].output.encodingProfile"),
            ("copyright attribution", static manifest => manifest["attribution"]!["copyrightNotice"] = "unexpected notice", "attribution.copyrightNotice"),
        ];

        foreach ((string name, Action<JsonObject> mutate, string field) in cases)
        {
            Dictionary<string, byte[]> resources = TestAssets.CloneResources();
            JsonObject manifest = TestAssets.ParseManifest(resources);
            mutate(manifest);
            TestAssets.SaveManifest(resources, manifest);

            BuiltinRuleSetLoadException ex = Assert.Throws<BuiltinRuleSetLoadException>(
                () => TestAssets.LoadResources(resources));
            AssertRejected(ex, BuiltinRuleSetErrorCode.ManifestInvalid, null, field, "invalid manifest: " + name);
        }
    }

    [Fact]
    public void HashConsistentCorruptSrsPayload_IsRejectedByProductSrsV5Loader()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        string setResource = TestAssets.ResourceNameFor("airlane-cn");
        byte[] original = resources[setResource];
        byte[] corrupt = new byte[original.Length];
        resources[setResource] = corrupt;
        JsonObject manifest = TestAssets.ParseManifest(resources);
        manifest["sets"]!.AsArray()[0]!["output"]!["sha256"] = TestAssets.Sha256Hex(corrupt);
        TestAssets.SaveManifest(resources, manifest);

        BuiltinRuleSetLoadException ex = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources));
        AssertRejected(ex, BuiltinRuleSetErrorCode.RuleSetRejected, "airlane-cn", "output", "hash-consistent corrupt srs");
        RuleSetFormatException formatException = Assert.IsType<RuleSetFormatException>(ex.InnerException);
        Assert.False(string.IsNullOrWhiteSpace(formatException.Message));
    }

    [Fact]
    public void HashConsistentRedistributedRuleCounts_AreRejectedAsRuleCountMismatch()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        JsonObject manifest = TestAssets.ParseManifest(resources);
        JsonArray sets = manifest["sets"]!.AsArray();
        JsonObject cn = sets[0]!.AsObject();
        JsonObject ads = sets[1]!.AsObject();
        int cnRules = cn["output"]!["rules"]!.GetValue<int>();
        int adsRules = ads["output"]!["rules"]!.GetValue<int>();
        Assert.Equal(2, cnRules);
        Assert.Equal(3, adsRules);

        cn["output"]!["rules"] = cnRules + 1;
        cn["source"]!["rules"] = cnRules + 1;
        ads["output"]!["rules"] = adsRules - 1;
        ads["source"]!["rules"] = adsRules - 1;
        int correctedTotal = sets.Sum(static set => set!["output"]!["rules"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalRules, correctedTotal);
        TestAssets.SaveManifest(resources, manifest);

        BuiltinRuleSetLoadException ex = Assert.Throws<BuiltinRuleSetLoadException>(
            () => TestAssets.LoadResources(resources));
        AssertRejected(ex, BuiltinRuleSetErrorCode.RuleCountMismatch, "airlane-cn", "output.rules", "redistributed rule count");
    }

    [Fact]
    public void FailedLoads_DoNotPoisonTheDefaultCatalog()
    {
        Dictionary<string, byte[]> resources = TestAssets.CloneResources();
        resources[TestAssets.ResourceNameFor("airlane-gfw")][100] ^= 0x01;
        Assert.Throws<BuiltinRuleSetLoadException>(() => TestAssets.LoadResources(resources));

        BuiltinRuleSetCatalog catalog = BuiltinRuleSetCatalog.OpenDefault();
        Assert.Equal(16, catalog.Count);
        Assert.Equal(ReleaseContract.SetIds, catalog.Sets.Select(static set => set.Id).ToArray());
        Assert.Equal(MatchOutcome.Matched, catalog.Get("airlane-cn").Match(new MatchFacts { Domain = "probe.alibaba" }).Outcome);
    }

    private static (string? Id, string Field) ExpectedOwner(string resourceName)
    {
        if (resourceName == TestAssets.LicenseResourceName)
        {
            return (null, "license");
        }

        if (resourceName == TestAssets.NoticeResourceName)
        {
            return (null, "notice");
        }

        BuiltinRuleSetInfo info = BuiltinRuleSetCatalog.OpenDefault().Sets.Single(set => TestAssets.ResourceNameFor(set.Id) == resourceName);
        return (info.Id, "output");
    }

    private static void AssertRejected(
        BuiltinRuleSetLoadException ex,
        BuiltinRuleSetErrorCode expectedCode,
        string? expectedId,
        string expectedField,
        string context)
    {
        Assert.True(ex.Code == expectedCode, context + ": expected code " + expectedCode + " but got " + ex.Code + " (" + ex.Message + ")");
        Assert.True(ex.RuleSetId == expectedId, context + ": expected RuleSetId " + (expectedId ?? "<null>") + " but got " + (ex.RuleSetId ?? "<null>") + " (" + ex.Message + ")");
        Assert.True(ex.Field == expectedField, context + ": expected Field '" + expectedField + "' but got '" + (ex.Field ?? "<null>") + "' (" + ex.Message + ")");
        Assert.False(string.IsNullOrWhiteSpace(ex.Message));
    }
}
