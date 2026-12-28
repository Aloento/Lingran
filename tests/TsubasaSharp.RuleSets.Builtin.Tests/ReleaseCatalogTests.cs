using System.Text.Json.Nodes;
using TsubasaSharp.RuleSets;

namespace TsubasaSharp.RuleSets.Builtin.Tests;

public class ReleaseCatalogTests
{
    [Fact]
    public void EmbeddedResources_AreExactlySixteenSetsManifestLicenseAndNotice()
    {
        string[] actual = TestAssets.EmbeddedResourceNames();
        Assert.Equal(TestAssets.ExpectedResourceNames(), actual);
        Assert.Equal(19, actual.Length);
        Assert.Equal(16, actual.Count(static name => name.EndsWith(".srs", StringComparison.Ordinal)));
    }

    [Fact]
    public void Manifest_HasPinnedBytesAndAgreesWithEveryPinnedSetFact()
    {
        byte[] manifest = TestAssets.ReadEmbedded(TestAssets.ManifestResourceName);
        Assert.Equal(ReleaseContract.ManifestBytes, manifest.Length);
        Assert.Equal(ReleaseContract.ManifestSha256, TestAssets.Sha256Hex(manifest));

        JsonObject root = JsonNode.Parse(manifest)!.AsObject();
        Assert.Equal("tsubasa.ruleset-v5-manifest", root["format"]!.GetValue<string>());
        Assert.Equal(1, root["formatVersion"]!.GetValue<int>());
        Assert.Equal("canonical-srs-v5", root["stage"]!.GetValue<string>());

        JsonObject generator = root["generator"]!.AsObject();
        // The immutable v20261227 manifest records the generator's historical identity.
        Assert.Equal("TsubasaSharp.V1.RuleSets.Tool", generator["name"]!.GetValue<string>());
        Assert.Equal("0.2.0", generator["version"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.EncodingProfile, generator["encodingProfile"]!.GetValue<string>());

        JsonObject source = root["source"]!.AsObject();
        Assert.Equal("MirrorGroup/airlane-rulesets", source["provider"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.ReleaseId, source["releaseLabel"]!.GetValue<string>());
        Assert.Equal("manifest.json", source["manifestPath"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.UpstreamManifestSha256, source["manifestSha256"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.LicenseBytes, source["license"]!["bytes"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.LicenseSha256, source["license"]!["sha256"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.NoticeBytes, source["notice"]!["bytes"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.NoticeSha256, source["notice"]!["sha256"]!.GetValue<string>());

        JsonObject attribution = root["attribution"]!.AsObject();
        Assert.Equal("Copyright (c) 2026 AirLane", attribution["copyrightNotice"]!.GetValue<string>());
        Assert.Equal("LICENSE", attribution["licensePath"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.LicenseSha256, attribution["licenseSha256"]!.GetValue<string>());
        Assert.Equal("NOTICE.md", attribution["noticePath"]!.GetValue<string>());
        Assert.Equal(ReleaseContract.NoticeSha256, attribution["noticeSha256"]!.GetValue<string>());

        JsonObject totals = root["totals"]!.AsObject();
        Assert.Equal(16, totals["sets"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalRules, totals["rules"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalConditions, totals["conditions"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalEntries, totals["entries"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalManifestEntries, totals["manifestEntries"]!.GetValue<int>());
        Assert.Equal(312007, totals["distinctEntries"]!.GetValue<int>());
        Assert.Equal(4, totals["singleValueFieldsNormalized"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalOutputBytes, totals["outputBytes"]!.GetValue<int>());
        JsonObject kinds = totals["entriesByKind"]!.AsObject();
        Assert.Equal(ReleaseContract.TotalDomain, kinds["domain"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalDomainSuffix, kinds["domainSuffix"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalDomainKeyword, kinds["domainKeyword"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalDomainRegex, kinds["domainRegex"]!.GetValue<int>());
        Assert.Equal(ReleaseContract.TotalIpCidr, kinds["ipCidr"]!.GetValue<int>());

        JsonArray sets = root["sets"]!.AsArray();
        Assert.Equal(16, sets.Count);
        Assert.Equal(ReleaseContract.SetIds, sets.Select(static node => node!["id"]!.GetValue<string>()).ToArray());
        for (int i = 0; i < sets.Count; i++)
        {
            ExpectedSet expected = ReleaseContract.Sets[i];
            JsonObject set = sets[i]!.AsObject();
            JsonObject setSource = set["source"]!.AsObject();
            JsonObject output = set["output"]!.AsObject();
            Assert.Equal(expected.Id, set["id"]!.GetValue<string>());
            Assert.Equal(expected.Id + ".json", setSource["path"]!.GetValue<string>());
            Assert.Equal(expected.Id + ".srs", output["path"]!.GetValue<string>());
            Assert.Equal("SRS", output["format"]!.GetValue<string>());
            Assert.Equal(5, output["formatVersion"]!.GetValue<int>());
            Assert.Equal(ReleaseContract.EncodingProfile, output["encodingProfile"]!.GetValue<string>());
            Assert.Equal(expected.Sha256, output["sha256"]!.GetValue<string>());
            Assert.Equal(expected.Bytes, output["bytes"]!.GetValue<int>());
            Assert.Equal(expected.Rules, output["rules"]!.GetValue<int>());
            Assert.Equal(expected.Conditions, output["conditions"]!.GetValue<int>());
            Assert.Equal(expected.Entries, output["entries"]!.GetValue<int>());
            Assert.Equal(output["rules"]!.GetValue<int>(), setSource["rules"]!.GetValue<int>());
            Assert.Equal(output["conditions"]!.GetValue<int>(), setSource["conditions"]!.GetValue<int>());
            Assert.Equal(output["entries"]!.GetValue<int>(), setSource["entries"]!.GetValue<int>());
        }

        Assert.Equal(ReleaseContract.TotalRules, sets.Sum(static node => node!["output"]!["rules"]!.GetValue<int>()));
        Assert.Equal(ReleaseContract.TotalConditions, sets.Sum(static node => node!["output"]!["conditions"]!.GetValue<int>()));
        Assert.Equal(ReleaseContract.TotalEntries, sets.Sum(static node => node!["output"]!["entries"]!.GetValue<int>()));
        Assert.Equal(ReleaseContract.TotalOutputBytes, sets.Sum(static node => node!["output"]!["bytes"]!.GetValue<int>()));
    }

    [Fact]
    public void LicenseAndNotice_AreEmbeddedWithExactHashBytesAndAttribution()
    {
        byte[] license = TestAssets.ReadEmbedded(TestAssets.LicenseResourceName);
        byte[] notice = TestAssets.ReadEmbedded(TestAssets.NoticeResourceName);
        Assert.Equal(ReleaseContract.LicenseBytes, license.Length);
        Assert.Equal(ReleaseContract.LicenseSha256, TestAssets.Sha256Hex(license));
        Assert.Equal(ReleaseContract.NoticeBytes, notice.Length);
        Assert.Equal(ReleaseContract.NoticeSha256, TestAssets.Sha256Hex(notice));

        string licenseText = System.Text.Encoding.UTF8.GetString(license);
        string noticeText = System.Text.Encoding.UTF8.GetString(notice);
        Assert.StartsWith("MIT License", licenseText, StringComparison.Ordinal);
        Assert.Contains("Copyright (c) 2026 AirLane", licenseText, StringComparison.Ordinal);
        Assert.Contains("SagerNet/sing-geosite", noticeText, StringComparison.Ordinal);
        Assert.Contains("Loyalsoldier/geoip", noticeText, StringComparison.Ordinal);
        Assert.Contains("Copyright", licenseText, StringComparison.Ordinal);
        Assert.Contains("上游数据来源与许可", noticeText, StringComparison.Ordinal);
    }

    [Fact]
    public void Catalog_ExposesOnlyTheFixedDefaultReleaseAndRejectsUnknownIds()
    {
        BuiltinRuleSetCatalog catalog = BuiltinRuleSetCatalog.OpenDefault();
        Assert.Equal("v20261227", BuiltinRuleSets.ReleaseId);
        Assert.Equal(BuiltinRuleSets.ReleaseId, BuiltinRuleSetCatalog.DefaultReleaseId);
        Assert.Equal(ReleaseContract.ReleaseId, catalog.ReleaseId);
        Assert.Equal(16, catalog.Count);
        Assert.Equal(16, catalog.Sets.Count);
        Assert.Equal(ReleaseContract.SetIds, catalog.Sets.Select(static item => item.Id).ToArray());

        Assert.Same(catalog, BuiltinRuleSetCatalog.OpenDefault());
        Assert.Same(catalog, BuiltinRuleSets.OpenDefault());

        for (int i = 0; i < ReleaseContract.Sets.Length; i++)
        {
            ExpectedSet expected = ReleaseContract.Sets[i];
            BuiltinRuleSetInfo info = catalog.GetInfo(expected.Id);
            Assert.Equal(expected.Id, info.Id);
            Assert.Equal(expected.Sha256, info.Sha256);
            Assert.Equal(expected.Bytes, info.ByteCount);
            Assert.Equal(expected.Rules, info.RuleCount);
            Assert.Equal(expected.Conditions, info.ConditionCount);
            Assert.Equal(expected.Entries, info.EntryCount);
            Assert.Equal(ReleaseContract.EncodingProfile, info.EncodingProfile);
            Assert.Equal(info, catalog.Sets[i]);
            Assert.True(catalog.TryGet(expected.Id, out CompiledRuleSet? set));
            Assert.NotNull(set);
            Assert.Same(catalog.Get(expected.Id), set);
            Assert.Same(BuiltinRuleSets.Get(expected.Id), set);
        }

        Assert.False(catalog.TryGet("airlane-not-a-release-set", out CompiledRuleSet? missing));
        Assert.Null(missing);
        Assert.Throws<KeyNotFoundException>(() => catalog.Get("airlane-not-a-release-set"));
        Assert.Throws<KeyNotFoundException>(() => catalog.GetInfo("airlane-not-a-release-set"));
        Assert.Throws<KeyNotFoundException>(() => catalog.Get("AIRLANE-GFW"));
        Assert.Throws<ArgumentNullException>(() => catalog.Get(null!));
        Assert.Throws<ArgumentNullException>(() => catalog.GetInfo(null!));
        Assert.Throws<ArgumentNullException>(() => catalog.TryGet(null!, out _));

        ICollection<BuiltinRuleSetInfo> exposedInfos = Assert.IsAssignableFrom<ICollection<BuiltinRuleSetInfo>>(catalog.Sets);
        Assert.True(exposedInfos.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => exposedInfos.Add(catalog.Sets[0]));
        ICollection<CompiledRule> exposedRules = Assert.IsAssignableFrom<ICollection<CompiledRule>>(catalog.Get("airlane-cn").Rules);
        Assert.True(exposedRules.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => exposedRules.Add(exposedRules.First()));
    }

    [Fact]
    public void CatalogFacts_SumToCanonicalManifestTotals()
    {
        BuiltinRuleSetCatalog catalog = BuiltinRuleSetCatalog.OpenDefault();
        Assert.Equal(ReleaseContract.TotalRules, catalog.Sets.Sum(static info => info.RuleCount));
        Assert.Equal(ReleaseContract.TotalConditions, catalog.Sets.Sum(static info => info.ConditionCount));
        Assert.Equal(ReleaseContract.TotalEntries, catalog.Sets.Sum(static info => info.EntryCount));
        Assert.Equal(ReleaseContract.TotalOutputBytes, catalog.Sets.Sum(static info => info.ByteCount));
        Assert.Equal(16, catalog.Sets.Select(static info => info.Id).Distinct(StringComparer.Ordinal).Count());
    }

    public static TheoryData<string, string, int, int, int, int> CanonicalSets()
    {
        TheoryData<string, string, int, int, int, int> data = new();
        foreach (ExpectedSet set in ReleaseContract.Sets)
        {
            data.Add(set.Id, set.Sha256, set.Bytes, set.Rules, set.Conditions, set.Entries);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(CanonicalSets))]
    public void EachEmbeddedSet_MatchesPinnedManifestAndCompilesThroughSrsV5(
        string id,
        string expectedSha256,
        int expectedBytes,
        int expectedRules,
        int expectedConditions,
        int expectedEntries)
    {
        byte[] encoded = TestAssets.ReadEmbedded(TestAssets.ResourceNameFor(id));
        Assert.Equal(expectedBytes, encoded.Length);
        Assert.Equal(expectedSha256, TestAssets.Sha256Hex(encoded));

        BuiltinRuleSetCatalog catalog = BuiltinRuleSetCatalog.OpenDefault();
        BuiltinRuleSetInfo info = catalog.GetInfo(id);
        Assert.Equal(id, info.Id);
        Assert.Equal(expectedSha256, info.Sha256);
        Assert.Equal(expectedBytes, info.ByteCount);
        Assert.Equal(expectedRules, info.RuleCount);
        Assert.Equal(expectedConditions, info.ConditionCount);
        Assert.Equal(expectedEntries, info.EntryCount);
        Assert.Equal(ReleaseContract.EncodingProfile, info.EncodingProfile);

        CompiledRuleSet compiled = catalog.Get(id);
        Assert.Equal(expectedRules, compiled.Rules.Count);
        Assert.Equal(expectedRules, compiled.Statistics.RuleCount);
        Assert.Equal(expectedRules, compiled.Statistics.DefaultRuleCount);
        Assert.Equal(0, compiled.Statistics.LogicalRuleCount);
        Assert.Equal(0, compiled.Statistics.MaxObservedDepth);
        Assert.All(compiled.Rules, static rule => Assert.Equal(RuleKind.Default, rule.Kind));
        Assert.Equal(expectedRules, compiled.Rules.Select(static rule => rule.Index).Distinct().Count());

        // Independent product entry point: the catalog used SrsV5.Load rather than a test-only codec.
        CompiledRuleSet directlyCompiled = SrsV5.Load(encoded);
        Assert.Equal(compiled.Statistics, directlyCompiled.Statistics);
        Assert.Equal(compiled.Rules.Count, directlyCompiled.Rules.Count);
    }
}
