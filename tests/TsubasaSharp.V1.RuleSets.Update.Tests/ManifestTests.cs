using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class ManifestTests
{
    [Fact]
    public void CanonicalFixture_ParsesAll16RealSetsAndValidatesAll38Rules()
    {
        SyntheticBundle bundle = Fixture.CanonicalBundle();
        RuleSetUpdateManifest manifest = RuleSetUpdateManifestParser.Parse(bundle.ManifestJson);

        Assert.Equal(16, manifest.Sets.Count);
        Assert.Equal(RuleSetCatalog.SetIds.ToArray(), manifest.Sets.Select(s => s.Id).ToArray());
        Assert.Equal(new[] { 2, 3, 2, 1, 1, 2, 1, 4, 2, 5, 4, 2, 2, 1, 2, 4 }, manifest.Sets.Select(s => s.Rules).ToArray());
        Assert.Equal(38, manifest.TotalRules);
        Assert.Equal(1_950_339, manifest.TotalBytes);
        Assert.Equal(2, manifest.BundleVersion);
        Assert.Equal(new DateTimeOffset(2026, 12, 27, 0, 0, 0, TimeSpan.Zero), manifest.PublishedAt);
        Assert.Equal(new Version(0, 1, 0), manifest.MinClientVersion);
        Assert.Equal("tsubasa-rules-v5", manifest.Source);
        Assert.Equal("stable", manifest.Channel);
        Assert.All(manifest.Sets, set => Assert.Equal(set.Id + ".srs", set.FileName));

        CompiledRuleSet[] compiled = RuleSetBundleValidator.Validate(manifest, bundle.Sets, RuleSetLimits.Default);
        Assert.Equal(16, compiled.Length);
        Assert.Equal(38, compiled.Sum(c => c.Rules.Count));
        Assert.All(compiled, c => Assert.Equal(c.Rules.Count, c.Statistics.RuleCount));
    }

    [Fact]
    public void Manifest_RejectsUnknownMissingWrongTypedAndDuplicateFields()
    {
        SyntheticBundle bundle = Fixture.CanonicalBundle();

        AssertRejected(bundle.ManifestWith(r => r["action"] = "connect"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r.Remove("generator")), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["bundleVersion"] = "2"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["totalRules"] = 1.5), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r.Remove("schema")), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["schema"] = 7), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["url"] = "https://example.test/rules"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject().Remove("sha256")), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject().Remove("file")), RuleSetUpdateReason.InvalidManifest);

        string compact = JsonNode.Parse(bundle.ManifestJson)!.ToJsonString();
        const string channelField = "\"channel\":\"stable\"";
        int index = compact.IndexOf(channelField, StringComparison.Ordinal);
        Assert.True(index >= 0, "fixture should contain a channel field");
        string duplicateProperty = compact.Insert(index, channelField + ",");
        AssertRejected(Encoding.UTF8.GetBytes(duplicateProperty), RuleSetUpdateReason.InvalidManifest);

        string withTrailingComma = compact.Replace("\"license\":\"test-only\"", "\"license\":\"test-only\",", StringComparison.Ordinal);
        Assert.NotEqual(compact, withTrailingComma);
        AssertRejected(Encoding.UTF8.GetBytes(withTrailingComma), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(Encoding.UTF8.GetBytes("/* comment */" + compact), RuleSetUpdateReason.InvalidManifest);
        AssertRejected([], RuleSetUpdateReason.InvalidManifest);
    }

    [Fact]
    public void Manifest_RejectsUnknownSchemasFormatsVersionsAndBadMetadata()
    {
        SyntheticBundle bundle = Fixture.CanonicalBundle();

        AssertRejected(bundle.ManifestWith(r => r["schema"] = "tsubasa.ruleset-v4-update"), RuleSetUpdateReason.UnknownManifestSchema);
        AssertRejected(bundle.ManifestWith(r => r["schemaVersion"] = 2), RuleSetUpdateReason.UnsupportedSchemaVersion);
        AssertRejected(bundle.ManifestWith(r => r["format"] = "JSON"), RuleSetUpdateReason.UnsupportedFormat);
        AssertRejected(bundle.ManifestWith(r => r["formatVersion"] = 4), RuleSetUpdateReason.UnsupportedFormat);
        AssertRejected(bundle.ManifestWith(r => r["encodingProfile"] = "legacy-v4/1"), RuleSetUpdateReason.UnsupportedEncodingProfile);
        AssertRejected(bundle.ManifestWith(r => r["bundleVersion"] = 0), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["publishedAt"] = "2026-12-27T00:00:00+00:00"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["publishedAt"] = "not-a-timestamp"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["minClientVersion"] = "1.0"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["minClientVersion"] = "01.0.0"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["totalRules"] = 39), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["totalBytes"] = 1_950_340), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["generator"] = ""), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["license"] = new string('x', 257)), RuleSetUpdateReason.InvalidManifest);
    }

    [Fact]
    public void Manifest_RejectsCatalogDeletionRenameDuplicateAndMalformedSetEntries()
    {
        SyntheticBundle bundle = Fixture.CanonicalBundle();

        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray().RemoveAt(0)), RuleSetUpdateReason.SetCatalogMismatch);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["id"] = "airlane-unknown"), RuleSetUpdateReason.SetCatalogMismatch);
        AssertRejected(bundle.ManifestWith(r =>
        {
            JsonArray sets = r["sets"]!.AsArray();
            sets[1]!.AsObject()["id"] = sets[0]!["id"]!.GetValue<string>();
        }), RuleSetUpdateReason.SetCatalogMismatch);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["file"] = "airlane-cn-v2.srs"), RuleSetUpdateReason.SetCatalogMismatch);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["rules"] = 0), RuleSetUpdateReason.EmptySet);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["rules"] = -1), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["bytes"] = 0), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["bytes"] = (long)int.MaxValue), RuleSetUpdateReason.SetTooLarge);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["sha256"] = "abc"), RuleSetUpdateReason.InvalidManifest);
        AssertRejected(bundle.ManifestWith(r => r["sets"]!.AsArray()[0]!.AsObject()["sha256"] = new string('A', 64)), RuleSetUpdateReason.InvalidManifest);
    }

    private static void AssertRejected(byte[] manifest, RuleSetUpdateReason expected)
    {
        RuleSetUpdateFormatException error = Assert.Throws<RuleSetUpdateFormatException>(() => RuleSetUpdateManifestParser.Parse(manifest));
        Assert.Equal(expected, error.Reason);
    }
}
