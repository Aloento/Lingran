using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;
using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.Pipeline;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests;

public sealed class RuleDocumentPipelineTests
{
    [Fact]
    public void Build_ComputesExactStatisticsAndGeneratedManifestFromSyntheticBundle()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        var sourceManifestBytes = TestBundleFixture.CreateSource(source);
        var manifestSha = Sha256Hex(sourceManifestBytes);

        var bundle = RuleDocumentPipeline.Build(source, "v-test");

        Assert.Equal("v-test", bundle.ReleaseLabel);
        Assert.Equal(Path.GetFullPath(source), bundle.SourceDirectory);
        Assert.Equal(manifestSha, bundle.SourceManifestSha256);
        Assert.Equal(2, bundle.SourceManifest.Sets.Count);
        Assert.Equal(2, bundle.Sets.Count);
        Assert.Equal(Sha256Hex(bundle.ManifestBytes), bundle.ManifestSha256);

        var one = bundle.Sets[0];
        Assert.Equal("set-one", one.Id);
        Assert.Equal("set-one.json", one.SourceFileName);
        Assert.Equal(TestBundleFixture.SetOneBytes(), one.SourceBytes);
        Assert.Equal(Sha256Hex(one.SourceBytes), one.SourceSha256);
        Assert.Equal(one.SourceSha256, one.SourceSet.JsonSha256);
        Assert.Equal("set-one", one.Document.SetId);
        Assert.Equal(1, one.Document.SourceFormatVersion);
        Assert.Equal(1, one.Statistics.Rules);
        Assert.Equal(2, one.Statistics.Conditions);
        Assert.Equal(3, one.Statistics.Entries);
        Assert.Equal(1, one.Statistics.SingleValueFieldsNormalized);
        Assert.Equal(2, one.Statistics.DistinctEntries);
        Assert.Equal(1, one.Statistics.EntriesByKind[RuleConditionKind.Domain]);
        Assert.Equal(2, one.Statistics.EntriesByKind[RuleConditionKind.DomainSuffix]);
        Assert.Equal(0, one.Statistics.EntriesByKind[RuleConditionKind.DomainKeyword]);
        Assert.Equal(0, one.Statistics.EntriesByKind[RuleConditionKind.DomainRegex]);
        Assert.Equal(0, one.Statistics.EntriesByKind[RuleConditionKind.IpCidr]);
        Assert.Equal(["single.example.com"], one.Document.Rules[0].AnyOf[0].Values.ToArray());
        Assert.Equal(["example.com", "example.com"], one.Document.Rules[0].AnyOf[1].Values.ToArray());
        Assert.Equal(Sha256Hex(one.DocumentBytes), one.DocumentSha256);
        Assert.Equal(one.Document.SetId, RuleDocumentJson.Read(one.DocumentBytes).SetId);
        Assert.Equal((byte)'\n', one.DocumentBytes[^1]);

        var two = bundle.Sets[1];
        Assert.Equal("set-two", two.Id);
        Assert.Equal(TestBundleFixture.SetTwoBytes(), two.SourceBytes);
        Assert.Equal(Sha256Hex(two.SourceBytes), two.SourceSha256);
        Assert.Equal(3, two.Document.SourceFormatVersion);
        Assert.Equal(2, two.Statistics.Rules);
        Assert.Equal(3, two.Statistics.Conditions);
        Assert.Equal(3, two.Statistics.Entries);
        Assert.Equal(1, two.Statistics.SingleValueFieldsNormalized);
        Assert.Equal(3, two.Statistics.DistinctEntries);
        Assert.Equal(0, two.Statistics.EntriesByKind[RuleConditionKind.Domain]);
        Assert.Equal(0, two.Statistics.EntriesByKind[RuleConditionKind.DomainSuffix]);
        Assert.Equal(1, two.Statistics.EntriesByKind[RuleConditionKind.DomainKeyword]);
        Assert.Equal(1, two.Statistics.EntriesByKind[RuleConditionKind.DomainRegex]);
        Assert.Equal(1, two.Statistics.EntriesByKind[RuleConditionKind.IpCidr]);
        Assert.Equal([RuleConditionKind.DomainRegex, RuleConditionKind.IpCidr], two.Document.Rules[0].AnyOf.Select(condition => condition.Kind).ToArray());
        Assert.Equal(["^a[.]test$"], two.Document.Rules[0].AnyOf[0].Values.ToArray());
        Assert.Equal(Sha256Hex(two.DocumentBytes), two.DocumentSha256);

        var text = Encoding.UTF8.GetString(bundle.ManifestBytes);
        Assert.EndsWith("\n", text);
        Assert.DoesNotContain("\r", text);
        Assert.DoesNotContain(temp.Root, text);
        Assert.DoesNotContain("\\", text);
        using var manifestDocument = JsonDocument.Parse(bundle.ManifestBytes);
        var root = manifestDocument.RootElement;
        Assert.Equal("tsubasa.ruleset-document-manifest", root.GetProperty("format").GetString());
        Assert.Equal(1, root.GetProperty("formatVersion").GetInt32());
        Assert.Equal("rule-document-intermediate", root.GetProperty("stage").GetString());
        Assert.Equal("TsubasaSharp.V1.RuleSets.Tool", root.GetProperty("generator").GetProperty("name").GetString());
        Assert.Equal("0.2.0", root.GetProperty("generator").GetProperty("version").GetString());
        var sourceInfo = root.GetProperty("source");
        Assert.Equal("v-test", sourceInfo.GetProperty("releaseLabel").GetString());
        Assert.Equal("manifest.json", sourceInfo.GetProperty("manifestPath").GetString());
        Assert.Equal(manifestSha, sourceInfo.GetProperty("manifestSha256").GetString());
        Assert.Equal(1, sourceInfo.GetProperty("manifestFormatVersion").GetInt32());
        Assert.Equal("2026-12-27T06:55:40.484Z", sourceInfo.GetProperty("manifestGeneratedAt").GetString());
        var totals = root.GetProperty("totals");
        Assert.Equal(2, totals.GetProperty("sets").GetInt32());
        Assert.Equal(3, totals.GetProperty("rules").GetInt32());
        Assert.Equal(5, totals.GetProperty("conditions").GetInt32());
        Assert.Equal(6, totals.GetProperty("entries").GetInt64());
        Assert.Equal(6, totals.GetProperty("manifestEntries").GetInt64());
        Assert.Equal(2, totals.GetProperty("singleValueFieldsNormalized").GetInt32());
        Assert.Equal(5, totals.GetProperty("distinctEntries").GetInt64());
        AssertKindCounts(totals.GetProperty("entriesByKind"),
            ("domain", 1), ("domainSuffix", 2), ("domainKeyword", 1), ("domainRegex", 1), ("ipCidr", 1));

        var sets = root.GetProperty("sets");
        Assert.Equal(2, sets.GetArrayLength());
        Assert.Equal("set-one", sets[0].GetProperty("id").GetString());
        Assert.Equal("set-two", sets[1].GetProperty("id").GetString());
        var firstSource = sets[0].GetProperty("source");
        Assert.Equal("set-one.json", firstSource.GetProperty("path").GetString());
        Assert.Equal(one.SourceSha256, firstSource.GetProperty("sha256").GetString());
        Assert.Equal(one.SourceBytes.Length, firstSource.GetProperty("bytes").GetInt64());
        Assert.Equal(1, firstSource.GetProperty("formatVersion").GetInt32());
        Assert.Equal(3, firstSource.GetProperty("manifestEntries").GetInt64());
        AssertDocumentStatistics(firstSource, 1, 2, 3, 1, 2, ("domain", 1), ("domainSuffix", 2), ("domainKeyword", 0), ("domainRegex", 0), ("ipCidr", 0));
        var firstDocument = sets[0].GetProperty("document");
        Assert.Equal("documents/set-one.json", firstDocument.GetProperty("path").GetString());
        Assert.Equal(one.DocumentSha256, firstDocument.GetProperty("sha256").GetString());
        Assert.Equal(one.DocumentBytes.Length, firstDocument.GetProperty("bytes").GetInt64());
        Assert.Equal(1, firstDocument.GetProperty("formatVersion").GetInt32());
        AssertDocumentStatistics(firstDocument, 1, 2, 3, 1, 2, ("domain", 1), ("domainSuffix", 2), ("domainKeyword", 0), ("domainRegex", 0), ("ipCidr", 0));

        var secondSource = sets[1].GetProperty("source");
        Assert.Equal(3, secondSource.GetProperty("formatVersion").GetInt32());
        Assert.Equal(two.SourceSha256, secondSource.GetProperty("sha256").GetString());
        Assert.Equal(3, secondSource.GetProperty("manifestEntries").GetInt64());
        AssertDocumentStatistics(secondSource, 2, 3, 3, 1, 3, ("domain", 0), ("domainSuffix", 0), ("domainKeyword", 1), ("domainRegex", 1), ("ipCidr", 1));
        var secondDocument = sets[1].GetProperty("document");
        Assert.Equal("documents/set-two.json", secondDocument.GetProperty("path").GetString());
        Assert.Equal(two.DocumentSha256, secondDocument.GetProperty("sha256").GetString());
        Assert.Equal(two.DocumentBytes.Length, secondDocument.GetProperty("bytes").GetInt64());
        Assert.Equal(1, secondDocument.GetProperty("formatVersion").GetInt32());
        AssertDocumentStatistics(secondDocument, 2, 3, 3, 1, 3, ("domain", 0), ("domainSuffix", 0), ("domainKeyword", 1), ("domainRegex", 1), ("ipCidr", 1));
    }

    [Fact]
    public void WriteOutput_IsDeterministicAndLeavesNoTemporaryFiles()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        TestBundleFixture.CreateSource(source);
        var first = RuleDocumentPipeline.Build(source, "release-a");
        var second = RuleDocumentPipeline.Build(source, "release-a");
        var otherLabel = RuleDocumentPipeline.Build(source, "release-b");

        Assert.Equal(first.ManifestBytes, second.ManifestBytes);
        Assert.Equal(first.ManifestSha256, second.ManifestSha256);
        Assert.NotEqual(first.ManifestBytes, otherLabel.ManifestBytes);
        for (var index = 0; index < first.Sets.Count; index++)
        {
            Assert.Equal(first.Sets[index].DocumentBytes, second.Sets[index].DocumentBytes);
            Assert.Equal(first.Sets[index].DocumentBytes, otherLabel.Sets[index].DocumentBytes);
            Assert.Equal(first.Sets[index].DocumentSha256, second.Sets[index].DocumentSha256);
        }

        var outOne = temp.Combine("out-one");
        var outTwo = temp.Combine("out-two");
        RuleDocumentPipeline.WriteOutput(first, outOne);
        RuleDocumentPipeline.WriteOutput(second, outTwo);

        var filesOne = Directory.GetFiles(outOne, "*", SearchOption.AllDirectories);
        var filesTwo = Directory.GetFiles(outTwo, "*", SearchOption.AllDirectories);
        Assert.Equal(3, filesOne.Length);
        Assert.Equal(3, filesTwo.Length);
        Assert.All(filesOne.Concat(filesTwo), file => Assert.False(file.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase), file));
        Assert.Equal(first.ManifestBytes, File.ReadAllBytes(Path.Combine(outOne, "manifest.json")));
        Assert.Equal(second.ManifestBytes, File.ReadAllBytes(Path.Combine(outTwo, "manifest.json")));
        foreach (var set in first.Sets)
        {
            var destinationOne = Path.Combine(outOne, "documents", set.Id + ".json");
            var destinationTwo = Path.Combine(outTwo, "documents", set.Id + ".json");
            Assert.Equal(set.DocumentBytes, File.ReadAllBytes(destinationOne));
            Assert.Equal(set.DocumentBytes, File.ReadAllBytes(destinationTwo));
            Assert.Equal(set.DocumentSha256, Sha256Hex(File.ReadAllBytes(destinationOne)));
        }
    }

    [Fact]
    public void WriteOutput_RejectsOverlappingSourceAndOutputDirectoriesWithoutTouchingTheSource()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        TestBundleFixture.CreateSource(source);
        var bundle = RuleDocumentPipeline.Build(source, "release-overlap");
        var before = Snapshot(source);

        string[] outputs = [source, Path.Combine(source, "out"), temp.Root];
        foreach (var output in outputs)
        {
            var exception = Assert.Throws<RuleFormatException>(() => RuleDocumentPipeline.WriteOutput(bundle, output));
            Assert.Contains("must not overlap", exception.Message);
        }

        Assert.Equal(before, Snapshot(source));
        Assert.False(Directory.Exists(Path.Combine(source, "out")));
        Assert.False(Directory.Exists(Path.Combine(source, "documents")));
        Assert.False(Directory.Exists(Path.Combine(temp.Root, "documents")));
        Assert.False(File.Exists(Path.Combine(temp.Root, "manifest.json")));
    }

    [Fact]
    public void WriteOutput_OverwritesOnlyGeneratedNamesAndPreservesUnrelatedFiles()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        var output = temp.Combine("output");
        TestBundleFixture.CreateSource(source);
        Directory.CreateDirectory(Path.Combine(output, "documents"));
        File.WriteAllText(Path.Combine(output, "keep.txt"), "keep");
        File.WriteAllText(Path.Combine(output, "manifest.json"), "stale manifest");
        File.WriteAllText(Path.Combine(output, "documents", "set-one.json"), "stale document");
        File.WriteAllText(Path.Combine(output, "documents", "stale.json"), "unrelated");
        var bundle = RuleDocumentPipeline.Build(source, "release-overwrite");

        RuleDocumentPipeline.WriteOutput(bundle, output);

        Assert.Equal("keep", File.ReadAllText(Path.Combine(output, "keep.txt")));
        Assert.Equal("unrelated", File.ReadAllText(Path.Combine(output, "documents", "stale.json")));
        Assert.Equal(bundle.ManifestBytes, File.ReadAllBytes(Path.Combine(output, "manifest.json")));
        foreach (var set in bundle.Sets)
        {
            Assert.Equal(set.DocumentBytes, File.ReadAllBytes(Path.Combine(output, "documents", set.Id + ".json")));
        }

        var files = Directory.GetFiles(output, "*", SearchOption.AllDirectories);
        Assert.Equal(5, files.Length);
        Assert.All(files, file => Assert.False(file.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase), file));
    }

    [Fact]
    public void Build_RejectsHashMismatchAndRecordsDeclaredEntryDifference()
    {
        using (var temp = new TemporaryDirectory())
        {
            var source = temp.Combine("source");
            var output = temp.Combine("output");
            TestBundleFixture.CreateSource(source);
            File.AppendAllText(Path.Combine(source, "set-one.json"), "\n");
            var exception = Assert.Throws<RuleFormatException>(() => RuleDocumentPipeline.Build(source, "release-bad-hash"));
            Assert.Contains("SHA-256 mismatch for set-one", exception.Message);
            Assert.False(Directory.Exists(output));
        }

        using (var temp = new TemporaryDirectory())
        {
            var source = temp.Combine("source");
            var output = temp.Combine("output");
            TestBundleFixture.CreateSource(source, oneEntries: 4);
            var bundle = RuleDocumentPipeline.Build(source, "release-declared-count-differs");
            var countDifference = Assert.Single(bundle.Sets, set => set.Id == "set-one");
            Assert.Equal(4, countDifference.SourceSet.Entries);
            Assert.Equal(3, countDifference.Statistics.Entries);
            Assert.Equal(3, bundle.SourceManifest.Sets[1].Entries);
            Assert.False(Directory.Exists(output));
        }
    }

    [Fact]
    public void Build_RejectsUnsupportedConditionsInHashVerifiedSource()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        var output = temp.Combine("output");
        TestBundleFixture.CreateSource(source);
        var unsupported = Encoding.UTF8.GetBytes("""{"version":3,"rules":[{"port":80}]}""");
        File.WriteAllBytes(Path.Combine(source, "set-one.json"), unsupported);
        var manifestPath = Path.Combine(source, "manifest.json");
        var oldHash = TestBundleFixture.Sha256Hex(TestBundleFixture.SetOneBytes());
        var newHash = Sha256Hex(unsupported);
        var manifest = File.ReadAllText(manifestPath);
        Assert.Contains(oldHash, manifest);
        File.WriteAllText(manifestPath, manifest.Replace(oldHash, newHash));

        var exception = Assert.Throws<RuleFormatException>(() => RuleDocumentPipeline.Build(source, "release-bad-rule"));
        Assert.Contains("unknown rule condition 'port'", exception.Message);
        Assert.False(Directory.Exists(output));
    }

    [Fact]
    public void Build_RejectsMissingInputsAndInvalidReleaseLabels()
    {
        using (var temp = new TemporaryDirectory())
        {
            var source = temp.Combine("source");
            TestBundleFixture.CreateSource(source);
            File.Delete(Path.Combine(source, "manifest.json"));
            var exception = Assert.Throws<RuleFormatException>(() => RuleDocumentPipeline.Build(source, "release-missing-manifest"));
            Assert.Contains("source manifest not found", exception.Message);
        }

        using (var temp = new TemporaryDirectory())
        {
            var source = temp.Combine("source");
            TestBundleFixture.CreateSource(source);
            File.Delete(Path.Combine(source, "set-two.json"));
            var exception = Assert.Throws<RuleFormatException>(() => RuleDocumentPipeline.Build(source, "release-missing-set"));
            Assert.Contains("source rule set file not found: set-two.json", exception.Message);
        }

        using (var temp = new TemporaryDirectory())
        {
            var source = temp.Combine("source");
            TestBundleFixture.CreateSource(source);
            var exception = Assert.Throws<ArgumentException>(() => RuleDocumentPipeline.Build(source, "bad label"));
            Assert.Contains("Invalid release label", exception.Message);
        }
    }

    private static void AssertDocumentStatistics(
        JsonElement statistics,
        int rules,
        int conditions,
        long entries,
        int singleValueFieldsNormalized,
        long distinctEntries,
        params (string Kind, long Count)[] entriesByKind)
    {
        Assert.Equal(rules, statistics.GetProperty("rules").GetInt32());
        Assert.Equal(conditions, statistics.GetProperty("conditions").GetInt32());
        Assert.Equal(entries, statistics.GetProperty("entries").GetInt64());
        Assert.Equal(singleValueFieldsNormalized, statistics.GetProperty("singleValueFieldsNormalized").GetInt32());
        Assert.Equal(distinctEntries, statistics.GetProperty("distinctEntries").GetInt64());
        AssertKindCounts(statistics.GetProperty("entriesByKind"), entriesByKind);
    }

    private static void AssertKindCounts(JsonElement entriesByKind, params (string Kind, long Count)[] expected)
    {
        Assert.Equal(expected.Select(item => item.Kind).ToArray(), entriesByKind.EnumerateObject().Select(property => property.Name).ToArray());
        foreach (var (kind, count) in expected)
        {
            Assert.Equal(count, entriesByKind.GetProperty(kind).GetInt64());
        }
    }

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static string Snapshot(string directory) => string.Join("\n",
        Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
            .OrderBy(path => path, StringComparer.Ordinal)
            .Select(path => Path.GetRelativePath(directory, path) + ":" + Sha256Hex(File.ReadAllBytes(path))));
}
