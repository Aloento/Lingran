using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.V5;
using Xunit;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

public sealed class V5CanonicalPipelineTests
{
    private static string Sha256(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    [Fact]
    public void Build_ProducesCanonicalWireDeterministicManifestAndAttribution()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var pin = V5TestFixture.Create(sourceDirectory);

        var first = V5CanonicalPipeline.Build(sourceDirectory, pin);
        var second = V5CanonicalPipeline.Build(sourceDirectory, pin);
        Assert.Equal(first.ManifestSha256, second.ManifestSha256);
        Assert.Equal(first.ManifestBytes, second.ManifestBytes);
        Assert.Equal(first.ManifestSha256, Sha256(first.ManifestBytes));
        Assert.Equal("tsubasa.rules-v5-canonical/1", SrsV5Encoder.EncodingProfile);
        Assert.Equal(2, first.Sets.Count);
        Assert.Equal(new[] { "set-one.srs", "set-two.srs" }, first.Sets.Select(set => set.OutputPath));
        Assert.Equal(100, first.Sets.Sum(set => set.OutputBytes.Length));

        var decodedOne = SrsV5TestDecoder.Decode(first.Sets[0].OutputBytes);
        Assert.Equal(1, decodedOne.RuleCount);
        Assert.Collection(
            decodedOne.Rules[0].Groups,
            domain =>
            {
                Assert.Equal(RuleConditionKind.Domain, domain.Kind);
                Assert.Equal(new[] { "single.example.com" }, domain.Values);
            },
            suffix =>
            {
                Assert.Equal(RuleConditionKind.DomainSuffix, suffix.Kind);
                Assert.Equal(new[] { "example.com" }, suffix.Values);
            });
        Assert.False(decodedOne.Rules[0].Invert);

        var decodedTwo = SrsV5TestDecoder.Decode(first.Sets[1].OutputBytes);
        Assert.Equal(2, decodedTwo.RuleCount);
        Assert.Collection(
            decodedTwo.Rules[0].Groups,
            regex =>
            {
                Assert.Equal(RuleConditionKind.DomainRegex, regex.Kind);
                Assert.Equal(new[] { "^a[.]test$" }, regex.Values);
            },
            ip =>
            {
                Assert.Equal(RuleConditionKind.IpCidr, ip.Kind);
                var range = Assert.Single(ip.Ranges!);
                Assert.Equal(4, range.Family);
                Assert.Equal(new byte[] { 10, 0, 0, 0 }, range.From);
                Assert.Equal(new byte[] { 10, 255, 255, 255 }, range.To);
            });
        var keyword = Assert.Single(decodedTwo.Rules[1].Groups);
        Assert.Equal(RuleConditionKind.DomainKeyword, keyword.Kind);
        Assert.Equal(new[] { "ads" }, keyword.Values);

        var oneDummyOld = new byte[] { 0xde, 0xad, 0xbe, 0xef };
        var twoDummyOld = new byte[] { 0x00, 0x01, 0x02 };
        Assert.NotEqual(oneDummyOld, first.Sets[0].OutputBytes);
        Assert.NotEqual(twoDummyOld, first.Sets[1].OutputBytes);
        for (var index = 0; index < first.Sets.Count; index++)
        {
            var encoded = first.Sets[index].OutputBytes;
            Assert.Equal((byte)'S', encoded[0]);
            Assert.Equal((byte)'R', encoded[1]);
            Assert.Equal((byte)'S', encoded[2]);
            Assert.Equal(5, encoded[3]);
            Assert.Equal(first.Sets[index].OutputSha256, Sha256(encoded));
        }

        var manifestText = Encoding.UTF8.GetString(first.ManifestBytes);
        using var manifest = JsonDocument.Parse(first.ManifestBytes);
        var root = manifest.RootElement;
        Assert.Equal("tsubasa.ruleset-v5-manifest", root.GetProperty("format").GetString());
        Assert.Equal(1, root.GetProperty("formatVersion").GetInt32());
        Assert.Equal("canonical-srs-v5", root.GetProperty("stage").GetString());
        var generator = root.GetProperty("generator");
        Assert.Equal(ToolInfo.Name, generator.GetProperty("name").GetString());
        Assert.Equal(ToolInfo.Version, generator.GetProperty("version").GetString());
        Assert.Equal(SrsV5Encoder.EncodingProfile, generator.GetProperty("encodingProfile").GetString());
        Assert.Equal(ToolInfo.Name + "/" + ToolInfo.Version + ":" + SrsV5Encoder.EncodingProfile, generator.GetProperty("codeIdentity").GetString());
        var source = root.GetProperty("source");
        Assert.Equal(pin.Provider, source.GetProperty("provider").GetString());
        Assert.Equal(pin.ReleaseLabel, source.GetProperty("releaseLabel").GetString());
        Assert.Equal(pin.ReleaseUrl, source.GetProperty("releaseUrl").GetString());
        Assert.Equal(pin.ManifestSha256, source.GetProperty("manifestSha256").GetString());
        Assert.Equal(pin.ManifestGeneratedAt, source.GetProperty("generatedAt").GetString());
        Assert.Equal("LICENSE", source.GetProperty("license").GetProperty("path").GetString());
        Assert.Equal(pin.LicenseSha256, source.GetProperty("license").GetProperty("sha256").GetString());
        Assert.Equal(pin.NoticeSha256, source.GetProperty("notice").GetProperty("sha256").GetString());
        Assert.Equal(pin.ReleaseMetadataSha256, source.GetProperty("releaseMetadata").GetProperty("sha256").GetString());
        Assert.Equal(pin.ReleaseMetadataFileName, source.GetProperty("releaseMetadata").GetProperty("path").GetString());
        var attribution = root.GetProperty("attribution");
        Assert.Equal("Copyright (c) 2026 AirLane", attribution.GetProperty("copyrightNotice").GetString());
        Assert.Equal("LICENSE", attribution.GetProperty("licensePath").GetString());
        Assert.Equal("NOTICE.md", attribution.GetProperty("noticePath").GetString());
        Assert.Equal(pin.LicenseSha256, attribution.GetProperty("licenseSha256").GetString());
        Assert.Equal(pin.NoticeSha256, attribution.GetProperty("noticeSha256").GetString());

        var totals = root.GetProperty("totals");
        Assert.Equal(2, totals.GetProperty("sets").GetInt32());
        Assert.Equal(3, totals.GetProperty("rules").GetInt32());
        Assert.Equal(5, totals.GetProperty("conditions").GetInt32());
        Assert.Equal(6, totals.GetProperty("entries").GetInt32());
        Assert.Equal(6, totals.GetProperty("manifestEntries").GetInt32());
        Assert.Equal(2, totals.GetProperty("singleValueFieldsNormalized").GetInt32());
        Assert.Equal(5, totals.GetProperty("distinctEntries").GetInt32());
        Assert.Equal(100, totals.GetProperty("outputBytes").GetInt32());
        var byKind = totals.GetProperty("entriesByKind");
        Assert.Equal(1, byKind.GetProperty("domain").GetInt32());
        Assert.Equal(2, byKind.GetProperty("domainSuffix").GetInt32());
        Assert.Equal(1, byKind.GetProperty("domainKeyword").GetInt32());
        Assert.Equal(1, byKind.GetProperty("domainRegex").GetInt32());
        Assert.Equal(1, byKind.GetProperty("ipCidr").GetInt32());

        var sets = root.GetProperty("sets").EnumerateArray().ToArray();
        Assert.Equal(2, sets.Length);
        for (var index = 0; index < sets.Length; index++)
        {
            var built = first.Sets[index];
            var item = sets[index];
            Assert.Equal(built.Source.Id, item.GetProperty("id").GetString());
            var recordedSource = item.GetProperty("source");
            Assert.Equal(built.Source.SourceFileName, recordedSource.GetProperty("path").GetString());
            Assert.Equal(built.Source.SourceSha256, recordedSource.GetProperty("sha256").GetString());
            Assert.Equal(built.Source.SourceBytes.Length, recordedSource.GetProperty("bytes").GetInt32());
            Assert.Equal(built.Source.Document.SourceFormatVersion, recordedSource.GetProperty("formatVersion").GetInt32());
            Assert.Equal(built.Source.SourceSet.Entries, recordedSource.GetProperty("manifestEntries").GetInt32());
            Assert.Equal(built.Source.Statistics.Rules, recordedSource.GetProperty("rules").GetInt32());
            Assert.Equal(built.Source.Statistics.Conditions, recordedSource.GetProperty("conditions").GetInt32());
            Assert.Equal(built.Source.Statistics.Entries, recordedSource.GetProperty("entries").GetInt32());
            var recordedOutput = item.GetProperty("output");
            Assert.Equal(built.OutputPath, recordedOutput.GetProperty("path").GetString());
            Assert.Equal(built.OutputSha256, recordedOutput.GetProperty("sha256").GetString());
            Assert.Equal(built.OutputBytes.Length, recordedOutput.GetProperty("bytes").GetInt32());
            Assert.Equal("SRS", recordedOutput.GetProperty("format").GetString());
            Assert.Equal(5, recordedOutput.GetProperty("formatVersion").GetInt32());
            Assert.Equal(built.Source.Statistics.Rules, recordedOutput.GetProperty("rules").GetInt32());
            Assert.Equal(SrsV5Encoder.EncodingProfile, recordedOutput.GetProperty("encodingProfile").GetString());
        }

        Assert.EndsWith("\n", manifestText);
        Assert.DoesNotContain(temporary.Root, manifestText);
        Assert.DoesNotContain(temporary.Root.Replace("\\", "\\\\"), manifestText);

        var outputDirectory = temporary.Combine("published");
        V5CanonicalPipeline.WriteOutput(first, outputDirectory);
        var expectedNames = new[] { "LICENSE", "NOTICE.md", "manifest.json", "set-one.srs", "set-two.srs" };
        Assert.Equal(expectedNames, Directory.GetFiles(outputDirectory).Select(Path.GetFileName).OrderBy(name => name, StringComparer.Ordinal));
        Assert.Equal(first.ManifestBytes, File.ReadAllBytes(Path.Combine(outputDirectory, "manifest.json")));
        Assert.Equal(first.LicenseBytes, File.ReadAllBytes(Path.Combine(outputDirectory, "LICENSE")));
        Assert.Equal(first.NoticeBytes, File.ReadAllBytes(Path.Combine(outputDirectory, "NOTICE.md")));
        foreach (var set in first.Sets)
        {
            Assert.Equal(set.OutputBytes, File.ReadAllBytes(Path.Combine(outputDirectory, set.OutputPath)));
        }
        Assert.False(File.Exists(Path.Combine(outputDirectory, V5TestFixture.ReleaseMetadataFileName)));
        Assert.Equal(first.LicenseBytes, second.LicenseBytes);
        Assert.Equal(first.NoticeBytes, second.NoticeBytes);
        Assert.Equal(first.ManifestSha256, second.ManifestSha256);
        Assert.Equal(first.Sets.Select(set => set.OutputSha256), second.Sets.Select(set => set.OutputSha256));
    }

    [Fact]
    public void Build_IgnoresLegacySrsAndSidecarFilesWhenTheirBytesChange()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var pin = V5TestFixture.Create(sourceDirectory);
        var baseline = V5CanonicalPipeline.Build(sourceDirectory, pin);

        File.WriteAllBytes(Path.Combine(sourceDirectory, "set-one.srs"), [0xde, 0xad, 0xbe, 0xef]);
        File.WriteAllBytes(Path.Combine(sourceDirectory, "set-two.srs"), [0x53, 0x52, 0x53, 0x03, 0x99]);
        File.WriteAllText(Path.Combine(sourceDirectory, "set-one.list"), "changed sidecar");
        var rebuilt = V5CanonicalPipeline.Build(sourceDirectory, pin);

        Assert.Equal(baseline.ManifestBytes, rebuilt.ManifestBytes);
        Assert.Equal(baseline.ManifestSha256, rebuilt.ManifestSha256);
        Assert.Equal(baseline.Sets.Select(set => Convert.ToHexString(set.OutputBytes)), rebuilt.Sets.Select(set => Convert.ToHexString(set.OutputBytes)));
    }

    [Theory]
    [InlineData("LICENSE", "license", false)]
    [InlineData("LICENSE", "license", true)]
    [InlineData("NOTICE.md", "notice", false)]
    [InlineData("NOTICE.md", "notice", true)]
    public void Build_RejectsMissingOrAlteredLegalFiles(string fileName, string description, bool missing)
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var pin = V5TestFixture.Create(sourceDirectory);
        var path = Path.Combine(sourceDirectory, fileName);
        if (missing) File.Delete(path);
        else File.AppendAllText(path, "altered");

        var exception = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin));
        Assert.Contains(missing ? "required source " + description + " file not found" : "source " + description + " SHA-256 mismatch", exception.Message);
        Assert.False(Directory.Exists(temporary.Combine("output")));
    }

    [Fact]
    public void Build_DoesNotDependOnVolatileReleaseApiMetadata()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var pin = V5TestFixture.Create(sourceDirectory);
        var baseline = V5CanonicalPipeline.Build(sourceDirectory, pin);
        var metadataPath = Path.Combine(sourceDirectory, V5TestFixture.ReleaseMetadataFileName);

        // GitHub's release API includes mutable fields such as download counts. Neither a
        // refreshed response nor its absence may invalidate an otherwise pinned source bundle.
        File.WriteAllText(metadataPath, "{\"synthetic\":true,\"download_count\":1}\n");
        var refreshed = V5CanonicalPipeline.Build(sourceDirectory, pin);
        Assert.Equal(baseline.ManifestBytes, refreshed.ManifestBytes);
        Assert.Equal(baseline.Sets.Select(set => set.OutputSha256), refreshed.Sets.Select(set => set.OutputSha256));
        File.Delete(metadataPath);
        var withoutMetadata = V5CanonicalPipeline.Build(sourceDirectory, pin);
        Assert.Equal(baseline.ManifestBytes, withoutMetadata.ManifestBytes);
        Assert.Equal(baseline.Sets.Select(set => set.OutputSha256), withoutMetadata.Sets.Select(set => set.OutputSha256));
    }

    [Fact]
    public void Build_RejectsWrongPinRulesSetsMetadataAndManifestHash()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var pin = V5TestFixture.Create(sourceDirectory);

        var wrongRules = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { TotalRules = 2 }));
        Assert.Contains("source rule count mismatch: expected 2, parsed 3", wrongRules.Message);
        var wrongGeneratedAt = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { ManifestGeneratedAt = "2026-12-27T06:55:40.485Z" }));
        Assert.Contains("generatedAt", wrongGeneratedAt.Message);
        var wrongSets = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { SetIds = ["set-two", "set-one"] }));
        Assert.Contains("set list", wrongSets.Message);
        var wrongManifest = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { ManifestSha256 = new string('0', 64) }));
        Assert.Contains("source manifest SHA-256 mismatch", wrongManifest.Message);
        var wrongLicensePin = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { LicenseSha256 = new string('f', 64) }));
        Assert.Contains("source license SHA-256 mismatch", wrongLicensePin.Message);
        var wrongNoticePin = Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { NoticeSha256 = new string('e', 64) }));
        Assert.Contains("source notice SHA-256 mismatch", wrongNoticePin.Message);
        Assert.Throws<ArgumentException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { ReleaseMetadataSha256 = "not-a-sha256" }));
        Assert.Throws<ArgumentException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { ReleaseMetadataLength = 0 }));
        Assert.Throws<ArgumentException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { ReleaseUrl = "http://example.invalid/release" }));
        Assert.Throws<ArgumentException>(() => V5CanonicalPipeline.Build(sourceDirectory, pin with { ReleaseMetadataFileName = "../outside.json" }));
    }

    [Fact]
    public void WriteOutput_RejectsOverlappingSourceAndExistingFileWithoutChangingInputs()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var pin = V5TestFixture.Create(sourceDirectory);
        var bundle = V5CanonicalPipeline.Build(sourceDirectory, pin);
        var inputNames = Directory.GetFiles(sourceDirectory).Select(Path.GetFileName).OrderBy(name => name, StringComparer.Ordinal).ToArray();
        var inputHashes = inputNames.ToDictionary(name => name!, name => Sha256(File.ReadAllBytes(Path.Combine(sourceDirectory, name!))));
        var nested = Path.Combine(sourceDirectory, "nested-output");

        Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.WriteOutput(bundle, sourceDirectory));
        Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.WriteOutput(bundle, nested));
        Assert.Throws<RuleFormatException>(() => V5CanonicalPipeline.WriteOutput(bundle, temporary.Root));
        Assert.False(Directory.Exists(nested));
        Assert.Equal(inputNames, Directory.GetFiles(sourceDirectory).Select(Path.GetFileName).OrderBy(name => name, StringComparer.Ordinal));
        foreach (var pair in inputHashes) Assert.Equal(pair.Value, Sha256(File.ReadAllBytes(Path.Combine(sourceDirectory, pair.Key))));

        var blocked = temporary.Combine("output-is-a-file");
        File.WriteAllText(blocked, "keep me");
        Assert.Throws<IOException>(() => V5CanonicalPipeline.WriteOutput(bundle, blocked));
        Assert.Equal("keep me", File.ReadAllText(blocked));
        Assert.Equal(inputHashes["manifest.json"], Sha256(File.ReadAllBytes(Path.Combine(sourceDirectory, "manifest.json"))));
    }
}
