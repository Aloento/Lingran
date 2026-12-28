using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.RuleSets.Builtin;

/// <summary>
/// Loads the embedded canonical release in two phases: validate all manifest bytes/hashes first,
/// then ask the product <see cref="SrsV5"/> compiler to decode every set. No partial catalog exists.
/// </summary>
internal static class BuiltinRuleSetLoader
{
    internal const string ReleaseId = "v20261227";
    internal const string ManifestSha256 = "2535d7b9accecf5406fa4595d1112da01246f5122e663912f0d61fc6c58f2637";
    internal const string ResourcePrefix = "TsubasaSharp.RuleSets.Builtin.Content.v20261227.";
    internal const string ManifestResourceName = ResourcePrefix + "manifest.json";
    internal const string LicenseResourceName = ResourcePrefix + "LICENSE";
    internal const string NoticeResourceName = ResourcePrefix + "NOTICE.md";
    internal const string EncodingProfile = "tsubasa.rules-v5-canonical/1";

    internal static readonly string[] ExpectedSetIds =
    [
        "airlane-cn",
        "airlane-ads",
        "airlane-gfw",
        "airlane-google",
        "airlane-microsoft",
        "airlane-apple",
        "airlane-ai",
        "airlane-streaming",
        "airlane-gaming",
        "airlane-social",
        "airlane-dev",
        "airlane-private",
        "airlane-iran",
        "airlane-iran-blocked",
        "airlane-russia",
        "airlane-ru-blocked",
    ];

    private const int ExpectedSetCount = 16;
    private const string UpstreamManifestSha256 = "d71edde080b3de37e237e55cbbd491fc9d6aacdc80569af6314394c0fb49779e";
    private const string CopyrightNotice = "Copyright (c) 2026 AirLane";

    private static readonly JsonSerializerOptions ManifestJsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    internal static string ResourceNameFor(string fileName) => ResourcePrefix + fileName;

    internal static BuiltinRuleSetCatalog LoadDefault()
        => Load(
            static resourceName => ReadEmbeddedResource(typeof(BuiltinRuleSetLoader).Assembly, resourceName),
            ManifestSha256);

    /// <summary>Internal injection seam: production <see cref="LoadDefault"/> supplies only assembly resources.</summary>
    internal static BuiltinRuleSetCatalog Load(Func<string, byte[]?> readResource, string manifestSha256)
    {
        ArgumentNullException.ThrowIfNull(readResource);
        ArgumentNullException.ThrowIfNull(manifestSha256);

        byte[]? manifestBytes = readResource(ManifestResourceName);
        if (manifestBytes is null)
        {
            throw new BuiltinRuleSetLoadException(
                BuiltinRuleSetErrorCode.ManifestMissing,
                "The embedded manifest resource '" + ManifestResourceName + "' is missing.",
                field: "manifest");
        }

        string actualManifestSha256 = ComputeSha256Hex(manifestBytes);
        if (!string.Equals(actualManifestSha256, manifestSha256, StringComparison.Ordinal))
        {
            throw new BuiltinRuleSetLoadException(
                BuiltinRuleSetErrorCode.ManifestHashMismatch,
                "Embedded manifest SHA-256 is " + actualManifestSha256 + "; expected the pinned value " + manifestSha256 + ".",
                field: "manifest.sha256");
        }

        ManifestDocument manifest = ParseManifest(manifestBytes);
        ValidateManifest(manifest);

        AttributionDocument attribution = manifest.Attribution!;
        SourceDocument source = manifest.Source!;
        byte[] licenseBytes = RequireResource(readResource, LicenseResourceName, null, "license");
        byte[] noticeBytes = RequireResource(readResource, NoticeResourceName, null, "notice");
        VerifyResource(
            licenseBytes,
            attribution.LicenseSha256!,
            source.License!.Bytes!.Value,
            LicenseResourceName,
            null,
            "license");
        VerifyResource(
            noticeBytes,
            attribution.NoticeSha256!,
            source.Notice!.Bytes!.Value,
            NoticeResourceName,
            null,
            "notice");

        // Phase 1: every manifest-listed set must have its exact byte count and SHA-256 before
        // any decoding starts. A missing/corrupt resource rejects the entire release.
        RuleSetDocument?[] sets = manifest.Sets!;
        byte[][] encodings = new byte[ExpectedSetCount][];
        for (int i = 0; i < sets.Length; i++)
        {
            RuleSetDocument set = sets[i]!;
            OutputRuleSetDocument output = set.Output!;
            string resourceName = ResourceNameFor(set.Id! + ".srs");
            byte[] bytes = RequireResource(readResource, resourceName, set.Id, "output");
            VerifyResource(bytes, output.Sha256!, output.Bytes!.Value, resourceName, set.Id, "output");
            encodings[i] = bytes;
        }

        // Phase 2: actual product decode/compile only. The first failure throws away the whole
        // load; there is no legacy fallback and no partial catalog is ever returned.
        BuiltinRuleSetInfo[] infos = new BuiltinRuleSetInfo[ExpectedSetCount];
        Dictionary<string, CompiledRuleSet> compiledById = new(StringComparer.Ordinal);
        for (int i = 0; i < sets.Length; i++)
        {
            RuleSetDocument set = sets[i]!;
            OutputRuleSetDocument output = set.Output!;
            int expectedRules = output.Rules!.Value;
            CompiledRuleSet compiled;
            try
            {
                compiled = SrsV5.Load(encodings[i]);
            }
            catch (RuleSetFormatException ex)
            {
                throw new BuiltinRuleSetLoadException(
                    BuiltinRuleSetErrorCode.RuleSetRejected,
                    "Embedded rule set '" + set.Id + "' was rejected by SrsV5.Load with " + ex.Code + ": " + ex.Message,
                    set.Id,
                    "output",
                    ex);
            }

            if (compiled.Rules.Count != expectedRules
                || compiled.Statistics.RuleCount != expectedRules
                || compiled.Statistics.DefaultRuleCount != expectedRules
                || compiled.Statistics.LogicalRuleCount != 0
                || compiled.Statistics.MaxObservedDepth != 0)
            {
                throw new BuiltinRuleSetLoadException(
                    BuiltinRuleSetErrorCode.RuleCountMismatch,
                    "Embedded rule set '" + set.Id + "' does not match the canonical flat-rule count: manifest "
                        + expectedRules + " rules; compiled " + compiled.Rules.Count + " top-level rules, "
                        + compiled.Statistics.RuleCount + " AST rules, " + compiled.Statistics.LogicalRuleCount
                        + " logical rules.",
                    set.Id,
                    "output.rules");
            }

            infos[i] = new BuiltinRuleSetInfo(
                set.Id!,
                output.Sha256!,
                output.Bytes!.Value,
                expectedRules,
                output.Conditions!.Value,
                output.Entries!.Value,
                output.EncodingProfile!);
            compiledById.Add(set.Id!, compiled);
        }

        return new BuiltinRuleSetCatalog(infos, compiledById, encodings);
    }

    private static byte[]? ReadEmbeddedResource(Assembly assembly, string resourceName)
    {
        using Stream? stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            return null;
        }

        using MemoryStream buffer = new();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    private static byte[] RequireResource(
        Func<string, byte[]?> readResource,
        string resourceName,
        string? ruleSetId,
        string field)
    {
        byte[]? bytes = readResource(resourceName);
        if (bytes is null)
        {
            throw new BuiltinRuleSetLoadException(
                BuiltinRuleSetErrorCode.ResourceMissing,
                "The embedded resource '" + resourceName + "' is missing.",
                ruleSetId,
                field);
        }

        return bytes;
    }

    private static void VerifyResource(
        byte[] bytes,
        string expectedSha256,
        int expectedByteCount,
        string resourceName,
        string? ruleSetId,
        string field)
    {
        if (bytes.Length != expectedByteCount)
        {
            throw new BuiltinRuleSetLoadException(
                BuiltinRuleSetErrorCode.ResourceSizeMismatch,
                "Embedded resource '" + resourceName + "' has " + bytes.Length + " bytes; the manifest requires "
                    + expectedByteCount + ".",
                ruleSetId,
                field);
        }

        string actualSha256 = ComputeSha256Hex(bytes);
        if (!string.Equals(actualSha256, expectedSha256, StringComparison.Ordinal))
        {
            throw new BuiltinRuleSetLoadException(
                BuiltinRuleSetErrorCode.ResourceHashMismatch,
                "Embedded resource '" + resourceName + "' has SHA-256 " + actualSha256
                    + "; the manifest requires " + expectedSha256 + ".",
                ruleSetId,
                field);
        }
    }

    private static string ComputeSha256Hex(byte[] bytes)
        => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private static ManifestDocument ParseManifest(byte[] manifestBytes)
    {
        try
        {
            ManifestDocument? document = JsonSerializer.Deserialize<ManifestDocument>(
                manifestBytes,
                ManifestJsonOptions);
            if (document is null)
            {
                throw new BuiltinRuleSetLoadException(
                    BuiltinRuleSetErrorCode.ManifestMalformed,
                    "The embedded manifest.json deserialized to null.",
                    field: "manifest");
            }

            return document;
        }
        catch (JsonException ex)
        {
            throw new BuiltinRuleSetLoadException(
                BuiltinRuleSetErrorCode.ManifestMalformed,
                "The embedded manifest.json is not a valid canonical manifest document: " + ex.Message,
                field: "manifest",
                innerException: ex);
        }
    }

    private static BuiltinRuleSetLoadException Invalid(string field, string message)
        => new(
            BuiltinRuleSetErrorCode.ManifestInvalid,
            "Embedded manifest validation failed at '" + field + "': " + message,
            field: field);

    private static void Require(bool condition, string field, string message)
    {
        if (!condition)
        {
            throw Invalid(field, message);
        }
    }

    private static T Required<T>(T? value, string field)
        where T : class
    {
        if (value is null)
        {
            throw Invalid(field, "the required value is missing or null.");
        }

        return value;
    }

    private static int RequiredCount(int? value, string field, int minimum = 0)
    {
        if (value is not int count || count < minimum)
        {
            throw Invalid(field, "expected an integer greater than or equal to " + minimum + ".");
        }

        return count;
    }

    private static bool IsSha256Hex(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (char c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static void ValidateManifest(ManifestDocument manifest)
    {
        Require(manifest.Format == "tsubasa.ruleset-v5-manifest", "format", "unexpected manifest format.");
        Require(manifest.FormatVersion == 1, "formatVersion", "only manifest format version 1 is accepted.");
        Require(manifest.Stage == "canonical-srs-v5", "stage", "unexpected manifest stage.");

        GeneratorDocument generator = Required(manifest.Generator, "generator");
        // Immutable provenance in the v20261227 canonical manifest records the
        // generator's historical package identity; keep the pinned bytes intact.
        const string canonicalGenerator = "TsubasaSharp.V1.RuleSets.Tool";
        Require(generator.Name == canonicalGenerator, "generator.name", "unexpected generator name.");
        Require(generator.Version == "0.2.0", "generator.version", "unexpected generator version.");
        Require(generator.EncodingProfile == EncodingProfile, "generator.encodingProfile", "unexpected encoding profile.");
        Require(
            generator.CodeIdentity == canonicalGenerator + "/0.2.0:tsubasa.rules-v5-canonical/1",
            "generator.codeIdentity",
            "unexpected generator code identity.");

        SourceDocument source = Required(manifest.Source, "source");
        Require(source.Provider == "MirrorGroup/airlane-rulesets", "source.provider", "unexpected source provider.");
        Require(source.ReleaseLabel == ReleaseId, "source.releaseLabel", "the manifest must be release " + ReleaseId + ".");
        Require(source.ManifestPath == "manifest.json", "source.manifestPath", "unexpected upstream manifest path.");
        Require(source.ManifestSha256 == UpstreamManifestSha256, "source.manifestSha256", "unexpected upstream manifest hash.");
        Require(source.ManifestFormatVersion == 1, "source.manifestFormatVersion", "unexpected upstream manifest format.");
        Require(!string.IsNullOrWhiteSpace(source.GeneratedAt), "source.generatedAt", "the generation timestamp is missing.");

        ArtifactDocument sourceLicense = Required(source.License, "source.license");
        Require(sourceLicense.Path == "LICENSE", "source.license.path", "unexpected license resource path.");
        Require(IsSha256Hex(sourceLicense.Sha256), "source.license.sha256", "expected a lower-case SHA-256.");
        RequiredCount(sourceLicense.Bytes, "source.license.bytes", 1);

        ArtifactDocument sourceNotice = Required(source.Notice, "source.notice");
        Require(sourceNotice.Path == "NOTICE.md", "source.notice.path", "unexpected notice resource path.");
        Require(IsSha256Hex(sourceNotice.Sha256), "source.notice.sha256", "expected a lower-case SHA-256.");
        RequiredCount(sourceNotice.Bytes, "source.notice.bytes", 1);

        ArtifactDocument releaseMetadata = Required(source.ReleaseMetadata, "source.releaseMetadata");
        Require(releaseMetadata.Path == "release-v20261227.json", "source.releaseMetadata.path", "unexpected release metadata path.");
        Require(IsSha256Hex(releaseMetadata.Sha256), "source.releaseMetadata.sha256", "expected a lower-case SHA-256.");
        RequiredCount(releaseMetadata.Bytes, "source.releaseMetadata.bytes", 1);

        AttributionDocument attribution = Required(manifest.Attribution, "attribution");
        Require(
            attribution.CopyrightNotice == CopyrightNotice,
            "attribution.copyrightNotice",
            "unexpected copyright attribution.");
        Require(
            attribution.LicensePath == sourceLicense.Path && attribution.LicenseSha256 == sourceLicense.Sha256,
            "attribution.license",
            "license attribution does not match source.license.");
        Require(
            attribution.NoticePath == sourceNotice.Path && attribution.NoticeSha256 == sourceNotice.Sha256,
            "attribution.notice",
            "notice attribution does not match source.notice.");

        TotalsDocument totals = Required(manifest.Totals, "totals");
        int totalSets = RequiredCount(totals.Sets, "totals.sets", 1);
        int totalRules = RequiredCount(totals.Rules, "totals.rules", 1);
        int totalConditions = RequiredCount(totals.Conditions, "totals.conditions", 1);
        int totalEntries = RequiredCount(totals.Entries, "totals.entries", 1);
        int totalManifestEntries = RequiredCount(totals.ManifestEntries, "totals.manifestEntries");
        int totalSingleValueFieldsNormalized = RequiredCount(
            totals.SingleValueFieldsNormalized,
            "totals.singleValueFieldsNormalized");
        int totalDistinctEntries = RequiredCount(totals.DistinctEntries, "totals.distinctEntries", 1);
        int totalOutputBytes = RequiredCount(totals.OutputBytes, "totals.outputBytes", 1);
        EntriesByKindDocument totalKinds = Required(totals.EntriesByKind, "totals.entriesByKind");
        int totalDomain = RequiredCount(totalKinds.Domain, "totals.entriesByKind.domain");
        int totalDomainSuffix = RequiredCount(totalKinds.DomainSuffix, "totals.entriesByKind.domainSuffix");
        int totalDomainKeyword = RequiredCount(totalKinds.DomainKeyword, "totals.entriesByKind.domainKeyword");
        int totalDomainRegex = RequiredCount(totalKinds.DomainRegex, "totals.entriesByKind.domainRegex");
        int totalIpCidr = RequiredCount(totalKinds.IpCidr, "totals.entriesByKind.ipCidr");

        // Fixed release totals. The manifest hash is pinned, but checking these semantic totals
        // as well gives a clear diagnostic if a test or replacement bundle changes the contract.
        Require(totalSets == ExpectedSetCount, "totals.sets", "release v20261227 must contain exactly 16 sets.");
        Require(totalRules == 38, "totals.rules", "release v20261227 must contain 38 top-level rules.");
        Require(totalConditions == 66, "totals.conditions", "release v20261227 must contain 66 source conditions.");
        Require(totalEntries == 320135, "totals.entries", "release v20261227 must contain 320135 entries.");
        Require(totalManifestEntries == 320131, "totals.manifestEntries", "unexpected manifest entry total.");
        Require(
            totalSingleValueFieldsNormalized == 4,
            "totals.singleValueFieldsNormalized",
            "unexpected normalized single-value field total.");
        Require(totalDistinctEntries == 312007, "totals.distinctEntries", "unexpected distinct entry total.");
        Require(totalOutputBytes == 1950339, "totals.outputBytes", "unexpected output byte total.");
        Require(totalDomain == 2109, "totals.entriesByKind.domain", "unexpected domain entry total.");
        Require(totalDomainSuffix == 258614, "totals.entriesByKind.domainSuffix", "unexpected domain suffix total.");
        Require(totalDomainKeyword == 11, "totals.entriesByKind.domainKeyword", "unexpected domain keyword total.");
        Require(totalDomainRegex == 17, "totals.entriesByKind.domainRegex", "unexpected domain regex total.");
        Require(totalIpCidr == 59384, "totals.entriesByKind.ipCidr", "unexpected IP CIDR total.");

        if (manifest.Sets is null)
        {
            throw Invalid("sets", "the required set list is missing or null.");
        }

        RuleSetDocument?[] sets = manifest.Sets;
        Require(sets.Length == ExpectedSetCount, "sets", "the manifest must contain exactly 16 sets.");

        long sumRules = 0;
        long sumConditions = 0;
        long sumEntries = 0;
        long sumManifestEntries = 0;
        long sumSingleValueFieldsNormalized = 0;
        long sumOutputBytes = 0;
        long sumDomain = 0;
        long sumDomainSuffix = 0;
        long sumDomainKeyword = 0;
        long sumDomainRegex = 0;
        long sumIpCidr = 0;

        for (int i = 0; i < sets.Length; i++)
        {
            string prefix = "sets[" + i + "]";
            RuleSetDocument set = Required(sets[i], prefix);
            string expectedId = ExpectedSetIds[i];
            Require(set.Id == expectedId, prefix + ".id", "expected canonical set id '" + expectedId + "'.");

            SourceRuleSetDocument setSource = Required(set.Source, prefix + ".source");
            OutputRuleSetDocument output = Required(set.Output, prefix + ".output");
            Require(setSource.Path == expectedId + ".json", prefix + ".source.path", "unexpected source path.");
            Require(IsSha256Hex(setSource.Sha256), prefix + ".source.sha256", "expected a lower-case SHA-256.");
            RequiredCount(setSource.Bytes, prefix + ".source.bytes", 1);
            RequiredCount(setSource.FormatVersion, prefix + ".source.formatVersion", 1);
            int sourceRules = RequiredCount(setSource.Rules, prefix + ".source.rules", 1);
            int sourceConditions = RequiredCount(setSource.Conditions, prefix + ".source.conditions", 1);
            int sourceEntries = RequiredCount(setSource.Entries, prefix + ".source.entries", 1);
            int sourceManifestEntries = RequiredCount(setSource.ManifestEntries, prefix + ".source.manifestEntries");
            int sourceDistinctEntries = RequiredCount(setSource.DistinctEntries, prefix + ".source.distinctEntries", 1);
            int sourceNormalized = RequiredCount(
                setSource.SingleValueFieldsNormalized,
                prefix + ".source.singleValueFieldsNormalized");
            EntriesByKindDocument kinds = Required(
                setSource.EntriesByKind,
                prefix + ".source.entriesByKind");
            int sourceDomain = RequiredCount(kinds.Domain, prefix + ".source.entriesByKind.domain");
            int sourceDomainSuffix = RequiredCount(kinds.DomainSuffix, prefix + ".source.entriesByKind.domainSuffix");
            int sourceDomainKeyword = RequiredCount(kinds.DomainKeyword, prefix + ".source.entriesByKind.domainKeyword");
            int sourceDomainRegex = RequiredCount(kinds.DomainRegex, prefix + ".source.entriesByKind.domainRegex");
            int sourceIpCidr = RequiredCount(kinds.IpCidr, prefix + ".source.entriesByKind.ipCidr");
            Require(
                (long)sourceDomain + sourceDomainSuffix + sourceDomainKeyword + sourceDomainRegex + sourceIpCidr == sourceEntries,
                prefix + ".source.entriesByKind",
                "source entriesByKind does not sum to source.entries.");
            // The source manifest's declared entry count and the expanded/distinct counts are
            // independent observations (single-string conditions may expand into more values).
            // Distinct entries can therefore exceed the declared manifestEntries count; they
            // cannot exceed the expanded source.entries count.
            Require(sourceDistinctEntries <= sourceEntries, prefix + ".source.distinctEntries", "distinct entries exceed expanded source entries.");

            Require(output.Path == expectedId + ".srs", prefix + ".output.path", "unexpected output path.");
            Require(IsSha256Hex(output.Sha256), prefix + ".output.sha256", "expected a lower-case SHA-256.");
            RequiredCount(output.Bytes, prefix + ".output.bytes", 1);
            Require(output.Format == "SRS", prefix + ".output.format", "only SRS output is accepted.");
            Require(output.FormatVersion == 5, prefix + ".output.formatVersion", "only SRS version 5 is accepted.");
            Require(output.EncodingProfile == EncodingProfile, prefix + ".output.encodingProfile", "unexpected output profile.");
            int outputRules = RequiredCount(output.Rules, prefix + ".output.rules", 1);
            int outputConditions = RequiredCount(output.Conditions, prefix + ".output.conditions", 1);
            int outputEntries = RequiredCount(output.Entries, prefix + ".output.entries", 1);

            Require(sourceRules == outputRules, prefix + ".output.rules", "source and output rule counts differ.");
            Require(sourceConditions == outputConditions, prefix + ".output.conditions", "source and output condition counts differ.");
            Require(sourceEntries == outputEntries, prefix + ".output.entries", "source and output entry counts differ.");

            sumRules += outputRules;
            sumConditions += outputConditions;
            sumEntries += outputEntries;
            sumManifestEntries += sourceManifestEntries;
            sumSingleValueFieldsNormalized += sourceNormalized;
            sumOutputBytes += output.Bytes!.Value;
            sumDomain += sourceDomain;
            sumDomainSuffix += sourceDomainSuffix;
            sumDomainKeyword += sourceDomainKeyword;
            sumDomainRegex += sourceDomainRegex;
            sumIpCidr += sourceIpCidr;
        }

        Require(sumRules == totalRules, "totals.rules", "totals.rules does not equal the sum of set output rules.");
        Require(sumConditions == totalConditions, "totals.conditions", "totals.conditions does not equal the sum of set conditions.");
        Require(sumEntries == totalEntries, "totals.entries", "totals.entries does not equal the sum of set entries.");
        Require(sumManifestEntries == totalManifestEntries, "totals.manifestEntries", "manifest entry total mismatch.");
        Require(sumSingleValueFieldsNormalized == totalSingleValueFieldsNormalized, "totals.singleValueFieldsNormalized", "normalized field total mismatch.");
        Require(sumOutputBytes == totalOutputBytes, "totals.outputBytes", "totals.outputBytes does not equal the sum of set output sizes.");
        Require(sumDomain == totalDomain, "totals.entriesByKind.domain", "domain entry total mismatch.");
        Require(sumDomainSuffix == totalDomainSuffix, "totals.entriesByKind.domainSuffix", "domain suffix total mismatch.");
        Require(sumDomainKeyword == totalDomainKeyword, "totals.entriesByKind.domainKeyword", "domain keyword total mismatch.");
        Require(sumDomainRegex == totalDomainRegex, "totals.entriesByKind.domainRegex", "domain regex total mismatch.");
        Require(sumIpCidr == totalIpCidr, "totals.entriesByKind.ipCidr", "IP CIDR total mismatch.");
    }

    private sealed class ManifestDocument
    {
        [JsonPropertyName("format")] public string? Format { get; init; }
        [JsonPropertyName("formatVersion")] public int? FormatVersion { get; init; }
        [JsonPropertyName("stage")] public string? Stage { get; init; }
        [JsonPropertyName("generator")] public GeneratorDocument? Generator { get; init; }
        [JsonPropertyName("source")] public SourceDocument? Source { get; init; }
        [JsonPropertyName("attribution")] public AttributionDocument? Attribution { get; init; }
        [JsonPropertyName("totals")] public TotalsDocument? Totals { get; init; }
        [JsonPropertyName("sets")] public RuleSetDocument?[]? Sets { get; init; }
    }

    private sealed class GeneratorDocument
    {
        [JsonPropertyName("name")] public string? Name { get; init; }
        [JsonPropertyName("version")] public string? Version { get; init; }
        [JsonPropertyName("encodingProfile")] public string? EncodingProfile { get; init; }
        [JsonPropertyName("codeIdentity")] public string? CodeIdentity { get; init; }
    }

    private sealed class SourceDocument
    {
        [JsonPropertyName("provider")] public string? Provider { get; init; }
        [JsonPropertyName("releaseLabel")] public string? ReleaseLabel { get; init; }
        [JsonPropertyName("releaseUrl")] public string? ReleaseUrl { get; init; }
        [JsonPropertyName("manifestPath")] public string? ManifestPath { get; init; }
        [JsonPropertyName("manifestSha256")] public string? ManifestSha256 { get; init; }
        [JsonPropertyName("manifestFormatVersion")] public int? ManifestFormatVersion { get; init; }
        [JsonPropertyName("generatedAt")] public string? GeneratedAt { get; init; }
        [JsonPropertyName("license")] public ArtifactDocument? License { get; init; }
        [JsonPropertyName("notice")] public ArtifactDocument? Notice { get; init; }
        [JsonPropertyName("releaseMetadata")] public ArtifactDocument? ReleaseMetadata { get; init; }
    }

    private sealed class ArtifactDocument
    {
        [JsonPropertyName("path")] public string? Path { get; init; }
        [JsonPropertyName("sha256")] public string? Sha256 { get; init; }
        [JsonPropertyName("bytes")] public int? Bytes { get; init; }
    }

    private sealed class AttributionDocument
    {
        [JsonPropertyName("copyrightNotice")] public string? CopyrightNotice { get; init; }
        [JsonPropertyName("licensePath")] public string? LicensePath { get; init; }
        [JsonPropertyName("licenseSha256")] public string? LicenseSha256 { get; init; }
        [JsonPropertyName("noticePath")] public string? NoticePath { get; init; }
        [JsonPropertyName("noticeSha256")] public string? NoticeSha256 { get; init; }
    }

    private sealed class TotalsDocument
    {
        [JsonPropertyName("sets")] public int? Sets { get; init; }
        [JsonPropertyName("rules")] public int? Rules { get; init; }
        [JsonPropertyName("conditions")] public int? Conditions { get; init; }
        [JsonPropertyName("entries")] public int? Entries { get; init; }
        [JsonPropertyName("manifestEntries")] public int? ManifestEntries { get; init; }
        [JsonPropertyName("entriesByKind")] public EntriesByKindDocument? EntriesByKind { get; init; }
        [JsonPropertyName("singleValueFieldsNormalized")] public int? SingleValueFieldsNormalized { get; init; }
        [JsonPropertyName("distinctEntries")] public int? DistinctEntries { get; init; }
        [JsonPropertyName("outputBytes")] public int? OutputBytes { get; init; }
    }

    private sealed class EntriesByKindDocument
    {
        [JsonPropertyName("domain")] public int? Domain { get; init; }
        [JsonPropertyName("domainSuffix")] public int? DomainSuffix { get; init; }
        [JsonPropertyName("domainKeyword")] public int? DomainKeyword { get; init; }
        [JsonPropertyName("domainRegex")] public int? DomainRegex { get; init; }
        [JsonPropertyName("ipCidr")] public int? IpCidr { get; init; }
    }

    private sealed class RuleSetDocument
    {
        [JsonPropertyName("id")] public string? Id { get; init; }
        [JsonPropertyName("source")] public SourceRuleSetDocument? Source { get; init; }
        [JsonPropertyName("output")] public OutputRuleSetDocument? Output { get; init; }
    }

    private sealed class SourceRuleSetDocument
    {
        [JsonPropertyName("path")] public string? Path { get; init; }
        [JsonPropertyName("sha256")] public string? Sha256 { get; init; }
        [JsonPropertyName("bytes")] public int? Bytes { get; init; }
        [JsonPropertyName("formatVersion")] public int? FormatVersion { get; init; }
        [JsonPropertyName("rules")] public int? Rules { get; init; }
        [JsonPropertyName("conditions")] public int? Conditions { get; init; }
        [JsonPropertyName("entries")] public int? Entries { get; init; }
        [JsonPropertyName("entriesByKind")] public EntriesByKindDocument? EntriesByKind { get; init; }
        [JsonPropertyName("singleValueFieldsNormalized")] public int? SingleValueFieldsNormalized { get; init; }
        [JsonPropertyName("distinctEntries")] public int? DistinctEntries { get; init; }
        [JsonPropertyName("manifestEntries")] public int? ManifestEntries { get; init; }
    }

    private sealed class OutputRuleSetDocument
    {
        [JsonPropertyName("path")] public string? Path { get; init; }
        [JsonPropertyName("sha256")] public string? Sha256 { get; init; }
        [JsonPropertyName("bytes")] public int? Bytes { get; init; }
        [JsonPropertyName("format")] public string? Format { get; init; }
        [JsonPropertyName("formatVersion")] public int? FormatVersion { get; init; }
        [JsonPropertyName("rules")] public int? Rules { get; init; }
        [JsonPropertyName("conditions")] public int? Conditions { get; init; }
        [JsonPropertyName("entries")] public int? Entries { get; init; }
        [JsonPropertyName("encodingProfile")] public string? EncodingProfile { get; init; }
    }
}
