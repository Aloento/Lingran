using System.Buffers;
using System.Text.Json;
using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>Deterministic manifest for the canonical v5 data bundle; contains no local paths or build clock time.</summary>
internal static class V5ManifestJson
{
    public const string FormatName = "tsubasa.ruleset-v5-manifest";
    public const int FormatVersion = 1;
    public const string Stage = "canonical-srs-v5";

    public static byte[] Write(V5BundleResult bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        var totals = ComputeTotals(bundle.Sets);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("format", FormatName);
            writer.WriteNumber("formatVersion", FormatVersion);
            writer.WriteString("stage", Stage);

            writer.WriteStartObject("generator");
            writer.WriteString("name", ToolInfo.Name);
            writer.WriteString("version", ToolInfo.Version);
            writer.WriteString("encodingProfile", SrsV5Encoder.EncodingProfile);
            writer.WriteString("codeIdentity", ToolInfo.Name + "/" + ToolInfo.Version + ":" + SrsV5Encoder.EncodingProfile);
            writer.WriteEndObject();

            writer.WriteStartObject("source");
            writer.WriteString("provider", bundle.Pin.Provider);
            writer.WriteString("releaseLabel", bundle.Pin.ReleaseLabel);
            writer.WriteString("releaseUrl", bundle.Pin.ReleaseUrl);
            writer.WriteString("manifestPath", RuleFormatProfile.ManifestFileName);
            writer.WriteString("manifestSha256", bundle.Pin.ManifestSha256);
            writer.WriteNumber("manifestFormatVersion", 1);
            writer.WriteString("generatedAt", bundle.Pin.ManifestGeneratedAt);
            WriteBinding(writer, "license", "LICENSE", bundle.Pin.LicenseSha256, bundle.LicenseBytes.LongLength);
            WriteBinding(writer, "notice", "NOTICE.md", bundle.Pin.NoticeSha256, bundle.NoticeBytes.LongLength);
            WriteBinding(writer, "releaseMetadata", bundle.Pin.ReleaseMetadataFileName, bundle.Pin.ReleaseMetadataSha256, bundle.ReleaseMetadataBytes.LongLength);
            writer.WriteEndObject();

            writer.WriteStartObject("attribution");
            writer.WriteString("copyrightNotice", "Copyright (c) 2026 AirLane");
            writer.WriteString("licensePath", "LICENSE");
            writer.WriteString("licenseSha256", bundle.Pin.LicenseSha256);
            writer.WriteString("noticePath", "NOTICE.md");
            writer.WriteString("noticeSha256", bundle.Pin.NoticeSha256);
            writer.WriteEndObject();

            writer.WriteStartObject("totals");
            writer.WriteNumber("sets", totals.Sets);
            writer.WriteNumber("rules", totals.Rules);
            writer.WriteNumber("conditions", totals.Conditions);
            writer.WriteNumber("entries", totals.Entries);
            writer.WriteNumber("manifestEntries", totals.ManifestEntries);
            WriteEntriesByKind(writer, totals.EntriesByKind);
            writer.WriteNumber("singleValueFieldsNormalized", totals.SingleValueFieldsNormalized);
            writer.WriteNumber("distinctEntries", totals.DistinctEntries);
            writer.WriteNumber("outputBytes", totals.OutputBytes);
            writer.WriteEndObject();

            writer.WriteStartArray("sets");
            foreach (var set in bundle.Sets)
            {
                writer.WriteStartObject();
                writer.WriteString("id", set.Source.Id);
                writer.WriteStartObject("source");
                writer.WriteString("path", set.Source.SourceFileName);
                writer.WriteString("sha256", set.Source.SourceSha256);
                writer.WriteNumber("bytes", set.Source.SourceBytes.LongLength);
                writer.WriteNumber("formatVersion", set.Source.Document.SourceFormatVersion);
                WriteStatistics(writer, set.Source.Statistics);
                writer.WriteNumber("manifestEntries", set.Source.SourceSet.Entries);
                writer.WriteEndObject();
                writer.WriteStartObject("output");
                writer.WriteString("path", set.OutputPath);
                writer.WriteString("sha256", set.OutputSha256);
                writer.WriteNumber("bytes", set.OutputBytes.LongLength);
                writer.WriteString("format", "SRS");
                writer.WriteNumber("formatVersion", SrsV5Encoder.WireVersion);
                writer.WriteNumber("rules", set.Source.Statistics.Rules);
                writer.WriteNumber("conditions", set.Source.Statistics.Conditions);
                writer.WriteNumber("entries", set.Source.Statistics.Entries);
                writer.WriteString("encodingProfile", SrsV5Encoder.EncodingProfile);
                writer.WriteEndObject();
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        var payload = buffer.WrittenSpan;
        var result = new byte[payload.Length + 1];
        payload.CopyTo(result);
        result[^1] = (byte)'\n';
        return result;
    }

    private static void WriteBinding(Utf8JsonWriter writer, string propertyName, string path, string sha256, long bytes)
    {
        writer.WriteStartObject(propertyName);
        writer.WriteString("path", path);
        writer.WriteString("sha256", sha256);
        writer.WriteNumber("bytes", bytes);
        writer.WriteEndObject();
    }

    private static void WriteStatistics(Utf8JsonWriter writer, RuleDocumentStatistics statistics)
    {
        writer.WriteNumber("rules", statistics.Rules);
        writer.WriteNumber("conditions", statistics.Conditions);
        writer.WriteNumber("entries", statistics.Entries);
        WriteEntriesByKind(writer, statistics.EntriesByKind);
        writer.WriteNumber("singleValueFieldsNormalized", statistics.SingleValueFieldsNormalized);
        writer.WriteNumber("distinctEntries", statistics.DistinctEntries);
    }

    private static void WriteEntriesByKind(Utf8JsonWriter writer, IReadOnlyDictionary<RuleConditionKind, long> entriesByKind)
    {
        writer.WriteStartObject("entriesByKind");
        foreach (var kind in RuleConditionKindNames.All)
        {
            writer.WriteNumber(RuleConditionKindNames.ToJsonName(kind), entriesByKind[kind]);
        }

        writer.WriteEndObject();
    }

    private static Totals ComputeTotals(IReadOnlyList<V5SetBuildResult> sets)
    {
        var rules = 0;
        var conditions = 0;
        var singleValueFieldsNormalized = 0;
        long entries = 0;
        long manifestEntries = 0;
        long outputBytes = 0;
        var entriesByKind = RuleConditionKindNames.All.ToDictionary(kind => kind, _ => 0L);
        var distinct = new HashSet<(RuleConditionKind Kind, string Value)>();
        foreach (var set in sets)
        {
            var statistics = set.Source.Statistics;
            rules += statistics.Rules;
            conditions += statistics.Conditions;
            singleValueFieldsNormalized += statistics.SingleValueFieldsNormalized;
            entries += statistics.Entries;
            manifestEntries += set.Source.SourceSet.Entries;
            outputBytes += set.OutputBytes.LongLength;
            foreach (var kind in RuleConditionKindNames.All)
            {
                entriesByKind[kind] += statistics.EntriesByKind[kind];
            }

            foreach (var rule in set.Source.Document.Rules)
            {
                foreach (var condition in rule.AnyOf)
                {
                    foreach (var value in condition.Values)
                    {
                        distinct.Add((condition.Kind, value));
                    }
                }
            }
        }

        return new Totals(sets.Count, rules, conditions, entries, manifestEntries, entriesByKind, singleValueFieldsNormalized, distinct.Count, outputBytes);
    }

    private sealed record Totals(
        int Sets,
        int Rules,
        int Conditions,
        long Entries,
        long ManifestEntries,
        IReadOnlyDictionary<RuleConditionKind, long> EntriesByKind,
        int SingleValueFieldsNormalized,
        long DistinctEntries,
        long OutputBytes);
}
