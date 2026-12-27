using System.Buffers;
using System.Globalization;
using System.Text.Json;
using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.Sources;

namespace TsubasaSharp.V1.RuleSets.Tool.Pipeline;

/// <summary>Deterministic writer for the generated RuleDocument bundle manifest.</summary>
internal static class RuleDocumentManifestJson
{
    public static byte[] Write(
        string releaseLabel,
        string sourceManifestSha256,
        SourceManifest sourceManifest,
        IReadOnlyList<RuleDocumentSetBuildResult> sets)
    {
        ArgumentNullException.ThrowIfNull(sourceManifest);
        ArgumentNullException.ThrowIfNull(sets);
        var totals = ComputeTotals(sets);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("format", RuleFormatProfile.ManifestFormatName);
            writer.WriteNumber("formatVersion", RuleFormatProfile.ManifestFormatVersion);
            writer.WriteString("stage", RuleFormatProfile.ManifestStage);

            writer.WriteStartObject("generator");
            writer.WriteString("name", ToolInfo.Name);
            writer.WriteString("version", ToolInfo.Version);
            writer.WriteEndObject();

            writer.WriteStartObject("source");
            writer.WriteString("releaseLabel", releaseLabel);
            writer.WriteString("manifestPath", RuleFormatProfile.ManifestFileName);
            writer.WriteString("manifestSha256", sourceManifestSha256);
            writer.WriteNumber("manifestFormatVersion", sourceManifest.FormatVersion);
            writer.WriteString("manifestGeneratedAt", sourceManifest.GeneratedAt);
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
            writer.WriteEndObject();

            writer.WriteStartArray("sets");
            foreach (var set in sets)
            {
                writer.WriteStartObject();
                writer.WriteString("id", set.Id);
                writer.WriteStartObject("source");
                writer.WriteString("path", set.SourceFileName);
                writer.WriteString("sha256", set.SourceSha256);
                writer.WriteNumber("bytes", set.SourceBytes.LongLength);
                writer.WriteNumber("formatVersion", set.Document.SourceFormatVersion);
                WriteStatistics(writer, set.Statistics);
                writer.WriteNumber("manifestEntries", set.SourceSet.Entries);
                writer.WriteEndObject();
                writer.WriteStartObject("document");
                writer.WriteString("path", RuleFormatProfile.DocumentDirectoryName + "/" + set.Id + ".json");
                writer.WriteString("sha256", set.DocumentSha256);
                writer.WriteNumber("bytes", set.DocumentBytes.LongLength);
                writer.WriteNumber("formatVersion", set.Document.FormatVersion);
                WriteStatistics(writer, set.Statistics);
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

    private static BundleTotals ComputeTotals(IReadOnlyList<RuleDocumentSetBuildResult> sets)
    {
        var rules = 0;
        var conditions = 0;
        var singleValueFieldsNormalized = 0;
        long entries = 0;
        long manifestEntries = 0;
        var entriesByKind = RuleConditionKindNames.All.ToDictionary(kind => kind, _ => 0L);
        var distinct = new HashSet<(RuleConditionKind Kind, string Value)>();
        foreach (var set in sets)
        {
            rules += set.Statistics.Rules;
            conditions += set.Statistics.Conditions;
            singleValueFieldsNormalized += set.Statistics.SingleValueFieldsNormalized;
            entries += set.Statistics.Entries;
            manifestEntries += set.SourceSet.Entries;
            foreach (var kind in RuleConditionKindNames.All)
            {
                entriesByKind[kind] += set.Statistics.EntriesByKind[kind];
            }

            foreach (var rule in set.Document.Rules)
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

        return new BundleTotals(
            sets.Count,
            rules,
            conditions,
            entries,
            manifestEntries,
            entriesByKind,
            singleValueFieldsNormalized,
            distinct.Count);
    }

    private sealed record BundleTotals(
        int Sets,
        int Rules,
        int Conditions,
        long Entries,
        long ManifestEntries,
        IReadOnlyDictionary<RuleConditionKind, long> EntriesByKind,
        int SingleValueFieldsNormalized,
        long DistinctEntries);
}
