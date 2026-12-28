using System.Buffers;
using System.Text.Json;
using TsubasaSharp.RuleSets.Tool;
using TsubasaSharp.RuleSets.Tool.Pipeline;
using TsubasaSharp.RuleSets.Tool.V5;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

internal sealed record RuleSetFeedConversion(
    byte[] UpdateManifestBytes,
    IReadOnlyDictionary<string, byte[]> Sets,
    string BundleManifestSha256,
    long TotalBytes,
    long TotalRules);

/// <summary>
/// Data-only adapter around the in-repo canonical v5 converter. It never reads upstream binary
/// .srs files and never executes rules, decoders, or downloaded code. All 16 JSON sources are
/// first checked by RuleDocumentPipeline and then encoded by SrsV5Encoder.
/// </summary>
internal static class RuleSetFeedConverter
{
    public static RuleSetFeedConversion Convert(
        byte[] manifestBytes,
        UpstreamRuleSetManifest manifest,
        IReadOnlyDictionary<string, byte[]> sourceBytes,
        string releaseTag,
        long bundleVersion,
        DateTimeOffset publishedAt,
        RuleSetFeedOptions options)
    {
        ArgumentNullException.ThrowIfNull(manifestBytes);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(sourceBytes);
        ArgumentNullException.ThrowIfNull(options);

        DirectoryInfo staging = Directory.CreateTempSubdirectory("TsubasaSharp-rules-feed-");
        try
        {
            File.WriteAllBytes(Path.Combine(staging.FullName, "manifest.json"), manifestBytes);
            foreach (UpstreamRuleSet set in manifest.Sets)
            {
                if (!sourceBytes.TryGetValue(set.Id, out byte[]? bytes))
                    throw new RuleSetFeedException(RuleSetFeedReason.InvalidRuleSet, "A verified upstream JSON source is missing before conversion.");
                File.WriteAllBytes(Path.Combine(staging.FullName, set.Id + ".json"), bytes);
            }

            RuleDocumentBundleResult bundle;
            try { bundle = RuleDocumentPipeline.Build(staging.FullName, releaseTag); }
            catch (RuleFormatException ex)
            {
                throw new RuleSetFeedException(
                    RuleSetFeedReason.UnsupportedFormat,
                    "Upstream JSON is outside the supported canonical v5 source profile: " + Safe(ex.Message, staging.FullName),
                    ex);
            }

            if (!string.Equals(bundle.SourceManifestSha256, FeedHex.Sha256(manifestBytes), StringComparison.Ordinal))
                throw new RuleSetFeedException(RuleSetFeedReason.InvalidManifest, "The source manifest hash changed while it was being converted.");
            if (bundle.Sets.Count != RuleSetCatalog.ExpectedSetCount)
                throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Canonical conversion did not produce the fixed 16-set catalog.");

            var byId = new Dictionary<string, RuleDocumentSetBuildResult>(StringComparer.Ordinal);
            foreach (RuleDocumentSetBuildResult set in bundle.Sets)
            {
                if (!RuleSetCatalog.IsExpected(set.Id) || !byId.TryAdd(set.Id, set))
                    throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Canonical conversion produced a set id outside the fixed catalog.");
            }

            var ordered = new List<(string Id, byte[] Bytes, int Rules)>(RuleSetCatalog.ExpectedSetCount);
            var setDictionary = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            long totalBytes = 0;
            long totalRules = 0;
            try
            {
                foreach (string id in RuleSetCatalog.SetIds)
                {
                    if (!byId.TryGetValue(id, out RuleDocumentSetBuildResult? set))
                        throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Canonical conversion is missing a set from the fixed catalog.");
                    if (set.Statistics.Rules <= 0)
                        throw new RuleSetFeedException(RuleSetFeedReason.EmptySet, "Canonical conversion produced an empty rule set.");

                    byte[] encoded;
                    try { encoded = SrsV5Encoder.Encode(set.Document); }
                    catch (RuleFormatException ex)
                    {
                        throw new RuleSetFeedException(
                            RuleSetFeedReason.UnsupportedFormat,
                            "Upstream JSON failed canonical v5 encoding for set '" + set.Id + "': " + Safe(ex.Message, staging.FullName),
                            ex);
                    }
                    if (encoded.LongLength == 0 || encoded.LongLength > options.MaxConvertedSetBytes)
                        throw new RuleSetFeedException(RuleSetFeedReason.SetTooLarge, "A converted v5 rule set exceeds the configured size limit.");
                    totalBytes = checked(totalBytes + encoded.LongLength);
                    totalRules = checked(totalRules + set.Statistics.Rules);
                    if (totalBytes > options.MaxTotalConvertedBytes)
                        throw new RuleSetFeedException(RuleSetFeedReason.TotalBytesExceeded, "The converted v5 bundle exceeds the configured total size limit.");

                    ordered.Add((id, encoded, set.Statistics.Rules));
                    setDictionary.Add(id, encoded);
                }
            }
            catch (OverflowException)
            {
                throw new RuleSetFeedException(RuleSetFeedReason.TotalBytesExceeded, "The converted v5 bundle totals overflow.");
            }

            if (ordered.Count != RuleSetCatalog.ExpectedSetCount)
                throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Canonical conversion did not cover the fixed catalog.");

            byte[] updateManifest = WriteUpdateManifest(options, bundleVersion, publishedAt, ordered, totalBytes, totalRules);
            RuleSetUpdateManifest parsed;
            try { parsed = RuleSetUpdateManifestParser.Parse(updateManifest); }
            catch (RuleSetUpdateFormatException ex)
            {
                throw new RuleSetFeedException(RuleSetFeedReasonMap.FromUpdate(ex.Reason), "Generated update manifest is invalid: " + ex.Message, ex);
            }
            if (parsed.Sets.Count != RuleSetCatalog.ExpectedSetCount || parsed.TotalBytes != totalBytes || parsed.TotalRules != totalRules)
                throw new RuleSetFeedException(RuleSetFeedReason.InvalidManifest, "Generated update manifest does not match the converted bundle.");

            return new RuleSetFeedConversion(updateManifest, setDictionary, FeedHex.Sha256(updateManifest), totalBytes, totalRules);
        }
        finally
        {
            try { staging.Delete(recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    internal static byte[] WriteUpdateManifest(
        RuleSetFeedOptions options,
        long bundleVersion,
        DateTimeOffset publishedAt,
        IReadOnlyList<(string Id, byte[] Bytes, int Rules)> sets,
        long totalBytes,
        long totalRules)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", RuleSetUpdateManifest.CurrentSchema);
            writer.WriteNumber("schemaVersion", RuleSetUpdateManifest.CurrentSchemaVersion);
            writer.WriteString("source", options.ExpectedSource);
            writer.WriteString("channel", options.ExpectedChannel);
            writer.WriteNumber("bundleVersion", bundleVersion);
            writer.WriteString("publishedAt", StrictJson.FormatTimestamp(publishedAt));
            writer.WriteString("minClientVersion", options.MinClientVersion);
            writer.WriteString("format", RuleSetUpdateManifest.RequiredFormat);
            writer.WriteNumber("formatVersion", RuleSetUpdateManifest.RequiredFormatVersion);
            writer.WriteString("encodingProfile", RuleSetUpdateManifest.RequiredEncodingProfile);
            writer.WriteNumber("totalBytes", totalBytes);
            writer.WriteNumber("totalRules", totalRules);
            writer.WriteStartArray("sets");
            foreach ((string id, byte[] bytes, int rules) in sets)
            {
                writer.WriteStartObject();
                writer.WriteString("id", id);
                writer.WriteString("file", RuleSetCatalog.FileNameFor(id));
                writer.WriteNumber("bytes", bytes.LongLength);
                writer.WriteString("sha256", FeedHex.Sha256(bytes));
                writer.WriteNumber("rules", rules);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteString("generator", options.Generator);
            writer.WriteString("license", options.License);
            writer.WriteEndObject();
        }

        byte[] result = new byte[buffer.WrittenCount + 1];
        buffer.WrittenSpan.CopyTo(result);
        result[^1] = (byte)'\n';
        return result;
    }

    private static string Safe(string message, string stagingPath)
    {
        string text = message.Replace(stagingPath, "<staging>", StringComparison.OrdinalIgnoreCase);
        if (text.Length > 400) text = text[..400];
        char[] chars = text.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            if (char.IsControl(chars[i])) chars[i] = ' ';
        }
        return new string(chars);
    }
}
