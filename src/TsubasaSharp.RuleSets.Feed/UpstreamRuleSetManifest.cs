using System.Text.Json;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

internal sealed record UpstreamRuleSet(string Id, string DisplayName, long Entries, long Sources, string JsonSha256);

internal sealed record UpstreamRuleSetManifest(string GeneratedAt, IReadOnlyList<string> Formats, IReadOnlyList<UpstreamRuleSet> Sets);

/// <summary>
/// Strict reader for the public upstream manifest. Only the documented json source is ever consumed;
/// every other format is ignored. Unknown fields, duplicate properties and a missing json source are rejected.
/// </summary>
internal static class UpstreamRuleSetManifestParser
{
    public static UpstreamRuleSetManifest Parse(ReadOnlyMemory<byte> utf8)
    {
        JsonDocument document;
        try { document = StrictJson.Parse(utf8); }
        catch (StrictJsonException ex)
        {
            throw new RuleSetFeedException(RuleSetFeedReason.InvalidManifest, "Upstream manifest is malformed: " + ex.Message, ex);
        }

        using (document)
        {
            try { return ParseRoot(document.RootElement); }
            catch (StrictJsonException ex)
            {
                throw new RuleSetFeedException(RuleSetFeedReason.InvalidManifest, "Upstream manifest is malformed: " + ex.Message, ex);
            }
        }
    }

    private static UpstreamRuleSetManifest ParseRoot(JsonElement root)
    {
        StrictJson.RequireOnlyFields(root, "version", "generatedAt", "formats", "sets");
        if (StrictJson.Int32(StrictJson.Property(root, "version")) != 1)
            throw new RuleSetFeedException(RuleSetFeedReason.UnsupportedFormat, "Upstream manifest version is not supported.");

        string generatedAt = StrictJson.String(StrictJson.Property(root, "generatedAt"));
        StrictJson.Timestamp(StrictJson.Property(root, "generatedAt"));

        JsonElement formatsValue = StrictJson.Property(root, "formats");
        if (formatsValue.ValueKind != JsonValueKind.Array) throw new StrictJsonException("Field 'formats' must be an array.");
        if (formatsValue.GetArrayLength() > 64) throw new StrictJsonException("Too many upstream formats.");
        var formats = new List<string>();
        var formatSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement formatValue in formatsValue.EnumerateArray())
        {
            string format = StrictJson.NonEmptyString(formatValue, 32);
            if (!formatSet.Add(format)) throw new StrictJsonException("Upstream formats must be unique.");
            formats.Add(format);
        }
        if (!formatSet.Contains("json"))
            throw new RuleSetFeedException(RuleSetFeedReason.UnsupportedFormat, "Upstream manifest does not publish JSON sources; legacy binary rule sets are never loaded.");

        JsonElement setsValue = StrictJson.Property(root, "sets");
        if (setsValue.ValueKind != JsonValueKind.Array) throw new StrictJsonException("Field 'sets' must be an array.");
        if (setsValue.GetArrayLength() != RuleSetCatalog.ExpectedSetCount)
            throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Upstream manifest must contain exactly the fixed 16 rule set ids.");

        var sets = new List<UpstreamRuleSet>(RuleSetCatalog.ExpectedSetCount);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement setValue in setsValue.EnumerateArray())
        {
            StrictJson.RequireOnlyFields(setValue, "id", "displayName", "entries", "sources", "files");
            string id = StrictJson.NonEmptyString(StrictJson.Property(setValue, "id"), 100);
            string displayName = StrictJson.NonEmptyString(StrictJson.Property(setValue, "displayName"), 200);
            long entries = StrictJson.Int64(StrictJson.Property(setValue, "entries"));
            long sources = StrictJson.Int64(StrictJson.Property(setValue, "sources"));
            if (entries < 0 || sources < 0) throw new StrictJsonException("Upstream set counters must not be negative.");
            if (!ids.Add(id)) throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Upstream manifest contains a duplicate rule set id.");

            JsonElement filesValue = StrictJson.Property(setValue, "files");
            StrictJson.RequireObject(filesValue, "Upstream set files");
            string? jsonSha256 = null;
            foreach (JsonProperty file in filesValue.EnumerateObject())
            {
                if (file.Name.Length is 0 or > 32) throw new StrictJsonException("Upstream file format name is invalid.");
                foreach (char c in file.Name)
                {
                    if (char.IsControl(c)) throw new StrictJsonException("Upstream file format name is invalid.");
                }
                StrictJson.RequireOnlyFields(file.Value, "sha256");
                string hash = StrictJson.Sha256Hex(StrictJson.Property(file.Value, "sha256"));
                if (file.Name == "json") jsonSha256 = hash;
            }
            if (jsonSha256 is null)
                throw new RuleSetFeedException(RuleSetFeedReason.UnsupportedFormat, "An upstream rule set has no supported json source; legacy binary rule sets are never loaded.");

            sets.Add(new UpstreamRuleSet(id, displayName, entries, sources, jsonSha256));
        }

        var expected = new HashSet<string>(StringComparer.Ordinal);
        foreach (string expectedId in RuleSetCatalog.SetIds) expected.Add(expectedId);
        if (!expected.SetEquals(ids))
            throw new RuleSetFeedException(RuleSetFeedReason.SetCatalogMismatch, "Upstream manifest does not contain exactly the fixed 16 rule set ids.");

        return new UpstreamRuleSetManifest(generatedAt, formats, sets);
    }
}
