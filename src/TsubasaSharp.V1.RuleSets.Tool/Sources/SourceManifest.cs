using System.Globalization;
using System.Text.Json;

namespace TsubasaSharp.V1.RuleSets.Tool.Sources;

internal sealed record SourceManifestSet(string Id, long Entries, string JsonSha256);

internal sealed record SourceManifest(int FormatVersion, string GeneratedAt, IReadOnlyList<SourceManifestSet> Sets);

/// <summary>
/// Strict reader for the pinned source bundle manifest. It extracts only the set identifiers,
/// expected entry counts, and declared source JSON hashes. Non-JSON assets are never opened.
/// </summary>
internal static class SourceManifestReader
{
    private const string Context = "source manifest";

    public static SourceManifest Parse(ReadOnlyMemory<byte> utf8)
    {
        using var json = JsonSupport.ParseStrict(utf8, Context);
        var root = json.RootElement;
        JsonSupport.ExpectObject(root, "$", Context);
        JsonSupport.ExpectUniqueNames(root, "$", Context);
        foreach (var property in root.EnumerateObject())
        {
            if (property.Name is not ("version" or "generatedAt" or "formats" or "sets"))
            {
                throw JsonSupport.Error(Context, "$", "unknown property '" + property.Name + "'");
            }
        }

        var version = JsonSupport.RequireInt32(JsonSupport.Require(root, "version", "$", Context), "$.version", Context);
        if (version != 1)
        {
            throw JsonSupport.Error(Context, "$.version", "unsupported source manifest version " + version.ToString(CultureInfo.InvariantCulture));
        }

        var generatedAt = JsonSupport.RequireString(JsonSupport.Require(root, "generatedAt", "$", Context), "$.generatedAt", Context);
        if (string.IsNullOrWhiteSpace(generatedAt) ||
            !DateTimeOffset.TryParse(generatedAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _))
        {
            throw JsonSupport.Error(Context, "$.generatedAt", "must be an ISO 8601 timestamp string");
        }

        var formatsElement = JsonSupport.Require(root, "formats", "$", Context);
        if (formatsElement.ValueKind != JsonValueKind.Array)
        {
            throw JsonSupport.Error(Context, "$.formats", "must be a JSON array");
        }

        var formats = new HashSet<string>(StringComparer.Ordinal);
        var formatIndex = 0;
        foreach (var formatElement in formatsElement.EnumerateArray())
        {
            var formatPath = "$.formats[" + formatIndex.ToString(CultureInfo.InvariantCulture) + "]";
            formatIndex++;
            if (formatElement.ValueKind != JsonValueKind.String)
            {
                throw JsonSupport.Error(Context, formatPath, "must be a JSON string");
            }

            var format = formatElement.GetString()!;
            if (string.IsNullOrWhiteSpace(format))
            {
                throw JsonSupport.Error(Context, formatPath, "must not be empty or whitespace");
            }

            if (!formats.Add(format))
            {
                throw JsonSupport.Error(Context, formatPath, "duplicate format '" + format + "'");
            }
        }

        if (!formats.Contains("json"))
        {
            throw JsonSupport.Error(Context, "$.formats", "must advertise the json format");
        }

        var setsElement = JsonSupport.Require(root, "sets", "$", Context);
        if (setsElement.ValueKind != JsonValueKind.Array)
        {
            throw JsonSupport.Error(Context, "$.sets", "must be a JSON array");
        }

        if (setsElement.GetArrayLength() == 0)
        {
            throw JsonSupport.Error(Context, "$.sets", "must not be empty");
        }

        var sets = new List<SourceManifestSet>(setsElement.GetArrayLength());
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var setIndex = 0;
        foreach (var setElement in setsElement.EnumerateArray())
        {
            var setPath = "$.sets[" + setIndex.ToString(CultureInfo.InvariantCulture) + "]";
            setIndex++;
            JsonSupport.ExpectObject(setElement, setPath, Context);
            JsonSupport.ExpectUniqueNames(setElement, setPath, Context);
            foreach (var property in setElement.EnumerateObject())
            {
                if (property.Name is not ("id" or "displayName" or "entries" or "sources" or "files"))
                {
                    throw JsonSupport.Error(Context, setPath, "unknown property '" + property.Name + "'");
                }
            }

            var id = JsonSupport.RequireString(JsonSupport.Require(setElement, "id", setPath, Context), setPath + ".id", Context);
            if (!SetIdSyntax.IsValid(id))
            {
                throw JsonSupport.Error(Context, setPath + ".id", "invalid set identifier");
            }

            if (!seenIds.Add(id))
            {
                throw JsonSupport.Error(Context, setPath + ".id", "duplicate set identifier '" + id + "'");
            }

            var displayName = JsonSupport.RequireString(JsonSupport.Require(setElement, "displayName", setPath, Context), setPath + ".displayName", Context);
            if (string.IsNullOrWhiteSpace(displayName))
            {
                throw JsonSupport.Error(Context, setPath + ".displayName", "must not be empty or whitespace");
            }

            var entries = JsonSupport.RequireInt64(JsonSupport.Require(setElement, "entries", setPath, Context), setPath + ".entries", Context);
            if (entries < 0)
            {
                throw JsonSupport.Error(Context, setPath + ".entries", "must not be negative");
            }

            var sources = JsonSupport.RequireInt32(JsonSupport.Require(setElement, "sources", setPath, Context), setPath + ".sources", Context);
            if (sources < 0)
            {
                throw JsonSupport.Error(Context, setPath + ".sources", "must not be negative");
            }

            var filesElement = JsonSupport.Require(setElement, "files", setPath, Context);
            JsonSupport.ExpectObject(filesElement, setPath + ".files", Context);
            JsonSupport.ExpectUniqueNames(filesElement, setPath + ".files", Context);
            foreach (var fileProperty in filesElement.EnumerateObject())
            {
                var filePath = setPath + ".files." + fileProperty.Name;
                if (fileProperty.Value.ValueKind != JsonValueKind.Object)
                {
                    throw JsonSupport.Error(Context, filePath, "must be a JSON object");
                }

                ValidateHashObject(fileProperty.Value, filePath);
            }

            if (!filesElement.TryGetProperty("json", out var jsonFile))
            {
                throw JsonSupport.Error(Context, setPath + ".files", "missing required property 'json'");
            }

            var jsonSha256 = JsonSupport.RequireString(JsonSupport.Require(jsonFile, "sha256", setPath + ".files.json", Context), setPath + ".files.json.sha256", Context);
            if (!Sha256Syntax.IsLowerHex(jsonSha256))
            {
                throw JsonSupport.Error(Context, setPath + ".files.json.sha256", "must be a lowercase 64-character SHA-256 digest");
            }

            sets.Add(new SourceManifestSet(id, entries, jsonSha256));
        }

        return new SourceManifest(version, generatedAt, sets.ToArray());
    }

    private static void ValidateHashObject(JsonElement element, string path)
    {
        JsonSupport.ExpectUniqueNames(element, path, Context);
        foreach (var property in element.EnumerateObject())
        {
            if (property.Name != "sha256")
            {
                throw JsonSupport.Error(Context, path, "unknown property '" + property.Name + "'");
            }
        }

        var hash = JsonSupport.RequireString(JsonSupport.Require(element, "sha256", path, Context), path + ".sha256", Context);
        if (!Sha256Syntax.IsLowerHex(hash))
        {
            throw JsonSupport.Error(Context, path + ".sha256", "must be a lowercase 64-character SHA-256 digest");
        }
    }
}
