using System.Text.Json;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class JsonSupport
{
    public static JsonDocument ParseStrict(ReadOnlyMemory<byte> utf8, string context)
    {
        try
        {
            return JsonDocument.Parse(utf8, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });
        }
        catch (JsonException ex)
        {
            throw new RuleFormatException(context + ": invalid JSON: " + ex.Message);
        }
    }

    public static void ExpectObject(JsonElement element, string path, string context)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw Error(context, path, "must be a JSON object");
        }
    }

    public static void ExpectUniqueNames(JsonElement element, string path, string context)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!names.Add(property.Name))
            {
                throw Error(context, path, "duplicate property '" + property.Name + "'");
            }
        }
    }

    public static JsonElement Require(JsonElement obj, string name, string path, string context)
    {
        if (!obj.TryGetProperty(name, out var value))
        {
            throw Error(context, path, "missing required property '" + name + "'");
        }

        return value;
    }

    public static int RequireInt32(JsonElement element, string path, string context)
    {
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out var value))
        {
            throw Error(context, path, "must be a 32-bit integer");
        }

        return value;
    }

    public static long RequireInt64(JsonElement element, string path, string context)
    {
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt64(out var value))
        {
            throw Error(context, path, "must be a 64-bit integer");
        }

        return value;
    }

    public static string RequireString(JsonElement element, string path, string context)
    {
        if (element.ValueKind != JsonValueKind.String)
        {
            throw Error(context, path, "must be a JSON string");
        }

        return element.GetString()!;
    }

    public static RuleFormatException Error(string context, string path, string message) =>
        new(context + ": " + path + ": " + message);
}
