using System.Globalization;
using System.Text.Json;

namespace TsubasaSharp.V1.RuleSets.Update;

internal sealed class StrictJsonException : Exception
{
    public StrictJsonException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>Strict JSON primitives shared by manifest, envelope and state parsing.</summary>
internal static class StrictJson
{
    public static JsonDocument Parse(ReadOnlyMemory<byte> utf8)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(utf8, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 32,
            });
        }
        catch (JsonException ex) { throw new StrictJsonException("Malformed JSON.", ex); }

        try
        {
            RejectDuplicateProperties(document.RootElement);
            return document;
        }
        catch
        {
            document.Dispose();
            throw;
        }
    }

    private static void RejectDuplicateProperties(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name)) throw new StrictJsonException("Duplicate JSON property.");
                    RejectDuplicateProperties(property.Value);
                }
                break;
            }
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray()) RejectDuplicateProperties(item);
                break;
        }
    }

    public static void RequireObject(JsonElement element, string context)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new StrictJsonException(context + " must be a JSON object.");
    }

    public static void RequireOnlyFields(JsonElement element, params string[] allowed)
    {
        RequireObject(element, "Value");
        bool[] seen = new bool[allowed.Length];
        foreach (JsonProperty property in element.EnumerateObject())
        {
            int index = Array.IndexOf(allowed, property.Name);
            if (index < 0) throw new StrictJsonException("Unknown JSON field '" + Short(property.Name) + "'.");
            seen[index] = true;
        }
        for (int i = 0; i < allowed.Length; i++)
        {
            if (!seen[i]) throw new StrictJsonException("Missing JSON field '" + allowed[i] + "'.");
        }
    }

    public static JsonElement Property(JsonElement parent, string name)
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(name, out JsonElement value))
            throw new StrictJsonException("Missing JSON field '" + name + "'.");
        return value;
    }

    public static string String(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String) throw new StrictJsonException("JSON field must be a string.");
        return value.GetString() ?? throw new StrictJsonException("JSON string must not be null.");
    }

    public static string NonEmptyString(JsonElement value, int maxLength = 1024)
    {
        string text = String(value);
        if (text.Length == 0 || text.Length > maxLength) throw new StrictJsonException("JSON string has an invalid length.");
        foreach (char c in text) if (char.IsControl(c)) throw new StrictJsonException("JSON string contains control characters.");
        return text;
    }

    public static long Int64(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long result)) throw new StrictJsonException("JSON field must be a signed 64-bit integer.");
        return result;
    }

    public static int Int32(JsonElement value)
    {
        long result = Int64(value);
        if (result < int.MinValue || result > int.MaxValue) throw new StrictJsonException("JSON integer is outside the supported range.");
        return (int)result;
    }

    public static bool Bool(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => throw new StrictJsonException("JSON field must be a boolean."),
    };

    public static string Sha256Hex(JsonElement value)
    {
        string text = String(value);
        if (text.Length != 64) throw new StrictJsonException("SHA-256 field must be 64 lowercase hexadecimal characters.");
        foreach (char c in text)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) throw new StrictJsonException("SHA-256 field must be 64 lowercase hexadecimal characters.");
        }
        return text;
    }

    public static DateTimeOffset Timestamp(JsonElement value, bool allowFraction = true)
    {
        string text = String(value);
        string[] formats = allowFraction ? ["yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"] : ["yyyy-MM-dd'T'HH:mm:ss'Z'"];
        if (!DateTimeOffset.TryParseExact(text, formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset result))
            throw new StrictJsonException("JSON timestamp must be RFC 3339 in UTC with a trailing Z.");
        return result;
    }

    public static string FormatTimestamp(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);

    public static string Short(string? value, int max = 48) => value is null ? "" : value.Length <= max ? value : value[..max] + "...";
}
