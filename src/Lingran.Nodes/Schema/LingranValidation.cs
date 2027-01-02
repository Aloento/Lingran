using System.Collections.ObjectModel;
using System.Net;
using System.Text;

namespace Lingran.Nodes;

internal static class LingranValidation
{
    public static LingranFormatException Error(string code, string path) => new(code, path);

    public static string NormalizeId(string? value, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Length == 0) throw Error("empty_field", path);
        if (value.Length > LingranLimits.MaxIdLength) throw Error("field_too_long", path);
        for (int index = 0; index < value.Length; index++)
        {
            char c = value[index];
            bool allowed = c is >= 'a' and <= 'z' or >= '0' and <= '9'
                || (index > 0 && c is '-' or '_' or '.');
            if (!allowed) throw Error("invalid_id", path);
        }

        return value;
    }

    public static string NormalizeDisplayName(string? value, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Length == 0) throw Error("empty_field", path);
        if (value.Length > LingranLimits.MaxDisplayNameLength) throw Error("field_too_long", path);
        if (!IsTrimmedPrintableText(value)) throw Error("invalid_text", path);
        return value;
    }

    public static string NormalizeOptionalShortText(string? value, int maxLength, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Length == 0) throw Error("empty_field", path);
        if (value.Length > maxLength) throw Error("field_too_long", path);
        if (!IsTrimmedPrintableText(value)) throw Error("invalid_text", path);
        return value;
    }

    public static string NormalizeHost(string? value, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Length == 0) throw Error("empty_field", path);
        if (value.Length > LingranLimits.MaxHostLength) throw Error("field_too_long", path);
        if (value != value.Trim() || HasControlOrSeparator(value)) throw Error("invalid_host", path);
        if (value.Contains('%') || value.Contains('[') || value.Contains(']')) throw Error("invalid_host", path);

        if (value.Contains(':') || value.Count(c => c == '.') == 3)
        {
            if (IPAddress.TryParse(value, out IPAddress? address))
            {
                return address.ToString();
            }
        }

        string host = value.EndsWith('.', StringComparison.Ordinal) ? value[..^1] : value;
        if (host.Length == 0 || host.Length > LingranLimits.MaxHostLength) throw Error("invalid_host", path);
        foreach (string label in host.Split('.'))
        {
            if (label.Length is 0 or > 63) throw Error("invalid_host", path);
            if (label[0] == '-' || label[^1] == '-') throw Error("invalid_host", path);
            foreach (char c in label)
            {
                if (!(c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-'))
                {
                    throw Error("invalid_host", path);
                }
            }
        }

        return host.ToLowerInvariant();
    }

    public static int NormalizePort(int? value, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Value is < 1 or > 65535) throw Error("invalid_port", path);
        return value.Value;
    }

    public static IReadOnlyList<string> NormalizeCarriers(IReadOnlyList<string>? values, string path)
    {
        if (values is null || values.Count == 0) return ReadOnlyCollection<string>.Empty;
        if (values.Count > LingranLimits.MaxCarriers) throw Error("too_many_items", path);
        var result = new string[values.Count];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < values.Count; index++)
        {
            string? raw = values[index];
            if (raw is null) throw Error("null_item", $"{path}[{index}]");
            string normalized = raw.ToLowerInvariant();
            if (normalized.Length is 0 or > LingranLimits.MaxCarrierNameLength) throw Error("invalid_carrier", $"{path}[{index}]");
            for (int i = 0; i < normalized.Length; i++)
            {
                char c = normalized[i];
                bool allowed = c is >= 'a' and <= 'z' or >= '0' and <= '9'
                    || (i > 0 && c is '-' or '_' or '.');
                if (!allowed) throw Error("invalid_carrier", $"{path}[{index}]");
            }

            if (!seen.Add(normalized)) throw Error("duplicate_carrier", $"{path}[{index}]");
            result[index] = normalized;
        }

        return Array.AsReadOnly(result);
    }

    public static string NormalizePolicyRevision(string? value, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Length == 0) throw Error("empty_field", path);
        if (value.Length > LingranLimits.MaxPolicyRevisionLength) throw Error("field_too_long", path);
        if (!IsTrimmedPrintableText(value)) throw Error("invalid_text", path);
        return value;
    }

    public static string NormalizeSha256Hex(string? value, string path)
    {
        if (value is null) throw Error("missing_field", path);
        if (value.Length != 64) throw Error("invalid_sha256", path);
        foreach (char c in value)
        {
            if (!Uri.IsHexDigit(c)) throw Error("invalid_sha256", path);
        }

        return value.ToLowerInvariant();
    }

    private static bool IsTrimmedPrintableText(string value)
    {
        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1])) return false;
        return !HasControlOrSeparator(value);
    }

    private static bool HasControlOrSeparator(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char c = value[index];
            if (char.IsControl(c) || c is '\u2028' or '\u2029') return true;
            if (char.IsHighSurrogate(c))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1])) return true;
                index++;
            }
            else if (char.IsLowSurrogate(c))
            {
                return true;
            }
        }

        return false;
    }
}
