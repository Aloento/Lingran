using System.Globalization;
using System.Text;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

internal enum GnomeValueType
{
    Bool,
    String,
    Port,
    StringArray,
    Mode,
}

internal readonly record struct GnomeField(string Schema, string Key, GnomeValueType Type);

/// <summary>
/// Shared, pure syntax for the nine GNOME proxy fields. The planner emits bare values
/// (host, port, mode, false) while gsettings get returns quoted variants. Both normalize to the
/// canonical token that this library passes to gsettings set.
/// </summary>
internal static class GnomeSettings
{
    internal static readonly IReadOnlyList<GnomeField> Fields = Array.AsReadOnly(new GnomeField[]
    {
        new("org.gnome.system.proxy", "use-same-proxy", GnomeValueType.Bool),
        new("org.gnome.system.proxy.http", "host", GnomeValueType.String),
        new("org.gnome.system.proxy.http", "port", GnomeValueType.Port),
        new("org.gnome.system.proxy.https", "host", GnomeValueType.String),
        new("org.gnome.system.proxy.https", "port", GnomeValueType.Port),
        new("org.gnome.system.proxy.socks", "host", GnomeValueType.String),
        new("org.gnome.system.proxy.socks", "port", GnomeValueType.Port),
        new("org.gnome.system.proxy", "ignore-hosts", GnomeValueType.StringArray),
        new("org.gnome.system.proxy", "mode", GnomeValueType.Mode),
    });

    internal static bool TryGetField(string schema, string key, out GnomeField field)
    {
        foreach (GnomeField candidate in Fields)
        {
            if (string.Equals(candidate.Schema, schema, StringComparison.Ordinal)
                && string.Equals(candidate.Key, key, StringComparison.Ordinal))
            {
                field = candidate;
                return true;
            }
        }
        field = default;
        return false;
    }

    internal static string DesiredCanonical(GnomeField field, SystemProxyEndpoint endpoint) => field.Key switch
    {
        "use-same-proxy" => "false",
        "host" => endpoint.Host,
        "port" => endpoint.Port.ToString(CultureInfo.InvariantCulture),
        "ignore-hosts" => "['localhost', '127.0.0.0/8', '::1']",
        "mode" => "manual",
        _ => throw new InvalidOperationException("Not a planned GNOME proxy field."),
    };

    internal static bool TryNormalize(GnomeValueType type, string raw, out string? canonical)
    {
        canonical = null;
        if (raw.Length > SystemProxyPlanValidator.MaxValueLength) return false;
        string trimmed = raw.Trim();
        if (trimmed.Length == 0) return false;
        switch (type)
        {
            case GnomeValueType.Bool:
                if (trimmed is "true" or "false")
                {
                    canonical = trimmed;
                    return true;
                }
                return false;
            case GnomeValueType.Port:
                if (int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                    && port is >= 0 and <= 65535)
                {
                    canonical = port.ToString(CultureInfo.InvariantCulture);
                    return true;
                }
                return false;
            case GnomeValueType.Mode:
                if (!TryReadString(trimmed, out string? mode)
                    || mode is not ("none" or "manual" or "auto"))
                    return false;
                canonical = mode;
                return true;
            case GnomeValueType.String:
                if (!TryReadString(trimmed, out string? value)
                    || !SystemProxyPlanValidator.IsSafeText(value, true, SystemProxyPlanValidator.MaxValueLength))
                    return false;
                canonical = value;
                return true;
            case GnomeValueType.StringArray:
                return TryNormalizeArray(trimmed, out canonical);
            default:
                return false;
        }
    }

    private static bool TryNormalizeArray(string raw, out string? canonical)
    {
        canonical = null;
        string text = raw;
        if (text.StartsWith("@as ", StringComparison.Ordinal)) text = text[4..].TrimStart();
        else if (text.StartsWith("@as", StringComparison.Ordinal)) text = text[3..].TrimStart();
        if (text == "[]")
        {
            canonical = "[]";
            return true;
        }
        if (text.Length < 2 || text[0] != '[' || text[^1] != ']') return false;
        string inner = text[1..^1];
        var items = new List<string>();
        int index = 0;
        while (index < inner.Length)
        {
            while (index < inner.Length && char.IsWhiteSpace(inner[index])) index++;
            if (index >= inner.Length) break;
            if (inner[index] != '\'')
            {
                return false;
            }
            int start = index;
            index++;
            bool closed = false;
            while (index < inner.Length)
            {
                if (inner[index] == '\\')
                {
                    index += 2;
                    continue;
                }
                if (inner[index] == '\'')
                {
                    index++;
                    closed = true;
                    break;
                }
                index++;
            }
            if (!closed) return false;
            if (!TryReadString(inner[start..index], out string? item) || item is null) return false;
            if (!SystemProxyPlanValidator.IsSafeText(item, true, SystemProxyPlanValidator.MaxValueLength)) return false;
            items.Add(item);
            if (items.Count > 256) return false;
            while (index < inner.Length && char.IsWhiteSpace(inner[index])) index++;
            if (index >= inner.Length) break;
            if (inner[index] != ',') return false;
            index++;
            while (index < inner.Length && char.IsWhiteSpace(inner[index])) index++;
            if (index >= inner.Length) return false;
        }
        var builder = new StringBuilder("[");
        for (int i = 0; i < items.Count; i++)
        {
            if (i != 0) builder.Append(", ");
            builder.Append(Quote(items[i]));
        }
        builder.Append(']');
        canonical = builder.ToString();
        return true;
    }

    private static string Quote(string value) => "'" + value
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("'", "\\'", StringComparison.Ordinal) + "'";

    private static bool TryReadString(string token, out string? value)
    {
        value = null;
        if (token.Length == 0) return false;
        if (token[0] != '\'')
        {
            foreach (char c in token)
            {
                if (char.IsControl(c)) return false;
            }
            value = token;
            return true;
        }
        if (token.Length < 2 || token[^1] != '\'') return false;
        var builder = new StringBuilder();
        for (int i = 1; i < token.Length - 1; i++)
        {
            char c = token[i];
            if (c == '\\')
            {
                if (i + 1 >= token.Length - 1) return false;
                char escaped = token[++i];
                switch (escaped)
                {
                    case 'n': builder.Append('\n'); break;
                    case 'r': builder.Append('\r'); break;
                    case 't': builder.Append('\t'); break;
                    case '\\': builder.Append('\\'); break;
                    case '\'': builder.Append('\''); break;
                    default: return false;
                }
            }
            else if (c == '\'')
            {
                return false;
            }
            else
            {
                builder.Append(c);
            }
        }
        value = builder.ToString();
        return true;
    }
}
