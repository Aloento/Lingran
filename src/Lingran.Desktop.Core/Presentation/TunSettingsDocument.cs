using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Config;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>Why the structured TUN editor cannot be shown for the current editor text.</summary>
public enum TunDocumentError
{
    None,
    Empty,
    InvalidJson,
    NotObject,
    InvalidShape,
}

/// <summary>Non-secret editable projection of the tun section of an arbitrary client JSON document.</summary>
public sealed record TunDocumentState(TunMode Mode, bool IncludeIpv6, IReadOnlyList<string> Routes);

/// <summary>Reads and edits only the tun object inside the existing JSON document without touching unrelated sections.</summary>
public static class TunSettingsDocument
{
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    /// <summary>Parses the editor text into a TUN document projection. Only JSON syntax and field shapes are checked; ConfigValidator remains authoritative.</summary>
    public static bool TryRead(string? text, out TunDocumentState? state, out TunDocumentError error)
    {
        state = null;
        error = TunDocumentError.None;
        if (string.IsNullOrWhiteSpace(text))
        {
            error = TunDocumentError.Empty;
            return false;
        }

        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(text);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            error = TunDocumentError.InvalidJson;
            return false;
        }

        if (parsed is not JsonObject root)
        {
            error = TunDocumentError.NotObject;
            return false;
        }

        TunMode mode = TunMode.Disabled;
        bool includeIpv6 = false;
        var routes = new List<string>();
        if (root.TryGetPropertyValue("tun", out JsonNode? tunNode))
        {
            if (tunNode is null)
            {
                state = new TunDocumentState(mode, includeIpv6, routes);
                return true;
            }
            if (tunNode is not JsonObject tun)
            {
                error = TunDocumentError.InvalidShape;
                return false;
            }
            if (!TryString(tun, "mode", out string? modeText))
            {
                error = TunDocumentError.InvalidShape;
                return false;
            }
            if (modeText is not null)
            {
                mode = modeText switch
                {
                    "disabled" => TunMode.Disabled,
                    "split" => TunMode.Split,
                    "full" => TunMode.Full,
                    _ => (TunMode)(-1),
                };
                if (!Enum.IsDefined(mode))
                {
                    error = TunDocumentError.InvalidShape;
                    return false;
                }
            }
            if (!TryBool(tun, "includeIpv6", out includeIpv6))
            {
                error = TunDocumentError.InvalidShape;
                return false;
            }
            if (tun.TryGetPropertyValue("routes", out JsonNode? routesNode))
            {
                if (routesNode is not JsonArray array)
                {
                    error = TunDocumentError.InvalidShape;
                    return false;
                }
                foreach (JsonNode? item in array)
                {
                    if (item is JsonValue jsonValue && jsonValue.GetValueKind() == JsonValueKind.String
                        && jsonValue.TryGetValue(out string? route) && route is not null)
                    {
                        routes.Add(route);
                    }
                    else
                    {
                        error = TunDocumentError.InvalidShape;
                        return false;
                    }
                }
            }
        }

        state = new TunDocumentState(mode, includeIpv6, routes);
        return true;
    }

    /// <summary>Applies an edit to the tun object and serializes the whole document back to indented JSON.</summary>
    public static bool TryEdit(string? text, Action<JsonObject> edit, out string updated)
    {
        ArgumentNullException.ThrowIfNull(edit);
        updated = text ?? string.Empty;
        try
        {
            if (JsonNode.Parse(updated) is not JsonObject root)
                return false;

            JsonObject tun;
            if (root.TryGetPropertyValue("tun", out JsonNode? node))
            {
                if (node is not JsonObject existing)
                    return false;
                tun = existing;
            }
            else
            {
                tun = new JsonObject();
                root["tun"] = tun;
            }

            edit(tun);
            updated = root.ToJsonString(WriteOptions);
            return true;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private static bool TryString(JsonObject obj, string name, out string? value)
    {
        value = null;
        if (!obj.TryGetPropertyValue(name, out JsonNode? node))
            return true;
        if (node is null)
            return false;
        if (node is JsonValue jsonValue
            && jsonValue.GetValueKind() == JsonValueKind.String
            && jsonValue.TryGetValue(out string? text))
        {
            value = text;
            return true;
        }
        return false;
    }

    private static bool TryBool(JsonObject obj, string name, out bool value)
    {
        value = false;
        if (!obj.TryGetPropertyValue(name, out JsonNode? node))
            return true;
        if (node is JsonValue jsonValue
            && jsonValue.GetValueKind() is JsonValueKind.True or JsonValueKind.False
            && jsonValue.TryGetValue(out bool flag))
        {
            value = flag;
            return true;
        }
        if (node is null)
            return true;
        return false;
    }
}
