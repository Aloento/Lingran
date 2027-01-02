using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Config;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>Why the structured DNS editor cannot be shown for the current editor text.</summary>
public enum DnsDocumentError
{
    None,
    Empty,
    InvalidJson,
    NotObject,
    InvalidShape,
}

/// <summary>One DNS upstream as projected from the JSON document without secret or raw-value echoing.</summary>
public sealed record DnsDocumentUpstream(DnsUpstreamKind Kind, string Target, int? Port);

/// <summary>One configured DNS pool and its upstreams in document order.</summary>
public sealed record DnsDocumentPool(string Id, IReadOnlyList<DnsDocumentUpstream> Upstreams);

/// <summary>Non-secret editable projection of the dns section of an arbitrary client JSON document.</summary>
public sealed record DnsDocumentState(
    DnsMode Mode,
    IReadOnlyList<DnsDocumentPool> Pools,
    string? DefaultPool,
    bool FakeIpEnabled,
    IReadOnlyList<string> FakeIpPrefixes);

/// <summary>Reads and edits only the dns object inside the existing JSON document without touching unrelated sections.</summary>
public static class DnsSettingsDocument
{
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    /// <summary>Parses the editor text into a DNS document projection. Only JSON syntax and field shapes are checked; ConfigValidator remains authoritative.</summary>
    public static bool TryRead(string? text, out DnsDocumentState? state, out DnsDocumentError error)
    {
        state = null;
        error = DnsDocumentError.None;
        if (string.IsNullOrWhiteSpace(text))
        {
            error = DnsDocumentError.Empty;
            return false;
        }

        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(text);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            error = DnsDocumentError.InvalidJson;
            return false;
        }

        if (parsed is not JsonObject root)
        {
            error = DnsDocumentError.NotObject;
            return false;
        }

        DnsMode mode = DnsMode.System;
        var pools = new List<DnsDocumentPool>();
        string? defaultPool = null;
        bool fakeIpEnabled = false;
        var fakeIpPrefixes = new List<string>();
        if (root.TryGetPropertyValue("dns", out JsonNode? dnsNode) && dnsNode is not null)
        {
            if (dnsNode is not JsonObject dns)
            {
                error = DnsDocumentError.InvalidShape;
                return false;
            }

            if (!TryString(dns, "mode", out string? modeText))
            {
                error = DnsDocumentError.InvalidShape;
                return false;
            }
            if (modeText is not null)
            {
                mode = modeText switch
                {
                    "system" => DnsMode.System,
                    "custom" => DnsMode.Custom,
                    _ => (DnsMode)(-1),
                };
                if (!Enum.IsDefined(mode))
                {
                    error = DnsDocumentError.InvalidShape;
                    return false;
                }
            }

            if (dns.TryGetPropertyValue("pools", out JsonNode? poolsNode) && poolsNode is not null)
            {
                if (poolsNode is not JsonArray poolArray)
                {
                    error = DnsDocumentError.InvalidShape;
                    return false;
                }
                foreach (JsonNode? poolNode in poolArray)
                {
                    if (!TryReadPool(poolNode, out DnsDocumentPool? pool))
                    {
                        error = DnsDocumentError.InvalidShape;
                        return false;
                    }
                    pools.Add(pool!);
                }
            }

            if (!TryString(dns, "defaultPool", out defaultPool))
            {
                error = DnsDocumentError.InvalidShape;
                return false;
            }

            if (dns.TryGetPropertyValue("fakeIp", out JsonNode? fakeIpNode) && fakeIpNode is not null)
            {
                if (fakeIpNode is not JsonObject fakeIp)
                {
                    error = DnsDocumentError.InvalidShape;
                    return false;
                }
                if (!TryBool(fakeIp, "enabled", out fakeIpEnabled))
                {
                    error = DnsDocumentError.InvalidShape;
                    return false;
                }
                if (fakeIp.TryGetPropertyValue("prefixes", out JsonNode? prefixesNode) && prefixesNode is not null)
                {
                    if (prefixesNode is not JsonArray prefixArray)
                    {
                        error = DnsDocumentError.InvalidShape;
                        return false;
                    }
                    foreach (JsonNode? item in prefixArray)
                    {
                        if (item is JsonValue value && value.GetValueKind() == JsonValueKind.String
                            && value.TryGetValue(out string? prefix) && prefix is not null)
                        {
                            fakeIpPrefixes.Add(prefix);
                        }
                        else
                        {
                            error = DnsDocumentError.InvalidShape;
                            return false;
                        }
                    }
                }
            }
        }

        state = new DnsDocumentState(mode, pools, defaultPool, fakeIpEnabled, fakeIpPrefixes);
        return true;
    }

    /// <summary>Applies an edit to the dns object, creating it when absent, and serializes the whole document back to indented JSON.</summary>
    public static bool TryEdit(string? text, Action<JsonObject> edit, out string updated)
    {
        ArgumentNullException.ThrowIfNull(edit);
        updated = text ?? string.Empty;
        try
        {
            if (JsonNode.Parse(updated) is not JsonObject root)
                return false;

            JsonObject dns;
            if (root.TryGetPropertyValue("dns", out JsonNode? node))
            {
                if (node is not JsonObject existing)
                    return false;
                dns = existing;
            }
            else
            {
                dns = new JsonObject();
                root["dns"] = dns;
            }

            edit(dns);
            updated = root.ToJsonString(WriteOptions);
            return true;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private static bool TryReadPool(JsonNode? node, out DnsDocumentPool? pool)
    {
        pool = null;
        if (node is not JsonObject item)
            return false;
        if (!TryString(item, "id", out string? id) || string.IsNullOrEmpty(id))
            return false;
        if (item.TryGetPropertyValue("upstreams", out JsonNode? upstreamsNode) && upstreamsNode is not null)
        {
            if (upstreamsNode is not JsonArray upstreamArray)
                return false;
            var upstreams = new List<DnsDocumentUpstream>();
            foreach (JsonNode? upstreamNode in upstreamArray)
            {
                if (!TryReadUpstream(upstreamNode, out DnsDocumentUpstream? upstream))
                    return false;
                upstreams.Add(upstream!);
            }
            pool = new DnsDocumentPool(id!, upstreams);
            return true;
        }
        pool = new DnsDocumentPool(id!, []);
        return true;
    }

    private static bool TryReadUpstream(JsonNode? node, out DnsDocumentUpstream? upstream)
    {
        upstream = null;
        if (node is not JsonObject item)
            return false;
        if (!TryString(item, "type", out string? typeText) || typeText is null)
            return false;
        DnsUpstreamKind kind;
        string target;
        int? port = null;
        if (item.TryGetPropertyValue("port", out JsonNode? portNode) && portNode is not null)
        {
            if (portNode is JsonValue portValue && portValue.GetValueKind() == JsonValueKind.Number
                && portValue.TryGetValue(out int parsedPort))
            {
                port = parsedPort;
            }
            else
            {
                return false;
            }
        }
        switch (typeText)
        {
            case "doh":
                kind = DnsUpstreamKind.Doh;
                if (!TryString(item, "url", out string? url) || string.IsNullOrEmpty(url))
                    return false;
                target = url!;
                break;
            case "dot":
                kind = DnsUpstreamKind.Dot;
                if (!TryString(item, "host", out string? host) || string.IsNullOrEmpty(host))
                    return false;
                target = host!;
                break;
            case "udp":
            case "tcp":
                kind = typeText == "udp" ? DnsUpstreamKind.Udp : DnsUpstreamKind.Tcp;
                if (!TryString(item, "address", out string? address) || string.IsNullOrEmpty(address))
                    return false;
                target = address!;
                break;
            default:
                return false;
        }
        upstream = new DnsDocumentUpstream(kind, target, port);
        return true;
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
