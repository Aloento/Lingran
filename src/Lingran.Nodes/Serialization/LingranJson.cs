using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Lingran.Nodes;

internal static class LingranJson
{
    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = LingranLimits.MaxJsonDepth
    };

    private static readonly JsonWriterOptions WriterOptions = new() { Indented = false };

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] EncodeUtf8(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        try
        {
            return StrictUtf8.GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            throw new LingranFormatException("invalid_json", "$");
        }
    }

    public static JsonDocument ParseDocument(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > LingranLimits.MaxDocumentBytes) throw new LingranFormatException("document_too_large", "$");
        if (utf8.Length >= 3 && utf8[0] == 0xEF && utf8[1] == 0xBB && utf8[2] == 0xBF)
        {
            utf8 = utf8[3..];
        }

        if (utf8.Length == 0) throw new LingranFormatException("invalid_json", "$");
        try
        {
            return JsonDocument.Parse(utf8.ToArray(), DocumentOptions);
        }
        catch (JsonException)
        {
            throw new LingranFormatException("invalid_json", "$");
        }
    }

    public static byte[] Write(Action<Utf8JsonWriter> write)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, WriterOptions))
        {
            write(writer);
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static Dictionary<string, JsonElement> ReadObject(JsonElement element, string path, params string[] allowed)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new LingranFormatException("invalid_type", path);
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (Array.IndexOf(allowed, property.Name) < 0)
            {
                // Deliberately do not echo an attacker-controlled property name.
                throw new LingranFormatException("unknown_field", path);
            }

            if (!result.TryAdd(property.Name, property.Value))
            {
                throw new LingranFormatException("duplicate_field", $"{path}.{property.Name}");
            }
        }

        return result;
    }

    public static JsonElement Require(IReadOnlyDictionary<string, JsonElement> properties, string name, string parentPath)
    {
        if (!properties.TryGetValue(name, out JsonElement value))
        {
            throw new LingranFormatException("missing_field", $"{parentPath}.{name}");
        }

        return value;
    }

    public static string ReadString(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.String) throw new LingranFormatException("invalid_type", path);
        return element.GetString() ?? throw new LingranFormatException("invalid_type", path);
    }

    public static int ReadInt32(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out int value))
        {
            throw new LingranFormatException("invalid_type", path);
        }

        return value;
    }

    public static void CheckEnvelope(IReadOnlyDictionary<string, JsonElement> properties, string path, string expectedFormat)
    {
        JsonElement version = Require(properties, "version", path);
        if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int number))
        {
            throw new LingranFormatException("invalid_type", path + ".version");
        }

        if (number != LingranLimits.CurrentVersion)
        {
            throw new LingranFormatException("unsupported_version", path + ".version");
        }

        string format = ReadString(Require(properties, "format", path), path + ".format");
        if (!string.Equals(format, expectedFormat, StringComparison.Ordinal))
        {
            throw new LingranFormatException("unsupported_format", path + ".format");
        }
    }

    public static DateTimeOffset ReadTimestamp(JsonElement element, string path)
    {
        string text = ReadString(element, path);
        if (text.Length == 0 || text != text.Trim() || !HasExplicitOffset(text)
            || !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset value))
        {
            throw new LingranFormatException("invalid_timestamp", path);
        }

        return value.ToUniversalTime();
    }

    public static void WriteTimestamp(Utf8JsonWriter writer, string name, DateTimeOffset value)
    {
        writer.WriteString(name, value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture));
    }

    private static bool HasExplicitOffset(string text)
    {
        int tIndex = text.IndexOf('T');
        if (tIndex < 0) tIndex = text.IndexOf('t');
        if (tIndex < 0 || tIndex + 1 >= text.Length) return false;
        ReadOnlySpan<char> time = text.AsSpan(tIndex + 1);
        if (time[^1] is 'Z' or 'z') return true;
        return time.IndexOf('+') >= 0 || time.IndexOf('-') >= 0;
    }

    public static void WriteManifest(Utf8JsonWriter writer, LingranNodeManifest manifest)
    {
        writer.WriteStartObject();
        writer.WriteString("format", LingranFormats.Manifest);
        writer.WriteNumber("version", LingranLimits.CurrentVersion);
        writer.WriteStartArray("nodes");
        foreach (LingranNode node in manifest.Nodes) WriteNode(writer, node);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteNode(Utf8JsonWriter writer, LingranNode node)
    {
        writer.WriteStartObject();
        writer.WriteString("id", node.Id);
        writer.WriteString("displayName", node.DisplayName);
        if (node.Region is not null) writer.WriteString("region", node.Region);
        writer.WriteString("credentialId", node.CredentialId);
        writer.WriteStartObject("endpoint");
        writer.WriteString("host", node.Endpoint.Host);
        writer.WriteNumber("port", node.Endpoint.Port);
        if (node.Endpoint.ServerName is not null) writer.WriteString("serverName", node.Endpoint.ServerName);
        writer.WriteEndObject();
        if (node.Carriers.Count > 0)
        {
            writer.WriteStartArray("carriers");
            foreach (string carrier in node.Carriers) writer.WriteStringValue(carrier);
            writer.WriteEndArray();
        }

        writer.WriteEndObject();
    }

    public static LingranNodeManifest ReadManifest(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "format", "version", "nodes");
        CheckEnvelope(properties, path, LingranFormats.Manifest);
        JsonElement nodesElement = Require(properties, "nodes", path);
        if (nodesElement.ValueKind != JsonValueKind.Array) throw new LingranFormatException("invalid_type", path + ".nodes");
        if (nodesElement.GetArrayLength() > LingranLimits.MaxNodes) throw new LingranFormatException("too_many_nodes", path + ".nodes");
        var nodes = new List<LingranNode>();
        int index = 0;
        foreach (JsonElement nodeElement in nodesElement.EnumerateArray())
        {
            nodes.Add(ReadNode(nodeElement, $"{path}.nodes[{index}]"));
            index++;
        }

        return LingranNodeManifest.Create(nodes);
    }

    private static LingranNode ReadNode(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(
            element, path, "id", "displayName", "region", "credentialId", "endpoint", "carriers");
        string id = ReadString(Require(properties, "id", path), path + ".id");
        string displayName = ReadString(Require(properties, "displayName", path), path + ".displayName");
        string? region = properties.TryGetValue("region", out JsonElement regionElement)
            ? ReadString(regionElement, path + ".region")
            : null;
        string credentialId = ReadString(Require(properties, "credentialId", path), path + ".credentialId");
        LingranEndpoint endpoint = ReadEndpoint(Require(properties, "endpoint", path), path + ".endpoint");
        IReadOnlyList<string>? carriers = null;
        if (properties.TryGetValue("carriers", out JsonElement carriersElement))
        {
            if (carriersElement.ValueKind != JsonValueKind.Array)
            {
                throw new LingranFormatException("invalid_type", path + ".carriers");
            }

            if (carriersElement.GetArrayLength() > LingranLimits.MaxCarriers)
            {
                throw new LingranFormatException("too_many_items", path + ".carriers");
            }

            var values = new List<string>();
            int carrierIndex = 0;
            foreach (JsonElement carrierElement in carriersElement.EnumerateArray())
            {
                values.Add(ReadString(carrierElement, $"{path}.carriers[{carrierIndex}]"));
                carrierIndex++;
            }

            carriers = values;
        }

        return new LingranNode(id, displayName, endpoint, credentialId, region, carriers);
    }

    private static LingranEndpoint ReadEndpoint(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "host", "port", "serverName");
        string host = ReadString(Require(properties, "host", path), path + ".host");
        int port = ReadInt32(Require(properties, "port", path), path + ".port");
        string? serverName = properties.TryGetValue("serverName", out JsonElement serverNameElement)
            ? ReadString(serverNameElement, path + ".serverName")
            : null;
        return new LingranEndpoint(host, port, serverName);
    }

    public static void WriteCredential(Utf8JsonWriter writer, LingranCredential credential)
    {
        writer.WriteStartObject();
        writer.WriteString("id", credential.Id);
        if (credential.Label is not null) writer.WriteString("label", credential.Label);
        writer.WriteString("token", credential.TokenSecret.RevealUtf8());
        if (credential.ExpiresAt is { } expiresAt) WriteTimestamp(writer, "expiresAt", expiresAt);
        writer.WriteEndObject();
    }

    public static void WriteCredentials(Utf8JsonWriter writer, IReadOnlyList<LingranCredential> credentials)
    {
        writer.WriteStartArray("credentials");
        foreach (LingranCredential credential in credentials) WriteCredential(writer, credential);
        writer.WriteEndArray();
    }

    public static LingranCredential ReadCredential(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "id", "label", "token", "expiresAt");
        string id = ReadString(Require(properties, "id", path), path + ".id");
        string? label = properties.TryGetValue("label", out JsonElement labelElement)
            ? ReadString(labelElement, path + ".label")
            : null;
        string token = ReadString(Require(properties, "token", path), path + ".token");
        DateTimeOffset? expiresAt = properties.TryGetValue("expiresAt", out JsonElement expiryElement)
            ? ReadTimestamp(expiryElement, path + ".expiresAt")
            : null;
        return LingranCredential.FromToken(id, token, label, expiresAt);
    }

    public static List<LingranCredential> ReadCredentialArray(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.Array) throw new LingranFormatException("invalid_type", path);
        if (element.GetArrayLength() > LingranLimits.MaxCredentials) throw new LingranFormatException("too_many_credentials", path);
        var credentials = new List<LingranCredential>();
        try
        {
            int index = 0;
            foreach (JsonElement credentialElement in element.EnumerateArray())
            {
                credentials.Add(ReadCredential(credentialElement, $"{path}[{index}]"));
                index++;
            }

            return credentials;
        }
        catch
        {
            foreach (LingranCredential credential in credentials) credential.Dispose();
            throw;
        }
    }

    public static LingranCredentialDocument ReadCredentialDocument(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "format", "version", "credentials");
        CheckEnvelope(properties, path, LingranFormats.Credentials);
        List<LingranCredential> credentials = ReadCredentialArray(Require(properties, "credentials", path), path + ".credentials");
        try
        {
            return new LingranCredentialDocument(credentials);
        }
        catch
        {
            foreach (LingranCredential credential in credentials) credential.Dispose();
            throw;
        }
    }

    public static void WriteConfig(Utf8JsonWriter writer, LingranNodeManifest manifest, IReadOnlyList<LingranCredential> credentials)
    {
        writer.WriteStartObject();
        writer.WriteString("format", LingranFormats.Config);
        writer.WriteNumber("version", LingranLimits.CurrentVersion);
        writer.WritePropertyName("manifest");
        WriteManifest(writer, manifest);
        if (credentials.Count > 0) WriteCredentials(writer, credentials);
        writer.WriteEndObject();
    }

    public static LingranConfigDocument ReadConfig(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "format", "version", "manifest", "credentials");
        CheckEnvelope(properties, path, LingranFormats.Config);
        LingranNodeManifest manifest = ReadManifest(Require(properties, "manifest", path), path + ".manifest");
        List<LingranCredential> credentials = properties.TryGetValue("credentials", out JsonElement credentialsElement)
            ? ReadCredentialArray(credentialsElement, path + ".credentials")
            : new List<LingranCredential>();
        try
        {
            return new LingranConfigDocument(manifest, credentials);
        }
        catch
        {
            foreach (LingranCredential credential in credentials) credential.Dispose();
            throw;
        }
    }
}
