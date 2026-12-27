using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.V1.Nodes;

internal static class Ts1Json
{
    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = Ts1Limits.MaxJsonDepth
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
            throw new Ts1FormatException("invalid_json", "$");
        }
    }

    public static JsonDocument ParseDocument(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length > Ts1Limits.MaxDocumentBytes) throw new Ts1FormatException("document_too_large", "$");
        if (utf8.Length >= 3 && utf8[0] == 0xEF && utf8[1] == 0xBB && utf8[2] == 0xBF)
        {
            utf8 = utf8[3..];
        }

        if (utf8.Length == 0) throw new Ts1FormatException("invalid_json", "$");
        try
        {
            return JsonDocument.Parse(utf8.ToArray(), DocumentOptions);
        }
        catch (JsonException)
        {
            throw new Ts1FormatException("invalid_json", "$");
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
        if (element.ValueKind != JsonValueKind.Object) throw new Ts1FormatException("invalid_type", path);
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (Array.IndexOf(allowed, property.Name) < 0)
            {
                // Deliberately do not echo an attacker-controlled property name.
                throw new Ts1FormatException("unknown_field", path);
            }

            if (!result.TryAdd(property.Name, property.Value))
            {
                throw new Ts1FormatException("duplicate_field", $"{path}.{property.Name}");
            }
        }

        return result;
    }

    public static JsonElement Require(IReadOnlyDictionary<string, JsonElement> properties, string name, string parentPath)
    {
        if (!properties.TryGetValue(name, out JsonElement value))
        {
            throw new Ts1FormatException("missing_field", $"{parentPath}.{name}");
        }

        return value;
    }

    public static string ReadString(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.String) throw new Ts1FormatException("invalid_type", path);
        return element.GetString() ?? throw new Ts1FormatException("invalid_type", path);
    }

    public static int ReadInt32(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out int value))
        {
            throw new Ts1FormatException("invalid_type", path);
        }

        return value;
    }

    public static void CheckEnvelope(IReadOnlyDictionary<string, JsonElement> properties, string path, string expectedFormat)
    {
        JsonElement version = Require(properties, "version", path);
        if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int number))
        {
            throw new Ts1FormatException("invalid_type", path + ".version");
        }

        if (number != Ts1Limits.CurrentVersion)
        {
            throw new Ts1FormatException("unsupported_version", path + ".version");
        }

        string format = ReadString(Require(properties, "format", path), path + ".format");
        if (!string.Equals(format, expectedFormat, StringComparison.Ordinal))
        {
            throw new Ts1FormatException("unsupported_format", path + ".format");
        }
    }

    public static DateTimeOffset ReadTimestamp(JsonElement element, string path)
    {
        string text = ReadString(element, path);
        if (text.Length == 0 || text != text.Trim() || !HasExplicitOffset(text)
            || !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset value))
        {
            throw new Ts1FormatException("invalid_timestamp", path);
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

    public static void WriteManifest(Utf8JsonWriter writer, Ts1NodeManifest manifest)
    {
        writer.WriteStartObject();
        writer.WriteString("format", Ts1Formats.Manifest);
        writer.WriteNumber("version", Ts1Limits.CurrentVersion);
        writer.WriteStartArray("nodes");
        foreach (Ts1Node node in manifest.Nodes) WriteNode(writer, node);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteNode(Utf8JsonWriter writer, Ts1Node node)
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

    public static Ts1NodeManifest ReadManifest(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "format", "version", "nodes");
        CheckEnvelope(properties, path, Ts1Formats.Manifest);
        JsonElement nodesElement = Require(properties, "nodes", path);
        if (nodesElement.ValueKind != JsonValueKind.Array) throw new Ts1FormatException("invalid_type", path + ".nodes");
        if (nodesElement.GetArrayLength() > Ts1Limits.MaxNodes) throw new Ts1FormatException("too_many_nodes", path + ".nodes");
        var nodes = new List<Ts1Node>();
        int index = 0;
        foreach (JsonElement nodeElement in nodesElement.EnumerateArray())
        {
            nodes.Add(ReadNode(nodeElement, $"{path}.nodes[{index}]"));
            index++;
        }

        return Ts1NodeManifest.Create(nodes);
    }

    private static Ts1Node ReadNode(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(
            element, path, "id", "displayName", "region", "credentialId", "endpoint", "carriers");
        string id = ReadString(Require(properties, "id", path), path + ".id");
        string displayName = ReadString(Require(properties, "displayName", path), path + ".displayName");
        string? region = properties.TryGetValue("region", out JsonElement regionElement)
            ? ReadString(regionElement, path + ".region")
            : null;
        string credentialId = ReadString(Require(properties, "credentialId", path), path + ".credentialId");
        Ts1Endpoint endpoint = ReadEndpoint(Require(properties, "endpoint", path), path + ".endpoint");
        IReadOnlyList<string>? carriers = null;
        if (properties.TryGetValue("carriers", out JsonElement carriersElement))
        {
            if (carriersElement.ValueKind != JsonValueKind.Array)
            {
                throw new Ts1FormatException("invalid_type", path + ".carriers");
            }

            if (carriersElement.GetArrayLength() > Ts1Limits.MaxCarriers)
            {
                throw new Ts1FormatException("too_many_items", path + ".carriers");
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

        return new Ts1Node(id, displayName, endpoint, credentialId, region, carriers);
    }

    private static Ts1Endpoint ReadEndpoint(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "host", "port", "serverName");
        string host = ReadString(Require(properties, "host", path), path + ".host");
        int port = ReadInt32(Require(properties, "port", path), path + ".port");
        string? serverName = properties.TryGetValue("serverName", out JsonElement serverNameElement)
            ? ReadString(serverNameElement, path + ".serverName")
            : null;
        return new Ts1Endpoint(host, port, serverName);
    }

    public static void WriteCredential(Utf8JsonWriter writer, Ts1Credential credential)
    {
        writer.WriteStartObject();
        writer.WriteString("id", credential.Id);
        if (credential.Label is not null) writer.WriteString("label", credential.Label);
        writer.WriteString("token", credential.TokenSecret.RevealUtf8());
        if (credential.ExpiresAt is { } expiresAt) WriteTimestamp(writer, "expiresAt", expiresAt);
        writer.WriteEndObject();
    }

    public static void WriteCredentials(Utf8JsonWriter writer, IReadOnlyList<Ts1Credential> credentials)
    {
        writer.WriteStartArray("credentials");
        foreach (Ts1Credential credential in credentials) WriteCredential(writer, credential);
        writer.WriteEndArray();
    }

    public static Ts1Credential ReadCredential(JsonElement element, string path)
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
        return Ts1Credential.FromToken(id, token, label, expiresAt);
    }

    public static List<Ts1Credential> ReadCredentialArray(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.Array) throw new Ts1FormatException("invalid_type", path);
        if (element.GetArrayLength() > Ts1Limits.MaxCredentials) throw new Ts1FormatException("too_many_credentials", path);
        var credentials = new List<Ts1Credential>();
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
            foreach (Ts1Credential credential in credentials) credential.Dispose();
            throw;
        }
    }

    public static Ts1CredentialDocument ReadCredentialDocument(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "format", "version", "credentials");
        CheckEnvelope(properties, path, Ts1Formats.Credentials);
        List<Ts1Credential> credentials = ReadCredentialArray(Require(properties, "credentials", path), path + ".credentials");
        try
        {
            return new Ts1CredentialDocument(credentials);
        }
        catch
        {
            foreach (Ts1Credential credential in credentials) credential.Dispose();
            throw;
        }
    }

    public static void WriteConfig(Utf8JsonWriter writer, Ts1NodeManifest manifest, IReadOnlyList<Ts1Credential> credentials)
    {
        writer.WriteStartObject();
        writer.WriteString("format", Ts1Formats.Config);
        writer.WriteNumber("version", Ts1Limits.CurrentVersion);
        writer.WritePropertyName("manifest");
        WriteManifest(writer, manifest);
        if (credentials.Count > 0) WriteCredentials(writer, credentials);
        writer.WriteEndObject();
    }

    public static Ts1ConfigDocument ReadConfig(JsonElement element, string path)
    {
        Dictionary<string, JsonElement> properties = ReadObject(element, path, "format", "version", "manifest", "credentials");
        CheckEnvelope(properties, path, Ts1Formats.Config);
        Ts1NodeManifest manifest = ReadManifest(Require(properties, "manifest", path), path + ".manifest");
        List<Ts1Credential> credentials = properties.TryGetValue("credentials", out JsonElement credentialsElement)
            ? ReadCredentialArray(credentialsElement, path + ".credentials")
            : new List<Ts1Credential>();
        try
        {
            return new Ts1ConfigDocument(manifest, credentials);
        }
        catch
        {
            foreach (Ts1Credential credential in credentials) credential.Dispose();
            throw;
        }
    }
}
