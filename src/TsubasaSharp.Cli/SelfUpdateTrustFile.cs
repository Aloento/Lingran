using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Update;

namespace TsubasaSharp.Cli;

/// <summary>
/// Loads a self-update trust anchor from either a single ECDSA P-256 SubjectPublicKeyInfo PUBLIC KEY PEM block
/// (with an explicit key id) or a small JSON trust store with pinned keys. No default or demo key is ever used.
/// </summary>
internal static class SelfUpdateTrustFile
{
    internal const int MaximumBytes = 128 * 1024;
    internal const int MaximumKeys = 8;
    internal const string StoreSchema = "tsubasa.self-update-trust";
    internal const int StoreSchemaVersion = 1;

    private static readonly string[] RootFields = ["schema", "version", "keys"];
    private static readonly string[] KeyFields = ["keyId", "publicKeyPem"];

    internal static UpdateTrustStore Load(string path, string? keyId)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new CommandLineException("a trust store path is required.");

        byte[] bytes = ReadBounded(path);
        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new CommandLineException("the update trust file is not valid UTF-8.");
        }
        if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];

        if (text.TrimStart().StartsWith('{')) return LoadStore(text, keyId);

        if (string.IsNullOrWhiteSpace(keyId))
            throw new CommandLineException("--key-id (or TSUBASA_SELF_UPDATE_KEY_ID) is required when --trust names a single PEM public key; alternatively use a JSON trust store file that carries its own key ids.");
        try
        {
            return UpdateTrustAnchorFile.Load(path, keyId);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or CryptographicException or NotSupportedException)
        {
            throw new CommandLineException("the update trust anchor could not be loaded: expected one ECDSA P-256 SubjectPublicKeyInfo PUBLIC KEY PEM block and a valid --key-id (" + ex.GetType().Name + ").");
        }
    }

    private static byte[] ReadBounded(string path)
    {
        try
        {
            string fullPath = Path.GetFullPath(path);
            using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] buffer = new byte[MaximumBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0) break;
                total += read;
            }
            if (total == 0) throw new CommandLineException("the update trust file is empty.");
            if (total > MaximumBytes) throw new CommandLineException("the update trust file is too large.");
            return buffer[..total];
        }
        catch (CommandLineException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            throw new CommandLineException("the update trust file could not be read (" + ex.GetType().Name + ").");
        }
    }

    private static UpdateTrustStore LoadStore(string text, string? keyId)
    {
        if (!string.IsNullOrWhiteSpace(keyId))
            throw new CommandLineException("--key-id can only be used with a single PEM trust anchor file, not with a JSON trust store.");
        try
        {
            using JsonDocument document = JsonDocument.Parse(text, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw Invalid("the trust store root must be a JSON object.");
            var fields = StrictProperties(root, RootFields, "trust store");
            JsonElement schema = Required(fields, "schema", "trust store");
            if (schema.ValueKind != JsonValueKind.String || schema.GetString() != StoreSchema)
                throw Invalid($"the trust store schema must be '{StoreSchema}'.");
            JsonElement version = Required(fields, "version", "trust store");
            if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int versionValue) || versionValue != StoreSchemaVersion)
                throw Invalid("the trust store version must be 1.");
            JsonElement keys = Required(fields, "keys", "trust store");
            if (keys.ValueKind != JsonValueKind.Array) throw Invalid("the trust store keys must be an array.");
            int count = keys.GetArrayLength();
            if (count is < 1 or > MaximumKeys) throw Invalid("the trust store must pin between 1 and 8 keys.");

            var parsed = new List<UpdateVerificationKey>(count);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            int index = 0;
            foreach (JsonElement entry in keys.EnumerateArray())
            {
                index++;
                if (entry.ValueKind != JsonValueKind.Object) throw Invalid($"trust store key {index} must be an object.");
                var keyFields = StrictProperties(entry, KeyFields, $"trust store key {index}");
                JsonElement id = Required(keyFields, "keyId", $"trust store key {index}");
                JsonElement pem = Required(keyFields, "publicKeyPem", $"trust store key {index}");
                if (id.ValueKind != JsonValueKind.String || pem.ValueKind != JsonValueKind.String)
                    throw Invalid($"trust store key {index} must have string keyId and publicKeyPem fields.");
                string keyIdValue = id.GetString() ?? string.Empty;
                string pemValue = pem.GetString() ?? string.Empty;
                if (!seen.Add(keyIdValue)) throw Invalid($"trust store key {index} repeats a keyId.");
                UpdateVerificationKey parsedKey;
                try { parsedKey = UpdateVerificationKey.Parse(keyIdValue, pemValue); }
                catch (ArgumentException) { throw Invalid($"trust store key {index} is not a valid ECDSA P-256 SubjectPublicKeyInfo public key or has an invalid keyId."); }
                parsed.Add(parsedKey);
            }
            return new UpdateTrustStore(parsed);
        }
        catch (CommandLineException) { throw; }
        catch (JsonException) { throw Invalid("the update trust store is not valid JSON."); }
        catch (ArgumentException) { throw Invalid("the update trust store is not valid."); }
    }

    private static CommandLineException Invalid(string message) => new("invalid update trust store: " + message);

    private static Dictionary<string, JsonElement> StrictProperties(JsonElement element, string[] allowed, string context)
    {
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (Array.IndexOf(allowed, property.Name) < 0) throw Invalid($"{context} has an unknown field.");
            if (!result.TryAdd(property.Name, property.Value)) throw Invalid($"{context} repeats a field.");
        }
        return result;
    }

    private static JsonElement Required(Dictionary<string, JsonElement> fields, string name, string context)
    {
        if (!fields.TryGetValue(name, out JsonElement value)) throw Invalid($"{context} is missing required field {name}.");
        return value;
    }
}
