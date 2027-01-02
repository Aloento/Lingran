using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Lingran.Nodes;

/// <summary>Strict Lingran v1 snapshot serialization. The checksum covers the canonical body without the checksum field.</summary>
public static class LingranSnapshotCodec
{
    /// <summary>Returns the canonical UTF-8 JSON for a snapshot, including its checksum.</summary>
    public static byte[] SerializeUtf8(LingranSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        byte[] bytes = LingranJson.Write(writer => WriteSnapshot(writer, snapshot));
        if (bytes.Length > LingranLimits.MaxDocumentBytes) throw new LingranFormatException("document_too_large", "$");
        return bytes;
    }

    /// <summary>Returns the canonical snapshot JSON as a string. It contains no credentials.</summary>
    public static string Serialize(LingranSnapshot snapshot) => Encoding.UTF8.GetString(SerializeUtf8(snapshot));

    /// <summary>Parses and checksum-verifies a strict Lingran snapshot from UTF-8 text.</summary>
    public static LingranSnapshot Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return ParseUtf8(LingranJson.EncodeUtf8(text));
    }

    /// <summary>Parses and checksum-verifies a strict Lingran snapshot from UTF-8 bytes.</summary>
    public static LingranSnapshot ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using JsonDocument document = LingranJson.ParseDocument(utf8);
        return ReadSnapshot(document.RootElement);
    }

    internal static string ComputeChecksum(
        int sequence,
        int? previousSequence,
        DateTimeOffset createdAtUtc,
        LingranNodeManifest manifest,
        LingranPolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        byte[] body = LingranJson.Write(writer => WriteBodyObject(
            writer, sequence, previousSequence, createdAtUtc, manifest, policyBinding, note, rollbackTarget));
        return Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant();
    }

    private static void WriteSnapshot(Utf8JsonWriter writer, LingranSnapshot snapshot)
    {
        writer.WriteStartObject();
        WriteBodyFields(writer, snapshot.Sequence, snapshot.PreviousSequence, snapshot.CreatedAtUtc, snapshot.Manifest,
            snapshot.PolicyBinding, snapshot.Note, snapshot.RollbackTarget);
        writer.WriteString("checksumSha256", snapshot.ChecksumSha256);
        writer.WriteEndObject();
    }

    private static void WriteBodyObject(
        Utf8JsonWriter writer,
        int sequence,
        int? previousSequence,
        DateTimeOffset createdAtUtc,
        LingranNodeManifest manifest,
        LingranPolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        writer.WriteStartObject();
        WriteBodyFields(writer, sequence, previousSequence, createdAtUtc, manifest, policyBinding, note, rollbackTarget);
        writer.WriteEndObject();
    }

    private static void WriteBodyFields(
        Utf8JsonWriter writer,
        int sequence,
        int? previousSequence,
        DateTimeOffset createdAtUtc,
        LingranNodeManifest manifest,
        LingranPolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        writer.WriteString("format", LingranFormats.Snapshot);
        writer.WriteNumber("version", LingranLimits.CurrentVersion);
        writer.WriteNumber("sequence", sequence);
        if (previousSequence is { } previous) writer.WriteNumber("previousSequence", previous);
        LingranJson.WriteTimestamp(writer, "createdAtUtc", createdAtUtc);
        writer.WritePropertyName("manifest");
        LingranJson.WriteManifest(writer, manifest);
        if (policyBinding is not null)
        {
            writer.WriteStartObject("policyBinding");
            writer.WriteString("revision", policyBinding.Revision);
            writer.WriteString("sha256", policyBinding.Sha256);
            writer.WriteEndObject();
        }

        if (rollbackTarget is { } target) writer.WriteNumber("rollbackTarget", target);
        if (note is not null) writer.WriteString("note", note);
    }

    private static LingranSnapshot ReadSnapshot(JsonElement root)
    {
        const string path = "$";
        Dictionary<string, JsonElement> properties = LingranJson.ReadObject(root, path,
            "format", "version", "sequence", "previousSequence", "createdAtUtc", "manifest",
            "policyBinding", "rollbackTarget", "note", "checksumSha256");
        LingranJson.CheckEnvelope(properties, path, LingranFormats.Snapshot);
        int sequence = LingranJson.ReadInt32(LingranJson.Require(properties, "sequence", path), path + ".sequence");
        int? previousSequence = properties.TryGetValue("previousSequence", out JsonElement previousElement)
            ? LingranJson.ReadInt32(previousElement, path + ".previousSequence")
            : null;
        DateTimeOffset createdAtUtc = LingranJson.ReadTimestamp(
            LingranJson.Require(properties, "createdAtUtc", path), path + ".createdAtUtc");
        LingranNodeManifest manifest = LingranJson.ReadManifest(LingranJson.Require(properties, "manifest", path), path + ".manifest");
        LingranPolicyBinding? binding = null;
        if (properties.TryGetValue("policyBinding", out JsonElement bindingElement))
        {
            Dictionary<string, JsonElement> bindingProperties = LingranJson.ReadObject(
                bindingElement, path + ".policyBinding", "revision", "sha256");
            binding = new LingranPolicyBinding(
                LingranJson.ReadString(LingranJson.Require(bindingProperties, "revision", path + ".policyBinding"), path + ".policyBinding.revision"),
                LingranJson.ReadString(LingranJson.Require(bindingProperties, "sha256", path + ".policyBinding"), path + ".policyBinding.sha256"));
        }

        int? rollbackTarget = properties.TryGetValue("rollbackTarget", out JsonElement rollbackElement)
            ? LingranJson.ReadInt32(rollbackElement, path + ".rollbackTarget")
            : null;
        string? note = properties.TryGetValue("note", out JsonElement noteElement)
            ? LingranJson.ReadString(noteElement, path + ".note")
            : null;
        string checksum = LingranJson.ReadString(LingranJson.Require(properties, "checksumSha256", path), path + ".checksumSha256");
        if (checksum.Length != 64 || checksum.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
        {
            throw new LingranFormatException("invalid_checksum", path + ".checksumSha256");
        }

        var snapshot = new LingranSnapshot(sequence, previousSequence, createdAtUtc, manifest, binding, note, rollbackTarget);
        if (!string.Equals(snapshot.ChecksumSha256, checksum, StringComparison.Ordinal))
        {
            throw new LingranFormatException("snapshot_checksum_mismatch", path + ".checksumSha256");
        }

        return snapshot;
    }
}
