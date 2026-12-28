using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.V1.Nodes;

/// <summary>Strict TS1 v1 snapshot serialization. The checksum covers the canonical body without the checksum field.</summary>
public static class Ts1SnapshotCodec
{
    /// <summary>Returns the canonical UTF-8 JSON for a snapshot, including its checksum.</summary>
    public static byte[] SerializeUtf8(Ts1Snapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        byte[] bytes = Ts1Json.Write(writer => WriteSnapshot(writer, snapshot));
        if (bytes.Length > Ts1Limits.MaxDocumentBytes) throw new Ts1FormatException("document_too_large", "$");
        return bytes;
    }

    /// <summary>Returns the canonical snapshot JSON as a string. It contains no credentials.</summary>
    public static string Serialize(Ts1Snapshot snapshot) => Encoding.UTF8.GetString(SerializeUtf8(snapshot));

    /// <summary>Parses and checksum-verifies a strict TS1 snapshot from UTF-8 text.</summary>
    public static Ts1Snapshot Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return ParseUtf8(Ts1Json.EncodeUtf8(text));
    }

    /// <summary>Parses and checksum-verifies a strict TS1 snapshot from UTF-8 bytes.</summary>
    public static Ts1Snapshot ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        using JsonDocument document = Ts1Json.ParseDocument(utf8);
        return ReadSnapshot(document.RootElement);
    }

    internal static string ComputeChecksum(
        int sequence,
        int? previousSequence,
        DateTimeOffset createdAtUtc,
        Ts1NodeManifest manifest,
        Ts1PolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        byte[] body = Ts1Json.Write(writer => WriteBodyObject(
            writer, sequence, previousSequence, createdAtUtc, manifest, policyBinding, note, rollbackTarget));
        return Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant();
    }

    private static void WriteSnapshot(Utf8JsonWriter writer, Ts1Snapshot snapshot)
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
        Ts1NodeManifest manifest,
        Ts1PolicyBinding? policyBinding,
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
        Ts1NodeManifest manifest,
        Ts1PolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        writer.WriteString("format", Ts1Formats.Snapshot);
        writer.WriteNumber("version", Ts1Limits.CurrentVersion);
        writer.WriteNumber("sequence", sequence);
        if (previousSequence is { } previous) writer.WriteNumber("previousSequence", previous);
        Ts1Json.WriteTimestamp(writer, "createdAtUtc", createdAtUtc);
        writer.WritePropertyName("manifest");
        Ts1Json.WriteManifest(writer, manifest);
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

    private static Ts1Snapshot ReadSnapshot(JsonElement root)
    {
        const string path = "$";
        Dictionary<string, JsonElement> properties = Ts1Json.ReadObject(root, path,
            "format", "version", "sequence", "previousSequence", "createdAtUtc", "manifest",
            "policyBinding", "rollbackTarget", "note", "checksumSha256");
        Ts1Json.CheckEnvelope(properties, path, Ts1Formats.Snapshot);
        int sequence = Ts1Json.ReadInt32(Ts1Json.Require(properties, "sequence", path), path + ".sequence");
        int? previousSequence = properties.TryGetValue("previousSequence", out JsonElement previousElement)
            ? Ts1Json.ReadInt32(previousElement, path + ".previousSequence")
            : null;
        DateTimeOffset createdAtUtc = Ts1Json.ReadTimestamp(
            Ts1Json.Require(properties, "createdAtUtc", path), path + ".createdAtUtc");
        Ts1NodeManifest manifest = Ts1Json.ReadManifest(Ts1Json.Require(properties, "manifest", path), path + ".manifest");
        Ts1PolicyBinding? binding = null;
        if (properties.TryGetValue("policyBinding", out JsonElement bindingElement))
        {
            Dictionary<string, JsonElement> bindingProperties = Ts1Json.ReadObject(
                bindingElement, path + ".policyBinding", "revision", "sha256");
            binding = new Ts1PolicyBinding(
                Ts1Json.ReadString(Ts1Json.Require(bindingProperties, "revision", path + ".policyBinding"), path + ".policyBinding.revision"),
                Ts1Json.ReadString(Ts1Json.Require(bindingProperties, "sha256", path + ".policyBinding"), path + ".policyBinding.sha256"));
        }

        int? rollbackTarget = properties.TryGetValue("rollbackTarget", out JsonElement rollbackElement)
            ? Ts1Json.ReadInt32(rollbackElement, path + ".rollbackTarget")
            : null;
        string? note = properties.TryGetValue("note", out JsonElement noteElement)
            ? Ts1Json.ReadString(noteElement, path + ".note")
            : null;
        string checksum = Ts1Json.ReadString(Ts1Json.Require(properties, "checksumSha256", path), path + ".checksumSha256");
        if (checksum.Length != 64 || checksum.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
        {
            throw new Ts1FormatException("invalid_checksum", path + ".checksumSha256");
        }

        var snapshot = new Ts1Snapshot(sequence, previousSequence, createdAtUtc, manifest, binding, note, rollbackTarget);
        if (!string.Equals(snapshot.ChecksumSha256, checksum, StringComparison.Ordinal))
        {
            throw new Ts1FormatException("snapshot_checksum_mismatch", path + ".checksumSha256");
        }

        return snapshot;
    }
}
