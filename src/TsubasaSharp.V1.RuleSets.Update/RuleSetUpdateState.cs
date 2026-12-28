using System.Text.Json;

namespace TsubasaSharp.V1.RuleSets.Update;

/// <summary>
/// Durable, path-free update state. It records only bundle descriptors and outcome metadata; no
/// absolute path, credential, URL or account identifier is persisted.
/// </summary>
public sealed record RuleSetUpdateState
{
    public static RuleSetUpdateState Empty { get; } = new();
    public RuleSetBundleDescriptor? Builtin { get; init; }
    public RuleSetBundleDescriptor? Current { get; init; }
    public RuleSetBundleDescriptor? Previous { get; init; }
    public RuleSetBundleDescriptor? RolledBackFrom { get; init; }
    public string? ManifestETag { get; init; }
    public int ConsecutiveFailures { get; init; }
    public RuleSetUpdateAttempt? LastAttempt { get; init; }
    public RuleSetUpdateLastSuccess? LastSuccess { get; init; }
    public DateTimeOffset? NextEarliestAttemptAt { get; init; }
}

internal static class RuleSetUpdateStateCodec
{
    public const string Schema = "tsubasa.ruleset-v5-update-state";
    public const int SchemaVersion = 1;

    private static readonly string[] DescriptorFields =
    [
        "bundleId", "bundleVersion", "manifestSha256", "publishedAt", "setCount",
        "totalBytes", "totalRules", "source", "channel", "sets",
    ];

    public static byte[] Serialize(RuleSetUpdateState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        using var output = new MemoryStream();
        using (var writer = new Utf8JsonWriter(output))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("schemaVersion", SchemaVersion);
            WriteDescriptor(writer, "builtin", state.Builtin);
            WriteDescriptor(writer, "current", state.Current);
            WriteDescriptor(writer, "previous", state.Previous);
            WriteDescriptor(writer, "rolledBackFrom", state.RolledBackFrom);
            WriteNullableString(writer, "manifestETag", state.ManifestETag);
            writer.WriteNumber("consecutiveFailures", state.ConsecutiveFailures);
            WriteAttempt(writer, "lastAttempt", state.LastAttempt);
            WriteLastSuccess(writer, "lastSuccess", state.LastSuccess);
            WriteNullableTimestamp(writer, "nextEarliestAttemptAt", state.NextEarliestAttemptAt);
            writer.WriteEndObject();
        }
        return output.ToArray();
    }

    private static void WriteDescriptor(Utf8JsonWriter writer, string name, RuleSetBundleDescriptor? value)
    {
        if (value is null) { writer.WriteNull(name); return; }
        writer.WriteStartObject(name);
        writer.WriteString("bundleId", value.BundleId);
        writer.WriteNumber("bundleVersion", value.BundleVersion);
        writer.WriteString("manifestSha256", value.ManifestSha256);
        writer.WriteString("publishedAt", StrictJson.FormatTimestamp(value.PublishedAt));
        writer.WriteNumber("setCount", value.SetCount);
        writer.WriteNumber("totalBytes", value.TotalBytes);
        writer.WriteNumber("totalRules", value.TotalRules);
        writer.WriteString("source", value.Source);
        writer.WriteString("channel", value.Channel);
        writer.WriteStartArray("sets");
        foreach (RuleSetBundleSetSummary set in value.Sets)
        {
            writer.WriteStartObject();
            writer.WriteString("id", set.Id);
            writer.WriteNumber("bytes", set.Bytes);
            writer.WriteString("sha256", set.Sha256);
            writer.WriteNumber("rules", set.Rules);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name); else writer.WriteString(name, value);
    }

    private static void WriteNullableTimestamp(Utf8JsonWriter writer, string name, DateTimeOffset? value)
    {
        if (value is null) writer.WriteNull(name); else writer.WriteString(name, StrictJson.FormatTimestamp(value.Value));
    }

    private static void WriteAttempt(Utf8JsonWriter writer, string name, RuleSetUpdateAttempt? value)
    {
        if (value is null) { writer.WriteNull(name); return; }
        writer.WriteStartObject(name);
        writer.WriteString("at", StrictJson.FormatTimestamp(value.At));
        writer.WriteString("status", value.Status.ToString());
        writer.WriteString("reason", value.Reason.ToString());
        writer.WriteString("detail", value.Detail);
        if (value.CandidateVersion is null) writer.WriteNull("candidateVersion");
        else writer.WriteNumber("candidateVersion", value.CandidateVersion.Value);
        writer.WriteEndObject();
    }

    private static void WriteLastSuccess(Utf8JsonWriter writer, string name, RuleSetUpdateLastSuccess? value)
    {
        if (value is null) { writer.WriteNull(name); return; }
        writer.WriteStartObject(name);
        writer.WriteString("at", StrictJson.FormatTimestamp(value.At));
        writer.WriteNumber("bundleVersion", value.BundleVersion);
        writer.WriteString("manifestSha256", value.ManifestSha256);
        writer.WriteEndObject();
    }

    public static RuleSetUpdateState Parse(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(utf8);
            JsonElement root = document.RootElement;
            StrictJson.RequireObject(root, "State");
            StrictJson.RequireOnlyFields(root,
                "schema", "schemaVersion", "builtin", "current", "previous", "rolledBackFrom",
                "manifestETag", "consecutiveFailures", "lastAttempt", "lastSuccess", "nextEarliestAttemptAt");
            if (!string.Equals(StrictJson.String(StrictJson.Property(root, "schema")), Schema, StringComparison.Ordinal))
                throw new StrictJsonException("State schema is not supported.");
            if (StrictJson.Int32(StrictJson.Property(root, "schemaVersion")) != SchemaVersion)
                throw new StrictJsonException("State schemaVersion is not supported.");
            RuleSetBundleDescriptor? builtin = ReadNullableDescriptor(StrictJson.Property(root, "builtin"));
            RuleSetBundleDescriptor? current = ReadNullableDescriptor(StrictJson.Property(root, "current"));
            RuleSetBundleDescriptor? previous = ReadNullableDescriptor(StrictJson.Property(root, "previous"));
            RuleSetBundleDescriptor? rolledBackFrom = ReadNullableDescriptor(StrictJson.Property(root, "rolledBackFrom"));
            string? etag = ReadNullableString(StrictJson.Property(root, "manifestETag"), 512);
            int consecutiveFailures = StrictJson.Int32(StrictJson.Property(root, "consecutiveFailures"));
            if (consecutiveFailures < 0 || consecutiveFailures > 1_000_000) throw new StrictJsonException("State consecutiveFailures is invalid.");
            RuleSetUpdateAttempt? lastAttempt = ReadNullableAttempt(StrictJson.Property(root, "lastAttempt"));
            RuleSetUpdateLastSuccess? lastSuccess = ReadNullableLastSuccess(StrictJson.Property(root, "lastSuccess"));
            DateTimeOffset? nextEarliest = ReadNullableTimestamp(StrictJson.Property(root, "nextEarliestAttemptAt"));
            return new RuleSetUpdateState
            {
                Builtin = builtin,
                Current = current,
                Previous = previous,
                RolledBackFrom = rolledBackFrom,
                ManifestETag = etag,
                ConsecutiveFailures = consecutiveFailures,
                LastAttempt = lastAttempt,
                LastSuccess = lastSuccess,
                NextEarliestAttemptAt = nextEarliest,
            };
        }
        catch (StrictJsonException ex)
        {
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.StateReadError, ex.Message, ex);
        }
    }

    private static RuleSetBundleDescriptor? ReadNullableDescriptor(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : ReadDescriptor(value);

    private static RuleSetBundleDescriptor ReadDescriptor(JsonElement value)
    {
        StrictJson.RequireObject(value, "Descriptor");
        StrictJson.RequireOnlyFields(value, DescriptorFields);
        string bundleId = StrictJson.NonEmptyString(StrictJson.Property(value, "bundleId"), 100);
        long bundleVersion = StrictJson.Int64(StrictJson.Property(value, "bundleVersion"));
        if (bundleVersion < 1) throw new StrictJsonException("Descriptor bundleVersion is invalid.");
        string manifestSha = StrictJson.Sha256Hex(StrictJson.Property(value, "manifestSha256"));
        if (!string.Equals(bundleId, RuleSetBundleDescriptor.ComputeId(bundleVersion, manifestSha), StringComparison.Ordinal))
            throw new StrictJsonException("Descriptor bundleId does not match its version and manifest hash.");
        DateTimeOffset publishedAt = StrictJson.Timestamp(StrictJson.Property(value, "publishedAt"));
        int setCount = StrictJson.Int32(StrictJson.Property(value, "setCount"));
        long totalBytes = StrictJson.Int64(StrictJson.Property(value, "totalBytes"));
        long totalRules = StrictJson.Int64(StrictJson.Property(value, "totalRules"));
        if (setCount != RuleSetCatalog.ExpectedSetCount || totalBytes <= 0 || totalRules <= 0) throw new StrictJsonException("Descriptor totals are invalid.");
        string source = StrictJson.NonEmptyString(StrictJson.Property(value, "source"), 100);
        string channel = StrictJson.NonEmptyString(StrictJson.Property(value, "channel"), 100);
        JsonElement setsValue = StrictJson.Property(value, "sets");
        if (setsValue.ValueKind != JsonValueKind.Array || setsValue.GetArrayLength() != setCount) throw new StrictJsonException("Descriptor sets are invalid.");
        var summaries = new List<RuleSetBundleSetSummary>(setCount);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        long sumBytes = 0;
        long sumRules = 0;
        foreach (JsonElement item in setsValue.EnumerateArray())
        {
            StrictJson.RequireOnlyFields(item, "id", "bytes", "sha256", "rules");
            string id = StrictJson.NonEmptyString(StrictJson.Property(item, "id"), 64);
            if (!RuleSetCatalog.IsExpected(id) || !ids.Add(id)) throw new StrictJsonException("Descriptor set id is not in the fixed catalog.");
            long bytes = StrictJson.Int64(StrictJson.Property(item, "bytes"));
            int rules = StrictJson.Int32(StrictJson.Property(item, "rules"));
            if (bytes <= 0 || rules <= 0) throw new StrictJsonException("Descriptor set totals are invalid.");
            string sha = StrictJson.Sha256Hex(StrictJson.Property(item, "sha256"));
            sumBytes = checked(sumBytes + bytes);
            sumRules = checked(sumRules + rules);
            summaries.Add(new RuleSetBundleSetSummary(id, bytes, sha, rules));
        }
        if (ids.Count != setCount || sumBytes != totalBytes || sumRules != totalRules) throw new StrictJsonException("Descriptor does not cover the fixed catalog consistently.");
        return new RuleSetBundleDescriptor
        {
            BundleId = bundleId, BundleVersion = bundleVersion, ManifestSha256 = manifestSha, PublishedAt = publishedAt,
            SetCount = setCount, TotalBytes = totalBytes, TotalRules = totalRules, Source = source, Channel = channel, Sets = summaries,
        };
    }

    private static string? ReadNullableString(JsonElement value, int maxLength)
    {
        if (value.ValueKind == JsonValueKind.Null) return null;
        string text = StrictJson.String(value);
        if (text.Length > maxLength) throw new StrictJsonException("State string is too long.");
        foreach (char c in text) if (char.IsControl(c)) throw new StrictJsonException("State string contains control characters.");
        return text;
    }

    private static DateTimeOffset? ReadNullableTimestamp(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : StrictJson.Timestamp(value);

    private static RuleSetUpdateAttempt? ReadNullableAttempt(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Null) return null;
        StrictJson.RequireOnlyFields(value, "at", "status", "reason", "detail", "candidateVersion");
        DateTimeOffset at = StrictJson.Timestamp(StrictJson.Property(value, "at"));
        RuleSetUpdateStatus status = ParseEnum<RuleSetUpdateStatus>(StrictJson.String(StrictJson.Property(value, "status")));
        RuleSetUpdateReason reason = ParseEnum<RuleSetUpdateReason>(StrictJson.String(StrictJson.Property(value, "reason")));
        string detail = ReadDetail(StrictJson.Property(value, "detail"));
        JsonElement candidate = StrictJson.Property(value, "candidateVersion");
        long? candidateVersion = candidate.ValueKind == JsonValueKind.Null ? null : StrictJson.Int64(candidate);
        if (candidateVersion is < 1) throw new StrictJsonException("State candidateVersion is invalid.");
        return new RuleSetUpdateAttempt(at, status, reason, detail, candidateVersion);
    }

    internal static string ReadDetail(JsonElement value)
    {
        string detail = StrictJson.String(value);
        if (detail.Length > 1024) throw new StrictJsonException("State detail is too long.");
        foreach (char c in detail) if (char.IsControl(c) && c is not '\t') throw new StrictJsonException("State detail contains control characters.");
        return detail;
    }

    private static RuleSetUpdateLastSuccess? ReadNullableLastSuccess(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Null) return null;
        StrictJson.RequireOnlyFields(value, "at", "bundleVersion", "manifestSha256");
        DateTimeOffset at = StrictJson.Timestamp(StrictJson.Property(value, "at"));
        long bundleVersion = StrictJson.Int64(StrictJson.Property(value, "bundleVersion"));
        if (bundleVersion < 1) throw new StrictJsonException("State success bundleVersion is invalid.");
        string sha = StrictJson.Sha256Hex(StrictJson.Property(value, "manifestSha256"));
        return new RuleSetUpdateLastSuccess(at, bundleVersion, sha);
    }

    private static TEnum ParseEnum<TEnum>(string text) where TEnum : struct, Enum
    {
        if (text.Length == 0 || !char.IsLetter(text[0]) || !Enum.TryParse(text, ignoreCase: false, out TEnum result) || !Enum.IsDefined(result))
            throw new StrictJsonException("State enum value is invalid.");
        return result;
    }
}
