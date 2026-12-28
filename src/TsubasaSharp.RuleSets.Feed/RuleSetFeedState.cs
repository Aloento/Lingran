using System.Text.Json;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

public sealed record RuleSetFeedAttempt(
    DateTimeOffset At,
    RuleSetFeedStatus Status,
    RuleSetFeedReason Reason,
    string Detail,
    string? ReleaseTag = null,
    long? BundleVersion = null,
    string? SourceManifestSha256 = null);

/// <summary>Durable, path-free daily scheduling state for the feed. It contains no URL or credential.</summary>
public sealed record RuleSetFeedState
{
    public static RuleSetFeedState Empty { get; } = new();

    public string? MetadataETag { get; init; }
    public string? LastReleaseTag { get; init; }
    public long? LastBundleVersion { get; init; }
    public string? LastSourceManifestSha256 { get; init; }
    public DateTimeOffset? LastSuccessAt { get; init; }
    public int ConsecutiveFailures { get; init; }
    public RuleSetFeedAttempt? LastAttempt { get; init; }
    public DateTimeOffset? NextEarliestCheckAt { get; init; }
}

internal static class RuleSetFeedStateCodec
{
    private const string Schema = "tsubasa.ruleset-feed-state";
    private const int SchemaVersion = 1;
    private const int MaxDetailLength = 512;

    public static byte[] Serialize(RuleSetFeedState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        using var output = new MemoryStream();
        using (var writer = new Utf8JsonWriter(output))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("schemaVersion", SchemaVersion);
            WriteNullableString(writer, "metadataETag", state.MetadataETag);
            WriteNullableString(writer, "lastReleaseTag", state.LastReleaseTag);
            if (state.LastBundleVersion is long version) writer.WriteNumber("lastBundleVersion", version);
            else writer.WriteNull("lastBundleVersion");
            WriteNullableString(writer, "lastSourceManifestSha256", state.LastSourceManifestSha256);
            WriteNullableTimestamp(writer, "lastSuccessAt", state.LastSuccessAt);
            writer.WriteNumber("consecutiveFailures", state.ConsecutiveFailures);
            WriteAttempt(writer, state.LastAttempt);
            WriteNullableTimestamp(writer, "nextEarliestCheckAt", state.NextEarliestCheckAt);
            writer.WriteEndObject();
        }
        return output.ToArray();
    }

    public static RuleSetFeedState Parse(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(utf8);
            return ParseRoot(document.RootElement);
        }
        catch (StrictJsonException ex)
        {
            throw new RuleSetFeedException(RuleSetFeedReason.StateReadError, "Persisted feed state is invalid: " + ex.Message, ex);
        }
    }

    private static RuleSetFeedState ParseRoot(JsonElement root)
    {
        StrictJson.RequireOnlyFields(root,
            "schema", "schemaVersion", "metadataETag", "lastReleaseTag", "lastBundleVersion",
            "lastSourceManifestSha256", "lastSuccessAt", "consecutiveFailures", "lastAttempt", "nextEarliestCheckAt");
        if (!string.Equals(StrictJson.String(StrictJson.Property(root, "schema")), Schema, StringComparison.Ordinal) ||
            StrictJson.Int32(StrictJson.Property(root, "schemaVersion")) != SchemaVersion)
            throw new StrictJsonException("Feed state schema is not supported.");

        string? etag = NullableString(root, "metadataETag", 512);
        string? lastReleaseTag = NullableString(root, "lastReleaseTag", 128);
        long? lastBundleVersion = NullablePositiveInt64(root, "lastBundleVersion");
        string? lastSourceManifestSha256 = NullableSha256(root, "lastSourceManifestSha256");
        DateTimeOffset? lastSuccessAt = NullableTimestamp(root, "lastSuccessAt");
        int failures = StrictJson.Int32(StrictJson.Property(root, "consecutiveFailures"));
        if (failures is < 0 or > 1_000_000) throw new StrictJsonException("Feed state failure count is outside the supported range.");
        RuleSetFeedAttempt? attempt = ParseAttempt(StrictJson.Property(root, "lastAttempt"));
        DateTimeOffset? nextEarliestCheckAt = NullableTimestamp(root, "nextEarliestCheckAt");
        return new RuleSetFeedState
        {
            MetadataETag = etag,
            LastReleaseTag = lastReleaseTag,
            LastBundleVersion = lastBundleVersion,
            LastSourceManifestSha256 = lastSourceManifestSha256,
            LastSuccessAt = lastSuccessAt,
            ConsecutiveFailures = failures,
            LastAttempt = attempt,
            NextEarliestCheckAt = nextEarliestCheckAt,
        };
    }

    private static RuleSetFeedAttempt? ParseAttempt(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Null) return null;
        StrictJson.RequireOnlyFields(value, "at", "status", "reason", "detail", "releaseTag", "bundleVersion", "sourceManifestSha256");
        DateTimeOffset at = StrictJson.Timestamp(StrictJson.Property(value, "at"));
        RuleSetFeedStatus status = ParseEnum<RuleSetFeedStatus>(StrictJson.String(StrictJson.Property(value, "status")));
        RuleSetFeedReason reason = ParseEnum<RuleSetFeedReason>(StrictJson.String(StrictJson.Property(value, "reason")));
        string detail = StrictJson.String(StrictJson.Property(value, "detail"));
        if (detail.Length > MaxDetailLength) throw new StrictJsonException("Feed attempt detail is too long.");
        foreach (char c in detail) if (char.IsControl(c)) throw new StrictJsonException("Feed attempt detail contains control characters.");
        string? releaseTag = NullableString(value, "releaseTag", 128);
        long? bundleVersion = NullablePositiveInt64(value, "bundleVersion");
        string? sourceManifestSha256 = NullableSha256(value, "sourceManifestSha256");
        return new RuleSetFeedAttempt(at, status, reason, detail, releaseTag, bundleVersion, sourceManifestSha256);
    }

    private static T ParseEnum<T>(string text) where T : struct, Enum
    {
        if (!Enum.TryParse(text, ignoreCase: false, out T value) || !Enum.IsDefined(value))
            throw new StrictJsonException("Feed state contains an unknown enum value.");
        return value;
    }

    private static void WriteAttempt(Utf8JsonWriter writer, RuleSetFeedAttempt? attempt)
    {
        if (attempt is null) { writer.WriteNull("lastAttempt"); return; }
        writer.WriteStartObject("lastAttempt");
        writer.WriteString("at", StrictJson.FormatTimestamp(attempt.At));
        writer.WriteString("status", attempt.Status.ToString());
        writer.WriteString("reason", attempt.Reason.ToString());
        writer.WriteString("detail", attempt.Detail);
        WriteNullableString(writer, "releaseTag", attempt.ReleaseTag);
        if (attempt.BundleVersion is long version) writer.WriteNumber("bundleVersion", version);
        else writer.WriteNull("bundleVersion");
        WriteNullableString(writer, "sourceManifestSha256", attempt.SourceManifestSha256);
        writer.WriteEndObject();
    }

    private static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name);
        else writer.WriteString(name, value);
    }

    private static void WriteNullableTimestamp(Utf8JsonWriter writer, string name, DateTimeOffset? value)
    {
        if (value is null) writer.WriteNull(name);
        else writer.WriteString(name, StrictJson.FormatTimestamp(value.Value));
    }

    private static string? NullableString(JsonElement parent, string name, int maxLength)
    {
        JsonElement value = StrictJson.Property(parent, name);
        if (value.ValueKind == JsonValueKind.Null) return null;
        return StrictJson.NonEmptyString(value, maxLength);
    }

    private static long? NullablePositiveInt64(JsonElement parent, string name)
    {
        JsonElement value = StrictJson.Property(parent, name);
        if (value.ValueKind == JsonValueKind.Null) return null;
        long number = StrictJson.Int64(value);
        if (number < 1) throw new StrictJsonException("Feed state bundle version must be positive.");
        return number;
    }

    private static string? NullableSha256(JsonElement parent, string name)
    {
        JsonElement value = StrictJson.Property(parent, name);
        if (value.ValueKind == JsonValueKind.Null) return null;
        return StrictJson.Sha256Hex(value);
    }

    private static DateTimeOffset? NullableTimestamp(JsonElement parent, string name)
    {
        JsonElement value = StrictJson.Property(parent, name);
        if (value.ValueKind == JsonValueKind.Null) return null;
        return StrictJson.Timestamp(value);
    }
}

internal sealed class RuleSetFeedStateStore
{
    private readonly string _path;

    public RuleSetFeedStateStore(string rootPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        _path = Path.Combine(rootPath, "feed-state.json");
        if (!File.Exists(_path))
        {
            State = RuleSetFeedState.Empty;
            return;
        }
        try { State = RuleSetFeedStateCodec.Parse(File.ReadAllBytes(_path)); }
        catch (RuleSetFeedException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new RuleSetFeedException(RuleSetFeedReason.StateReadError, "Persisted feed state could not be read.", ex);
        }
    }

    public RuleSetFeedState State { get; private set; }

    public async Task SaveAsync(RuleSetFeedState state, CancellationToken cancellationToken)
    {
        byte[] json = RuleSetFeedStateCodec.Serialize(state);
        string temporary = _path + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 8192,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(json, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, _path, overwrite: true);
            State = state;
        }
        catch (OperationCanceledException)
        {
            TryDelete(temporary);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(temporary);
            throw new RuleSetFeedException(RuleSetFeedReason.StateWriteError, "Feed state could not be persisted.", ex);
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
