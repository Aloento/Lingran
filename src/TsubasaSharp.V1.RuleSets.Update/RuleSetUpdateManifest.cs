using System.Text.Json;

namespace TsubasaSharp.V1.RuleSets.Update;

public sealed record RuleSetUpdateSet
{
    public required string Id { get; init; }
    public required string FileName { get; init; }
    public required long Bytes { get; init; }
    public required string Sha256 { get; init; }
    public required int Rules { get; init; }
}

/// <summary>The application-owned strict update manifest. It is not the human-readable canonical manifest.</summary>
public sealed record RuleSetUpdateManifest
{
    public const string CurrentSchema = "tsubasa.ruleset-v5-update";
    public const int CurrentSchemaVersion = 1;
    public const string DefaultSource = "tsubasa-rules-v5";
    public const string DefaultChannel = "stable";
    public const string RequiredFormat = "SRS";
    public const int RequiredFormatVersion = 5;
    public const string RequiredEncodingProfile = "tsubasa.rules-v5-canonical/1";

    public required string Source { get; init; }
    public required string Channel { get; init; }
    public required long BundleVersion { get; init; }
    public required DateTimeOffset PublishedAt { get; init; }
    public required Version MinClientVersion { get; init; }
    public required long TotalBytes { get; init; }
    public required long TotalRules { get; init; }
    public required string Generator { get; init; }
    public required string License { get; init; }
    public required IReadOnlyList<RuleSetUpdateSet> Sets { get; init; }

    public string MinClientVersionText => MinClientVersion.Major + "." + MinClientVersion.Minor + "." + MinClientVersion.Build;

    internal RuleSetBundleDescriptor ToDescriptor(string manifestSha256) => new()
    {
        BundleId = RuleSetBundleDescriptor.ComputeId(BundleVersion, manifestSha256),
        BundleVersion = BundleVersion,
        ManifestSha256 = manifestSha256,
        PublishedAt = PublishedAt,
        SetCount = Sets.Count,
        TotalBytes = TotalBytes,
        TotalRules = TotalRules,
        Source = Source,
        Channel = Channel,
        Sets = Sets.Select(s => new RuleSetBundleSetSummary(s.Id, s.Bytes, s.Sha256, s.Rules)).ToArray(),
    };
}

public static class RuleSetUpdateManifestParser
{
    private static readonly string[] SetFields = ["id", "file", "bytes", "sha256", "rules"];

    public static RuleSetUpdateManifest Parse(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(utf8);
            return ParseRoot(document.RootElement);
        }
        catch (StrictJsonException ex)
        {
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, ex.Message, ex);
        }
        catch (OverflowException ex)
        {
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Manifest totals overflow.", ex);
        }
    }

    private static RuleSetUpdateManifest ParseRoot(JsonElement root)
    {
        StrictJson.RequireObject(root, "Manifest");
        bool hasSchema = root.TryGetProperty("schema", out JsonElement schemaValue);
        if (!hasSchema || schemaValue.ValueKind != JsonValueKind.String)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Manifest schema field is missing or invalid.");
        if (!string.Equals(schemaValue.GetString(), RuleSetUpdateManifest.CurrentSchema, StringComparison.Ordinal))
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnknownManifestSchema, "Manifest schema is not supported.");

        StrictJson.RequireOnlyFields(root,
            "schema", "schemaVersion", "source", "channel", "bundleVersion", "publishedAt",
            "minClientVersion", "format", "formatVersion", "encodingProfile",
            "totalBytes", "totalRules", "sets", "generator", "license");

        if (StrictJson.Int32(StrictJson.Property(root, "schemaVersion")) != RuleSetUpdateManifest.CurrentSchemaVersion)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnsupportedSchemaVersion, "Manifest schemaVersion is not supported.");

        string format = StrictJson.NonEmptyString(StrictJson.Property(root, "format"), 32);
        if (!string.Equals(format, RuleSetUpdateManifest.RequiredFormat, StringComparison.Ordinal))
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnsupportedFormat, "Manifest format must be SRS.");
        if (StrictJson.Int32(StrictJson.Property(root, "formatVersion")) != RuleSetUpdateManifest.RequiredFormatVersion)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnsupportedFormat, "Manifest formatVersion must be 5.");
        if (!string.Equals(StrictJson.String(StrictJson.Property(root, "encodingProfile")), RuleSetUpdateManifest.RequiredEncodingProfile, StringComparison.Ordinal))
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.UnsupportedEncodingProfile, "Manifest encodingProfile is not the canonical v5 profile.");

        string source = StrictJson.NonEmptyString(StrictJson.Property(root, "source"), 100);
        string channel = StrictJson.NonEmptyString(StrictJson.Property(root, "channel"), 100);
        long bundleVersion = StrictJson.Int64(StrictJson.Property(root, "bundleVersion"));
        if (bundleVersion < 1) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "bundleVersion must be positive.");
        DateTimeOffset publishedAt = StrictJson.Timestamp(StrictJson.Property(root, "publishedAt"));
        string minClient = StrictJson.String(StrictJson.Property(root, "minClientVersion"));
        if (!RuleSetUpdateVersion.TryParse(minClient, out Version minClientVersion))
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "minClientVersion must be MAJOR.MINOR.PATCH.");
        string generator = StrictJson.NonEmptyString(StrictJson.Property(root, "generator"), 256);
        string license = StrictJson.NonEmptyString(StrictJson.Property(root, "license"), 256);
        long totalBytes = StrictJson.Int64(StrictJson.Property(root, "totalBytes"));
        long totalRules = StrictJson.Int64(StrictJson.Property(root, "totalRules"));
        if (totalBytes <= 0 || totalRules <= 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Manifest totals must be positive.");

        JsonElement setsValue = StrictJson.Property(root, "sets");
        if (setsValue.ValueKind != JsonValueKind.Array) throw new StrictJsonException("JSON field 'sets' must be an array.");
        if (setsValue.GetArrayLength() != RuleSetCatalog.ExpectedSetCount)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Manifest must contain exactly the fixed 16 rule set ids.");

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var sets = new List<RuleSetUpdateSet>(RuleSetCatalog.ExpectedSetCount);
        long sumBytes = 0;
        long sumRules = 0;
        foreach (JsonElement item in setsValue.EnumerateArray())
        {
            StrictJson.RequireObject(item, "set entry");
            StrictJson.RequireOnlyFields(item, SetFields);
            string id = StrictJson.NonEmptyString(StrictJson.Property(item, "id"), 64);
            if (!RuleSetCatalog.IsExpected(id) || !ids.Add(id))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Manifest set id is outside the fixed catalog or is duplicated.");
            string file = StrictJson.NonEmptyString(StrictJson.Property(item, "file"), 128);
            if (!string.Equals(file, RuleSetCatalog.FileNameFor(id), StringComparison.Ordinal))
                throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Manifest set file name does not match its catalog id.");
            long bytes = StrictJson.Int64(StrictJson.Property(item, "bytes"));
            if (bytes <= 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Set bytes must be positive.");
            if (bytes > int.MaxValue - 1) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetTooLarge, "Set bytes exceed the supported range.");
            int rules = StrictJson.Int32(StrictJson.Property(item, "rules"));
            if (rules < 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Set rules must not be negative.");
            if (rules == 0) throw new RuleSetUpdateFormatException(RuleSetUpdateReason.EmptySet, "An empty rule set is not accepted.");
            string sha256 = StrictJson.Sha256Hex(StrictJson.Property(item, "sha256"));
            sumBytes = checked(sumBytes + bytes);
            sumRules = checked(sumRules + rules);
            sets.Add(new RuleSetUpdateSet { Id = id, FileName = file, Bytes = bytes, Sha256 = sha256, Rules = rules });
        }

        if (ids.Count != RuleSetCatalog.ExpectedSetCount)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.SetCatalogMismatch, "Manifest does not cover the fixed catalog.");
        if (sumBytes != totalBytes || sumRules != totalRules)
            throw new RuleSetUpdateFormatException(RuleSetUpdateReason.InvalidManifest, "Manifest totals do not equal the sum of its set entries.");

        return new RuleSetUpdateManifest
        {
            Source = source,
            Channel = channel,
            BundleVersion = bundleVersion,
            PublishedAt = publishedAt,
            MinClientVersion = minClientVersion,
            TotalBytes = totalBytes,
            TotalRules = totalRules,
            Generator = generator,
            License = license,
            Sets = sets,
        };
    }
}
