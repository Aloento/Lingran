using System.Globalization;
using System.Text.Json;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

internal sealed record GitHubReleaseAsset(string Name, long Size, string? Sha256);

internal sealed record GitHubRelease(
    string TagName,
    DateTimeOffset PublishedAt,
    bool Draft,
    bool Prerelease,
    IReadOnlyDictionary<string, GitHubReleaseAsset> Assets);

internal readonly record struct RuleSetFeedTag(long BundleVersion)
{
    public static bool TryParse(string tag, out RuleSetFeedTag result)
    {
        result = default;
        if (tag.Length != 9 || tag[0] != 'v') return false;
        for (int i = 1; i < tag.Length; i++)
        {
            if (tag[i] is < '0' or > '9') return false;
        }
        if (!DateOnly.TryParseExact(tag.AsSpan(1), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)) return false;
        if (!long.TryParse(tag.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out long version)) return false;
        result = new RuleSetFeedTag(version);
        return true;
    }
}

/// <summary>Strict reader for the selected fields of GitHub's release object. Unknown GitHub fields are ignored.</summary>
internal static class GitHubReleaseParser
{
    private const int MaxAssetCount = 1024;

    public static GitHubRelease Parse(ReadOnlyMemory<byte> utf8)
    {
        JsonDocument document;
        try { document = StrictJson.Parse(utf8); }
        catch (StrictJsonException ex)
        {
            throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "GitHub release metadata is malformed: " + ex.Message, ex);
        }

        using (document)
        {
            try { return ParseRoot(document.RootElement); }
            catch (StrictJsonException ex)
            {
                throw new RuleSetFeedException(RuleSetFeedReason.InvalidRelease, "GitHub release metadata is malformed: " + ex.Message, ex);
            }
        }
    }

    private static GitHubRelease ParseRoot(JsonElement root)
    {
        StrictJson.RequireObject(root, "Release");
        string tag = StrictJson.NonEmptyString(StrictJson.Property(root, "tag_name"), 128);
        DateTimeOffset publishedAt = StrictJson.Timestamp(StrictJson.Property(root, "published_at"));
        bool draft = StrictJson.Bool(StrictJson.Property(root, "draft"));
        bool prerelease = StrictJson.Bool(StrictJson.Property(root, "prerelease"));

        JsonElement assetsValue = StrictJson.Property(root, "assets");
        if (assetsValue.ValueKind != JsonValueKind.Array) throw new StrictJsonException("Field 'assets' must be an array.");
        if (assetsValue.GetArrayLength() > MaxAssetCount) throw new StrictJsonException("Release has too many assets.");

        var assets = new Dictionary<string, GitHubReleaseAsset>(StringComparer.Ordinal);
        foreach (JsonElement assetElement in assetsValue.EnumerateArray())
        {
            StrictJson.RequireObject(assetElement, "Release asset");
            string name = StrictJson.NonEmptyString(StrictJson.Property(assetElement, "name"), 200);
            if (name is "." or ".." || name.IndexOfAny(['/', '\\']) >= 0) throw new StrictJsonException("Release asset name is invalid.");
            long size = StrictJson.Int64(StrictJson.Property(assetElement, "size"));
            if (size < 0) throw new StrictJsonException("Release asset size must not be negative.");
            string? digestSha256 = null;
            if (assetElement.TryGetProperty("digest", out JsonElement digestValue) && digestValue.ValueKind != JsonValueKind.Null)
            {
                string digest = StrictJson.String(digestValue);
                if (!digest.StartsWith("sha256:", StringComparison.Ordinal) || !FeedHex.IsSha256(digest[7..]))
                    throw new StrictJsonException("Release asset digest must be a sha256 digest.");
                digestSha256 = digest[7..];
            }
            var asset = new GitHubReleaseAsset(name, size, digestSha256);
            if (!assets.TryAdd(name, asset)) throw new StrictJsonException("Release metadata contains a duplicate asset name.");
        }

        return new GitHubRelease(tag, publishedAt, draft, prerelease, assets);
    }
}
