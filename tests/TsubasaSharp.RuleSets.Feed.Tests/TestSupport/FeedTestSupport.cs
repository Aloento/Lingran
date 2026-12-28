using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed.Tests.TestSupport;

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        RootPath = Path.Combine(Path.GetTempPath(), "TsubasaSharp-rules-feed-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(RootPath);
    }

    public string RootPath { get; }

    public void Dispose()
    {
        try { Directory.Delete(RootPath, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

internal static class FeedTest
{
    public const string Repository = RuleSetFeedOptions.DefaultRepository;
    public const string MetadataUri = "https://api.github.com/repos/MirrorGroup/airlane-rulesets/releases/latest";
    public static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset BuiltinPublishedAt = new(2026, 12, 27, 7, 52, 35, TimeSpan.Zero);
    public static readonly DateTimeOffset CandidatePublishedAt = new(2026, 12, 28, 7, 52, 35, TimeSpan.Zero);

    public static RuleSetFeedOptions Options() => new()
    {
        RequestTimeout = TimeSpan.FromSeconds(5),
        Schedule = new RuleSetUpdateSchedulePolicy
        {
            CheckInterval = TimeSpan.FromHours(24),
            FailureBackoffBase = TimeSpan.FromMinutes(5),
            FailureBackoffMaximum = TimeSpan.FromHours(2),
            JitterFraction = 0,
        },
    };

    public static string DownloadBase(string tag) =>
        "https://github.com/" + Repository + "/releases/download/" + Uri.EscapeDataString(tag) + "/";

    public static string Sha256(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static Dictionary<string, byte[]> Sources(string marker, int version = 3)
    {
        var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string id in RuleSetCatalog.SetIds)
            result.Add(id, CreateSource(id, marker, version));
        return result;
    }

    public static byte[] CreateSource(string id, string marker, int version = 3)
    {
        var rule = new JsonObject
        {
            ["domain"] = new JsonArray("a." + marker + "." + id + ".example.test"),
            ["domain_suffix"] = new JsonArray("b." + marker + "." + id + ".example.test"),
            ["domain_keyword"] = new JsonArray("kw-" + marker + "-" + id),
            ["ip_cidr"] = new JsonArray("203.0.113.0/24"),
        };
        var root = new JsonObject
        {
            ["version"] = version,
            ["rules"] = new JsonArray(rule),
        };
        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    public static byte[] UpstreamManifest(
        IReadOnlyDictionary<string, byte[]> sources,
        bool includeJsonFiles = true,
        string generatedAt = "2026-12-28T07:51:59.132Z")
    {
        var formats = includeJsonFiles ? new JsonArray("srs", "json") : new JsonArray("srs");
        var sets = new JsonArray();
        foreach (string id in RuleSetCatalog.SetIds)
        {
            var files = new JsonObject();
            if (includeJsonFiles)
                files["json"] = new JsonObject { ["sha256"] = Sha256(sources[id]) };
            files["srs"] = new JsonObject { ["sha256"] = new string('a', 64) };
            sets.Add(new JsonObject
            {
                ["id"] = id,
                ["displayName"] = "AirLane " + id,
                ["entries"] = 1,
                ["sources"] = 1,
                ["files"] = files,
            });
        }
        var root = new JsonObject
        {
            ["version"] = 1,
            ["generatedAt"] = generatedAt,
            ["formats"] = formats,
            ["sets"] = sets,
        };
        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    public static byte[] ReleaseMetadata(string tag, DateTimeOffset publishedAt, IReadOnlyDictionary<string, byte[]> assets)
    {
        var assetArray = new JsonArray();
        foreach (var pair in assets)
        {
            assetArray.Add(new JsonObject
            {
                ["name"] = pair.Key,
                ["size"] = pair.Value.LongLength,
                ["digest"] = "sha256:" + Sha256(pair.Value),
                ["browser_download_url"] = DownloadBase(tag) + Uri.EscapeDataString(pair.Key),
            });
        }
        var root = new JsonObject
        {
            ["tag_name"] = tag,
            ["published_at"] = publishedAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["draft"] = false,
            ["prerelease"] = false,
            ["assets"] = assetArray,
        };
        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    public static byte[] ReplaceAscii(byte[] source, string from, string to)
    {
        if (Encoding.UTF8.GetByteCount(from) != Encoding.UTF8.GetByteCount(to))
            throw new ArgumentException("Replacement must have the same UTF-8 byte length.", nameof(to));
        byte[] needle = Encoding.UTF8.GetBytes(from);
        byte[] replacement = Encoding.UTF8.GetBytes(to);
        byte[] result = (byte[])source.Clone();
        int at = result.AsSpan().IndexOf(needle);
        if (at < 0) throw new InvalidOperationException("The bytes to replace were not found.");
        replacement.CopyTo(result.AsSpan(at));
        return result;
    }

    public static async Task<RuleSetBundleStore> CreateStoreAsync(string rootPath, RuleSetFeedOptions options)
    {
        FeedRelease builtin = FeedRelease.Create("v20261227", "builtin", BuiltinPublishedAt);
        RuleSetFeedConversion conversion = RuleSetFeedConverter.Convert(
            builtin.Manifest,
            UpstreamRuleSetManifestParser.Parse(builtin.Manifest),
            builtin.Sources,
            builtin.Tag,
            builtin.BundleVersion,
            builtin.PublishedAt,
            options);
        var store = new RuleSetBundleStore(rootPath, options.RuleSetLimits);
        await store.InitializeBuiltinAsync(new RuleSetBundleSource
        {
            ManifestJson = conversion.UpdateManifestBytes,
            Sets = conversion.Sets,
        });
        return store;
    }

    public static HttpResponseMessage BytesResponse(byte[] body, string? etag = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };
        response.Content.Headers.ContentLength = body.LongLength;
        if (etag is not null) response.Headers.ETag = new EntityTagHeaderValue(etag);
        return response;
    }

    public static HttpResponseMessage NotModifiedResponse(string etag)
    {
        var response = new HttpResponseMessage(HttpStatusCode.NotModified);
        response.Headers.ETag = new EntityTagHeaderValue(etag);
        return response;
    }

    public static HttpResponseMessage RedirectResponse(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(location, UriKind.Absolute);
        return response;
    }
}

internal sealed class FeedRelease
{
    public required string Tag { get; init; }
    public required DateTimeOffset PublishedAt { get; init; }
    public required byte[] Manifest { get; set; }
    public required Dictionary<string, byte[]> Sources { get; set; }
    public required byte[] Metadata { get; set; }

    public long BundleVersion => long.Parse(Tag.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture);
    public string DownloadDirectory => FeedTest.DownloadBase(Tag);

    public Dictionary<string, byte[]> ReleaseAssets()
    {
        var assets = new Dictionary<string, byte[]>(StringComparer.Ordinal) { ["manifest.json"] = Manifest };
        foreach (var pair in Sources) assets.Add(pair.Key + ".json", pair.Value);
        return assets;
    }

    public void RebuildMetadata() => Metadata = FeedTest.ReleaseMetadata(Tag, PublishedAt, ReleaseAssets());

    public static FeedRelease Create(string tag, string marker, DateTimeOffset? publishedAt = null)
    {
        Dictionary<string, byte[]> sources = FeedTest.Sources(marker);
        byte[] manifest = FeedTest.UpstreamManifest(sources);
        return FromParts(tag, publishedAt ?? FeedTest.CandidatePublishedAt, manifest, sources);
    }

    public static FeedRelease FromParts(string tag, DateTimeOffset publishedAt, byte[] manifest, Dictionary<string, byte[]> sources)
    {
        var release = new FeedRelease { Tag = tag, PublishedAt = publishedAt, Manifest = manifest, Sources = sources, Metadata = [] };
        release.RebuildMetadata();
        return release;
    }
}

internal sealed class FakeGitHubHandler : HttpMessageHandler
{
    private readonly Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> _routes = new(StringComparer.Ordinal);
    private readonly List<Uri> _requests = [];

    public IReadOnlyList<Uri> Requests => _requests;
    public int Count => _requests.Count;

    public void Add(string uri, Func<HttpRequestMessage, HttpResponseMessage> route) => _routes[uri] = route;

    public void AddFeedRelease(FeedRelease release, bool redirectDownloads = false, string? metadataEtag = null)
    {
        string? etagValue = metadataEtag is null ? null : "\"" + metadataEtag + "\"";
        Add(FeedTest.MetadataUri, request =>
        {
            if (etagValue is not null && request.Headers.IfNoneMatch.Any(tag => tag.Tag == etagValue))
                return FeedTest.NotModifiedResponse(etagValue);
            return FeedTest.BytesResponse(release.Metadata, etagValue);
        });

        foreach (var pair in release.ReleaseAssets())
        {
            string primary = release.DownloadDirectory + Uri.EscapeDataString(pair.Key);
            byte[] body = pair.Value;
            if (!redirectDownloads)
            {
                Add(primary, _ => FeedTest.BytesResponse(body));
                continue;
            }
            string redirected = "https://release-assets.githubusercontent.com/test/" +
                Uri.EscapeDataString(release.Tag) + "/" + Uri.EscapeDataString(pair.Key);
            Add(primary, _ => FeedTest.RedirectResponse(redirected));
            Add(redirected, _ => FeedTest.BytesResponse(body));
        }
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Uri uri = request.RequestUri ?? throw new InvalidOperationException("Request URI is missing.");
        _requests.Add(uri);
        if (!_routes.TryGetValue(uri.AbsoluteUri, out Func<HttpRequestMessage, HttpResponseMessage>? route))
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request });
        }
        HttpResponseMessage response = route(request);
        response.RequestMessage ??= request;
        return Task.FromResult(response);
    }
}
