using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Update;

namespace TsubasaSharp.SelfUpdate.Tests;

internal sealed class FakeClock
{
    public DateTimeOffset Now { get; set; } = new(2026, 6, 2, 12, 0, 0, TimeSpan.Zero);

    public DateTimeOffset Read() => Now;

    public void Advance(TimeSpan duration) => Now += duration;
}

internal sealed class TestKey : IDisposable
{
    public const string DefaultKeyId = "test-update-key-2026";

    public TestKey(string keyId = DefaultKeyId)
    {
        KeyId = keyId;
        Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Trust = new UpdateTrustStore([UpdateVerificationKey.FromKey(keyId, Key)]);
    }

    public string KeyId { get; }

    public ECDsa Key { get; }

    public UpdateTrustStore Trust { get; }

    public void Dispose() => Key.Dispose();
}

internal sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
{
    private int _requestCount;

    public int RequestCount => Volatile.Read(ref _requestCount);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _requestCount);
        return Task.FromResult(responder(request));
    }
}

internal sealed record PublishedRelease(
    string Version,
    string PayloadText,
    string PayloadSha256,
    string ArchiveSha256,
    string FileName,
    Uri AssetUri,
    string FeedJson,
    byte[] ArchiveBytes,
    byte[] FeedBytes);

internal sealed class SelfUpdateHarness : IDisposable
{
    public const string BinaryName = "tsubasa-sharp";
    public const string InitialVersion = "1.0.0";
    public const string InitialBinaryText = "binary-1.0.0";

    public SelfUpdateHarness()
    {
        Root = Path.Combine(Path.GetTempPath(), "tsubasa-selfupdate-tests", Guid.NewGuid().ToString("N"));
        Layout = new SelfUpdateLayout(Path.Combine(Root, "install"), BinaryName, Path.Combine(Root, "state"));
        Directory.CreateDirectory(Layout.InstallDirectory);
        File.WriteAllText(Layout.BinaryPath, InitialBinaryText, new UTF8Encoding(false));
        Handler = new StubHandler(Respond);
        Http = new HttpClient(Handler);
    }

    public string Root { get; }

    public SelfUpdateLayout Layout { get; }

    public FakeClock Clock { get; } = new();

    public TestKey Key { get; } = new();

    public Uri FeedUri { get; } = new("https://updates.example.test/channels/stable/latest.json");

    public Dictionary<string, byte[]> Routes { get; } = new(StringComparer.Ordinal);

    public StubHandler Handler { get; }

    public HttpClient Http { get; }

    public SelfUpdateOptions Options() => new()
    {
        FeedUrl = FeedUri.AbsoluteUri,
        Channel = "stable",
        Platform = UpdatePlatform.Linux,
        RuntimeIdentifier = "linux-x64",
        AssetKind = UpdateAssetKind.Cli,
        TrustStore = Key.Trust,
        InstalledVersion = InitialVersion,
        PayloadEntryPath = BinaryName,
        UtcNow = Clock.Read,
        TrialDuration = TimeSpan.FromSeconds(60),
    };

    public SelfUpdateService CreateService(SelfUpdateOptions? options = null) =>
        new(Layout, options ?? Options(), Http, new SelfUpdateHooks());

    public SelfUpdateService CreateService(SelfUpdateHooks hooks, SelfUpdateOptions? options = null) =>
        new(Layout, options ?? Options(), Http, hooks);

    public SelfUpdateService CreateHookedService(Action<string>? before = null, Action<string>? after = null, SelfUpdateOptions? options = null) =>
        new(Layout, options ?? Options(), Http, new SelfUpdateHooks { BeforeStep = before, AfterStep = after });

    private HttpResponseMessage Respond(HttpRequestMessage request)
    {
        string absolute = request.RequestUri!.AbsoluteUri;
        if (Routes.TryGetValue(absolute, out byte[]? content))
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue(
                request.RequestUri.AbsolutePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? "application/json" : "application/octet-stream");
            return response;
        }
        return new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("not found") };
    }

    public PublishedRelease PublishRelease(
        string version, string? payloadText = null, string? fileName = null, string entryName = BinaryName,
        string? minVersion = null, string? channel = null, Action<JsonObject>? customize = null,
        bool sign = true, TestKey? signingKey = null, Action<List<(string Name, string Content)>>? extraEntries = null)
    {
        payloadText ??= "binary-" + version;
        fileName ??= "TsubasaSharp-" + version + "-linux-x64.tar.gz";
        var entries = new List<(string Name, string Content)> { (entryName, payloadText) };
        extraEntries?.Invoke(entries);
        byte[] archive = fileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)
            ? BuildZip([.. entries])
            : BuildTarGz([.. entries]);
        string archiveSha = Sha256(archive);
        var asset = new JsonObject
        {
            ["platform"] = "linux",
            ["kind"] = "cli",
            ["file"] = fileName,
            ["sha256"] = archiveSha,
            ["size"] = archive.LongLength,
            ["rid"] = "linux-x64",
        };
        var feed = new JsonObject
        {
            ["schema"] = UpdateLimits.FeedSchema,
            ["schemaVersion"] = UpdateLimits.FeedSchemaVersion,
            ["channel"] = channel ?? "stable",
            ["version"] = version,
            ["commit"] = "0123456789abcdef0123456789abcdef01234567",
            ["publishedAt"] = "2026-06-01T12:00:00Z",
            ["generatedAt"] = "2026-06-01T12:05:00+00:00",
            ["assets"] = new JsonArray(asset),
        };
        if (minVersion is not null) feed["minVersion"] = minVersion;
        customize?.Invoke(feed);
        string json = sign ? SignFeed(feed, signingKey ?? Key) : feed.ToJsonString();
        byte[] feedBytes = Encoding.UTF8.GetBytes(json);
        Routes[FeedUri.AbsoluteUri] = feedBytes;
        Uri assetUri = new(FeedUri, fileName);
        Routes[assetUri.AbsoluteUri] = archive;
        string payloadSha = Sha256(Encoding.UTF8.GetBytes(payloadText));
        return new PublishedRelease(version, payloadText, payloadSha, archiveSha, fileName, assetUri, json, archive, feedBytes);
    }

    public void PublishFeedOnly(string version, string? fileName = null, Action<JsonObject>? customize = null, bool sign = true, TestKey? signingKey = null)
    {
        fileName ??= "TsubasaSharp-" + version + "-linux-x64.tar.gz";
        var asset = new JsonObject
        {
            ["platform"] = "linux",
            ["kind"] = "cli",
            ["file"] = fileName,
            ["sha256"] = new string('a', 64),
            ["size"] = 1234,
            ["rid"] = "linux-x64",
        };
        var feed = new JsonObject
        {
            ["schema"] = UpdateLimits.FeedSchema,
            ["schemaVersion"] = UpdateLimits.FeedSchemaVersion,
            ["channel"] = "stable",
            ["version"] = version,
            ["commit"] = "0123456789abcdef0123456789abcdef01234567",
            ["publishedAt"] = "2026-06-01T12:00:00Z",
            ["generatedAt"] = "2026-06-01T12:05:00+00:00",
            ["assets"] = new JsonArray(asset),
        };
        customize?.Invoke(feed);
        string json = sign ? SignFeed(feed, signingKey ?? Key) : feed.ToJsonString();
        Routes[FeedUri.AbsoluteUri] = Encoding.UTF8.GetBytes(json);
    }

    public string BinaryText => File.ReadAllText(Layout.BinaryPath, Encoding.UTF8);

    public static string Sha256(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static string Sha256File(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

    public static string SignFeed(JsonObject feed, TestKey key)
    {
        feed.Remove("signature");
        using JsonDocument document = JsonDocument.Parse(feed.ToJsonString());
        byte[] payload = Canonicalize(document.RootElement);
        byte[] signature = key.Key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        feed["signature"] = new JsonObject
        {
            ["algorithm"] = UpdateLimits.SignatureAlgorithm,
            ["keyId"] = key.KeyId,
            ["value"] = Convert.ToBase64String(signature),
        };
        return feed.ToJsonString();
    }

    private static readonly JsonWriterOptions CanonicalWriterOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Test-only independent canonicalizer (the production one is internal to TsubasaSharp.Update).</summary>
    public static byte[] Canonicalize(JsonElement root)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, CanonicalWriterOptions))
        {
            WriteCanonical(writer, root, isRoot: true);
        }
        return stream.ToArray();
    }

    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement element, bool isRoot)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (JsonProperty property in element.EnumerateObject()
                             .Where(p => !(isRoot && p.Name == "signature"))
                             .OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    WriteCanonical(writer, property.Value, isRoot: false);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (JsonElement item in element.EnumerateArray()) WriteCanonical(writer, item, isRoot: false);
                writer.WriteEndArray();
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(element.GetString());
                break;
            case JsonValueKind.Number:
                writer.WriteNumberValue(element.GetInt64());
                break;
            case JsonValueKind.True:
                writer.WriteBooleanValue(true);
                break;
            case JsonValueKind.False:
                writer.WriteBooleanValue(false);
                break;
            default:
                writer.WriteNullValue();
                break;
        }
    }

    public static byte[] BuildTarGz(params (string Name, string Content)[] entries)
    {
        using var stream = new MemoryStream();
        using (var gzip = new GZipStream(stream, CompressionLevel.Fastest, leaveOpen: true))
        using (var tar = new TarWriter(gzip, TarEntryFormat.Pax, leaveOpen: true))
        {
            foreach ((string name, string content) in entries)
            {
                var entry = new PaxTarEntry(TarEntryType.RegularFile, name)
                {
                    DataStream = new MemoryStream(Encoding.UTF8.GetBytes(content)),
                    Mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
                };
                tar.WriteEntry(entry);
            }
        }
        return stream.ToArray();
    }

    public static byte[] BuildZip(params (string Name, string Content)[] entries)
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, string content) in entries)
            {
                ZipArchiveEntry entry = zip.CreateEntry(name);
                using Stream entryStream = entry.Open();
                entryStream.Write(Encoding.UTF8.GetBytes(content));
            }
        }
        return stream.ToArray();
    }

    public void Dispose()
    {
        Http.Dispose();
        Key.Dispose();
        try
        {
            if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
