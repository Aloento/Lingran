using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.RuleSets;

namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

internal sealed record SyntheticBundle
{
    public required byte[] ManifestJson { get; init; }
    public required IReadOnlyDictionary<string, byte[]> Sets { get; init; }
    public required long Version { get; init; }

    public RuleSetUpdateManifest Parse() => RuleSetUpdateManifestParser.Parse(ManifestJson);

    public RuleSetBundleSource Source() => new() { ManifestJson = ManifestJson, Sets = Sets };

    public SyntheticBundle With(long version)
    {
        JsonObject root = Fixture.CloneManifest(ManifestJson);
        root["bundleVersion"] = version;
        return this with { Version = version, ManifestJson = Fixture.Serialize(root) };
    }

    public byte[] ManifestWith(Action<JsonObject> change)
    {
        JsonObject root = Fixture.CloneManifest(ManifestJson);
        change(root);
        return Fixture.Serialize(root);
    }
}

/// <summary>Independent v5 canonical fixtures plus small synthetic bundles for failure-path tests.</summary>
internal static class Fixture
{
    public static readonly DateTimeOffset Now = new(2026, 12, 28, 0, 0, 0, TimeSpan.Zero);
    public const string PublishedAt = "2026-12-27T00:00:00Z";

    private static string FixtureDirectory => Path.Combine(AppContext.BaseDirectory, "Fixtures", "canonical-v5-v20261227");
    private static string ManifestPath => Path.Combine(AppContext.BaseDirectory, "Fixtures", "canonical-v5-v20261227.update.json");

    public static byte[] CanonicalManifest() => File.ReadAllBytes(ManifestPath);

    public static IReadOnlyDictionary<string, byte[]> CanonicalSets()
    {
        var sets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string id in RuleSetCatalog.SetIds)
            sets.Add(id, File.ReadAllBytes(Path.Combine(FixtureDirectory, id + ".srs")));
        return sets;
    }

    /// <summary>The real 16 canonical v5 sets, plus the application-owned update manifest around them.</summary>
    public static SyntheticBundle CanonicalBundle(long version = 2)
    {
        JsonObject root = CloneManifest(File.ReadAllBytes(ManifestPath));
        root["bundleVersion"] = version;
        return new SyntheticBundle { ManifestJson = Serialize(root), Sets = CanonicalSets(), Version = version };
    }

    public static JsonObject CloneManifest(byte[] manifest) =>
        JsonNode.Parse(manifest)?.AsObject() ?? throw new InvalidOperationException("Fixture manifest was not an object.");

    public static byte[] Serialize(JsonObject manifest) => Encoding.UTF8.GetBytes(manifest.ToJsonString());

    public static string Sha256(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static byte[] CreateSet(string marker, string id, int ruleCount)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(ruleCount);
        byte[][] rules = new byte[ruleCount][];
        for (int index = 0; index < ruleCount; index++)
        {
            rules[index] = SrsTestCodec.Default(
                SrsTestCodec.DomainExact("rule" + index + "." + marker + "." + id + ".example.test"),
                SrsTestCodec.Port(443));
        }
        return SrsTestCodec.Frame(rules);
    }

    public static SyntheticBundle SyntheticBundle(
        long version = 2,
        int rulesPerSet = 1,
        IReadOnlyDictionary<string, int>? specialRuleCounts = null,
        string? publishedAt = null,
        string minClientVersion = "0.1.0",
        string? marker = null)
    {
        string tag = marker ?? "bundle" + version;
        var sets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (string id in RuleSetCatalog.SetIds)
        {
            int count = specialRuleCounts is not null && specialRuleCounts.TryGetValue(id, out int special) ? special : rulesPerSet;
            counts[id] = count;
            sets[id] = CreateSet(tag, id, count);
        }
        return new SyntheticBundle
        {
            ManifestJson = BuildManifest(sets, counts, version, publishedAt ?? PublishedAt, minClientVersion),
            Sets = sets,
            Version = version,
        };
    }

    public static byte[] BuildManifest(
        IReadOnlyDictionary<string, byte[]> sets,
        IReadOnlyDictionary<string, int> rules,
        long version = 2,
        string publishedAt = PublishedAt,
        string minClientVersion = "0.1.0",
        string source = RuleSetUpdateManifest.DefaultSource,
        string channel = RuleSetUpdateManifest.DefaultChannel)
    {
        var setArray = new JsonArray();
        long totalBytes = 0;
        long totalRules = 0;
        foreach (string id in RuleSetCatalog.SetIds)
        {
            byte[] data = sets[id];
            int count = rules[id];
            totalBytes += data.LongLength;
            totalRules += count;
            setArray.Add(new JsonObject
            {
                ["id"] = id,
                ["file"] = id + ".srs",
                ["bytes"] = data.LongLength,
                ["sha256"] = Sha256(data),
                ["rules"] = count,
            });
        }
        var root = new JsonObject
        {
            ["schema"] = RuleSetUpdateManifest.CurrentSchema,
            ["schemaVersion"] = RuleSetUpdateManifest.CurrentSchemaVersion,
            ["source"] = source,
            ["channel"] = channel,
            ["bundleVersion"] = version,
            ["publishedAt"] = publishedAt,
            ["minClientVersion"] = minClientVersion,
            ["format"] = RuleSetUpdateManifest.RequiredFormat,
            ["formatVersion"] = RuleSetUpdateManifest.RequiredFormatVersion,
            ["encodingProfile"] = RuleSetUpdateManifest.RequiredEncodingProfile,
            ["totalBytes"] = totalBytes,
            ["totalRules"] = totalRules,
            ["sets"] = setArray,
            ["generator"] = "synthetic-tests/1.0",
            ["license"] = "test-only",
        };
        return Serialize(root);
    }

    /// <summary>Replaces one set and rewrites manifest totals consistently, for negative parse/hash/rule-count cases.</summary>
    public static SyntheticBundle ReplaceSetData(SyntheticBundle bundle, string id, byte[] data, int declaredRules = 1)
    {
        JsonObject root = CloneManifest(bundle.ManifestJson);
        JsonObject set = FindSet(root, id);
        long oldBytes = set["bytes"]!.GetValue<long>();
        int oldRules = set["rules"]!.GetValue<int>();
        set["bytes"] = data.LongLength;
        set["sha256"] = Sha256(data);
        set["rules"] = declaredRules;
        root["totalBytes"] = root["totalBytes"]!.GetValue<long>() - oldBytes + data.LongLength;
        root["totalRules"] = root["totalRules"]!.GetValue<long>() - oldRules + declaredRules;
        var sets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach ((string key, byte[] value) in bundle.Sets) sets[key] = value;
        sets[id] = data;
        return bundle with { ManifestJson = Serialize(root), Sets = sets };
    }

    public static byte[] WithSetBytes(SyntheticBundle bundle, string id, byte[] data, int? declaredRules = null)
    {
        JsonObject root = CloneManifest(bundle.ManifestJson);
        JsonObject set = FindSet(root, id);
        set["sha256"] = Sha256(data);
        set["bytes"] = data.LongLength;
        if (declaredRules is not null) set["rules"] = declaredRules.Value;
        return Serialize(root);
    }

    public static JsonObject FindSet(JsonObject manifest, string id)
    {
        JsonArray sets = manifest["sets"]?.AsArray() ?? throw new InvalidOperationException("Fixture manifest has no sets.");
        foreach (JsonNode? node in sets)
        {
            if (node is JsonObject set && string.Equals(set["id"]?.GetValue<string>(), id, StringComparison.Ordinal)) return set;
        }
        throw new InvalidOperationException("Fixture manifest has no set '" + id + "'.");
    }
}
