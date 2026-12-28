using System.Text;
using Xunit;
using TsubasaSharp.V1.RuleSets.Tool.Sources;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests;

public sealed class SourceManifestReaderTests
{
    private static SourceManifest Parse(string manifest) =>
        SourceManifestReader.Parse(Encoding.UTF8.GetBytes(manifest));

    private static string ValidManifest()
    {
        var jsonHash = TestBundleFixture.Sha256Hex(TestBundleFixture.SetOneBytes());
        return $$"""
            {
              "version": 1,
              "generatedAt": "2026-12-27T06:55:40.484Z",
              "formats": ["srs", "json"],
              "sets": [
                {
                  "id": "set-one",
                  "displayName": "Synthetic One",
                  "entries": 3,
                  "sources": 1,
                  "files": {
                    "srs": {"sha256": "{{new string('0', 64)}}"},
                    "json": {"sha256": "{{jsonHash}}"}
                  }
                }
              ]
            }
            """;
    }

    [Fact]
    public void Parse_ExtractsDeclaredIdentityCountsAndJsonDigestsInOrder()
    {
        using var temp = new TemporaryDirectory();
        var bytes = TestBundleFixture.CreateSource(temp.Root);

        var manifest = SourceManifestReader.Parse(bytes);

        Assert.Equal(1, manifest.FormatVersion);
        Assert.Equal("2026-12-27T06:55:40.484Z", manifest.GeneratedAt);
        Assert.Equal(["set-one", "set-two"], manifest.Sets.Select(set => set.Id).ToArray());
        Assert.Equal([3L, 3L], manifest.Sets.Select(set => set.Entries).ToArray());
        Assert.Equal(TestBundleFixture.Sha256Hex(TestBundleFixture.SetOneBytes()), manifest.Sets[0].JsonSha256);
        Assert.Equal(TestBundleFixture.Sha256Hex(TestBundleFixture.SetTwoBytes()), manifest.Sets[1].JsonSha256);
    }

    [Fact]
    public void Parse_AcceptsNonJsonHashObjectsWithoutOpeningAnyAsset()
    {
        // The fixture writes deliberately wrong hashes for .srs entries. They are structurally valid
        // lowercase digests, and no non-JSON file is consulted by the reader.
        var manifest = Parse(ValidManifest());

        var set = Assert.Single(manifest.Sets);
        Assert.Equal("set-one", set.Id);
        Assert.Equal(3, set.Entries);
    }

    [Fact]
    public void Parse_RejectsMalformedOrOutOfProfileManifests()
    {
        // Normalize source line endings so CRLF checkouts exercise the same byte-level case table.
        var manifest = ValidManifest().Replace("\r\n", "\n");
        var hash = TestBundleFixture.Sha256Hex(TestBundleFixture.SetOneBytes());
        using var temp = new TemporaryDirectory();
        var twoSets = Encoding.UTF8.GetString(TestBundleFixture.CreateSource(temp.Root));
        var cases = new (string Json, string Fragment)[]
        {
            ("""[]""", "must be a JSON object"),
            ("""{"version":1,}""", "invalid JSON"),
            (manifest.Replace("\"version\": 1", "\"version\": 2"), "unsupported source manifest version 2"),
            (manifest.Replace("2026-12-27T06:55:40.484Z", " "), "must be an ISO 8601 timestamp string"),
            (manifest.Replace("2026-12-27T06:55:40.484Z", "yesterday"), "must be an ISO 8601 timestamp string"),
            (manifest.Replace("\"formats\": [\"srs\", \"json\"]", "\"formats\": \"json\""), "must be a JSON array"),
            (manifest.Replace("\"formats\": [\"srs\", \"json\"]", "\"formats\": [\"srs\"]"), "must advertise the json format"),
            (manifest.Replace("\"formats\": [\"srs\", \"json\"]", "\"formats\": [\"srs\", \"json\", \"json\"]"), "duplicate format 'json'"),
            (manifest.Replace("\"formats\": [\"srs\", \"json\"]", "\"formats\": [\"srs\", \"json\", 3]"), "must be a JSON string"),
            (manifest.Replace("\"formats\": [\"srs\", \"json\"]", "\"formats\": [\"srs\", \"json\", \" \"]"), "must not be empty or whitespace"),
            (manifest.Replace("\"version\": 1,", "\"version\": 1,\n  \"extra\": 1,"), "unknown property 'extra'"),
            (manifest.Replace("\"version\": 1,", "\"version\": 1,\n  \"version\": 1,"), "duplicate property 'version'"),
            (manifest.Replace("\"version\": 1,\n  ", ""), "missing required property 'version'"),
            (manifest.Replace("\"sources\": 1,", "\"sources\": 1,\n      \"extra\": 1,"), "unknown property 'extra'"),
            (manifest.Replace("\"displayName\": \"Synthetic One\",\n      ", ""), "missing required property 'displayName'"),
            (manifest.Replace("Synthetic One", " "), "must not be empty or whitespace"),
            (manifest.Replace("\"id\": \"set-one\"", "\"id\": \"Set_One\""), "invalid set identifier"),
            (manifest.Replace("\"entries\": 3", "\"entries\": -1"), "must not be negative"),
            (manifest.Replace("\"sources\": 1", "\"sources\": -1"), "must not be negative"),
            (twoSets.Replace("\"id\": \"set-two\"", "\"id\": \"set-one\""), "duplicate set identifier 'set-one'"),
            (manifest.Replace("\"json\": {\"sha256\": \"", "\"other\": {\"sha256\": \""), "missing required property 'json'"),
            (manifest.Replace(hash, hash.ToUpperInvariant()), "must be a lowercase 64-character SHA-256 digest"),
            (manifest.Replace(hash, hash[..63]), "must be a lowercase 64-character SHA-256 digest"),
            (manifest.Replace(new string('0', 64), new string('A', 64)), "must be a lowercase 64-character SHA-256 digest"),
            (manifest.Replace(hash + "\"}", hash + "\", \"bytes\": 1}"), "unknown property 'bytes'"),
        };

        for (var index = 0; index < cases.Length; index++)
        {
            var (json, fragment) = cases[index];
            var exception = Record.Exception(() => Parse(json));
            Assert.True(exception is RuleFormatException, $"Case {index}: expected RuleFormatException, got {exception?.GetType().Name ?? "none"}. RuleFormatException expected fragment: {fragment}");
            Assert.Contains(fragment, Assert.IsType<RuleFormatException>(exception).Message);
        }
    }
}
