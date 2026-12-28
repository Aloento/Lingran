using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests;

internal static class TestBundleFixture
{
    public const string SetOneJson = """
        {
          "version": 1,
          "rules": [
            {
              "domain_suffix": ["example.com", "example.com"],
              "domain": "single.example.com"
            }
          ]
        }
        """;

    public const string SetTwoJson = """
        {
          "version": 3,
          "rules": [
            {
              "ip_cidr": ["10.0.0.0/8"],
              "domain_regex": ["^a[.]test$"]
            },
            {
              "domain_keyword": "ads"
            }
          ]
        }
        """;

    public static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    public static byte[] SetOneBytes() => Encoding.UTF8.GetBytes(SetOneJson);

    public static byte[] SetTwoBytes() => Encoding.UTF8.GetBytes(SetTwoJson);

    /// <summary>
    /// Creates a synthetic source bundle. Non-JSON files are deliberately present with
    /// non-matching dummy hashes to prove that the converter never opens them.
    /// </summary>
    public static byte[] CreateSource(string directory, long? oneEntries = null, long? twoEntries = null)
    {
        Directory.CreateDirectory(directory);
        var oneBytes = SetOneBytes();
        var twoBytes = SetTwoBytes();
        File.WriteAllBytes(Path.Combine(directory, "set-one.json"), oneBytes);
        File.WriteAllBytes(Path.Combine(directory, "set-two.json"), twoBytes);
        File.WriteAllBytes(Path.Combine(directory, "set-one.srs"), [0xde, 0xad, 0xbe, 0xef]);
        File.WriteAllBytes(Path.Combine(directory, "set-two.srs"), [0x00, 0x01, 0x02]);
        File.WriteAllText(Path.Combine(directory, "set-one.list"), "ignored source sidecar");

        var manifest = $$"""
            {
              "version": 1,
              "generatedAt": "2026-12-27T06:55:40.484Z",
              "formats": ["srs", "json"],
              "sets": [
                {
                  "id": "set-one",
                  "displayName": "Synthetic One",
                  "entries": {{oneEntries ?? 3}},
                  "sources": 1,
                  "files": {
                    "srs": {"sha256": "{{new string('0', 64)}}"},
                    "json": {"sha256": "{{Sha256Hex(oneBytes)}}"}
                  }
                },
                {
                  "id": "set-two",
                  "displayName": "Synthetic Two",
                  "entries": {{twoEntries ?? 3}},
                  "sources": 2,
                  "files": {
                    "srs": {"sha256": "{{new string('1', 64)}}"},
                    "json": {"sha256": "{{Sha256Hex(twoBytes)}}"}
                  }
                }
              ]
            }
            """;
        var manifestBytes = Encoding.UTF8.GetBytes(manifest);
        File.WriteAllBytes(Path.Combine(directory, "manifest.json"), manifestBytes);
        return manifestBytes;
    }
}
