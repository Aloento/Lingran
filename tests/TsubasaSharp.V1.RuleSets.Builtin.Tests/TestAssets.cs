using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TsubasaSharp.V1.RuleSets.Builtin.Tests;

internal static class TestAssets
{
    internal const string ResourcePrefix = "TsubasaSharp.V1.RuleSets.Builtin.Content.v20261227.";
    internal const string ManifestResourceName = ResourcePrefix + "manifest.json";
    internal const string LicenseResourceName = ResourcePrefix + "LICENSE";
    internal const string NoticeResourceName = ResourcePrefix + "NOTICE.md";

    internal static Assembly ProductAssembly => typeof(BuiltinRuleSets).Assembly;

    internal static string ResourceNameFor(string id) => ResourcePrefix + id + ".srs";

    internal static string[] EmbeddedResourceNames()
        => ProductAssembly.GetManifestResourceNames().Order(StringComparer.Ordinal).ToArray();

    internal static string[] ExpectedResourceNames()
        => ReleaseContract.SetIds.Select(ResourceNameFor)
            .Append(ManifestResourceName)
            .Append(LicenseResourceName)
            .Append(NoticeResourceName)
            .Order(StringComparer.Ordinal)
            .ToArray();

    internal static byte[] ReadEmbedded(string resourceName)
    {
        using Stream stream = ProductAssembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException("Missing embedded test resource " + resourceName);
        using MemoryStream copy = new();
        stream.CopyTo(copy);
        return copy.ToArray();
    }

    /// <summary>Fresh mutable copies of all 19 embedded files; failures never alter production assets.</summary>
    internal static Dictionary<string, byte[]> CloneResources()
    {
        Dictionary<string, byte[]> result = new(StringComparer.Ordinal);
        foreach (string name in EmbeddedResourceNames())
        {
            result.Add(name, ReadEmbedded(name));
        }

        return result;
    }

    internal static string Sha256Hex(ReadOnlySpan<byte> bytes)
        => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    internal static JsonObject ParseManifest(Dictionary<string, byte[]> resources)
        => JsonNode.Parse(resources[ManifestResourceName])!.AsObject();

    internal static byte[] SaveManifest(Dictionary<string, byte[]> resources, JsonObject manifest)
    {
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(manifest);
        resources[ManifestResourceName] = encoded;
        return encoded;
    }

    internal static BuiltinRuleSetCatalog LoadResources(Dictionary<string, byte[]> resources, string? manifestSha256 = null)
    {
        return BuiltinRuleSetLoader.Load(
            name => resources.TryGetValue(name, out byte[]? bytes) ? bytes : null,
            manifestSha256 ?? Sha256Hex(resources[ManifestResourceName]));
    }
}
