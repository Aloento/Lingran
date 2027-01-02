using System.Security.Cryptography;
using System.Text;

namespace Lingran.Nodes.Tests;

internal static class TestData
{
    public static string Token(int seed = 0)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes("synthetic-lingran-node-test-token:" + seed.ToString(CultureInfo.InvariantCulture)));
        return LingranTokenFormat.Encode(bytes);
    }

    public static LingranCredential Credential(
        string id = "cred-main",
        int seed = 0,
        string? label = "Synthetic credential",
        DateTimeOffset? expiresAt = null)
        => LingranCredential.FromToken(id, Token(seed), label, expiresAt);

    public static LingranNode Node(
        string id = "node-a",
        string? displayName = null,
        string? region = "eu-west",
        string credentialId = "cred-main",
        string? host = null,
        int port = 443,
        string? serverName = null,
        params string[] carriers)
    {
        var endpoint = new LingranEndpoint(host ?? (id + ".nodes.example.test"), port, serverName);
        return new LingranNode(id, displayName ?? ("Node " + id), endpoint, credentialId, region, carriers.Length == 0 ? null : carriers);
    }

    public static LingranNodeManifest Manifest(params LingranNode[] nodes) => LingranNodeManifest.Create(nodes);

    public static LingranPolicyBinding Binding(string revision = "policy-rev-1")
        => LingranPolicyBinding.FromPolicyBytes(revision, Encoding.UTF8.GetBytes("synthetic-policy-bytes:" + revision));

    public static string Serialize(LingranNodeManifest manifest) => LingranManifestCodec.Serialize(manifest);
}

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lingran-nodes-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string Subdirectory(string name)
    {
        string result = System.IO.Path.Combine(Path, name);
        Directory.CreateDirectory(result);
        return result;
    }

    public void Dispose()
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true);
                return;
            }
            catch (IOException) { Thread.Sleep(10); }
            catch (UnauthorizedAccessException) { Thread.Sleep(10); }
        }
    }
}

internal sealed class MutableTimeProvider : TimeProvider
{
    public MutableTimeProvider(DateTimeOffset now) => UtcNow = now.ToUniversalTime();

    public DateTimeOffset UtcNow { get; set; }

    public override DateTimeOffset GetUtcNow() => UtcNow;

    public void Advance(TimeSpan delta) => UtcNow = UtcNow.Add(delta);
}
