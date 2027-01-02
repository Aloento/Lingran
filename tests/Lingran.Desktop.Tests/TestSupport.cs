using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Diagnostics;
using Lingran.Nodes;

namespace Lingran.Desktop.Tests;

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lingran-desktop-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string Combine(string name) => System.IO.Path.Combine(Path, name);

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

internal sealed class FakeSnapshotSource : IClientSnapshotSource
{
    private readonly Queue<Func<SnapshotLoadResult>> _responses = new();

    public string DirectoryPath { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lingran-desktop-fake-snapshots");

    public int ReadCount { get; private set; }

    public FakeSnapshotSource Enqueue(SnapshotLoadResult result)
    {
        _responses.Enqueue(() => result);
        return this;
    }

    public FakeSnapshotSource EnqueueThrow(Exception exception)
    {
        _responses.Enqueue(() => throw exception);
        return this;
    }

    public Task<SnapshotLoadResult> ReadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ReadCount++;
        if (_responses.Count == 0) throw new InvalidOperationException("No fake snapshot response is queued.");
        return Task.FromResult(_responses.Dequeue()());
    }
}

internal sealed record ShellHarness(DesktopShellServices Services, MainWindowViewModel ViewModel, AppLocalizer Text);

internal static class DesktopFixtures
{
    // Synthetic reference names used only to verify redaction. They are not credentials.
    public const string CredentialHandle = "desktop-test-credential-handle";

    public const string ClientJson = """
        {
          "version": 1,
          "nodes": [
            {
              "id": "edge-a",
              "name": "Edge A",
              "endpoint": "https://edge-a.example.com:8443/lingran",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "environment", "name": "desktop-test-credential-handle" }
            },
            { "id": "edge-b", "endpoint": "https://edge-b.example.com/lingran" }
          ],
          "pools": [
            { "id": "primary", "members": ["edge-a", "edge-b"], "selector": "auto" }
          ],
          "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline"] }
        }
        """;

    public static string InvalidJsonWithSecretEcho =>
        "{\"version\": 1, \"note\": \"" + CredentialHandle + "\"";

    public static LingranNodeManifest SampleManifest() => LingranNodeManifest.Create(
    [
        new LingranNode(
            "node-a",
            "Frankfurt One",
            new LingranEndpoint("node-a.example.test", 443, "node-a.example.test"),
            "cred-main",
            "eu-west",
            ["quic", "tls-tcp"]),
        new LingranNode(
            "node-b",
            "Osaka One",
            new LingranEndpoint("node-b.example.test", 8443),
            "cred-main",
            "ap-east",
            ["tcp"]),
    ]);

    public static string SampleManifestJson() => LingranManifestCodec.Serialize(SampleManifest());

    public static string SampleConfigJson(out string token)
    {
        token = LingranTokenFormat.Encode(SHA256.HashData(Encoding.UTF8.GetBytes("lingran-desktop-test-token-seed")));
        LingranCredential credential = LingranCredential.FromToken("cred-main", token, "Desktop test credential");
        using LingranConfigDocument document = new(SampleManifest(), [credential]);
        using Secret secret = LingranConfigCodec.Serialize(document);
        return secret.RevealString();
    }

    public static string CreateTempSnapshotDirectory(TempDirectory temp, int count)
    {
        string directory = temp.Combine("snapshots");
        LingranSnapshotStore store = new(directory);
        for (int sequence = 1; sequence <= count; sequence++)
        {
            LingranNodeManifest manifest = sequence == 1
                ? LingranNodeManifest.Create([SampleManifest().Nodes[0]])
                : SampleManifest();
            LingranPolicyBinding? binding = sequence == 2
                ? LingranPolicyBinding.FromPolicyBytes("rev-1", Encoding.UTF8.GetBytes("synthetic-policy"))
                : null;
            LingranSnapshotPreview preview = store.ProposeAsync(manifest, binding, "synthetic note " + sequence).GetAwaiter().GetResult();
            store.ConfirmAsync(preview).GetAwaiter().GetResult();
        }

        return directory;
    }

    public static ShellHarness CreateShell(AppLanguage language = AppLanguage.English, IClientSnapshotSource? snapshots = null)
    {
        AppLocalizer text = new(language);
        string missingDirectory = Path.Combine(Path.GetTempPath(), "lingran-desktop-missing-" + Guid.NewGuid().ToString("N"));
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, missingDirectory);
        if (snapshots is not null)
        {
            services = services with { Snapshots = snapshots };
        }
        return new ShellHarness(services, new MainWindowViewModel(services), text);
    }
}
