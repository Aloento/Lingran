using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.V1.Desktop.Core.Composition;
using TsubasaSharp.V1.Desktop.Core.Localization;
using TsubasaSharp.V1.Desktop.Core.Services;
using TsubasaSharp.V1.Desktop.Core.State;
using TsubasaSharp.V1.Desktop.Core.ViewModels;
using TsubasaSharp.V1.Diagnostics;
using TsubasaSharp.V1.Nodes;

namespace TsubasaSharp.V1.Desktop.Tests;

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tsubasa-desktop-test-" + Guid.NewGuid().ToString("N"));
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

    public string DirectoryPath { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tsubasa-desktop-fake-snapshots");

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
              "endpoint": "https://edge-a.example.com:8443/ts1",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "environment", "name": "desktop-test-credential-handle" }
            },
            { "id": "edge-b", "endpoint": "https://edge-b.example.com/ts1" }
          ],
          "pools": [
            { "id": "primary", "members": ["edge-a", "edge-b"], "selector": "auto" }
          ],
          "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline"] }
        }
        """;

    public static string InvalidJsonWithSecretEcho =>
        "{\"version\": 1, \"note\": \"" + CredentialHandle + "\"";

    public static Ts1NodeManifest SampleManifest() => Ts1NodeManifest.Create(
    [
        new Ts1Node(
            "node-a",
            "Frankfurt One",
            new Ts1Endpoint("node-a.example.test", 443, "node-a.example.test"),
            "cred-main",
            "eu-west",
            ["quic", "t1"]),
        new Ts1Node(
            "node-b",
            "Osaka One",
            new Ts1Endpoint("node-b.example.test", 8443),
            "cred-main",
            "ap-east",
            ["tcp"]),
    ]);

    public static string SampleManifestJson() => Ts1ManifestCodec.Serialize(SampleManifest());

    public static string SampleConfigJson(out string token)
    {
        token = Ts1TokenFormat.Encode(SHA256.HashData(Encoding.UTF8.GetBytes("tsubasa-desktop-test-token-seed")));
        Ts1Credential credential = Ts1Credential.FromToken("cred-main", token, "Desktop test credential");
        using Ts1ConfigDocument document = new(SampleManifest(), [credential]);
        using Secret secret = Ts1ConfigCodec.Serialize(document);
        return secret.RevealString();
    }

    public static string CreateTempSnapshotDirectory(TempDirectory temp, int count)
    {
        string directory = temp.Combine("snapshots");
        Ts1SnapshotStore store = new(directory);
        for (int sequence = 1; sequence <= count; sequence++)
        {
            Ts1NodeManifest manifest = sequence == 1
                ? Ts1NodeManifest.Create([SampleManifest().Nodes[0]])
                : SampleManifest();
            Ts1PolicyBinding? binding = sequence == 2
                ? Ts1PolicyBinding.FromPolicyBytes("rev-1", Encoding.UTF8.GetBytes("synthetic-policy"))
                : null;
            Ts1SnapshotPreview preview = store.ProposeAsync(manifest, binding, "synthetic note " + sequence).GetAwaiter().GetResult();
            store.ConfirmAsync(preview).GetAwaiter().GetResult();
        }

        return directory;
    }

    public static ShellHarness CreateShell(AppLanguage language = AppLanguage.English, IClientSnapshotSource? snapshots = null)
    {
        AppLocalizer text = new(language);
        string missingDirectory = Path.Combine(Path.GetTempPath(), "tsubasa-desktop-missing-" + Guid.NewGuid().ToString("N"));
        DesktopShellServices services = snapshots is null
            ? DesktopShellServices.CreateLocal(text, missingDirectory)
            : new DesktopShellServices(
                text,
                new WorkspaceState(),
                new NavigationService(),
                new ClientConfigValidationService(),
                new LocalConfigFileSource(),
                snapshots,
                new Ts1ImportPreviewService(),
                new DiagnosticStatusService(DiagnosticRegistry.CreateDefault()),
                DiagnosticMessageCatalog.CreateDefault());
        return new ShellHarness(services, new MainWindowViewModel(services), text);
    }
}
