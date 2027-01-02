using System.Text;
using System.Text.Json.Nodes;
using System.Security.Cryptography.X509Certificates;
using Lingran.Config;
using Lingran.Desktop.Runtime;
using Lingran.SystemDns.Host;

namespace Lingran.Desktop.Runtime.Tests;

public sealed class RuntimeSystemDnsTests
{
    private sealed class RuntimeTempDirectory : IDisposable
    {
        public RuntimeTempDirectory()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lingran-desktop-dns-tests-" + Guid.NewGuid().ToString("N"));
        }

        public string Path { get; }

        public string Combine(string name) => System.IO.Path.Combine(Path, name);

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static DesktopRuntimeLoadOptions SystemDnsOptions(RuntimeTempDirectory state, string? service = null) =>
        RuntimeTestData.ExplicitSecrets() with
        {
            EnableSystemDns = true,
            SystemDnsStateDirectory = state.Combine("state"),
            SystemDnsService = service ?? (OperatingSystem.IsMacOS() ? "Wi-Fi" : null),
        };

    private static JsonObject DocumentWithLoopbackDns()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["dns"] = JsonNode.Parse("""
            {
              "mode": "custom",
              "pools": [ { "id": "dns", "upstreams": [ { "type": "udp", "address": "127.0.0.1", "port": 5353 } ] } ],
              "defaultPool": "dns"
            }
            """);
        return document;
    }

    private static async Task<DesktopConfigLoadResult> LoadAsync(JsonObject document, DesktopRuntimeLoadOptions options) =>
        await DesktopRuntimeConfigLoader.LoadUtf8Async(Encoding.UTF8.GetBytes(document.ToJsonString()), options, CancellationToken.None);

    [Fact]
    public async Task System_dns_is_disabled_by_default_and_enabled_load_with_valid_custom_dns_has_no_warning()
    {
        using var state = new RuntimeTempDirectory();
        JsonObject document = DocumentWithLoopbackDns();

        DesktopRuntimeLoadOptions defaults = RuntimeTestData.ExplicitSecrets();
        Assert.False(defaults.EnableSystemDns);
        DesktopConfigLoadResult defaultLoad = await LoadAsync(document, defaults);
        Assert.True(defaultLoad.IsValid, string.Join(Environment.NewLine, defaultLoad.Diagnostics));
        Assert.DoesNotContain(defaultLoad.Config!.Warnings, warning => warning.Path == "$.systemDns");

        DesktopRuntimeLoadOptions enabled = SystemDnsOptions(state);
        DesktopConfigLoadResult enabledLoad = await LoadAsync(document, enabled);
        Assert.True(enabledLoad.IsValid, string.Join(Environment.NewLine, enabledLoad.Diagnostics));
        Assert.DoesNotContain(enabledLoad.Config!.Warnings, warning => warning.Path == "$.systemDns");
        Assert.True(enabledLoad.Config.Options.EnableSystemDns);
        Assert.Equal(state.Combine("state"), enabledLoad.Config.Options.SystemDnsStateDirectory);
        Assert.False(Directory.Exists(state.Combine("state")));
    }

    [Fact]
    public async Task System_dns_with_system_resolver_is_a_load_warning_not_a_configuration_error()
    {
        using var state = new RuntimeTempDirectory();
        DesktopRuntimeLoadOptions options = SystemDnsOptions(state);
        DesktopConfigLoadResult loaded = await LoadAsync(RuntimeTestData.SingleNode(), options);

        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        DesktopRuntimeDiagnostic warning = Assert.Single(loaded.Config!.Warnings, item => item.Path == "$.systemDns");
        Assert.Equal(DesktopSystemDns.UnavailableCode, warning.Code);
        Assert.Equal(DesktopRuntimeDiagnosticSeverity.Warning, warning.Severity);
        Assert.Contains(SystemDnsPolicy.CustomDnsRequiredCode, warning.Message);
        Assert.Contains("No system DNS setting will be changed", warning.Message);

        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult result = await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), options);
        Assert.True(result.Succeeded, result.ToString());
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Contains(runtime.Snapshot.Diagnostics, item => item.Code == DesktopSystemDns.UnavailableCode && item.Severity == DesktopRuntimeDiagnosticSeverity.Warning);
        Assert.Null(runtime.Snapshot.SystemDns);
    }

    [Fact]
    public async Task System_dns_rejects_platform_mismatched_target_options_as_a_warning_without_breaking_load()
    {
        using var state = new RuntimeTempDirectory();
        DesktopRuntimeLoadOptions options = OperatingSystem.IsWindows()
            ? SystemDnsOptions(state) with { SystemDnsService = "Wi-Fi" }
            : OperatingSystem.IsLinux()
                ? SystemDnsOptions(state) with { SystemDnsInterface = "eth0" }
                : SystemDnsOptions(state) with { SystemDnsInterface = "en0" };
        DesktopConfigLoadResult loaded = await LoadAsync(DocumentWithLoopbackDns(), options);

        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        DesktopRuntimeDiagnostic warning = Assert.Single(loaded.Config!.Warnings, item => item.Path == "$.systemDns");
        Assert.Equal(DesktopSystemDns.UnavailableCode, warning.Code);
        Assert.Contains("unavailable on this platform or for these target options", warning.Message);
    }

    [Fact]
    public async Task Existing_journal_is_reported_as_recovery_required_and_is_never_overwritten()
    {
        using var state = new RuntimeTempDirectory();
        Directory.CreateDirectory(state.Combine("state"));
        string journalPath = state.Combine(Path.Combine("state", "journal.json"));
        const string sentinel = "existing-journal-must-not-be-overwritten";
        File.WriteAllText(journalPath, sentinel);
        DesktopRuntimeLoadOptions options = SystemDnsOptions(state);

        DesktopConfigLoadResult loaded = await LoadAsync(DocumentWithLoopbackDns(), options);

        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        DesktopRuntimeDiagnostic warning = Assert.Single(loaded.Config!.Warnings, item => item.Path == "$.systemDns");
        Assert.Equal(DesktopSystemDns.RecoveryRequiredCode, warning.Code);
        Assert.Contains("system-dns-recover", warning.Message);
        Assert.Equal(sentinel, File.ReadAllText(journalPath));

        DesktopSystemDnsPreparation prepared = DesktopSystemDns.Prepare(loaded.Config.Config.Dns, loaded.Config.Options, null);
        Assert.Equal(DesktopSystemDns.RecoveryRequiredCode, prepared.WarningCode);
        Assert.Null(prepared.Plan);
        Assert.Equal(sentinel, File.ReadAllText(journalPath));
    }

    [Fact]
    public async Task Invalid_state_directory_is_a_warning_and_preparation_never_creates_or_changes_anything()
    {
        using var state = new RuntimeTempDirectory();
        Directory.CreateDirectory(state.Path);
        DesktopRuntimeLoadOptions relative = SystemDnsOptions(state) with { SystemDnsStateDirectory = "relative/state" };
        DesktopConfigLoadResult loaded = await LoadAsync(DocumentWithLoopbackDns(), relative);

        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        DesktopRuntimeDiagnostic warning = Assert.Single(loaded.Config!.Warnings, item => item.Path == "$.systemDns");
        Assert.Equal(DesktopSystemDns.UnavailableCode, warning.Code);
        DesktopSystemDnsPreparation prepared = DesktopSystemDns.Prepare(loaded.Config.Config.Dns, loaded.Config.Options, null);
        Assert.Equal(DesktopSystemDns.UnavailableCode, prepared.WarningCode);
        Assert.Null(prepared.Plan);
        Assert.False(Directory.Exists(Path.Combine(state.Path, "relative")));

        string fileStatePath = state.Combine("not-a-directory");
        File.WriteAllText(fileStatePath, "sentinel");
        DesktopRuntimeLoadOptions filePath = SystemDnsOptions(state) with { SystemDnsStateDirectory = fileStatePath };
        DesktopConfigLoadResult fileLoad = await LoadAsync(DocumentWithLoopbackDns(), filePath);
        Assert.True(fileLoad.IsValid, string.Join(Environment.NewLine, fileLoad.Diagnostics));
        Assert.Contains(fileLoad.Config!.Warnings, item => item.Code == DesktopSystemDns.UnavailableCode && item.Path == "$.systemDns");
        Assert.Equal("sentinel", File.ReadAllText(fileStatePath));
    }

    [Fact]
    public async Task Preparation_builds_an_inactive_session_without_binding_listeners_or_changing_os_dns()
    {
        using var state = new RuntimeTempDirectory();
        DesktopRuntimeLoadOptions options = SystemDnsOptions(state);
        DesktopConfigLoadResult loaded = await LoadAsync(DocumentWithLoopbackDns(), options);
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));

        DesktopSystemDnsPreparation prepared = DesktopSystemDns.Prepare(loaded.Config!.Config.Dns, loaded.Config.Options, null);

        Assert.Null(prepared.WarningCode);
        Assert.NotNull(prepared.Plan);
        Assert.False(prepared.Plan!.Session.IsRunning);
        Assert.False(File.Exists(prepared.Plan.Session.JournalFilePath));
        Assert.True(Directory.Exists(state.Combine("state")));
        Assert.False(File.Exists(prepared.Plan.Manager.JournalFilePath));
    }

    [Fact]
    public async Task Encrypted_upstream_with_an_explicit_dns_trust_root_prepares_under_policy()
    {
        using var state = new RuntimeTempDirectory();
        JsonObject document = RuntimeTestData.SingleNode();
        document["dns"] = JsonNode.Parse("""
            {
              "mode": "custom",
              "pools": [ { "id": "dns", "upstreams": [ { "type": "doh", "url": "https://1.1.1.1/dns-query" } ] } ],
              "defaultPool": "dns"
            }
            """);
        DesktopRuntimeLoadOptions options = SystemDnsOptions(state) with { DnsTrustRootPath = RuntimeTestData.TrustRootPath };
        DesktopConfigLoadResult loaded = await LoadAsync(document, options);
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        using X509Certificate2 root = X509Certificate2.CreateFromPem(File.ReadAllText(RuntimeTestData.TrustRootPath));

        DesktopSystemDnsPreparation prepared = DesktopSystemDns.Prepare(loaded.Config!.Config.Dns, loaded.Config.Options, [root]);

        Assert.Null(prepared.WarningCode);
        Assert.NotNull(prepared.Plan);
        Assert.False(prepared.Plan!.Session.IsRunning);
        Assert.NotEmpty(prepared.Plan.TargetDescription);
        Assert.False(File.Exists(prepared.Plan.Manager.JournalFilePath));
    }
}
