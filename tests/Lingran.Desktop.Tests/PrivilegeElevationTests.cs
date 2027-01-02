using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;
using Lingran.Privileges;

namespace Lingran.Desktop.Tests;

/// <summary>Verifies the desktop elevation handoff and on-connect privilege UX without invoking UAC.</summary>
public sealed class PrivilegeElevationTests
{
    [Fact]
    public void Handoff_round_trips_non_secret_options_and_deletes_the_file()
    {
        using TempDirectory temp = new();
        string directory = temp.Combine("elevation");
        var options = new DesktopRuntimeLoadOptions
        {
            TrustRootPath = temp.Combine("trust.pem"),
            DnsTrustRootPath = temp.Combine("dns.pem"),
            SecretFileRoot = temp.Combine("secrets"),
            RuleSetStorePath = temp.Combine("rulesets"),
            EnableSystemDns = true,
            SystemDnsStateDirectory = temp.Combine("dns-state"),
            SystemDnsInterface = "Ethernet 2",
            SystemDnsService = "Wi-Fi",
            SecretEnvironment = new Dictionary<string, string?> { ["SYNTHETIC_SECRET"] = "do-not-hand-off" },
        };
        string path = DesktopElevationHandoff.Write("{\"version\":1}", options, directory);

        Assert.True(File.Exists(path));
        Assert.StartsWith(directory, path, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("handoff-", Path.GetFileName(path).StartsWith("handoff-", StringComparison.Ordinal) ? "handoff-" : "unexpected");
        Assert.DoesNotContain("do-not-hand-off", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.DoesNotContain("SYNTHETIC_SECRET", File.ReadAllText(path), StringComparison.Ordinal);

        DesktopElevationHandoff? taken = DesktopElevationHandoff.Take([DesktopElevationHandoff.CommandLineSwitch, path], directory);
        Assert.NotNull(taken);
        Assert.Equal("{\"version\":1}", taken.ConfigurationJson);
        Assert.Equal(options.TrustRootPath, taken.Options.TrustRootPath);
        Assert.Equal(options.DnsTrustRootPath, taken.Options.DnsTrustRootPath);
        Assert.Equal(options.SecretFileRoot, taken.Options.SecretFileRoot);
        Assert.Equal(options.RuleSetStorePath, taken.Options.RuleSetStorePath);
        Assert.True(taken.Options.EnableSystemDns);
        Assert.Equal(options.SystemDnsStateDirectory, taken.Options.SystemDnsStateDirectory);
        Assert.Equal(options.SystemDnsInterface, taken.Options.SystemDnsInterface);
        Assert.Equal(options.SystemDnsService, taken.Options.SystemDnsService);
        Assert.Null(taken.Options.SecretEnvironment);
        Assert.False(File.Exists(path));
        Assert.Null(DesktopElevationHandoff.Take([DesktopElevationHandoff.CommandLineSwitch, path], directory));
    }

    [Fact]
    public void Handoff_rejects_unexpected_arguments_and_paths_outside_its_directory()
    {
        using TempDirectory temp = new();
        string directory = temp.Combine("elevation");
        Directory.CreateDirectory(directory);
        string outside = temp.Combine("outside.json");
        File.WriteAllText(outside, "{}");

        Assert.Null(DesktopElevationHandoff.Take(["--elevation-handoff", outside], directory));
        Assert.True(File.Exists(outside));
        Assert.Null(DesktopElevationHandoff.Take(["--something-else"], directory));

        string path = DesktopElevationHandoff.Write("{\"version\":1}", null, directory);
        Assert.Null(DesktopElevationHandoff.Take(["--elevation-handoff", path, "extra"], directory));
        Assert.True(File.Exists(path));
        string renamed = Path.Combine(directory, "other.json");
        File.Move(path, renamed);
        Assert.Null(DesktopElevationHandoff.Take([DesktopElevationHandoff.CommandLineSwitch, renamed], directory));
        File.WriteAllText(renamed, "not json");
        Assert.Null(DesktopElevationHandoff.Take([DesktopElevationHandoff.CommandLineSwitch, renamed], directory));
    }

    [Fact]
    public async Task Unprivileged_desktop_without_auto_elevation_shows_a_localized_sudo_hint_and_never_connects()
    {
        FakeRuntimeService runtime = new();
        runtime.Requirement = new DesktopRuntimePrivilegeRequirement
        {
            Required = true,
            Reasons = ["system-dns"],
            SatisfiedByCurrentProcess = false,
        };
        var privilege = new FakePrivilegeService { CanAutoElevate = false, ManualLaunchCommand = "sudo -- /opt/lingran/Lingran" };
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(runtime, text, privilege: privilege);
        await session.LoadConfigurationAsync("{\"version\":1}");

        await session.ConnectCommand.ExecuteAsync();

        Assert.Equal(0, runtime.ConnectCalls);
        Assert.Equal(0, privilege.Calls);
        Assert.True(session.HasError);
        Assert.Equal(text["runtime.error.title.privilege"], session.ErrorTitle);
        Assert.Contains("system DNS takeover", session.ErrorDetail, StringComparison.Ordinal);
        Assert.Contains("sudo -- /opt/lingran/Lingran", session.ErrorDetail, StringComparison.Ordinal);
        Assert.Equal("desktop_runtime.privilege_required", session.ErrorReference);
        Assert.True(session.HasErrorReference);

        text.SetLanguage(AppLanguage.Chinese);
        Assert.Equal(text["runtime.error.title.privilege"], session.ErrorTitle);
        Assert.Contains("系统 DNS 接管", session.ErrorDetail, StringComparison.Ordinal);
        Assert.Contains("sudo -- /opt/lingran/Lingran", session.ErrorDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Windows_elevation_request_hands_off_configuration_and_raises_closure_event()
    {
        FakeRuntimeService runtime = new();
        runtime.Requirement = new DesktopRuntimePrivilegeRequirement
        {
            Required = true,
            Reasons = ["fast-tcp-raw"],
            SatisfiedByCurrentProcess = false,
        };
        var privilege = new FakePrivilegeService
        {
            CanAutoElevate = true,
            Result = new DesktopPrivilegeRelaunchResult(true, false, null),
        };
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(runtime, text, privilege: privilege);
        var options = new DesktopRuntimeLoadOptions { EnableSystemDns = true, SystemDnsInterface = "Wi-Fi" };
        await session.LoadConfigurationAsync("{\"version\":1}", options);
        int closureEvents = 0;
        session.ElevationStarted += (_, _) => closureEvents++;

        await session.ConnectCommand.ExecuteAsync();

        Assert.Equal(1, privilege.Calls);
        Assert.Equal("{\"version\":1}", privilege.LastConfigurationJson);
        Assert.Same(options, privilege.LastOptions);
        Assert.Equal(1, closureEvents);
        Assert.False(session.HasError);
        Assert.Equal(0, runtime.ConnectCalls);
    }

    [Fact]
    public async Task Cancelled_uac_shows_retryable_privilege_error_and_does_not_connect()
    {
        FakeRuntimeService runtime = new();
        runtime.Requirement = new DesktopRuntimePrivilegeRequirement
        {
            Required = true,
            Reasons = ["fast-tcp-raw"],
            SatisfiedByCurrentProcess = false,
        };
        var privilege = new FakePrivilegeService
        {
            CanAutoElevate = true,
            Result = new DesktopPrivilegeRelaunchResult(false, true, "The administrator request was cancelled."),
        };
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(runtime, text, privilege: privilege);
        await session.LoadConfigurationAsync("{\"version\":1}");

        await session.ConnectCommand.ExecuteAsync();

        Assert.Equal(1, privilege.Calls);
        Assert.Equal(0, runtime.ConnectCalls);
        Assert.True(session.HasError);
        Assert.Contains(text["runtime.privilege.reason.fastTcpRaw"], session.ErrorDetail, StringComparison.Ordinal);
        Assert.Contains(text["runtime.privilege.uacCancelled"], session.ErrorDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Elevated_restore_suppresses_relaunch_and_connects_once_privileges_are_satisfied()
    {
        FakeRuntimeService runtime = new();
        runtime.Requirement = new DesktopRuntimePrivilegeRequirement
        {
            Required = true,
            Reasons = ["system-dns"],
            SatisfiedByCurrentProcess = false,
        };
        var privilege = new FakePrivilegeService { CanAutoElevate = true };
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(runtime, text, privilege: privilege);

        bool first = await session.RestoreElevatedSessionAsync("{\"version\":1}");

        Assert.False(first);
        Assert.Equal(0, privilege.Calls);
        Assert.Equal(0, runtime.ConnectCalls);
        Assert.True(session.HasError);
        Assert.Contains(text["runtime.privilege.restartNotElevated"], session.ErrorDetail, StringComparison.Ordinal);

        runtime.Requirement = DesktopRuntimePrivilegeRequirement.NotRequired;
        bool second = await session.RestoreElevatedSessionAsync("{\"version\":2}");

        Assert.True(second);
        Assert.Equal(0, privilege.Calls);
        Assert.Equal(1, runtime.ConnectCalls);
        Assert.False(session.HasError);
        Assert.True(session.IsConnected);
        Assert.Equal("{\"version\":2}", runtime.LastConfigurationJson);
    }

    private sealed class FakePrivilegeService : IDesktopPrivilegeService
    {
        public bool CanAutoElevate { get; set; }
        public string ManualLaunchCommand { get; set; } = "sudo lingran";
        public DesktopPrivilegeRelaunchResult Result { get; set; } = new(false, false, "not configured");
        public int Calls { get; private set; }
        public string? LastConfigurationJson { get; private set; }
        public DesktopRuntimeLoadOptions? LastOptions { get; private set; }

        public Task<DesktopPrivilegeRelaunchResult> RelaunchElevatedAsync(
            string configurationJson, DesktopRuntimeLoadOptions? options, CancellationToken cancellationToken = default)
        {
            Calls++;
            LastConfigurationJson = configurationJson;
            LastOptions = options;
            return Task.FromResult(Result);
        }
    }

    private sealed class FakeRuntimeService : IClientRuntimeService
    {
        public event Action<DesktopRuntimeSnapshot>? Changed;

        public DesktopRuntimeSnapshot Snapshot { get; private set; } = ReadySnapshot(1);
        public DesktopRuntimePrivilegeRequirement Requirement { get; set; } = DesktopRuntimePrivilegeRequirement.NotRequired;
        public int LoadCalls { get; private set; }
        public int ConnectCalls { get; private set; }
        public string? LastConfigurationJson { get; private set; }

        public Task<DesktopRuntimePrivilegeRequirement> GetPrivilegeRequirementAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Requirement);

        public Task<DesktopRuntimeOperationResult> LoadAsync(
            string configurationJson, DesktopRuntimeLoadOptions? options = null, CancellationToken cancellationToken = default)
        {
            LoadCalls++;
            LastConfigurationJson = configurationJson;
            Publish(ReadySnapshot(Snapshot.Revision + 1));
            return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        }

        public Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default)
        {
            ConnectCalls++;
            Publish(ReadySnapshot(Snapshot.Revision + 1) with { State = DesktopRuntimeState.Connected });
            return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        }

        public Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

        public void Refresh() { }
        public void RequestCancel() { }
        public DesktopRuntimeNodesSnapshot GetNodesSnapshot() => new() { CapturedAtUtc = DateTimeOffset.UnixEpoch, IsAvailable = false };

        public Task<DesktopRuntimeRulesSnapshot> GetRulesSnapshotAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new DesktopRuntimeRulesSnapshot { CapturedAtUtc = DateTimeOffset.UnixEpoch, IsAvailable = false });

        public Task<DesktopRuntimeDiagnosticsSnapshot> RunDiagnosticsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new DesktopRuntimeDiagnosticsSnapshot { CapturedAtUtc = DateTimeOffset.UnixEpoch, IsAvailable = false });

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        private void Publish(DesktopRuntimeSnapshot snapshot)
        {
            Snapshot = snapshot;
            Changed?.Invoke(snapshot);
        }

        private static DesktopRuntimeSnapshot ReadySnapshot(long revision) => new()
        {
            State = DesktopRuntimeState.Idle,
            Revision = revision,
            Configuration = new DesktopRuntimeConfigSummary
            {
                NodeCount = 1,
                PoolCount = 1,
                DefaultPoolId = "primary",
                LocalProxyPort = 7890,
                UsesCustomDns = false,
                Nodes = [new("edge-a", "Edge A")],
            },
        };
    }
}
