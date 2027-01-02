using System.Text.Json.Nodes;
using Lingran.ClientHost.Tests;
using Lingran.Privileges;

namespace Lingran.Cli.Tests;

/// <summary>Verifies elevation planning, quoting, capability parsing and CLI gate behavior without launching UAC or sudo.</summary>
public sealed class PrivilegeElevationTests
{
    [Fact]
    public void Linux_capability_mask_detects_net_admin_bit()
    {
        Assert.True(PrivilegeEnvironment.HasLinuxEffectiveCapability("Name:\tx\nCapEff:\t0000000000003000\n", 12));
        Assert.True(PrivilegeEnvironment.HasLinuxEffectiveCapability("CapEff:\t0000000000003000\r\n", 13));
        Assert.False(PrivilegeEnvironment.HasLinuxEffectiveCapability("CapEff:\t0000000000000800\n", 12));
        Assert.False(PrivilegeEnvironment.HasLinuxEffectiveCapability("CapEff:\tnot-hex\n", 12));
        Assert.False(PrivilegeEnvironment.HasLinuxEffectiveCapability("", 12));
        Assert.False(PrivilegeEnvironment.HasLinuxEffectiveCapability("CapEff:\t1\n", 64));
    }

    [Fact]
    public void Windows_interactive_plan_uses_run_as_and_keeps_arguments()
    {
        var invocation = new PrivilegeInvocation(@"C:\Program Files\Lingran\lingran.exe", ["run", "--config", "a b.json"]);
        PrivilegeLaunchPlan plan = PrivilegeLauncher.BuildPlan(invocation, interactive: true, isWindows: true);

        Assert.Equal(PrivilegeLaunchKind.RunAs, plan.Kind);
        Assert.True(plan.UseShellExecute);
        Assert.Equal("runas", plan.Verb);
        Assert.Equal(invocation.FileName, plan.FileName);
        Assert.Equal(invocation.Arguments, plan.Arguments);
    }

    [Fact]
    public void Unix_interactive_plan_uses_sudo_with_preserved_names_and_separator()
    {
        var invocation = new PrivilegeInvocation("/opt/ling ran/lingran", ["run", "--config", "/tmp/a b.json", "it's"]);
        PrivilegeLaunchPlan plan = PrivilegeLauncher.BuildPlan(
            invocation, interactive: true, isWindows: false, preserveEnvironmentNames: ["MY_CUSTOM_KEY"]);

        Assert.Equal(PrivilegeLaunchKind.Sudo, plan.Kind);
        Assert.Equal("sudo", plan.FileName);
        Assert.False(plan.UseShellExecute);
        Assert.StartsWith("--preserve-env=", plan.Arguments[0], StringComparison.Ordinal);
        Assert.Contains("MY_CUSTOM_KEY", plan.Arguments[0], StringComparison.Ordinal);
        Assert.Contains(PrivilegeEnvironment.AttemptEnvironmentVariable, plan.Arguments[0], StringComparison.Ordinal);
        Assert.Equal("--", plan.Arguments[1]);
        Assert.Equal(invocation.FileName, plan.Arguments[2]);
        Assert.Equal(invocation.Arguments, plan.Arguments.Skip(3));
        string command = PrivilegeLauncher.FormatSudoInvocation(invocation, ["MY_CUSTOM_KEY"]);
        Assert.Contains("'/opt/ling ran/lingran' run --config '/tmp/a b.json' 'it'\\''s'", command, StringComparison.Ordinal);
    }

    [Fact]
    public void Manual_plan_is_used_when_noninteractive_disabled_or_already_attempted()
    {
        var invocation = new PrivilegeInvocation("lingran", ["run", "--config", "client.json"]);
        PrivilegeLaunchPlan nonInteractive = PrivilegeLauncher.BuildPlan(invocation, interactive: false, isWindows: false);
        PrivilegeLaunchPlan disabled = PrivilegeLauncher.BuildPlan(invocation, interactive: true, isWindows: true, elevationDisabled: true);
        PrivilegeLaunchPlan attempted = PrivilegeLauncher.BuildPlan(invocation, interactive: true, isWindows: false, elevationAttempted: true);

        Assert.Equal(PrivilegeLaunchKind.Manual, nonInteractive.Kind);
        Assert.Contains("sudo --preserve-env=", nonInteractive.ManualCommand, StringComparison.Ordinal);
        Assert.Equal(PrivilegeLaunchKind.Manual, disabled.Kind);
        Assert.Equal("lingran run --config client.json", disabled.ManualCommand);
        Assert.Equal(PrivilegeLaunchKind.Manual, attempted.Kind);
        Assert.StartsWith("sudo ", attempted.ManualCommand, StringComparison.Ordinal);
    }

    [Fact]
    public void Shell_and_windows_quoting_round_trip_special_characters()
    {
        Assert.Equal("''", PrivilegeLauncher.QuoteUnixShellArgument(""));
        Assert.Equal("plain", PrivilegeLauncher.QuoteUnixShellArgument("plain"));
        Assert.Equal("'a b'", PrivilegeLauncher.QuoteUnixShellArgument("a b"));
        Assert.Equal("'a'\\''b'", PrivilegeLauncher.QuoteUnixShellArgument("a'b"));
        Assert.Equal("plain", PrivilegeLauncher.QuoteWindowsCommandLineArgument("plain"));
        Assert.Equal("\"\"", PrivilegeLauncher.QuoteWindowsCommandLineArgument(""));
        Assert.Equal("\"a b\"", PrivilegeLauncher.QuoteWindowsCommandLineArgument("a b"));
        Assert.Equal("\"a\\\"b\"", PrivilegeLauncher.QuoteWindowsCommandLineArgument("a\"b"));
        string trailingExpected = """
"C:\a b\\"
""";
        Assert.Equal(trailingExpected, PrivilegeLauncher.QuoteWindowsCommandLineArgument(@"C:\a b\"));
    }

    [Fact]
    public void Required_manual_elevation_returns_126_and_prints_a_copyable_command()
    {
        var gate = new CliPrivilegeGate
        {
            HasPrivilege = _ => false,
            IsElevationDisabled = false,
            IsElevationAttempt = false,
            BuildPlan = (_, _) => new PrivilegeLaunchPlan(PrivilegeLaunchKind.Manual, "lingran", ["run"], false, null, "sudo -- lingran run"),
        };
        using var error = new StringWriter();
        CliPrivilegeDecision decision = gate.Check(
            new CliPrivilegeNeed(PrivilegeCapability.Administrator, "cli.system_dns_privilege_required", "System DNS needs admin.", Required: true),
            ["run"], error);

        Assert.True(decision.Handled);
        Assert.Equal(126, decision.ExitCode);
        string text = error.ToString();
        Assert.Contains("cli.administrator_required", text, StringComparison.Ordinal);
        Assert.Contains("System DNS needs admin.", text, StringComparison.Ordinal);
        Assert.Contains("privilege: re-run: sudo -- lingran run", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Optional_raw_elevation_denied_warns_and_continues_with_fallback()
    {
        foreach (PrivilegeLaunchResult outcome in new[]
        {
            new PrivilegeLaunchResult(PrivilegeLaunchStatus.Cancelled, null, "cancelled"),
            new PrivilegeLaunchResult(PrivilegeLaunchStatus.Failed, null, "failed"),
        })
        {
            var gate = new CliPrivilegeGate
            {
                HasPrivilege = _ => false,
                IsInteractive = () => true,
                IsElevationDisabled = false,
                IsElevationAttempt = false,
                BuildPlan = (_, _) => new PrivilegeLaunchPlan(PrivilegeLaunchKind.Sudo, "sudo", ["lingran"], false, null),
                StartAndWait = _ => outcome,
            };
            using var error = new StringWriter();
            CliPrivilegeDecision decision = gate.Check(
                new CliPrivilegeNeed(PrivilegeCapability.NetworkAdministrator, "cli.fasttcp_raw_elevation_required", "Raw needs admin.", Required: false),
                ["run"], error);

            Assert.False(decision.Handled);
            Assert.Contains("warning: cli.fasttcp_raw_elevation_required", error.ToString(), StringComparison.Ordinal);
            Assert.Contains("Continuing without elevation", error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Interactive_elevation_returns_child_exit_code_and_stops_the_parent()
    {
        PrivilegeLaunchPlan? launched = null;
        var gate = new CliPrivilegeGate
        {
            HasPrivilege = _ => false,
            IsInteractive = () => true,
            IsElevationDisabled = false,
            IsElevationAttempt = false,
            BuildPlan = (invocation, preserved) =>
            {
                Assert.Equal("run", invocation.Arguments[0]);
                Assert.Contains("CUSTOM_KEY", preserved);
                return new PrivilegeLaunchPlan(PrivilegeLaunchKind.Sudo, "sudo", ["--", invocation.FileName, "run"], false, null);
            },
            StartAndWait = plan =>
            {
                launched = plan;
                return new PrivilegeLaunchResult(PrivilegeLaunchStatus.Started, null, null, 7);
            },
        };
        using var error = new StringWriter();
        CliPrivilegeDecision decision = gate.Check(
            new CliPrivilegeNeed(PrivilegeCapability.Administrator, "cli.fasttcp_raw_elevation_required", "Needs admin.", Required: false),
            ["run"], error, ["CUSTOM_KEY"]);

        Assert.NotNull(launched);
        Assert.True(decision.Handled);
        Assert.Equal(7, decision.ExitCode);
        Assert.Contains("Requesting elevation now", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Already_privileged_or_disabled_gate_never_prompts()
    {
        var gate = new CliPrivilegeGate
        {
            HasPrivilege = _ => true,
            BuildPlan = (_, _) => throw new InvalidOperationException("must not plan elevation"),
        };
        using var error = new StringWriter();
        CliPrivilegeDecision decision = gate.Check(
            new CliPrivilegeNeed(PrivilegeCapability.Administrator, "code", "reason", true), ["run"], error);
        Assert.False(decision.Handled);
        Assert.Equal(string.Empty, error.ToString());
        Assert.False(CliPrivilegeGate.Disabled.Check(
            new CliPrivilegeNeed(PrivilegeCapability.Administrator, "code", "reason", true), ["run"], error).Handled);
    }

    [Fact]
    public void Required_cancelled_or_failed_elevation_returns_126()
    {
        foreach (PrivilegeLaunchStatus status in new[] { PrivilegeLaunchStatus.Cancelled, PrivilegeLaunchStatus.Failed })
        {
            var gate = new CliPrivilegeGate
            {
                HasPrivilege = _ => false,
                IsInteractive = () => true,
                IsElevationDisabled = false,
                IsElevationAttempt = false,
                BuildPlan = (_, _) => new PrivilegeLaunchPlan(PrivilegeLaunchKind.RunAs, "lingran", [], true, "runas"),
                StartAndWait = _ => new PrivilegeLaunchResult(status, null, "the request did not start"),
            };
            using var error = new StringWriter();
            CliPrivilegeDecision decision = gate.Check(
                new CliPrivilegeNeed(PrivilegeCapability.Administrator, "cli.system_dns_privilege_required", "Needs admin.", Required: true),
                ["run"], error);

            Assert.True(decision.Handled);
            Assert.Equal(126, decision.ExitCode);
            Assert.Contains(status == PrivilegeLaunchStatus.Cancelled ? "cli.elevation_cancelled" : "cli.elevation_failed", error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Invalid_l3_configuration_is_rejected_before_any_elevation_request()
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.SingleNode();
        document["l3"] = new JsonObject
        {
            ["nodeId"] = "edge-a",
            ["port"] = 4433,
            ["capture"] = new JsonObject
            {
                ["mode"] = "split",
                ["routes"] = new JsonArray("10.0.0.0/8"),
            },
            ["requestedMtu"] = 1400,
        };
        string l3Path = directory.WriteText("l3.json", document.ToJsonString());
        string stateDir = directory.FilePath("l3-state");
        bool privilegeChecked = false;
        var gate = new CliPrivilegeGate
        {
            HasPrivilege = _ =>
            {
                privilegeChecked = true;
                return false;
            },
            BuildPlan = (_, _) => throw new InvalidOperationException("elevation must not be planned for an invalid L3 configuration"),
        };

        CliHarnessResult result = await CliHarness.RunAsync(
            ["run", "--config", l3Path, "--l3", "--l3-state-dir", stateDir], privilegeGate: gate);

        Assert.Equal(1, result.ExitCode);
        Assert.False(privilegeChecked);
        Assert.Contains("error: cli.l3_trust_root_required [$", result.StandardError);
        Assert.Contains("run: rejected", result.StandardError);
    }
}
