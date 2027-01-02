using Lingran.Config;
using Lingran.Privileges;
using Lingran.StreamCore.Client;

namespace Lingran.Cli;

/// <summary>One privilege prerequisite with a user-facing reason and whether skipping is safe.</summary>
internal sealed record CliPrivilegeNeed(
    PrivilegeCapability Capability,
    string ReasonCode,
    string Reason,
    bool Required);

/// <summary>The result of checking a privilege prerequisite: either handled (with an exit code) or continue.</summary>
internal sealed record CliPrivilegeDecision(bool Handled, int ExitCode)
{
    internal static CliPrivilegeDecision Continue { get; } = new(false, 0);
    internal static CliPrivilegeDecision Exit(int code) => new(true, code);
}

/// <summary>
/// On-demand elevation gate for the client CLI. Interactive Windows runs request UAC; interactive Unix runs
/// use the native sudo password prompt; non-interactive callers receive a copy-pasteable command instead.
/// Required capabilities stop with exit code 126 when elevation is denied; optional raw FastTCP elevation falls
/// back to the existing StreamCore/TLS-TCP path with a warning.
/// </summary>
internal sealed class CliPrivilegeGate
{
    internal const int ElevationRequiredExitCode = 126;

    /// <summary>Used by in-process tests and non-production callers: never launches an elevated process.</summary>
    internal static CliPrivilegeGate Disabled { get; } = new() { IsDisabled = true };

    /// <summary>Production gate wired by Program.cs.</summary>
    internal static CliPrivilegeGate Live { get; } = new();

    internal bool IsDisabled { get; init; }
    internal Func<PrivilegeCapability, bool> HasPrivilege { get; init; } = PrivilegeEnvironment.HasPrivilege;
    internal Func<bool> IsInteractive { get; init; } = static () =>
        !Console.IsInputRedirected && !Console.IsOutputRedirected && !Console.IsErrorRedirected;
    internal bool IsElevationDisabled { get; init; } = PrivilegeEnvironment.IsElevationDisabled;
    internal bool IsElevationAttempt { get; init; } = PrivilegeEnvironment.IsElevationAttempt;
    internal Func<PrivilegeInvocation, IReadOnlyList<string>, PrivilegeLaunchPlan>? BuildPlan { get; init; }
    internal Func<PrivilegeLaunchPlan, PrivilegeLaunchResult> StartAndWait { get; init; } =
        static plan => PrivilegeLauncher.Start(plan, waitForExit: true);

    internal CliPrivilegeDecision Check(
        CliPrivilegeNeed need,
        string[] originalArgs,
        TextWriter error,
        IReadOnlyList<string>? preserveEnvironmentNames = null)
    {
        ArgumentNullException.ThrowIfNull(need);
        ArgumentNullException.ThrowIfNull(originalArgs);
        ArgumentNullException.ThrowIfNull(error);
        if (IsDisabled || HasPrivilege(need.Capability))
            return CliPrivilegeDecision.Continue;
        if (IsElevationAttempt)
        {
            error.WriteLine("error: cli.elevation_not_granted [$]: " + need.Reason
                + " The restarted process still does not hold the required privilege.");
            return need.Required ? CliPrivilegeDecision.Exit(ElevationRequiredExitCode) : CliPrivilegeDecision.Continue;
        }

        IReadOnlyList<string> preserved = preserveEnvironmentNames ?? [];
        PrivilegeInvocation invocation = PrivilegeLauncher.BuildSelfInvocation(originalArgs);
        PrivilegeLaunchPlan plan = BuildPlan?.Invoke(invocation, preserved)
            ?? PrivilegeLauncher.BuildPlan(invocation, IsInteractive(), preserved, elevationDisabled: IsElevationDisabled, elevationAttempted: IsElevationAttempt);
        if (plan.Kind == PrivilegeLaunchKind.Manual)
        {
            if (need.Required)
            {
                error.WriteLine("error: cli.administrator_required [$]: " + need.Reason
                    + " Re-run with administrator/root privileges.");
            }
            else
            {
                error.WriteLine("warning: " + need.ReasonCode + " [$]: " + need.Reason
                    + " Continuing without elevation; the optional FastTCP raw tier may be skipped.");
            }
            error.WriteLine("privilege: re-run: " + (plan.ManualCommand ?? PrivilegeLauncher.FormatManualCommand(invocation, OperatingSystem.IsWindows(), preserved)));
            return need.Required ? CliPrivilegeDecision.Exit(ElevationRequiredExitCode) : CliPrivilegeDecision.Continue;
        }

        error.WriteLine("privilege: " + need.Reason + " Requesting elevation now...");
        error.Flush();
        PrivilegeLaunchResult result = StartAndWait(plan);
        switch (result.Status)
        {
            case PrivilegeLaunchStatus.Started:
                return CliPrivilegeDecision.Exit(result.ExitCode ?? 1);
            case PrivilegeLaunchStatus.Cancelled:
                if (need.Required)
                {
                    error.WriteLine("error: cli.elevation_cancelled [$]: " + need.Reason + " The elevation request was cancelled.");
                    return CliPrivilegeDecision.Exit(ElevationRequiredExitCode);
                }
                error.WriteLine("warning: " + need.ReasonCode + " [$]: " + need.Reason
                    + " Elevation was cancelled. Continuing without elevation; the optional FastTCP raw tier may be skipped.");
                return CliPrivilegeDecision.Continue;
            case PrivilegeLaunchStatus.ManualRequired:
                break;
            default:
                if (need.Required)
                {
                    error.WriteLine("error: cli.elevation_failed [$]: " + need.Reason + " " + (result.ErrorMessage ?? "The elevated process could not be started."));
                    return CliPrivilegeDecision.Exit(ElevationRequiredExitCode);
                }
                error.WriteLine("warning: " + need.ReasonCode + " [$]: " + need.Reason + " "
                    + (result.ErrorMessage ?? "The elevated process could not be started.")
                    + " Continuing without elevation; the optional FastTCP raw tier may be skipped.");
                return CliPrivilegeDecision.Continue;
        }
        if (need.Required)
        {
            error.WriteLine("error: cli.administrator_required [$]: " + need.Reason + " Re-run with administrator/root privileges.");
            error.WriteLine("privilege: re-run: " + (plan.ManualCommand ?? PrivilegeLauncher.FormatManualCommand(invocation, OperatingSystem.IsWindows(), preserved)));
            return CliPrivilegeDecision.Exit(ElevationRequiredExitCode);
        }
        error.WriteLine("privilege: re-run: " + (plan.ManualCommand ?? PrivilegeLauncher.FormatManualCommand(invocation, OperatingSystem.IsWindows(), preserved)));
        return CliPrivilegeDecision.Continue;
    }
}

/// <summary>Maps CLI commands and the effective client configuration to privilege prerequisites.</summary>
internal static class CliPrivilegeRules
{
    internal const string SystemDnsReason = "System DNS takeover changes operating-system DNS settings and requires administrator/root privileges.";
    internal const string TunReason = "The Windows TUN host requires administrator privileges.";
    internal const string L3Reason = "The QUIC-L3 TUN host requires administrator/root privileges.";
    internal const string NetworkTuningReason = "Changing tcp_wmem/tcp_rmem requires effective root privileges.";
    internal const string RawFastTcpReason = "FastTCP raw needs WinDivert/TUN network access and administrator privileges.";

    internal static CliPrivilegeNeed SystemDns =>
        new(PrivilegeCapability.Administrator, "cli.system_dns_privilege_required", SystemDnsReason, Required: true);

    internal static CliPrivilegeNeed? ForMaintenance(CliOptions options) => options.Command switch
    {
        CliCommandKind.SystemDnsRestore or CliCommandKind.SystemDnsRecover => SystemDns,
        CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore =>
            new(PrivilegeCapability.Administrator, "cli.network_tuning_privilege_required", NetworkTuningReason, Required: true),
        _ => null,
    };

    internal static CliPrivilegeNeed? ForExplicitRun(bool systemDns, bool tun, bool l3)
    {
        if (systemDns)
            return SystemDns;
        if (tun)
            return new CliPrivilegeNeed(PrivilegeCapability.Administrator, "cli.tun_privilege_required", TunReason, Required: true);
        if (l3)
            return new CliPrivilegeNeed(PrivilegeCapability.Administrator, "cli.l3_privilege_required", L3Reason, Required: true);
        return null;
    }

    internal static async ValueTask<CliPrivilegeNeed?> RawFastTcpAsync(
        CliLoadedConfig loaded,
        CliOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(loaded);
        ArgumentNullException.ThrowIfNull(options);
        ClientQuicStreamConfig configured = loaded.QuicStream ?? new ClientQuicStreamConfig();
        bool wantsThreeTier = configured.FastTcpFallbackEnabled;
        bool rawOnly = configured.FastTcpRawOnlyEnabled;
        if (configured.Profile != QuicStreamProfile.StreamCore || !(wantsThreeTier || rawOnly))
            return null;
        if (options.StreamCoreRateControl is not null || options.StreamCoreUdpOffload)
            return null;
        FastTcpRawClientResolution resolution = await FastTcpRawClientDefaults.ResolveAsync(
            loaded.Plan, configured.EffectiveFastTcpRaw, rawOnly, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!resolution.IsAvailable)
            return null;
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
            return null;
        return new CliPrivilegeNeed(
            PrivilegeCapability.NetworkAdministrator,
            "cli.fasttcp_raw_elevation_required",
            RawFastTcpReason,
            Required: false);
    }

    internal static IReadOnlyList<string> PreservedEnvironmentNames(CliLoadedConfig loaded)
    {
        ClientQuicStreamConfig configured = loaded.QuicStream ?? new ClientQuicStreamConfig();
        if (configured.FastTcpRaw is null)
            return [];
        string env = configured.EffectiveFastTcpRaw.EffectiveAdmissionKeyEnv;
        return string.IsNullOrWhiteSpace(env) ? [] : [env];
    }
}
