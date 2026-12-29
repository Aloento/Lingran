using TsubasaSharp.V1.SystemTuning;

namespace TsubasaSharp.Cli;

/// <summary>Test seam over the Linux tcp-autotune manager. No mutations happen without an explicit apply/restore command.</summary>
internal interface ICliNetworkTuningRuntime
{
    TcpAutotuneInspection Inspect();

    TcpAutotuneOperationResult Apply(bool consent, bool persist, CancellationToken cancellationToken);

    TcpAutotuneOperationResult Restore(bool consent, CancellationToken cancellationToken);
}

internal sealed class CliNetworkTuningRuntime : ICliNetworkTuningRuntime
{
    private readonly TcpAutotuneManager _manager;

    private CliNetworkTuningRuntime(TcpAutotuneManager manager) => _manager = manager;

    internal static CliNetworkTuningRuntime Live { get; } = new(TcpAutotuneManager.CreateLinux());

    public TcpAutotuneInspection Inspect() => _manager.Inspect();

    public TcpAutotuneOperationResult Apply(bool consent, bool persist, CancellationToken cancellationToken) =>
        _manager.Apply(consent, persist, cancellationToken);

    public TcpAutotuneOperationResult Restore(bool consent, CancellationToken cancellationToken) =>
        _manager.Restore(consent, cancellationToken);
}

internal static class CliNetworkTuning
{
    internal static Task<int> RunAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        ICliNetworkTuningRuntime runtime) =>
        Task.FromResult(Run(options, output, error, cancellationToken, runtime));

    private static int Run(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        ICliNetworkTuningRuntime runtime)
    {
        if (options.Command == CliCommandKind.NetworkTuningStatus)
            return ShowStatus(runtime.Inspect(), output, error);

        bool apply = options.Command == CliCommandKind.NetworkTuningApply;
        if (!apply && options.Command != CliCommandKind.NetworkTuningRestore)
            throw new InvalidOperationException("The command is not a network-tuning command.");
        TcpAutotuneOperationResult result = apply
            ? runtime.Apply(options.NetworkTuningConsent, options.NetworkTuningPersist, cancellationToken)
            : runtime.Restore(options.NetworkTuningConsent, cancellationToken);
        string verb = apply ? "apply" : "restore";

        output.WriteLine(
            "network-tuning: " + verb + " " + result.Code +
            " succeeded=" + Lower(result.Succeeded) +
            " changed=" + Lower(result.Changed) +
            " rolled_back=" + Lower(result.RolledBack) +
            " persisted=" + Lower(result.Persisted));
        // On a failed apply/restore the manager's last-observed vectors can be stale.
        // Only print them when they were verified (success) or rollback was verified.
        if (result.Succeeded || result.RolledBack)
            WriteVectors(output, result.CurrentWmem, result.CurrentRmem);
        if (!result.Succeeded)
        {
            error.WriteLine("error: cli.network_tuning_" + result.Code + " [$]: " + result.Message);
            return 1;
        }
        if (apply)
            WriteScopeAndRevert(output);
        else
            output.WriteLine("network-tuning: drop-in and journal are absent and the recorded baseline was verified; no automatic restore is scheduled.");
        return 0;
    }

    private static int ShowStatus(TcpAutotuneInspection inspection, TextWriter output, TextWriter error)
    {
        output.WriteLine(
            "network-tuning: status " + inspection.Code +
            " error=" + Lower(inspection.IsError) +
            " change_required=" + Lower(inspection.ChangeRequired) +
            " managed=" + Lower(inspection.Managed));
        WriteVectors(output, inspection.CurrentWmem, inspection.CurrentRmem);
        if (inspection.TargetWmem is { } targetWmem && inspection.TargetRmem is { } targetRmem)
        {
            output.WriteLine("network-tuning: target tcp_wmem = " + targetWmem.ToCanonicalString());
            output.WriteLine("network-tuning: target tcp_rmem = " + targetRmem.ToCanonicalString());
        }
        output.WriteLine(
            "network-tuning: dropin_present=" + Lower(inspection.DropInPresent) +
            " dropin_owned=" + Lower(inspection.DropInOwned) +
            " journal=" + (inspection.Journal is null ? "none" : "present"));
        if (inspection.IsError)
        {
            error.WriteLine("error: cli.network_tuning_" + inspection.Code + " [$]: " + inspection.Message);
            return 1;
        }
        output.WriteLine("network-tuning: " + inspection.Message);
        WriteScopeAndRevert(output);
        return 0;
    }

    private static void WriteVectors(TextWriter output, TcpAutotuneVector? wmem, TcpAutotuneVector? rmem)
    {
        if (wmem is { } currentWmem)
            output.WriteLine("network-tuning: current tcp_wmem = " + currentWmem.ToCanonicalString());
        if (rmem is { } currentRmem)
            output.WriteLine("network-tuning: current tcp_rmem = " + currentRmem.ToCanonicalString());
    }

    private static void WriteScopeAndRevert(TextWriter output)
    {
        output.WriteLine("network-tuning: scope: host-global for this Linux network namespace; it affects all TCP sockets, not only TsubasaSharp. Only net.ipv4.tcp_wmem and net.ipv4.tcp_rmem are managed; net.core.* is never changed.");
        output.WriteLine("network-tuning: consent: nothing is changed without the explicit Linux root-only apply/restore commands. Runtime-only apply is not reapplied after reboot (status then shows applied_inactive); --persist installs the owned sysctl.d drop-in that the boot sysctl loader may apply. No automatic restore is scheduled.");
        output.WriteLine("network-tuning: revert: tsubasa network-tuning restore --consent");
    }

    private static string Lower(bool value) => value ? "true" : "false";
}
