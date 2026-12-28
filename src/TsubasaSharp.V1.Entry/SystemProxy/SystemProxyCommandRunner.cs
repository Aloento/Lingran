namespace TsubasaSharp.V1.Entry.SystemProxy;

/// <summary>Executes one planned command invocation without involving a shell.</summary>
public interface ISystemProxyCommandExecutor
{
    /// <summary>Runs the command with its verbatim argument vector and returns its exit code.</summary>
    /// <param name="command">The command step produced by a system proxy plan.</param>
    /// <param name="cancellationToken">Cancels the execution request.</param>
    /// <returns>The process exit code. Zero means success.</returns>
    ValueTask<int> ExecuteAsync(SystemProxyCommand command, CancellationToken cancellationToken = default);
}

/// <summary>The outcome of running the command steps of a plan.</summary>
/// <param name="Succeeded">All command steps ran in order and returned zero.</param>
/// <param name="ExecutedCommands">How many command steps were started before stopping.</param>
/// <param name="NonCommandSteps">How many registry or environment steps the command runner did not apply.</param>
/// <param name="FailedCommand">The command that returned a nonzero exit code, if any.</param>
/// <param name="FailedExitCode">The nonzero exit code of <paramref name="FailedCommand"/>, or zero on success.</param>
public sealed record SystemProxyCommandRunResult(
    bool Succeeded,
    int ExecutedCommands,
    int NonCommandSteps,
    SystemProxyCommand? FailedCommand,
    int FailedExitCode);

/// <summary>Runs only <see cref="SystemProxyCommand"/> steps through an injected executor.</summary>
public static class SystemProxyCommandRunner
{
    /// <summary>
    /// Executes command steps in order and stops at the first nonzero exit code. Registry and
    /// environment steps are counted but never applied; a host that needs those steps applies
    /// them itself. No command is run without the caller-provided executor.
    /// </summary>
    public static async ValueTask<SystemProxyCommandRunResult> ExecuteAsync(
        SystemProxyPlan plan,
        ISystemProxyCommandExecutor executor,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(executor);

        int nonCommandSteps = 0;
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            if (step is not SystemProxyCommand)
                nonCommandSteps++;
        }

        int executedCommands = 0;
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            if (step is not SystemProxyCommand command)
                continue;

            cancellationToken.ThrowIfCancellationRequested();
            int exitCode = await executor.ExecuteAsync(command, cancellationToken).ConfigureAwait(false);
            executedCommands++;
            if (exitCode != 0)
                return new SystemProxyCommandRunResult(false, executedCommands, nonCommandSteps, command, exitCode);
        }

        return new SystemProxyCommandRunResult(true, executedCommands, nonCommandSteps, null, 0);
    }
}
