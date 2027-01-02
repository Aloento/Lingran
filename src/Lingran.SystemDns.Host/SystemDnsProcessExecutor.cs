using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Lingran.SystemDns.Host;

/// <summary>A shell-free command vector passed to an injected platform tool executor.</summary>
public sealed record SystemDnsCommand(string FileName, IReadOnlyList<string> Arguments);

/// <summary>Bounded captured output of one platform command; never logged verbatim by this library.</summary>
public sealed record SystemDnsProcessResult(int ExitCode, string StandardOutput, string StandardError);

/// <summary>Executes a command vector without a shell. Tests inject an in-memory implementation.</summary>
public interface ISystemDnsProcessExecutor
{
    /// <summary>Runs the command and returns its exit code and captured streams.</summary>
    ValueTask<SystemDnsProcessResult> ExecuteAsync(SystemDnsCommand command, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real command executor for explicitly constructed platform backends. Arguments are passed through
/// ProcessStartInfo.ArgumentList (never a shell) and each output stream is captured up to a bound.
/// </summary>
public sealed class SystemDnsProcessExecutor : ISystemDnsProcessExecutor
{
    /// <summary>Maximum characters retained from each standard stream.</summary>
    public const int MaximumCapturedCharacters = 65536;

    /// <inheritdoc />
    public async ValueTask<SystemDnsProcessResult> ExecuteAsync(SystemDnsCommand command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        cancellationToken.ThrowIfCancellationRequested();
        var startInfo = new ProcessStartInfo
        {
            FileName = command.FileName,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in command.Arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
                throw new SystemDnsBackendException(SystemDnsBackendError.ProcessFailed, "The platform DNS command could not be started.");
        }
        catch (Win32Exception ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.ProcessFailed, "The platform DNS command could not be started.", ex);
        }
        catch (InvalidOperationException ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.ProcessFailed, "The platform DNS command could not be started.", ex);
        }

        Task<string> stdoutTask = ReadBoundedAsync(process.StandardOutput);
        Task<string> stderrTask = ReadBoundedAsync(process.StandardError);
        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException) { }
            catch (Win32Exception) { }
            await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
            throw;
        }

        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = await stderrTask.ConfigureAwait(false);
        return new SystemDnsProcessResult(process.ExitCode, stdout, stderr);
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader)
    {
        char[] buffer = new char[2048];
        var builder = new StringBuilder();
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false);
            if (read == 0)
                break;
            int room = MaximumCapturedCharacters - builder.Length;
            if (room > 0)
                builder.Append(buffer, 0, Math.Min(room, read));
        }
        return builder.ToString();
    }
}
