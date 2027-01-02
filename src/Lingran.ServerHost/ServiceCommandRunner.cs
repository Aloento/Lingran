using System.Diagnostics;

namespace Lingran.ServerHost;

/// <summary>Result of a single non-shell child process invocation.</summary>
public sealed record ServiceCommandResult(int ExitCode, string StandardOutput, string StandardError)
{
    public bool Succeeded => ExitCode == 0;
}

/// <summary>Executes one executable with an explicit argument vector; no shell, no string concatenation.</summary>
public interface IServiceCommandRunner
{
    ValueTask<ServiceCommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default);
}

/// <summary>Default runner with bounded output and cancellation that kills the child process tree.</summary>
public sealed class ServiceProcessCommandRunner : IServiceCommandRunner
{
    public const int MaxCapturedCharacters = 256 * 1024;
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);
    private readonly TimeSpan _timeout;

    public ServiceProcessCommandRunner(TimeSpan? timeout = null)
    {
        _timeout = timeout ?? DefaultTimeout;
        if (_timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));
    }

    public TimeSpan Timeout => _timeout;

    public async ValueTask<ServiceCommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executable);
        ArgumentNullException.ThrowIfNull(arguments);
        var psi = new ProcessStartInfo
        {
            FileName = executable,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) psi.ArgumentList.Add(argument);
        using var process = new Process { StartInfo = psi };
        if (!process.Start()) throw new IOException($"Could not start '{executable}'.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);
        try
        {
            Task<string> stdout = ReadBoundedAsync(process.StandardOutput, timeout.Token);
            Task<string> stderr = ReadBoundedAsync(process.StandardError, timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return new ServiceCommandResult(process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKill(process);
            throw new TimeoutException($"'{executable}' did not exit within {_timeout.TotalSeconds:0} seconds.");
        }
        catch
        {
            TryKill(process);
            throw;
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        char[] buffer = new char[4096];
        var builder = new System.Text.StringBuilder();
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            if (builder.Length + read > MaxCapturedCharacters)
            {
                continue;
            }
            builder.Append(buffer, 0, read);
        }
        return builder.ToString();
    }

    private static void TryKill(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
    }
}
