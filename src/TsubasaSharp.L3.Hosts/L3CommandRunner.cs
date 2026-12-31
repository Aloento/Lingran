using System.Diagnostics;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Result of a single non-shell child process invocation.</summary>
public sealed record L3CommandResult(int ExitCode, string StandardOutput, string StandardError)
{
    public bool Succeeded => ExitCode == 0;
}

/// <summary>Executes one executable with an explicit argument vector; no shell, no string concatenation.</summary>
public interface IL3CommandRunner
{
    ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default);
}

/// <summary>Default runner with bounded output and cancellation that kills the child process tree.</summary>
public sealed class L3ProcessCommandRunner : IL3CommandRunner
{
    public const int MaxCapturedCharacters = 256 * 1024;
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);
    private readonly TimeSpan _timeout;

    public L3ProcessCommandRunner(TimeSpan? timeout = null)
    {
        _timeout = timeout ?? DefaultTimeout;
        if (_timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));
    }

    public TimeSpan Timeout => _timeout;

    public async ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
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
            return new L3CommandResult(process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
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
                // Keep draining so the child cannot block on a full pipe, but never retain unbounded output.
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

/// <summary>Read/write access to kernel sysctl values, keyed like net.ipv4.ip_forward.</summary>
public interface IL3Sysctl
{
    ValueTask<string> ReadAsync(string key, CancellationToken cancellationToken = default);
    ValueTask WriteAsync(string key, string value, CancellationToken cancellationToken = default);
}

/// <summary>Linux /proc/sys implementation. Keys are restricted to lower-case dot-separated segments.</summary>
public sealed class L3ProcSysctl : IL3Sysctl
{
    private const string Root = "/proc/sys/";

    public L3ProcSysctl()
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("sysctl via /proc/sys is Linux-only.");
    }

    public async ValueTask<string> ReadAsync(string key, CancellationToken cancellationToken = default)
    {
        return (await File.ReadAllTextAsync(PathFor(key), cancellationToken).ConfigureAwait(false)).Trim();
    }

    public async ValueTask WriteAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 32 || value.Any(static c => c is < '0' or > '9')) throw new ArgumentException("A sysctl value must be a short non-negative integer.", nameof(value));
        await File.WriteAllTextAsync(PathFor(key), value, cancellationToken).ConfigureAwait(false);
    }

    internal static string PathFor(string key)
    {
        if (string.IsNullOrEmpty(key) || key.Length > 128) throw new ArgumentException("Invalid sysctl key.", nameof(key));
        foreach (string segment in key.Split('.'))
        {
            if (segment.Length is < 1 or > 64 || segment.Any(static c => !(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_')))
                throw new ArgumentException("Invalid sysctl key segment.", nameof(key));
        }
        return Root + key.Replace('.', '/');
    }
}
