using System.Collections.Immutable;
using System.Diagnostics;
using System.Text;

namespace TsubasaSharp.Tun.Platform;

/// <summary>An absolute executable path and its literal argument vector. No shell or string interpolation is used to execute it.</summary>
public sealed record CommandRequest
{
    public string ExecutablePath { get; }
    public ImmutableArray<string> Arguments { get; }

    public CommandRequest(string executablePath, ImmutableArray<string> arguments)
    {
        if (!IsAbsoluteExecutablePath(executablePath) || executablePath.Contains('\0'))
        {
            throw new ArgumentException("The executable path must be an absolute POSIX path (starting with /) or a drive-rooted absolute Windows path and contain no NUL.", nameof(executablePath));
        }
        if (executablePath.Any(char.IsControl))
        {
            throw new ArgumentException("The executable path must not contain control characters.", nameof(executablePath));
        }
        if (arguments.IsDefault)
        {
            throw new ArgumentException("The argument array must be initialized.", nameof(arguments));
        }
        foreach (string argument in arguments)
        {
            if (argument is null)
            {
                throw new ArgumentException("The argument vector contains a null entry.", nameof(arguments));
            }
            if (argument.Contains('\0'))
            {
                throw new ArgumentException("An argument must not contain NUL.", nameof(arguments));
            }
        }
        ExecutablePath = executablePath;
        Arguments = arguments;
    }

    /// <summary>A diagnostic POSIX-quoted rendering. It is never interpreted by a shell.</summary>
    public string Display => ExecutablePath + string.Concat(Arguments.Select(static argument => " " + Quote(argument)));

    private static bool IsAbsoluteExecutablePath(string path)
    {
        if (path.Length == 0)
        {
            return false;
        }
        if (path[0] == '/')
        {
            return true;
        }
        return path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
    }

    private static string Quote(string value) => value.Length > 0 && value.All(static character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-' or '.' or '/' or ':' or '=')
        ? value
        : "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
}

public sealed record CommandResult(int ExitCode, string StandardOutput, string StandardError);

/// <summary>A process could not be started or queried through the shared no-shell command runner. This is not Linux-specific.</summary>
public sealed class CommandRunnerException : InvalidOperationException
{
    public string Operation { get; }

    public CommandRunnerException(string operation, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Operation = operation;
    }
}

public interface ICommandRunner
{
    ValueTask<CommandResult> RunAsync(CommandRequest request, CancellationToken cancellationToken = default);
}

/// <summary>Runs one executable directly through ProcessStartInfo.ArgumentList. It never invokes a command shell.</summary>
public sealed class SystemCommandRunner : ICommandRunner
{
    public async ValueTask<CommandResult> RunAsync(CommandRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        ProcessStartInfo startInfo = new()
        {
            FileName = request.ExecutablePath,
            UseShellExecute = false,
            RedirectStandardInput = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (string argument in request.Arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }
        startInfo.Environment["LC_ALL"] = "C";
        startInfo.Environment["LANG"] = "C";

        using Process process = StartProcess(request, startInfo);
        Task<string> standardOutput = process.StandardOutput.ReadToEndAsync();
        Task<string> standardError = process.StandardError.ReadToEndAsync();
        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            string[] output = await Task.WhenAll(standardOutput, standardError).ConfigureAwait(false);
            return new CommandResult(process.ExitCode, output[0], output[1]);
        }
        catch (OperationCanceledException)
        {
            TryKillTree(process);
            throw;
        }
    }

    private static void TryKillTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
    }

    private static Process StartProcess(CommandRequest request, ProcessStartInfo startInfo)
    {
        try
        {
            return Process.Start(startInfo)
                ?? throw new CommandRunnerException("process.start", $"Could not start {request.Display}.");
        }
        catch (System.ComponentModel.Win32Exception exception)
        {
            throw new CommandRunnerException("process.start", $"Could not start {request.Display}: {exception.Message}", exception);
        }
    }
}
