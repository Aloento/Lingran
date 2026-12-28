using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>
/// Real command executor for explicitly constructed backends. It uses ProcessStartInfo
/// ArgumentList (never a shell or concatenated command line), captures bounded standard output
/// and standard error for parsing only, and does not log them.
/// </summary>
public sealed class SystemProxyProcessExecutor : ISystemProxyProcessExecutor
{
    /// <summary>The maximum number of characters captured from each output stream.</summary>
    public const int MaximumCapturedCharacters = 65536;

    /// <inheritdoc />
    public async ValueTask<SystemProxyProcessResult> ExecuteAsync(SystemProxyCommand command, CancellationToken cancellationToken = default)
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
        foreach (string argument in command.Arguments) startInfo.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
                throw new SystemProxyBackendException(SystemProxyBackendError.ProcessFailed, "The platform command could not be started.");
        }
        catch (Win32Exception ex)
        {
            throw new SystemProxyBackendException(SystemProxyBackendError.ProcessFailed, "The platform command could not be started.", ex);
        }
        catch (InvalidOperationException ex)
        {
            throw new SystemProxyBackendException(SystemProxyBackendError.ProcessFailed, "The platform command could not be started.", ex);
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
                if (!process.HasExited) process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException) { }
            catch (Win32Exception) { }
            await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
            throw;
        }

        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = await stderrTask.ConfigureAwait(false);
        return new SystemProxyProcessResult(process.ExitCode, stdout, stderr);
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader)
    {
        char[] buffer = new char[2048];
        var builder = new StringBuilder();
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false);
            if (read == 0) break;
            int room = MaximumCapturedCharacters - builder.Length;
            if (room > 0) builder.Append(buffer, 0, Math.Min(room, read));
        }
        return builder.ToString();
    }
}
