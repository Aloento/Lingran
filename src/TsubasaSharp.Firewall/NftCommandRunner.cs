using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;

namespace TsubasaSharp.Firewall;

/// <summary>Result of one nft invocation, including whether the executable was missing or the command timed out.</summary>
internal readonly record struct NftCommandResult(int ExitCode, string Stdout, string Stderr, bool NotFound, bool TimedOut)
{
    public bool Succeeded => !NotFound && !TimedOut && ExitCode == 0;

    /// <summary>Short diagnostic without configuration or credentials; never includes a whole script.</summary>
    public string Describe()
    {
        if (NotFound) return "the nft command was not found on PATH";
        if (TimedOut) return "the nft command timed out";
        string text = string.IsNullOrWhiteSpace(Stderr) ? Stdout : Stderr;
        foreach (string line in text.Split('\n'))
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            return trimmed.Length > 240 ? trimmed[..240] : trimmed;
        }
        return "nft exited with code " + ExitCode.ToString(CultureInfo.InvariantCulture);
    }
}

/// <summary>Runs nft without a shell; scripts are passed on standard input and arguments through ArgumentList.</summary>
internal interface INftCommandRunner
{
    NftCommandResult Run(IReadOnlyList<string> arguments, string? stdin = null, CancellationToken cancellationToken = default);
}

internal sealed class ProcessNftCommandRunner : INftCommandRunner
{
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(5);

    public NftCommandResult Run(IReadOnlyList<string> arguments, string? stdin = null, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
        var startInfo = new ProcessStartInfo
        {
            FileName = NftFloodTableScript.Executable,
            UseShellExecute = false,
            RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        Process? process = null;
        try
        {
            process = Process.Start(startInfo);
            if (process is null) return new NftCommandResult(-1, string.Empty, "nft could not be started", false, false);
            Task<string> stdout = process.StandardOutput.ReadToEndAsync();
            Task<string> stderr = process.StandardError.ReadToEndAsync();
            if (stdin is not null)
            {
                try
                {
                    process.StandardInput.Write(stdin);
                }
                catch (IOException)
                {
                }
                try
                {
                    process.StandardInput.Close();
                }
                catch (IOException)
                {
                }
            }

            bool exited;
            using (cancellationToken.Register(static state => TryKill((Process)state!), process))
                exited = process.WaitForExit((int)CommandTimeout.TotalMilliseconds);
            if (!exited) TryKill(process);
            bool finished = exited || process.WaitForExit(1000);
            string stdoutText = ReadFinished(stdout);
            string stderrText = ReadFinished(stderr);
            if (!finished) return new NftCommandResult(-1, stdoutText, stderrText, false, true);
            if (cancellationToken.IsCancellationRequested) return new NftCommandResult(-1, stdoutText, stderrText, false, true);
            return new NftCommandResult(process.ExitCode, stdoutText, stderrText, false, false);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode is 2 or 3)
        {
            return new NftCommandResult(-1, string.Empty, ex.Message, true, false);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new NftCommandResult(-1, string.Empty, ex.Message, false, false);
        }
        finally
        {
            process?.Dispose();
        }
    }

    private static string ReadFinished(Task<string> task)
    {
        try
        {
            return task.Wait(TimeSpan.FromSeconds(2)) ? task.Result : string.Empty;
        }
        catch (AggregateException)
        {
            return string.Empty;
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
        {
        }
    }
}
