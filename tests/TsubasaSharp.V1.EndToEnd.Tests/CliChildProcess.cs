using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>Locates the compiled CLI that the test project builds but does not reference as an assembly.</summary>
internal static class CliEndToEndPaths
{
    internal static string CliAssemblyPath
    {
        get
        {
            string configuration = new DirectoryInfo(AppContext.BaseDirectory).Parent?.Name
                ?? throw new InvalidOperationException("The test output directory has no configuration directory.");
            DirectoryInfo? directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null)
            {
                string candidate = Path.Combine(directory.FullName, "src", "TsubasaSharp.V1.Cli", "bin",
                    configuration, "net11.0", "tsubasa.dll");
                if (File.Exists(candidate))
                    return candidate;
                directory = directory.Parent;
            }
            throw new FileNotFoundException("The compiled CLI assembly was not found under the repository root.");
        }
    }

    internal static string DotnetHost =>
        Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host ? host : "dotnet";
}

/// <summary>
/// Starts the actual compiled CLI as a child process and records both output streams. The token is
/// supplied only through the process environment or an owner-only file; it is never a command line
/// argument or an assertion message.
/// </summary>
internal sealed class CliChildProcess : IAsyncDisposable
{
    private const string ListeningPrefix = "run: listening on ";
    private readonly Process _process;
    private readonly StringBuilder _stdout = new();
    private readonly StringBuilder _stderr = new();
    private readonly object _outputGate = new();
    private readonly Task _stdoutPump;
    private readonly Task _stderrPump;
    private readonly TaskCompletionSource<string> _listening =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly string[] _arguments;
    private int _disposed;

    private CliChildProcess(Process process, string[] arguments)
    {
        _process = process;
        _arguments = arguments;
        _stdoutPump = PumpAsync(process.StandardOutput, _stdout, isStdout: true);
        _stderrPump = PumpAsync(process.StandardError, _stderr, isStdout: false);
    }

    public int Id => _process.Id;
    public bool HasExited => _process.HasExited;
    public IReadOnlyList<string> Arguments => _arguments;

    public string StandardOutput
    {
        get
        {
            lock (_outputGate)
                return _stdout.ToString();
        }
    }

    public string StandardError
    {
        get
        {
            lock (_outputGate)
                return _stderr.ToString();
        }
    }

    public static CliChildProcess Start(
        string configPath,
        string? trustRootPath = null,
        string? secretFileRoot = null,
        IReadOnlyDictionary<string, string>? environment = null,
        IReadOnlyList<string>? additionalArguments = null)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = CliEndToEndPaths.DotnetHost,
            WorkingDirectory = Path.GetDirectoryName(configPath) ?? AppContext.BaseDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        startInfo.ArgumentList.Add(CliEndToEndPaths.CliAssemblyPath);
        startInfo.ArgumentList.Add("run");
        startInfo.ArgumentList.Add("--config");
        startInfo.ArgumentList.Add(configPath);
        if (trustRootPath is not null)
        {
            startInfo.ArgumentList.Add("--trust-root");
            startInfo.ArgumentList.Add(trustRootPath);
        }
        if (secretFileRoot is not null)
        {
            startInfo.ArgumentList.Add("--secret-file-root");
            startInfo.ArgumentList.Add(secretFileRoot);
        }
        if (environment is not null)
        {
            foreach (KeyValuePair<string, string> pair in environment)
                startInfo.Environment[pair.Key] = pair.Value;
        }
        if (additionalArguments is not null)
        {
            foreach (string argument in additionalArguments)
                startInfo.ArgumentList.Add(argument);
        }

        string[] arguments = startInfo.ArgumentList.ToArray();
        var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
                throw new InvalidOperationException("The dotnet test host could not start the compiled CLI process.");
            return new CliChildProcess(process, arguments);
        }
        catch
        {
            process.Dispose();
            throw;
        }
    }

    /// <summary>Waits for the bound loopback port announcement, or reports early exit/timeout with captured output.</summary>
    public async Task<int> WaitForListeningAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        Task exitTask = _process.WaitForExitAsync(deadline.Token);
        Task completed = await Task.WhenAny(_listening.Task, exitTask).ConfigureAwait(false);
        if (completed == _listening.Task)
        {
            string line = await _listening.Task.ConfigureAwait(false);
            if (!IPEndPoint.TryParse(line, out IPEndPoint? endpoint))
                throw new InvalidOperationException("The CLI listening announcement is not an endpoint: " + line);
            return endpoint.Port;
        }

        try
        {
            await exitTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("Timed out waiting for the compiled CLI to announce its loopback listener." + OutputForDiagnostics());
        }
        await ObservePumpsAsync().ConfigureAwait(false);
        throw new InvalidOperationException(
            "The compiled CLI exited before announcing a loopback listener (exit " + _process.ExitCode.ToString(CultureInfo.InvariantCulture) + ")."
            + OutputForDiagnostics());
    }

    public async Task<int> WaitForExitAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            await _process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKillTree();
            throw new TimeoutException("Timed out waiting for the compiled CLI to exit." + OutputForDiagnostics());
        }
        await ObservePumpsAsync().ConfigureAwait(false);
        return _process.ExitCode;
    }

    /// <summary>
    /// Sends SIGINT on Unix so the CLI's console cancellation path runs; Windows tests kill the tree
    /// because this test harness does not attach to the child's console. A timeout also kills the tree.
    /// </summary>
    public async Task<int> StopAsync(TimeSpan timeout)
    {
        using var deadline = new CancellationTokenSource(timeout);
        if (!_process.HasExited)
        {
            if (OperatingSystem.IsWindows())
            {
                _process.Kill(entireProcessTree: true);
            }
            else
            {
                await SendInterruptAsync(deadline.Token).ConfigureAwait(false);
            }
        }

        try
        {
            await _process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillTree();
            throw new TimeoutException("Timed out waiting for the compiled CLI to stop." + OutputForDiagnostics());
        }

        await ObservePumpsAsync().ConfigureAwait(false);
        return _process.ExitCode;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        if (!_process.HasExited)
        {
            TryKillTree();
            try
            {
                await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
            catch (InvalidOperationException)
            {
            }
        }
        await ObservePumpsAsync().ConfigureAwait(false);
        _process.Dispose();
    }

    private async Task PumpAsync(StreamReader reader, StringBuilder sink, bool isStdout)
    {
        try
        {
            while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                lock (_outputGate)
                    sink.AppendLine(line);
                if (isStdout && line.StartsWith(ListeningPrefix, StringComparison.Ordinal))
                    _listening.TrySetResult(line[ListeningPrefix.Length..]);
            }
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
        }
    }

    private async Task ObservePumpsAsync()
    {
        try
        {
            await Task.WhenAll(_stdoutPump, _stderrPump).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }
    }

    private async Task SendInterruptAsync(CancellationToken cancellationToken)
    {
        var signalInfo = new ProcessStartInfo
        {
            FileName = "/bin/kill",
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        signalInfo.ArgumentList.Add("-INT");
        signalInfo.ArgumentList.Add(_process.Id.ToString(CultureInfo.InvariantCulture));
        using Process signal = Process.Start(signalInfo)
            ?? throw new InvalidOperationException("The SIGINT helper process could not be started.");
        await signal.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        if (signal.ExitCode != 0)
            throw new InvalidOperationException("The SIGINT helper process failed with exit " + signal.ExitCode.ToString(CultureInfo.InvariantCulture) + ".");
    }

    private void TryKillTree()
    {
        try
        {
            if (!_process.HasExited)
                _process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
        }
    }

    private string OutputForDiagnostics() =>
        "\n--- stdout ---\n" + StandardOutput + "\n--- stderr ---\n" + StandardError;
}

/// <summary>Temporary operator files for one CLI child-process test, deleted after the child exits.</summary>
internal sealed class CliEndToEndWorkspace : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("tsubasa-v1-cli-e2e-").FullName;

    public string WriteText(string name, string contents, bool ownerOnly = false)
    {
        string path = Path.Combine(Root, name);
        File.WriteAllText(path, contents, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        if (ownerOnly && !OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return path;
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Root))
                Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
