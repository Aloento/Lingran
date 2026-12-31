using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Tun.Windows;

namespace TsubasaSharp.L3.Hosts.Windows;

/// <summary>The persistent PowerShell worker contract consumed by the Windows L3 client backend.</summary>
internal interface IWindowsL3ClientTunPowerShellSession : IAsyncDisposable
{
    ValueTask WarmupAsync(CancellationToken cancellationToken = default);
    ValueTask<string> SendAsync(string requestJson, CancellationToken cancellationToken = default);
}

/// <summary>
/// Persistent Windows PowerShell/NetTCPIP worker for the Windows L3 client platform. Starting powershell.exe and
/// importing NetAdapter/NetTCPIP dominates a cold snapshot (about four seconds on a workstation), while the QUIC-L3
/// lease reservation budget is a fixed ten seconds. One pre-warmed process serves every snapshot/mutate request for
/// an apply or rollback over a framed base64 stdin/stdout protocol; it never mutates the OS until an explicit mutate
/// request. Cancellation or a broken protocol response kills the owned process tree, and a later request may start one
/// fresh warm worker. Any failure surfaces as a closed exception; the session never falls back to unverified state.
/// </summary>
internal sealed class WindowsL3PowerShellSession : IWindowsL3ClientTunPowerShellSession
{
    private const int MaxStandardErrorCharacters = 8192;
    private readonly string _powerShellPath;
    private readonly string _workerScriptPath;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _stateLock = new();
    private Process? _process;
    private bool _warm;
    private bool _disposed;
    private int _processStarts;
    private int? _lastProcessId;
    private string _standardError = "";

    internal WindowsL3PowerShellSession(string powerShellExecutablePath, string workerScript)
    {
        WindowsL3ClientTunBackend.ValidatePowerShellPath(powerShellExecutablePath);
        ArgumentException.ThrowIfNullOrEmpty(workerScript);
        _powerShellPath = powerShellExecutablePath;
        // Launch through a private per-session script file instead of -EncodedCommand. The worker script is now
        // larger than the Windows CreateProcess command-line limit once UTF-16/base64 encoded; -File keeps startup
        // bounded and removes the command-line length ceiling as the transactional worker grows.
        _workerScriptPath = Path.Combine(Path.GetTempPath(), "tsl3-worker-" + Guid.NewGuid().ToString("N") + ".ps1");
        File.WriteAllText(_workerScriptPath, workerScript, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    internal int ProcessStartCount => Volatile.Read(ref _processStarts);

    internal int? LastProcessId
    {
        get { lock (_stateLock) return _lastProcessId; }
    }

    internal bool HasLiveProcess
    {
        get { lock (_stateLock) return _process is { HasExited: false }; }
    }

    /// <summary>Starts one worker and loads the NetTCPIP/NetAdapter modules before any reservation-bound request.</summary>
    public async ValueTask WarmupAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            await EnsureWarmLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            KillProcessLocked();
            throw;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Sends one framed request to the warmed worker and returns its validated ok=true JSON response.</summary>
    public async ValueTask<string> SendAsync(string requestJson, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(requestJson);
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            await EnsureWarmLockedAsync(cancellationToken).ConfigureAwait(false);
            Process process = GetProcessLocked();
            try
            {
                return await ExchangeWithProcessLockedAsync(process, requestJson, cancellationToken).ConfigureAwait(false);
            }
            catch (WindowsPlatformBackendException exception) when (exception.Operation == "powershell.session")
            {
                KillProcessLocked();
                throw;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            KillProcessLocked();
            throw;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        lock (_stateLock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        KillProcessLocked();
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            KillProcessLocked();
        }
        finally
        {
            _gate.Release();
            TryDeleteWorkerScript();
        }
    }

    private void TryDeleteWorkerScript()
    {
        try { File.Delete(_workerScriptPath); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private bool IsDisposed
    {
        get { lock (_stateLock) return _disposed; }
    }

    private async ValueTask EnsureWarmLockedAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_warm && _process is { HasExited: false }) return;
        }
        KillProcessLocked();
        Process process = StartProcessLocked();
        try
        {
            await ExchangeWithProcessLockedAsync(process, "{\"op\":\"warmup\"}", cancellationToken).ConfigureAwait(false);
            lock (_stateLock) _warm = true;
        }
        catch
        {
            KillProcessLocked();
            throw;
        }
    }

    private Process? GetProcessLockedProcess()
    {
        lock (_stateLock) return _process;
    }

    private Process GetProcessLocked()
        => GetProcessLockedProcess() ?? throw new WindowsPlatformBackendException("powershell.session", "The Windows PowerShell worker is not running.");

    private async ValueTask<string> ExchangeWithProcessLockedAsync(Process process, string requestJson, CancellationToken cancellationToken)
    {
        Task<string> exchange = ExchangeCoreAsync(process, requestJson);
        try
        {
            return await exchange.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            KillProcess(process);
            Observe(exchange);
            throw;
        }
    }

    private async Task<string> ExchangeCoreAsync(Process process, string requestJson)
    {
        try
        {
            string encodedRequest = Convert.ToBase64String(Encoding.UTF8.GetBytes(requestJson));
            await process.StandardInput.WriteAsync(encodedRequest + "\n").ConfigureAwait(false);
            await process.StandardInput.FlushAsync().ConfigureAwait(false);
            while (true)
            {
                string? line = await process.StandardOutput.ReadLineAsync().ConfigureAwait(false);
                if (line is null)
                {
                    throw SessionFailure("The Windows PowerShell worker exited before returning a response");
                }
                if (!line.StartsWith(WindowsL3ClientTunBackend.ResponsePrefix, StringComparison.Ordinal)) continue;
                string payload = line[WindowsL3ClientTunBackend.ResponsePrefix.Length..].Trim();
                string responseJson;
                try
                {
                    responseJson = Encoding.UTF8.GetString(Convert.FromBase64String(payload));
                }
                catch (FormatException exception)
                {
                    throw new WindowsPlatformBackendException("powershell.session", "The Windows PowerShell worker returned a malformed base64 response.", innerException: exception);
                }
                ValidateWorkerResponse(responseJson);
                return responseJson;
            }
        }
        catch (WindowsPlatformBackendException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException or InvalidOperationException or Win32Exception)
        {
            throw SessionFailure("Windows PowerShell worker I/O failed: " + exception.Message, exception);
        }
    }

    private static void ValidateWorkerResponse(string responseJson)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(responseJson);
            JsonElement root = document.RootElement;
            if (root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("ok", out JsonElement ok)
                && ok.ValueKind == JsonValueKind.True)
            {
                return;
            }
            if (root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("ok", out JsonElement failed)
                && failed.ValueKind == JsonValueKind.False)
            {
                string error = root.TryGetProperty("error", out JsonElement errorValue) && errorValue.ValueKind == JsonValueKind.String
                    ? errorValue.GetString() ?? ""
                    : "";
                if (error.Length > 500) error = error[..500] + "...";
                throw new WindowsPlatformBackendException("powershell.worker", "Windows PowerShell worker rejected the request: " + error);
            }
            throw new WindowsPlatformBackendException("powershell.session", "The Windows PowerShell worker returned a malformed response envelope.");
        }
        catch (JsonException exception)
        {
            throw new WindowsPlatformBackendException("powershell.session", "The Windows PowerShell worker returned invalid JSON: " + exception.Message, innerException: exception);
        }
    }

    private Process StartProcessLocked()
    {
        ProcessStartInfo startInfo = new()
        {
            FileName = _powerShellPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            StandardInputEncoding = new UTF8Encoding(false),
        };
        foreach (string argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", _workerScriptPath })
        {
            startInfo.ArgumentList.Add(argument);
        }
        Process process;
        try
        {
            process = Process.Start(startInfo)
                ?? throw new WindowsPlatformBackendException("process.start", "Could not start Windows PowerShell for the Windows L3 client TUN platform.");
        }
        catch (WindowsPlatformBackendException)
        {
            throw;
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException)
        {
            throw new WindowsPlatformBackendException("process.start", "Could not start Windows PowerShell for the Windows L3 client TUN platform: " + exception.Message, innerException: exception);
        }
        lock (_stateLock)
        {
            _process = process;
            _warm = false;
            _processStarts++;
            _lastProcessId = process.Id;
            _standardError = "";
        }
        _ = DrainStandardErrorAsync(process);
        return process;
    }

    private async Task DrainStandardErrorAsync(Process process)
    {
        try
        {
            while (await process.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                lock (_stateLock)
                {
                    int available = MaxStandardErrorCharacters - _standardError.Length;
                    if (available <= 0) continue;
                    string suffix = line + "\n";
                    _standardError += suffix.Length <= available ? suffix : suffix[..available];
                }
            }
        }
        catch (Exception)
        {
            // stderr is diagnostic only; process/protocol failures are reported by the framed exchange.
        }
    }

    private WindowsPlatformBackendException SessionFailure(string message, Exception? innerException = null)
    {
        string standardError;
        lock (_stateLock) standardError = _standardError.Trim();
        if (standardError.Length > 600) standardError = standardError[^600..];
        string detail = standardError.Length == 0 ? "" : " stderr: " + standardError;
        return new WindowsPlatformBackendException("powershell.session", message + "." + detail, innerException: innerException);
    }

    private void KillProcessLocked()
    {
        Process? process;
        lock (_stateLock)
        {
            process = _process;
            _process = null;
            _warm = false;
        }
        if (process is not null) KillProcess(process);
    }

    private static void KillProcess(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (Exception)
        {
        }
        try
        {
            process.WaitForExit(2000);
        }
        catch (Exception)
        {
        }
        try
        {
            process.Dispose();
        }
        catch (Exception)
        {
        }
    }

    private static void Observe(Task task)
    {
        _ = task.ContinueWith(static completed => _ = completed.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }
}
