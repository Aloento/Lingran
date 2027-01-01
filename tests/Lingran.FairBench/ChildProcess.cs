using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Lingran.FairBench;

/// <summary>One captured output line with milliseconds since the child process was started.</summary>
public sealed record LogEntry(double ElapsedMs, string Line);

/// <summary>Spawned helper/endpoint process with captured stdout+stderr, stdin control and CPU sampling.</summary>
public sealed class ChildProcess : IDisposable
{
    private readonly Process _process;
    private readonly StreamWriter _log;
    private readonly StreamWriter _stdin;
    private readonly object _sync = new();
    private readonly List<LogEntry> _entries = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private bool _disposed;

    public string Label { get; }
    public string LogPath { get; }

    private ChildProcess(string label, Process process, StreamWriter stdin, string logPath)
    {
        Label = label;
        _process = process;
        _stdin = stdin;
        LogPath = logPath;
        _log = new StreamWriter(new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
        {
            AutoFlush = true,
        };
    }

    public static ChildProcess Start(string label, string fileName, IReadOnlyList<string> arguments, string workingDirectory, string logPath,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        string fullLog = Path.GetFullPath(logPath);
        string? directory = Path.GetDirectoryName(fullLog);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        if (environment is not null)
            foreach (KeyValuePair<string, string> pair in environment) startInfo.Environment[pair.Key] = pair.Value;
        var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start()) throw new InvalidOperationException("failed to start " + label);
        }
        catch
        {
            process.Dispose();
            throw;
        }
        var child = new ChildProcess(label, process, process.StandardInput, fullLog);
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) child.Append(e.Data); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) child.Append(e.Data); };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return child;
    }

    private void Append(string line)
    {
        lock (_sync)
        {
            _entries.Add(new LogEntry(_clock.Elapsed.TotalMilliseconds, line));
            try { _log.WriteLine(line); } catch (ObjectDisposedException) { }
        }
    }

    public LogEntry[] SnapshotLog()
    {
        lock (_sync) return _entries.ToArray();
    }

    public string Tail(int maxLines = 12)
    {
        lock (_sync)
        {
            return string.Join(Environment.NewLine, _entries.Skip(Math.Max(0, _entries.Count - maxLines)).Select(entry => entry.Line));
        }
    }

    public bool ContainsLog(string text)
    {
        lock (_sync)
        {
            foreach (LogEntry entry in _entries)
                if (entry.Line.Contains(text, StringComparison.Ordinal)) return true;
            return false;
        }
    }

    public void WaitForLog(string text, TimeSpan timeout)
    {
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < timeout)
        {
            if (ContainsLog(text)) return;
            if (HasExited) break;
            Thread.Sleep(25);
        }
        throw new TimeoutException(Label + ": did not log '" + text + "' within " + timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture) + "s; tail: " + Tail());
    }

    public void WaitForRegex(string pattern, TimeSpan timeout)
    {
        Regex regex = new(pattern, RegexOptions.CultureInvariant);
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < timeout)
        {
            lock (_sync)
            {
                foreach (LogEntry entry in _entries)
                    if (regex.IsMatch(entry.Line)) return;
            }
            if (HasExited) break;
            Thread.Sleep(25);
        }
        throw new TimeoutException(Label + ": did not log regex '" + pattern + "' within " + timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture) + "s; tail: " + Tail());
    }

    public bool HasExited
    {
        get
        {
            try { return _process.HasExited; }
            catch (InvalidOperationException) { return true; }
        }
    }

    public int ExitCode
    {
        get
        {
            try { return _process.ExitCode; }
            catch (InvalidOperationException) { return -1; }
        }
    }

    public void SendLine(string line)
    {
        lock (_sync)
        {
            try
            {
                _stdin.Write(line);
                _stdin.Write('\n');
                _stdin.Flush();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
            {
            }
        }
    }

    public bool WaitForExit(TimeSpan timeout)
    {
        try { return _process.WaitForExit((int)Math.Min(int.MaxValue, timeout.TotalMilliseconds)); }
        catch (InvalidOperationException) { return true; }
    }

    public bool StopGracefully(string command, TimeSpan timeout)
    {
        SendLine(command);
        return WaitForExit(timeout);
    }

    public void Kill()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(5000);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
        }
    }

    public double CpuSeconds()
    {
        try
        {
            _process.Refresh();
            return _process.TotalProcessorTime.TotalSeconds;
        }
        catch (InvalidOperationException)
        {
            return 0;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Kill();
        try { _log.Dispose(); } catch (ObjectDisposedException) { }
        _process.Dispose();
    }

    public static async Task WaitForTcpAsync(string endpointText, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        IPEndPoint endpoint = ArgUtil.ParseEndpoint(endpointText, "readyTcp");
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < timeout)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var client = new TcpClient();
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attempt.CancelAfter(300);
            try
            {
                await client.ConnectAsync(endpoint.Address, endpoint.Port, attempt.Token).ConfigureAwait(false);
                return;
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or System.IO.IOException)
            {
                await Task.Delay(100, cancellationToken).ConfigureAwait(false);
            }
        }
        throw new TimeoutException("TCP endpoint not ready within timeout: " + endpointText);
    }
}
