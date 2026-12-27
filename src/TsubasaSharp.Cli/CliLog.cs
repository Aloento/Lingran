using System.Text;

namespace TsubasaSharp.Cli;

internal static class CliLog
{
    private const long MaxLogBytes = 1024 * 1024;
    private static readonly object Gate = new();
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static string? _fileSinkPath;
    private static readonly List<Action<string>> _sinks = new();

    public static void Info(string scope, string message) => Write(scope, message);
    public static void Error(string scope, string message) => Write(scope, "error: " + message);

    /// <summary>
    /// Subscribes to every complete, untimestamped diagnostic line (the same text written to
    /// stderr). Sinks run while the log gate is held and must never block; a failing sink is
    /// ignored so logging cannot stop the relay. Dispose the subscription to detach it.
    /// </summary>
    public static IDisposable AddSink(Action<string> sink)
    {
        ArgumentNullException.ThrowIfNull(sink);
        lock (Gate) _sinks.Add(sink);
        return new SinkSubscription(sink);
    }

    /// <summary>Adds a timestamped, size-rotated log next to the service state file; failures never stop the relay.</summary>
    public static void EnableFileSink(string path)
    {
        try
        {
            string fullPath = Path.GetFullPath(path);
            lock (Gate) _fileSinkPath = fullPath;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            // Console logging remains available if the diagnostic path itself is invalid.
        }
    }

    private static void Write(string scope, string message)
    {
        string line = $"tsubasa-sharp {scope}: {message}";
        lock (Gate)
        {
            WriteConsole(line);
            if (_fileSinkPath is { } path)
                WriteFile(path, $"{CliJson.UtcTimestamp(DateTimeOffset.UtcNow)} {line}");
            foreach (Action<string> sink in _sinks)
            {
                try { sink(line); }
                catch (Exception) { }
            }
        }
    }

    private static void WriteConsole(string line)
    {
        try
        {
            Console.Error.WriteLine(line);
            Console.Error.Flush();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // A detached service may have no usable standard error handle.
        }
    }

    private static void WriteFile(string path, string line)
    {
        try
        {
            string? directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            var info = new FileInfo(path);
            if (info.Exists && info.Length > MaxLogBytes)
                File.Move(path, path + ".1", overwrite: true);
            File.AppendAllText(path, line + Environment.NewLine, Utf8NoBom);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            // Logging must never take down the relay; the console path already carried the message.
        }
    }

    private sealed class SinkSubscription : IDisposable
    {
        private Action<string>? _sink;

        public SinkSubscription(Action<string> sink) => _sink = sink;

        public void Dispose()
        {
            Action<string>? sink = Interlocked.Exchange(ref _sink, null);
            if (sink is null) return;
            lock (Gate) _sinks.Remove(sink);
        }
    }
}
