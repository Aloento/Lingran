using System.Diagnostics;
using System.Text.RegularExpressions;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>One sequenced console log line retained for <c>GET /v1/logs</c>.</summary>
public sealed record ManagementLogEntry
{
    /// <summary>Monotonic sequence number, starting at 1 for the first retained line.</summary>
    public ulong Sequence { get; init; }

    /// <summary>Single redacted line without its line terminator.</summary>
    public string Text { get; init; } = "";
}

/// <summary>The retained log tail after a caller's sequence cursor.</summary>
public sealed record ManagementLogSnapshot
{
    /// <summary>Sequence number of the newest retained line, or 0 before the first line.</summary>
    public ulong Last { get; init; }

    /// <summary>Retained lines newer than the requested cursor, oldest first.</summary>
    public IReadOnlyList<ManagementLogEntry> Lines { get; init; } = [];
}

/// <summary>
/// A bounded, thread-safe in-memory ring of sequenced diagnostic lines. Lines are redacted
/// before they are retained: configured secrets, common secret assignments, authorization values,
/// bearer tokens, URI userinfo and secret-bearing command-line flags never enter the ring.
/// Waiting readers wake as soon as a line is appended, on cancellation, or at their timeout.
/// </summary>
public sealed class ManagementLogRing
{
    private static readonly Regex HeaderValue = new(
        @"\b(proxy-authorization|authorization|set-cookie|cookie)\b\s*[:=]\s*[^\r\n]+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex SensitiveAssignment = new(
        @"\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key|psk)\b([""]?)\s*([=:])\s*(""[^""]*""|'[^']*'|[^\s,;&]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex Bearer = new(
        @"\bBearer\s+[^\s,;""']+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex UriUserInfo = new(
        @"([a-z][a-z0-9+.-]*://)([^/\s@]+)@",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex SecretFlag = new(
        @"(--(?:password|passwd|psk|passphrase|secret|token|api[-_]?key)(?:=|[ \t]+))(""[^""]*""|'[^']*'|[^\s]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private readonly object _gate = new();
    private readonly Queue<ManagementLogEntry> _lines = new();
    private readonly List<TaskCompletionSource<bool>> _waiters = new();
    private readonly int _capacity;
    private readonly int _maxLineLength;
    private ulong _last;
    private string[] _secrets = [];

    /// <summary>Creates a ring retaining at most <paramref name="capacity"/> lines of at most <paramref name="maxLineLength"/> characters each.</summary>
    public ManagementLogRing(int capacity = 1000, int maxLineLength = 4096)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(capacity, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxLineLength, 0);
        _capacity = capacity;
        _maxLineLength = maxLineLength;
    }

    /// <summary>Sequence number of the newest retained line, or 0 when nothing has been logged yet.</summary>
    public ulong LastSequence
    {
        get
        {
            lock (_gate) return _last;
        }
    }

    /// <summary>Redacts, normalizes and appends one diagnostic line, evicting the oldest line when the ring is full.</summary>
    public void Add(string? text)
    {
        string line;
        try
        {
            string[] secrets;
            lock (_gate) secrets = _secrets;
            line = Redact(text ?? "", secrets);
            line = line.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\r', ' ').Replace('\n', ' ');
            if (line.Length > _maxLineLength) line = line[.._maxLineLength];
        }
        catch (RegexMatchTimeoutException)
        {
            line = "[redacted log line]";
        }
        TaskCompletionSource<bool>[]? waiters;
        lock (_gate)
        {
            _last++;
            _lines.Enqueue(new ManagementLogEntry { Sequence = _last, Text = line });
            while (_lines.Count > _capacity) _lines.Dequeue();
            Monitor.PulseAll(_gate);
            waiters = _waiters.Count > 0 ? _waiters.ToArray() : null;
        }
        if (waiters is not null)
        {
            foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
        }
    }

    /// <summary>Registers configured secret strings that are replaced verbatim wherever they occur.</summary>
    public void SetSecrets(IEnumerable<string>? secrets)
    {
        string[] normalized = secrets is null
            ? []
            : secrets.Where(static secret => !string.IsNullOrEmpty(secret))
                .Distinct(StringComparer.Ordinal)
                .OrderByDescending(static secret => secret.Length)
                .ToArray();
        lock (_gate) _secrets = normalized;
    }

    /// <summary>Returns retained lines newer than <paramref name="after"/>; a cursor beyond the newest line restarts at the beginning.</summary>
    public ManagementLogSnapshot Read(ulong after)
    {
        lock (_gate) return SnapshotLocked(after);
    }

    /// <summary>Returns immediately when lines after the cursor exist, otherwise waits until one arrives, the timeout expires or the caller cancels.</summary>
    public ManagementLogSnapshot Wait(ulong after, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (timeout < TimeSpan.Zero) timeout = TimeSpan.Zero;
        long started = Stopwatch.GetTimestamp();
        lock (_gate)
        {
            while (true)
            {
                ManagementLogSnapshot snapshot = SnapshotLocked(after);
                if (snapshot.Lines.Count > 0) return snapshot;
                cancellationToken.ThrowIfCancellationRequested();
                TimeSpan remaining = timeout - Stopwatch.GetElapsedTime(started);
                if (remaining <= TimeSpan.Zero) return snapshot;
                int waitMs = remaining.TotalMilliseconds >= int.MaxValue ? int.MaxValue : Math.Max(1, (int)Math.Ceiling(remaining.TotalMilliseconds));
                using (cancellationToken.Register(static state =>
                {
                    var ring = (ManagementLogRing)state!;
                    lock (ring._gate) Monitor.PulseAll(ring._gate);
                }, this))
                {
                    Monitor.Wait(_gate, waitMs);
                }
            }
        }
    }

    private ManagementLogSnapshot SnapshotLocked(ulong after)
    {
        ulong effective = after > _last ? 0UL : after;
        var lines = new List<ManagementLogEntry>();
        foreach (ManagementLogEntry entry in _lines)
        {
            if (entry.Sequence > effective) lines.Add(entry);
        }
        return new ManagementLogSnapshot { Last = _last, Lines = lines };
    }

    /// <summary>
    /// Asynchronous variant of <see cref="Wait"/> used by the control router. It does not hold
    /// a thread while waiting; a new line, cancellation or the timeout releases the wait.
    /// </summary>
    public async Task<ManagementLogSnapshot> WaitAsync(ulong after, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (timeout < TimeSpan.Zero) timeout = TimeSpan.Zero;
        TaskCompletionSource<bool> waiter;
        lock (_gate)
        {
            ManagementLogSnapshot immediate = SnapshotLocked(after);
            if (immediate.Lines.Count > 0 || timeout == TimeSpan.Zero) return immediate;
            waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add(waiter);
        }
        try
        {
            try
            {
                await waiter.Task.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }
        finally
        {
            lock (_gate) _waiters.Remove(waiter);
        }
        cancellationToken.ThrowIfCancellationRequested();
        return Read(after);
    }

    private static string Redact(string text, string[] secrets)
    {
        string redacted = HeaderValue.Replace(text, static match => match.Groups[1].Value + ": [redacted]");
        redacted = SensitiveAssignment.Replace(redacted, static match =>
            match.Groups[1].Value + match.Groups[2].Value + match.Groups[3].Value + " [redacted]");
        redacted = Bearer.Replace(redacted, "Bearer [redacted]");
        redacted = UriUserInfo.Replace(redacted, "$1[redacted]@");
        redacted = SecretFlag.Replace(redacted, "$1[redacted]");
        foreach (string secret in secrets)
            redacted = redacted.Replace(secret, "[redacted]", StringComparison.Ordinal);
        return redacted;
    }
}
