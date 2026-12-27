namespace TsubasaSharp.V1.Diagnostics;

/// <summary>
/// An explicitly opted-in, in-memory retention area for diagnostic reports. Nothing reaches this store
/// from the engine automatically; entries expire after a caller-chosen, capped TTL and can be cleared at once.
/// </summary>
public sealed class DiagnosticReportStore
{
    public static readonly TimeSpan MaxRetention = TimeSpan.FromHours(24);
    public const int MaxEntries = 32;

    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    public DiagnosticReportStore(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    private sealed record Entry(DiagnosticReport Report, DateTimeOffset ExpiresAt);

    /// <summary>The number of unexpired retained reports.</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                PurgeExpiredCore(_timeProvider.GetUtcNow());
                return _entries.Count;
            }
        }
    }

    /// <summary>Stores a report for a positive duration no longer than <see cref="MaxRetention"/>.</summary>
    public void Retain(DiagnosticReport report, TimeSpan retention)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentException.ThrowIfNullOrWhiteSpace(report.ReportId);
        if (retention <= TimeSpan.Zero || retention > MaxRetention)
        {
            throw new ArgumentOutOfRangeException(nameof(retention), retention, $"Retention must be positive and at most {MaxRetention}.");
        }

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            PurgeExpiredCore(now);
            _entries[report.ReportId] = new Entry(report, now + retention);
            while (_entries.Count > MaxEntries)
            {
                var oldest = _entries.MinBy(static pair => pair.Value.ExpiresAt);
                _entries.Remove(oldest.Key);
            }
        }
    }

    public bool TryGet(string reportId, out DiagnosticReport? report)
    {
        ArgumentNullException.ThrowIfNull(reportId);
        lock (_gate)
        {
            PurgeExpiredCore(_timeProvider.GetUtcNow());
            if (_entries.TryGetValue(reportId, out var entry))
            {
                report = entry.Report;
                return true;
            }
        }

        report = null;
        return false;
    }

    /// <summary>Returns a snapshot of unexpired reports, ordered by expiry time.</summary>
    public IReadOnlyList<DiagnosticReport> List()
    {
        lock (_gate)
        {
            PurgeExpiredCore(_timeProvider.GetUtcNow());
            return _entries.Values
                .OrderBy(static entry => entry.ExpiresAt)
                .Select(static entry => entry.Report)
                .ToArray();
        }
    }

    public bool Remove(string reportId)
    {
        ArgumentNullException.ThrowIfNull(reportId);
        lock (_gate)
        {
            PurgeExpiredCore(_timeProvider.GetUtcNow());
            return _entries.Remove(reportId);
        }
    }

    /// <summary>One-step local cleanup: removes every retained report, expired or not.</summary>
    public int ClearAll()
    {
        lock (_gate)
        {
            PurgeExpiredCore(_timeProvider.GetUtcNow());
            var count = _entries.Count;
            _entries.Clear();
            return count;
        }
    }

    public int PurgeExpired()
    {
        lock (_gate)
        {
            return PurgeExpiredCore(_timeProvider.GetUtcNow());
        }
    }

    private int PurgeExpiredCore(DateTimeOffset now)
    {
        var removed = 0;
        foreach (var pair in _entries.ToArray())
        {
            if (pair.Value.ExpiresAt <= now)
            {
                _entries.Remove(pair.Key);
                removed++;
            }
        }

        return removed;
    }
}
