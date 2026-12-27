using System.Globalization;

namespace TsubasaSharp.Telemetry.Report;

/// <summary>Fixed-interval scorecard driver shared by every client command that supports --report.</summary>
public static class ScorecardRunner
{
    /// <summary>Sampling period inside a report interval.</summary>
    public static TimeSpan Cadence(TimeSpan interval) => interval < TimeSpan.FromSeconds(1)
        ? TimeSpan.FromMilliseconds(Math.Max(25, interval.TotalMilliseconds / 2))
        : TimeSpan.FromSeconds(1);

    /// <summary>Runs until cancellation, printing each complete interval and then the partial tail.</summary>
    public static async Task RunAsync(Func<DateTimeOffset, ScorecardSample> observe, TimeSpan interval,
        TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(observe);
        ArgumentNullException.ThrowIfNull(output);
        if (interval <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(interval));
        DateTimeOffset started = DateTimeOffset.UtcNow;
        var card = new ScorecardAggregator(started);
        ScorecardSample first = observe(started);
        long sessionGeneration = first.SessionGeneration;
        card.Observe(first);
        DateTimeOffset cardStartedAt = started, lastSampleAt = started;
        DateTimeOffset lastEmitted = started;
        try
        {
            using var timer = new PeriodicTimer(Cadence(interval));
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                ScorecardSample sample = observe(now);
                if (sample.SessionGeneration != sessionGeneration)
                {
                    if (lastSampleAt > cardStartedAt)
                        await WriteAsync(output, card.Render(lastSampleAt)).ConfigureAwait(false);
                    sessionGeneration = sample.SessionGeneration;
                    card = new ScorecardAggregator(now);
                    cardStartedAt = lastEmitted = now;
                }
                card.Observe(sample);
                lastSampleAt = now;
                if (now - lastEmitted >= interval)
                {
                    await WriteAsync(output, card.Render(now)).ConfigureAwait(false);
                    card = new ScorecardAggregator(now);
                    cardStartedAt = now;
                    lastEmitted = now;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (now >= lastEmitted)
            {
                ScorecardSample sample = observe(now);
                if (sample.SessionGeneration != sessionGeneration)
                {
                    if (lastSampleAt > cardStartedAt)
                        await WriteAsync(output, card.Render(lastSampleAt)).ConfigureAwait(false);
                    card = new ScorecardAggregator(now);
                }
                card.Observe(sample);
                await WriteAsync(output, card.Render(now)).ConfigureAwait(false);
            }
        }
    }

    private static async Task WriteAsync(TextWriter output, string text)
    {
        await output.WriteAsync(text).ConfigureAwait(false);
        await output.FlushAsync().ConfigureAwait(false);
    }
}
