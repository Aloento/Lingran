using System.Diagnostics;

namespace TsubasaSharp.TS1;

/// <summary>Monotonic millisecond clock used by the flow timers. Implementations must never go backwards.</summary>
public interface ITs1Clock
{
    long NowMs { get; }
}

/// <summary>Default monotonic clock backed by <see cref="Stopwatch"/>.</summary>
public sealed class StopwatchClock : ITs1Clock
{
    private readonly long _origin = Stopwatch.GetTimestamp();

    public long NowMs
    {
        get
        {
            // GetElapsedTime converts through TimeSpan (100 ns ticks) and a
            // double TotalMilliseconds. Timers only need the same monotonic
            // truncated millisecond value, so keep the conversion in integers.
            long elapsed = Stopwatch.GetTimestamp() - _origin;
            long frequency = Stopwatch.Frequency;
            return (elapsed / frequency) * 1000 + (elapsed % frequency) * 1000 / frequency;
        }
    }
}
