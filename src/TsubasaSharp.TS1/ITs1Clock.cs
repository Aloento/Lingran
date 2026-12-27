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

    public long NowMs => (long)Stopwatch.GetElapsedTime(_origin).TotalMilliseconds;
}
