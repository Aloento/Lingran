namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>Bounds for timers passed to .NET cancellation and task timeouts.</summary>
internal static class MsQuicHostTimeouts
{
    // CancellationTokenSource.CancelAfter and Task.WaitAsync take a timer duration limited
    // to the uint millisecond range. Thirty days stays comfortably below that limit.
    internal static readonly TimeSpan Maximum = TimeSpan.FromDays(30);

    internal static void RequireBoundedPositive(TimeSpan value, string paramName)
    {
        if (value <= TimeSpan.Zero || value > Maximum)
            throw new ArgumentOutOfRangeException(paramName, "The timeout must be greater than zero and no greater than 30 days.");
    }
}
