using System.Diagnostics;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

internal static class TestWait
{
    public static readonly TimeSpan Short = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan Default = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan Long = TimeSpan.FromSeconds(45);

    public static async Task<T> WithDeadline<T>(this Task<T> task, TimeSpan timeout, string what)
    {
        try
        {
            return await task.WaitAsync(timeout);
        }
        catch (TimeoutException)
        {
            throw new XunitException($"Timed out after {timeout.TotalMilliseconds:0} ms waiting for {what}.");
        }
    }

    public static async Task WithDeadline(this Task task, TimeSpan timeout, string what)
    {
        try
        {
            await task.WaitAsync(timeout);
        }
        catch (TimeoutException)
        {
            throw new XunitException($"Timed out after {timeout.TotalMilliseconds:0} ms waiting for {what}.");
        }
    }

    public static async Task<T> WithDeadline<T>(this ValueTask<T> task, TimeSpan timeout, string what)
        => await task.AsTask().WithDeadline(timeout, what);

    public static async Task WithDeadline(this ValueTask task, TimeSpan timeout, string what)
        => await task.AsTask().WithDeadline(timeout, what);

    public static async Task UntilAsync(Func<bool> condition, TimeSpan timeout, string what)
    {
        var stopwatch = Stopwatch.StartNew();
        while (!condition())
        {
            if (stopwatch.Elapsed > timeout)
            {
                throw new XunitException($"Condition not met within {timeout.TotalMilliseconds:0} ms: {what}.");
            }
            await Task.Delay(10);
        }
    }
}
