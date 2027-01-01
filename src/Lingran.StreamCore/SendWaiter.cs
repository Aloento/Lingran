using System.Runtime.InteropServices;

namespace Lingran.StreamCore;

/// <summary>
/// Wakeable pacing wait primitive. On Windows it pairs the auto-reset wake event with a high-resolution
/// waitable timer so the send loop can sleep for sub-millisecond pacing intervals instead of busy-spinning;
/// on other platforms it falls back to <see cref="AutoResetEvent.WaitOne(int)"/>.
/// </summary>
internal sealed class SendWaiter : IDisposable
{
    private const uint CreateWaitableTimerHighResolution = 0x00000002;
    private const uint TimerAllAccess = 0x001F0003;
    private const uint Infinite = 0xFFFFFFFF;
    private const uint WaitObject0 = 0x00000000;
    private const uint WaitTimeout = 0x00000102;

    private readonly AutoResetEvent _signal = new(false);
    private readonly IntPtr _timer;
    private readonly IntPtr[] _handles;
    private bool _disposed;

    public SendWaiter()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                _timer = CreateWaitableTimerExW(IntPtr.Zero, null, CreateWaitableTimerHighResolution, TimerAllAccess);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                _timer = IntPtr.Zero;
            }
        }
        if (_timer != IntPtr.Zero) _handles = new[] { _signal.SafeWaitHandle.DangerousGetHandle(), _timer };
        else _handles = Array.Empty<IntPtr>();
    }

    public void Set()
    {
        if (!Volatile.Read(ref _disposed)) _signal.Set();
    }

    /// <summary>Waits up to timeoutMs for a wake signal; returns true when signaled, false on timeout.</summary>
    public bool Wait(int timeoutMs) => WaitMicroseconds((long)timeoutMs * 1000L);

    /// <summary>Waits up to timeoutUs for a wake signal. On Windows the high-resolution timer keeps sub-millisecond
    /// pacing waits from rounding every burst up to a full millisecond (which caps high-rate loops).</summary>
    public bool WaitMicroseconds(long timeoutUs)
    {
        if (timeoutUs < 0) timeoutUs = 0;
        int fallbackMs = (int)Math.Min(int.MaxValue, (timeoutUs + 999L) / 1000L);
        if (_timer == IntPtr.Zero || timeoutUs == 0) return _signal.WaitOne(fallbackMs);
        long dueTime = -timeoutUs * 10L;
        if (!SetWaitableTimer(_timer, ref dueTime, 0, IntPtr.Zero, IntPtr.Zero, false)) return _signal.WaitOne(fallbackMs);
        uint result = WaitForMultipleObjectsEx(2, _handles, false, Infinite, false);
        if (result == WaitObject0) return true;
        if (result == WaitObject0 + 1 || result == WaitTimeout) return false;
        return _signal.WaitOne(fallbackMs);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, true)) return;
        if (_timer != IntPtr.Zero) CloseHandle(_timer);
        _signal.Dispose();
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWaitableTimerExW(IntPtr timerAttributes, string? timerName, uint flags, uint desiredAccess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetWaitableTimer(IntPtr timerHandle, ref long dueTime, int period, IntPtr completionRoutine, IntPtr completionArg, bool resume);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForMultipleObjectsEx(uint count, IntPtr[] handles, bool waitAll, uint milliseconds, bool alertable);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
