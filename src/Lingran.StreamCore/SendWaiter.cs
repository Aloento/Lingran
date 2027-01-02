using System.Runtime.InteropServices;
using System.Diagnostics;

namespace Lingran.StreamCore;

/// <summary>
/// Wakeable pacing wait primitive. On Windows it pairs the auto-reset wake event with a high-resolution
/// waitable timer so the send loop can sleep for sub-millisecond pacing intervals instead of busy-spinning;
/// on Linux it uses nanosleep deadlines (checking the wake event in short slices) so sub-millisecond pacing
/// does not round every wait up to a whole millisecond; other platforms fall back to the wait handle.
/// </summary>
internal sealed class SendWaiter : IDisposable
{
    private const uint CreateWaitableTimerHighResolution = 0x00000002;
    private const uint TimerAllAccess = 0x001F0003;
    private const uint Infinite = 0xFFFFFFFF;
    private const uint WaitObject0 = 0x00000000;
    private const uint WaitTimeout = 0x00000102;
    private const long LinuxSliceUs = 4000;
    private const int Interrupted = 4;

    private readonly AutoResetEvent _signal = new(false);
    private readonly IntPtr _timer;
    private readonly IntPtr[] _handles;
    private readonly object _gate = new();
    private readonly bool _coalesce;
    private bool _pending;
    private bool _waiting;
    private bool _disposed;
    private bool _linuxNanosleepUnavailable;

    public SendWaiter()
    {
        // Diagnostic A/B switch: =0 restores an unconditional kernel event Set while keeping the same binary.
        _coalesce = !string.Equals(Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_SENDWAITER_COALESCE"), "0", StringComparison.Ordinal);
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
        lock (_gate)
        {
            if (_disposed) return;
            _pending = true;
            // Wake the kernel event only when the send loop is actually sleeping. Signals while it is draining
            // work coalesce in _pending and are consumed without a futex/event syscall.
            if (_waiting || !_coalesce) _signal.Set();
        }
    }

    /// <summary>Waits up to timeoutMs for a wake signal; returns true when signaled, false on timeout.</summary>
    public bool Wait(int timeoutMs) => WaitMicroseconds((long)timeoutMs * 1000L);

    /// <summary>Waits up to timeoutUs for a wake signal. On Windows the high-resolution timer keeps sub-millisecond
    /// pacing waits from rounding every burst up to a full millisecond (which caps high-rate loops).</summary>
    public bool WaitMicroseconds(long timeoutUs)
    {
        if (timeoutUs < 0) timeoutUs = 0;
        lock (_gate)
        {
            if (ConsumePendingLocked()) return true;
            if (timeoutUs == 0) return false;
            _waiting = true;
            if (ConsumePendingLocked())
            {
                _waiting = false;
                return true;
            }
        }
        try
        {
            if (_timer != IntPtr.Zero) return WaitWithTimerAndSignal(timeoutUs);
            if (OperatingSystem.IsLinux() && !_linuxNanosleepUnavailable) return WaitLinuxNanosleep(timeoutUs);
            return WaitWithEvent((int)Math.Min(int.MaxValue, (timeoutUs + 999L) / 1000L));
        }
        finally
        {
            lock (_gate) { _waiting = false; }
        }
    }

    private bool ConsumePendingLocked()
    {
        if (!_pending) return false;
        _pending = false;
        // Drain an AutoResetEvent signal that Set may have raised while we were transitioning to sleep.
        _signal.WaitOne(0);
        return true;
    }

    private bool CompleteWait(bool signaled)
    {
        lock (_gate)
        {
            _waiting = false;
            if (signaled)
            {
                _pending = false;
                _signal.WaitOne(0);
                return true;
            }
            return ConsumePendingLocked();
        }
    }

    private bool WaitWithEvent(int timeoutMs)
    {
        bool signaled = _signal.WaitOne(timeoutMs);
        return CompleteWait(signaled);
    }

    private bool WaitWithTimerAndSignal(long timeoutUs)
    {
        int fallbackMs = (int)Math.Min(int.MaxValue, (timeoutUs + 999L) / 1000L);
        if (_timer != IntPtr.Zero)
        {
            long dueTime = -timeoutUs * 10L;
            if (SetWaitableTimer(_timer, ref dueTime, 0, IntPtr.Zero, IntPtr.Zero, false))
            {
                uint result = WaitForMultipleObjectsEx(2, _handles, false, Infinite, false);
                if (result == WaitObject0) return CompleteWait(signaled: true);
                if (result == WaitObject0 + 1 || result == WaitTimeout) return CompleteWait(signaled: false);
            }
            return WaitWithEvent(fallbackMs);
        }
        return WaitWithEvent(fallbackMs);
    }

    private bool WaitLinuxNanosleep(long timeoutUs)
    {
        // AutoResetEvent.WaitOne rounds the timeout up to whole milliseconds. At 100 Mbps the pacer asks for
        // roughly 0.9 ms between ~1 ms wire quanta, so each rounded wait can remove 10%+ of the configured rate
        // (and timer overshoot makes it worse under load). Sleep against a Stopwatch deadline in short slices,
        // checking the wake event between slices so SignalSend/Dispose still wake the loop promptly.
        long deadline = Stopwatch.GetTimestamp() + (long)Math.Ceiling(timeoutUs * (Stopwatch.Frequency / 1_000_000.0));
        while (true)
        {
            lock (_gate)
            {
                if (ConsumePendingLocked()) return CompleteWait(signaled: true);
            }
            long remainingTicks = deadline - Stopwatch.GetTimestamp();
            if (remainingTicks <= 0) return CompleteWait(signaled: false);
            long remainingUs = (long)Math.Ceiling(remainingTicks * 1_000_000.0 / Stopwatch.Frequency);
            long sliceUs = Math.Min(remainingUs, LinuxSliceUs);
            var request = new Timespec { Seconds = sliceUs / 1_000_000, Nanoseconds = (sliceUs % 1_000_000) * 1000 };
            int rc;
            try
            {
                rc = nanosleep(ref request, out _);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                // Non-glibc Linux images may not expose the libc shim; keep the wait-handle fallback usable.
                _linuxNanosleepUnavailable = true;
                return WaitWithEvent((int)Math.Min(int.MaxValue, (remainingUs + 999L) / 1000L));
            }
            if (rc != 0)
            {
                int errno = Marshal.GetLastPInvokeError();
                if (errno == Interrupted) continue;
                return WaitWithEvent((int)Math.Min(int.MaxValue, (remainingUs + 999L) / 1000L));
            }
        }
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

    [StructLayout(LayoutKind.Sequential)]
    private struct Timespec
    {
        public long Seconds;
        public long Nanoseconds;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int nanosleep(ref Timespec request, out Timespec remaining);
}
