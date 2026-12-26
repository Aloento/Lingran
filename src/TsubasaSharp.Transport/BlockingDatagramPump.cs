using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TsubasaSharp.Transport;

/// <summary>One synchronous receive attempt. Returns the datagram length, or 0 when nothing was received this round.</summary>
internal delegate int BlockingDatagramReceive(Span<byte> buffer, out EndPoint remote);

/// <summary>Receives one datagram from the pump's reusable receive buffer. The span is only valid for the call.</summary>
internal delegate void BlockingDatagramHandler(ReadOnlySpan<byte> datagram, EndPoint remote);

/// <summary>
/// Runs a datagram endpoint's two loops on dedicated OS threads instead of the thread pool: one
/// thread blocks in a synchronous receive (with a socket receive timeout so it notices Stop),
/// the other wakes on a plain fixed-interval Sleep and runs the periodic tick. Small timer
/// wakeups on the thread pool make workers spin between them, which costs far more CPU than the
/// code the timer runs; pinning both loops to their own threads keeps the wait in the kernel.
/// The callbacks run on those threads and are responsible for their own locking and for copying
/// any received bytes they keep. An exception thrown by a callback stops the pump and is reported
/// once through <c>onFault</c>. On Windows the pump holds a 1 ms timer resolution while running.
/// </summary>
internal sealed class BlockingDatagramPump : IDisposable
{
    private readonly string _name;
    private readonly BlockingDatagramReceive? _receive;
    private readonly BlockingDatagramHandler? _onDatagram;
    private readonly int _tickMilliseconds;
    private readonly Action? _onTick;
    private readonly Action<Exception> _onFault;
    private readonly byte[] _buffer = new byte[65535];
    private readonly TaskCompletionSource _done = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Thread? _receiveThread;
    private Thread? _tickThread;
    private volatile bool _stopping;
    private int _started;
    private int _remainingLoops;
    private int _faulted;
    private int _timerRaised;
    private bool _disposed;

    /// <summary>Creates a pump with a receive loop (receive and onDatagram non-null), a tick loop
    /// (onTick non-null and tickMilliseconds &gt;= 1), or both; a loop that is not asked for is not started.</summary>
    public BlockingDatagramPump(string name, BlockingDatagramReceive? receive, BlockingDatagramHandler? onDatagram,
        int tickMilliseconds, Action? onTick, Action<Exception> onFault)
    {
        if ((receive == null) != (onDatagram == null)) throw new ArgumentException("receive and onDatagram must be given together");
        if (onTick != null && tickMilliseconds < 1) throw new ArgumentOutOfRangeException(nameof(tickMilliseconds));
        ArgumentNullException.ThrowIfNull(onFault);
        _name = name;
        _receive = receive;
        _onDatagram = onDatagram;
        _tickMilliseconds = tickMilliseconds;
        _onTick = onTick;
        _onFault = onFault;
        _remainingLoops = (receive != null ? 1 : 0) + (onTick != null ? 1 : 0);
        if (_remainingLoops == 0) throw new ArgumentException("the pump needs a receive loop or a tick loop");
    }

    /// <summary>The fault that stopped the pump, if any.</summary>
    public Exception? Fault { get; private set; }

    /// <summary>Completes when all started loop threads have exited.</summary>
    public Task Completed => _done.Task;

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("pump already started");
        if (OperatingSystem.IsWindows())
        {
            try { TimePeriod(1); _timerRaised = 1; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { }
        }
        if (_receive != null)
        {
            _receiveThread = new Thread(ReceiveMain) { IsBackground = true, Name = "tsubasa-" + _name + "-rx" };
            _receiveThread.Start();
        }
        if (_onTick != null)
        {
            _tickThread = new Thread(TickMain) { IsBackground = true, Name = "tsubasa-" + _name + "-tick" };
            _tickThread.Start();
        }
    }

    /// <summary>Signals every loop to exit. Safe to call from any thread (including the callbacks).</summary>
    public void Stop()
    {
        _stopping = true;
    }

    private void ReceiveMain()
    {
        try
        {
            while (!_stopping)
            {
                int received;
                EndPoint remote;
                try
                {
                    received = _receive!(_buffer, out remote);
                }
                catch (Exception ex) when (ex is SocketException or IOException)
                {
                    if (_stopping) break;
                    continue;
                }
                if (received <= 0) continue;
                _onDatagram!(_buffer.AsSpan(0, received), remote);
            }
        }
        catch (Exception ex) { FaultOnce(ex); }
        finally { LoopExited(); }
    }

    private void TickMain()
    {
        try
        {
            while (!_stopping)
            {
                Thread.Sleep(_tickMilliseconds);
                if (_stopping) break;
                _onTick!();
            }
        }
        catch (Exception ex) { FaultOnce(ex); }
        finally { LoopExited(); }
    }

    private void FaultOnce(Exception ex)
    {
        if (Interlocked.Exchange(ref _faulted, 1) != 0) return;
        Fault = ex;
        _stopping = true;
        try { _onFault(ex); } catch { }
    }

    private void LoopExited()
    {
        if (Interlocked.Decrement(ref _remainingLoops) != 0) return;
        if (Interlocked.Exchange(ref _timerRaised, 0) != 0)
        {
            try { TimePeriodEnd(1); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { }
        }
        _done.TrySetResult();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _stopping = true;
        // Wait briefly for the receive timeout and the tick sleep to run out so a following
        // Dispose of the socket does not race a blocking receive on a disposed handle.
        try { _done.Task.Wait(TimeSpan.FromMilliseconds(1000)); } catch { }
    }

    [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
    private static extern uint TimePeriod(uint period);

    [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
    private static extern uint TimePeriodEnd(uint period);
}
