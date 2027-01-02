using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Lingran.FastTcp.Transparent;

namespace Lingran.FastTcp.WinDivert;

/// <summary>Win32 failure from WinDivert.dll (for example error 5 when the process is not elevated).</summary>
public sealed class WinDivertException : Exception
{
    public WinDivertException(int win32Error, string message) : base(message)
    {
        Win32Error = win32Error;
    }

    public WinDivertException(int win32Error, string message, Exception inner) : base(message, inner)
    {
        Win32Error = win32Error;
    }

    public int Win32Error { get; }
}

/// <summary>
/// Minimal P/Invoke over the official WinDivert 2.2.2 user-mode DLL loaded from the bundled or a configured directory.
/// The DLL loads the signed WinDivert64.sys driver from the same directory and requires an elevated Administrator token
/// so WinDivertOpen can install/start it; non-elevated callers fail closed with the Win32 error.
/// </summary>
public sealed class WinDivertHandle : IDisposable
{
    private const uint InvalidHandleValue = 0xFFFFFFFF;
    private static readonly TimeSpan DisposeCallDrainTimeout = TimeSpan.FromSeconds(5);
    private readonly object _sendGate = new();
    private readonly OpenFn _open;
    private readonly CloseFn _close;
    private readonly ShutdownFn _shutdown;
    private readonly RecvFn _recv;
    private readonly SendFn _send;
    private readonly CalcChecksumsFn _calcChecksums;
    private nint _library;
    private nint _handle;
    private int _disposed;
    private int _activeCalls;

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint OpenFn([MarshalAs(UnmanagedType.LPStr)] string filter, int layer, short priority, ulong flags);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int CloseFn(nint handle);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int ShutdownFn(nint handle, int how);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int RecvFn(nint handle, [Out] byte[] packet, uint packetLen, out uint recvLen, ref WinDivertAddress address);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int SendFn(nint handle, [In] byte[] packet, uint packetLen, out uint sendLen, ref WinDivertAddress address);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int CalcChecksumsFn([In, Out] byte[] packet, uint packetLen, ref WinDivertAddress address, ulong flags);

    public WinDivertHandle(string dllDirectory, string filter, short priority = 0, ulong flags = 0, int layer = WinDivertAddress.LayerNetwork)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WinDivert is supported only on Windows.");
        }

        if (!Environment.Is64BitProcess)
        {
            throw new PlatformNotSupportedException("The FastTCP WinDivert prototype currently supports x64 processes only (WINDIVERT_ADDRESS layout).");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(dllDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(filter);
        string dllPath = Path.GetFullPath(Path.Combine(dllDirectory, "WinDivert.dll"));
        if (!File.Exists(dllPath))
        {
            throw new WinDivertException(2, $"WinDivert.dll was not found at '{dllPath}'.");
        }

        nint library = 0;
        try
        {
            library = NativeLibrary.Load(dllPath);
            _open = Bind<OpenFn>(library, "WinDivertOpen");
            _close = Bind<CloseFn>(library, "WinDivertClose");
            _shutdown = Bind<ShutdownFn>(library, "WinDivertShutdown");
            _recv = Bind<RecvFn>(library, "WinDivertRecv");
            _send = Bind<SendFn>(library, "WinDivertSend");
            _calcChecksums = Bind<CalcChecksumsFn>(library, "WinDivertHelperCalcChecksums");
        }
        catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            if (library != 0)
            {
                NativeLibrary.Free(library);
            }

            throw new WinDivertException(0, $"WinDivert native load failed for '{dllPath}': {exception.Message}", exception);
        }

        _library = library;
        nint handle = _open(filter, layer, priority, flags);
        if (handle == 0 || unchecked((uint)handle) == InvalidHandleValue)
        {
            int error = Marshal.GetLastWin32Error();
            NativeLibrary.Free(_library);
            _library = 0;
            throw new WinDivertException(error, $"WinDivertOpen(filter='{filter}', layer={layer}) failed with Win32 error {error} ({new Win32Exception(error).Message}). An elevated Administrator token and a matching signed WinDivert64.sys next to WinDivert.dll are required.");
        }

        _handle = handle;
    }

    private static T Bind<T>(nint library, string export) where T : Delegate
    {
        nint pointer = NativeLibrary.GetExport(library, export);
        return Marshal.GetDelegateForFunctionPointer<T>(pointer);
    }

    public nint Handle => Volatile.Read(ref _handle);

    /// <summary>
    /// Blocks in WinDivertRecv. Disposal may set the disposed flag after this call starts, but the native handle and
    /// DLL are never freed while an active call is registered, so this never calls through unloaded code.
    /// </summary>
    public bool TryReceive(byte[] buffer, out int length, out WinDivertAddress address, out int error)
    {
        if (!TryEnterCall())
        {
            throw new ObjectDisposedException(nameof(WinDivertHandle));
        }

        try
        {
            WinDivertAddress local = default;
            int ok = _recv(_handle, buffer, (uint)buffer.Length, out uint received, ref local);
            address = local;
            length = ok != 0 ? (int)received : 0;
            error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
            return ok != 0;
        }
        finally
        {
            ExitCall();
        }
    }

    /// <summary>Sends one injected packet. Concurrent callers are serialized; disposal waits for an in-flight send.</summary>
    public bool TrySend(ReadOnlyMemory<byte> packet, in WinDivertAddress address, out int error)
    {
        if (packet.IsEmpty)
        {
            throw new ArgumentException("A packet must not be empty.", nameof(packet));
        }

        if (!TryEnterCall())
        {
            throw new ObjectDisposedException(nameof(WinDivertHandle));
        }

        try
        {
            byte[] array;
            if (MemoryMarshal.TryGetArray(packet, out ArraySegment<byte> segment) && segment.Offset == 0 && segment.Count == packet.Length && segment.Array is not null)
            {
                array = segment.Array;
            }
            else
            {
                array = packet.ToArray();
            }

            lock (_sendGate)
            {
                WinDivertAddress copy = address;
                int ok = _send(_handle, array, (uint)array.Length, out uint sent, ref copy);
                error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
                return ok != 0 && sent == (uint)array.Length;
            }
        }
        finally
        {
            ExitCall();
        }
    }

    /// <summary>
    /// Recomputes IPv4/IPv6/TCP checksums for a captured packet whose WinDivert checksum-valid flags are clear
    /// (for example loopback packets that bypass hardware checksum offload). Uses the official WinDivert helper so the
    /// packet parser sees the same checksum semantics as packets captured from a physical adapter.
    /// </summary>
    public bool TryCalculateChecksums(byte[] packet, int length, ref WinDivertAddress address, out int error)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (length <= 0 || length > packet.Length) throw new ArgumentOutOfRangeException(nameof(length));
        if (!TryEnterCall()) throw new ObjectDisposedException(nameof(WinDivertHandle));
        try
        {
            lock (_sendGate)
            {
                WinDivertAddress copy = address;
                int ok = _calcChecksums(packet, (uint)length, ref copy, 0UL);
                address = copy;
                error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
                return ok != 0;
            }
        }
        finally
        {
            ExitCall();
        }
    }

    public void Shutdown(int how = WinDivertAddress.ShutdownBoth)
    {
        if (!TryEnterCall())
        {
            return;
        }

        try
        {
            lock (_sendGate)
            {
                _ = _shutdown(_handle, how);
            }
        }
        finally
        {
            ExitCall();
        }
    }

    /// <summary>
    /// Stops pending receives, waits for registered native calls to leave, then closes the handle and frees the DLL.
    /// If a caller is still inside a native call after the drain timeout, the handle and library are intentionally
    /// leaked instead of closing/unloading code that another thread may still execute.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_sendGate)
        {
            if (_handle != 0)
            {
                _ = _shutdown(_handle, WinDivertAddress.ShutdownBoth);
            }
        }

        long deadline = Environment.TickCount64 + (long)DisposeCallDrainTimeout.TotalMilliseconds;
        while (Volatile.Read(ref _activeCalls) != 0 && Environment.TickCount64 < deadline)
        {
            Thread.Sleep(1);
        }

        if (Volatile.Read(ref _activeCalls) != 0)
        {
            return;
        }

        lock (_sendGate)
        {
            if (_handle != 0)
            {
                _ = _close(_handle);
                _handle = 0;
            }

            if (_library != 0)
            {
                NativeLibrary.Free(_library);
                _library = 0;
            }
        }
    }

    private bool TryEnterCall()
    {
        Interlocked.Increment(ref _activeCalls);
        if (Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Decrement(ref _activeCalls);
            return false;
        }

        return true;
    }

    private void ExitCall()
    {
        Interlocked.Decrement(ref _activeCalls);
    }
}

/// <summary>
/// WinDivert network-layer channel used by <see cref="TransparentTcpFrontEnd"/>. A dedicated background thread keeps
/// WinDivertRecv blocked; received packets enter an unbounded channel (and are NOT reinjected, so the kernel TCP stack
/// never answers the intercepted flow). Engine replies are injected as outbound packets, preserving WinDivert's
/// Loopback hint. Callers must scope the filter to the configured target address/port.
/// </summary>
public sealed class WinDivertDivertChannel : IPacketChannel
{
    private readonly WinDivertHandle _handle;
    private readonly Channel<CapturedPacket> _received = Channel.CreateUnbounded<CapturedPacket>(new UnboundedChannelOptions
    {
        SingleWriter = true,
        SingleReader = true,
    });
    private readonly Thread _receiveThread;
    private readonly object _sendGate = new();
    private int _disposed;
    private volatile bool _stopping;

    public WinDivertDivertChannel(string dllDirectory, string filter, short priority = 0, ulong flags = 0)
    {
        _handle = new WinDivertHandle(dllDirectory, filter, priority, flags);
        _receiveThread = new Thread(ReceiveLoop)
        {
            IsBackground = true,
            Name = "Lingran.FastTcp.WinDivert.Receive",
        };
        _receiveThread.Start();
    }

    /// <summary>Builds the narrow capture filter for one local target port (both IPv4 and IPv6 TCP SYNs match).</summary>
    public static string BuildFilter(int targetPort)
    {
        if (targetPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(targetPort), targetPort, "Target port must be between 1 and 65535.");
        }

        return "tcp and tcp.DstPort == " + targetPort.ToString(CultureInfo.InvariantCulture);
    }

    public async ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken)
    {
        return await _received.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Injects one engine reply as an outbound packet. The send gate prevents a reply from racing with DisposeAsync;
    /// the WinDivertAddress leaves the *Checksum flags unset, so WinDivertSend treats the checksums as offloaded and
    /// calculates them itself (the FastTcp packet builder also fills valid IPv4/IPv6 TCP checksums).
    /// </summary>
    public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(packet);
        bool ipv6 = packet.Length > 0 && (packet[0] >> 4) == 6;
        WinDivertAddress address = WinDivertAddress.CreateInjectedReply(loopback, ipv6);
        lock (_sendGate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (!_handle.TrySend(packet, address, out int error))
            {
                throw new WinDivertException(error, $"WinDivertSend failed with Win32 error {error} ({new Win32Exception(error).Message}).");
            }
        }

        return ValueTask.CompletedTask;
    }

    private void ReceiveLoop()
    {
        byte[] buffer = new byte[65535];
        try
        {
            while (!_stopping)
            {
                if (_handle.TryReceive(buffer, out int length, out WinDivertAddress address, out int error))
                {
                    if (length <= 0 || length > buffer.Length)
                    {
                        continue;
                    }

                    // Loopback/offloaded packets can arrive with checksum-valid metadata that does not match the
                    // bytes actually seen by WinDivertRecv (or with the flags clear). Recalculate unconditionally for
                    // the narrow TCP capture filter; the helper is idempotent for already-valid checksums.
                    if (!_handle.TryCalculateChecksums(buffer, length, ref address, out int checksumError))
                    {
                        throw new WinDivertException(checksumError, $"WinDivertHelperCalcChecksums failed with Win32 error {checksumError} ({new Win32Exception(checksumError).Message}).");
                    }

                    CapturedPacket packet = new(buffer.AsSpan(0, length).ToArray(), address.Loopback);
                    if (!_received.Writer.TryWrite(packet))
                    {
                        break;
                    }
                }
                else
                {
                    if (_stopping)
                    {
                        break;
                    }

                    throw new WinDivertException(error, $"WinDivertRecv failed with Win32 error {error} ({new Win32Exception(error).Message}).");
                }
            }

            _received.Writer.TryComplete();
        }
        catch (Exception exception)
        {
            _received.Writer.TryComplete(exception);
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return ValueTask.CompletedTask;
        }

        _stopping = true;
        try
        {
            lock (_sendGate)
            {
                _handle.Shutdown(WinDivertAddress.ShutdownBoth);
            }

            if (Thread.CurrentThread != _receiveThread)
            {
                _ = _receiveThread.Join(TimeSpan.FromSeconds(5));
            }

            lock (_sendGate)
            {
                _handle.Dispose();
            }
        }
        finally
        {
            _received.Writer.TryComplete();
        }

        return ValueTask.CompletedTask;
    }
}
