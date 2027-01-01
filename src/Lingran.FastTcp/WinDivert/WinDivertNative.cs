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
/// Minimal P/Invoke over the official WinDivert 2.2.2 user-mode DLL loaded from an operator-supplied directory.
/// No binary or native source is bundled. Requires an elevated Administrator token so WinDivertOpen can install/start
/// the signed WinDivert64.sys driver; non-elevated callers fail closed with the Win32 error.
/// </summary>
public sealed class WinDivertHandle : IDisposable
{
    private const uint InvalidHandleValue = 0xFFFFFFFF;
    private readonly nint _library;
    private readonly OpenFn _open;
    private readonly CloseFn _close;
    private readonly ShutdownFn _shutdown;
    private readonly RecvFn _recv;
    private readonly SendFn _send;
    private nint _handle;
    private int _disposed;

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

        try
        {
            _library = NativeLibrary.Load(dllPath);
            _open = Bind<OpenFn>("WinDivertOpen");
            _close = Bind<CloseFn>("WinDivertClose");
            _shutdown = Bind<ShutdownFn>("WinDivertShutdown");
            _recv = Bind<RecvFn>("WinDivertRecv");
            _send = Bind<SendFn>("WinDivertSend");
        }
        catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            throw new WinDivertException(0, $"WinDivert native load failed for '{dllPath}': {exception.Message}", exception);
        }

        nint handle = _open(filter, layer, priority, flags);
        if (handle == 0 || unchecked((uint)handle) == InvalidHandleValue)
        {
            int error = Marshal.GetLastWin32Error();
            _ = _close(0);
            NativeLibrary.Free(_library);
            _library = 0;
            throw new WinDivertException(error, $"WinDivertOpen(filter='{filter}', layer={layer}) failed with Win32 error {error} ({new Win32Exception(error).Message}). An elevated Administrator token and a matching signed WinDivert64.sys next to WinDivert.dll are required.");
        }

        _handle = handle;
    }

    private T Bind<T>(string export) where T : Delegate
    {
        nint pointer = NativeLibrary.GetExport(_library, export);
        return Marshal.GetDelegateForFunctionPointer<T>(pointer);
    }

    public nint Handle => _handle;

    public bool TryReceive(byte[] buffer, out int length, out WinDivertAddress address, out int error)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        WinDivertAddress local = default;
        int ok = _recv(_handle, buffer, (uint)buffer.Length, out uint received, ref local);
        address = local;
        length = ok != 0 ? (int)received : 0;
        error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
        return ok != 0;
    }

    public bool TrySend(ReadOnlyMemory<byte> packet, in WinDivertAddress address, out int error)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (packet.IsEmpty)
        {
            throw new ArgumentException("A packet must not be empty.", nameof(packet));
        }

        byte[] array;
        if (MemoryMarshal.TryGetArray(packet, out ArraySegment<byte> segment) && segment.Offset == 0 && segment.Count == packet.Length && segment.Array is not null)
        {
            array = segment.Array;
        }
        else
        {
            array = packet.ToArray();
        }

        WinDivertAddress copy = address;
        int ok = _send(_handle, array, (uint)array.Length, out uint sent, ref copy);
        error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
        return ok != 0 && sent == (uint)array.Length;
    }

    public void Shutdown(int how = WinDivertAddress.ShutdownBoth)
    {
        if (Volatile.Read(ref _disposed) == 0 && _handle != 0 && _handle != -1)
        {
            _ = _shutdown(_handle, how);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_handle != 0)
        {
            _ = _shutdown(_handle, WinDivertAddress.ShutdownBoth);
            _ = _close(_handle);
            _handle = 0;
        }

        if (_library != 0)
        {
            NativeLibrary.Free(_library);
        }
    }
}

/// <summary>
/// WinDivert network-layer channel used by <see cref="TransparentTcpFrontEnd"/>. A dedicated background thread keeps
/// WinDivertRecv blocked; received packets enter an unbounded channel (and are NOT reinjected, so the kernel TCP stack
/// never answers the intercepted flow). Engine replies are injected as outbound packets, preserving WinDivert's
/// Loopback hint. Callers must scope the filter to the prototype's own target address/port.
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

    public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(packet);
        bool ipv6 = packet.Length > 0 && (packet[0] >> 4) == 6;
        WinDivertAddress address = WinDivertAddress.CreateInjectedReply(loopback, ipv6);
        lock (_sendGate)
        {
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
        _handle.Shutdown(WinDivertAddress.ShutdownBoth);
        if (Thread.CurrentThread != _receiveThread)
        {
            _ = _receiveThread.Join(TimeSpan.FromSeconds(5));
        }

        _handle.Dispose();
        _received.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}
