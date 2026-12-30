using System.ComponentModel;
using System.Runtime.InteropServices;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// WinDivert 2.2 WINDIVERT_ADDRESS (80 bytes on x64): INT64 Timestamp; bitfield+reserved (8 bytes); 64-byte union.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct L3WinDivertAddress
{
    public long Timestamp;
    public uint Flags;
    public uint Reserved2;
    public uint IfIdx;
    public uint SubIfIdx;
    public ulong Union0;
    public ulong Union1;
    public ulong Union2;
    public ulong Union3;
    public ulong Union4;
    public ulong Union5;
    public ulong Union6;

    public int Layer => (int)(Flags & 0xff);
    public bool Outbound => ((Flags >> 17) & 1) != 0;
    public bool Loopback => ((Flags >> 18) & 1) != 0;
    public bool Impostor => ((Flags >> 19) & 1) != 0;
    public bool IPv6 => ((Flags >> 20) & 1) != 0;
    public bool IpChecksum => ((Flags >> 21) & 1) != 0;
    public bool TcpChecksum => ((Flags >> 22) & 1) != 0;
    public bool UdpChecksum => ((Flags >> 23) & 1) != 0;
}

/// <summary>
/// Feasibility-spike P/Invoke over the official signed WinDivert 2.2.2 user-mode DLL loaded from a caller-supplied
/// directory. The DLL and WinDivert64.sys are NOT vendored in this repository; the elevated CI workflow downloads the
/// pinned official release and verifies SHA-256 before this class is used. Requires an elevated process.
/// </summary>
internal sealed class L3WinDivert : IDisposable
{
    public const int LayerNetwork = 0;
    public const int LayerNetworkForward = 1;
    public const int ShutdownReceive = 1;
    public const int ShutdownSend = 2;
    public const int ShutdownBoth = 3;

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint OpenFn([MarshalAs(UnmanagedType.LPStr)] string filter, int layer, short priority, ulong flags);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int CloseFn(nint handle);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int ShutdownFn(nint handle, int how);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int RecvFn(nint handle, [Out] byte[] packet, uint packetLen, out uint recvLen, ref L3WinDivertAddress address);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate int SendFn(nint handle, [In] byte[] packet, uint packetLen, out uint sendLen, ref L3WinDivertAddress address);

    private readonly nint _library;
    private readonly OpenFn _open;
    private readonly CloseFn _close;
    private readonly ShutdownFn _shutdown;
    private readonly RecvFn _recv;
    private readonly SendFn _send;
    private nint _handle;
    private bool _disposed;

    public L3WinDivert(string dllDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dllDirectory);
        string dllPath = Path.GetFullPath(Path.Combine(dllDirectory, "WinDivert.dll"));
        if (!File.Exists(dllPath)) throw new L3GatewayException($"WinDivert.dll was not found at '{dllPath}'.");
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys"))) throw new L3GatewayException($"WinDivert64.sys was not found in '{dllDirectory}'.");
        try
        {
            _library = NativeLibrary.Load(dllPath);
            _open = Bind<OpenFn>("WinDivertOpen");
            _close = Bind<CloseFn>("WinDivertClose");
            _shutdown = Bind<ShutdownFn>("WinDivertShutdown");
            _recv = Bind<RecvFn>("WinDivertRecv");
            _send = Bind<SendFn>("WinDivertSend");
        }
        catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            throw new L3GatewayException($"WinDivert native load failed for '{dllPath}': {ex.Message}", ex);
        }
    }

    private T Bind<T>(string export) where T : Delegate
    {
        nint pointer = NativeLibrary.GetExport(_library, export);
        return Marshal.GetDelegateForFunctionPointer<T>(pointer);
    }

    /// <summary>Opens a divert handle. flags=0 lets the official WinDivert.dll install/start its signed driver service.</summary>
    public void Open(string filter, int layer, short priority, ulong flags)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_handle != 0) throw new InvalidOperationException("A WinDivert handle is already open.");
        nint handle = _open(filter, layer, priority, flags);
        if (handle == 0 || handle == -1)
        {
            int error = Marshal.GetLastWin32Error();
            throw new L3GatewayException($"WinDivertOpen(filter='{filter}', layer={layer}) failed with Win32 error {error} ({new Win32Exception(error).Message}). An elevated process and a matching WinDivert64.sys next to WinDivert.dll are required.");
        }
        _handle = handle;
    }

    public nint Handle => _handle;

    public bool TryReceive(byte[] buffer, out int length, out L3WinDivertAddress address, out int error)
    {
        L3WinDivertAddress local = default;
        int ok = _recv(_handle, buffer, (uint)buffer.Length, out uint received, ref local);
        address = local;
        length = ok != 0 ? (int)received : 0;
        error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
        return ok != 0;
    }

    public bool TrySend(byte[] packet, int length, ref L3WinDivertAddress address, out int error)
    {
        int ok = _send(_handle, packet, (uint)length, out uint sent, ref address);
        error = ok != 0 ? 0 : Marshal.GetLastWin32Error();
        return ok != 0 && sent == (uint)length;
    }

    public void Shutdown(int how)
    {
        if (_handle != 0) _ = _shutdown(_handle, how);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_handle != 0)
        {
            _ = _shutdown(_handle, ShutdownBoth);
            _ = _close(_handle);
            _handle = 0;
        }
        if (_library != 0) NativeLibrary.Free(_library);
    }
}
