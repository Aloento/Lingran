using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Lingran.Exit;

/// <summary>Per-process counters for exit UDP I/O; read by the opt-in QuicStreams telemetry sampler.</summary>
internal static class UdpExitTelemetryCounters
{
    internal static long ActiveConnections;
    internal static long ConnectionsStarted;
    internal static long SendCalls;
    internal static long SendBytes;
    internal static long SendSyncCompleted;
    internal static long SendAsyncFallbacks;
    internal static long SendErrors;
    internal static long SendCanceled;
    internal static long ReceiveCalls;
    internal static long ReceiveBytes;
    internal static long ReceiveOversized;
    internal static long LinuxBatchReceivers;
    internal static long LinuxBatchRecvmmsgCalls;
    internal static long LinuxBatchDatagrams;
    internal static long LinuxBatchFallbacks;
}

/// <summary>Internal Linux-only synchronous receive fast path implemented by SocketUdpExitConnector connections.</summary>
internal interface IUdpExitFastConnection
{
    bool IsFastReceiveAvailable { get; }
    bool IsLinuxBatchReceive { get; }
    UdpExitReceiveResult? TryReceiveFast(Memory<byte> buffer, CancellationToken cancellationToken);
}

internal static unsafe class LinuxUdpExitNative
{
    internal const int EINTR = 4;
    internal const int EAGAIN = 11;
    internal const int ECONNREFUSED = 111;
    internal const int MSG_WAITFORONE = 0x10000;

    [StructLayout(LayoutKind.Sequential)]
    internal struct IoVec
    {
        public void* Base;
        public nuint Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MsgHdr
    {
        public void* Name;
        public uint NameLen;
        public IoVec* Iov;
        public nuint IovLen;
        public void* Control;
        public nuint ControlLen;
        public int Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Mmsghdr
    {
        public MsgHdr Header;
        public uint MsgLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TimeSpec
    {
        public long TvSec;
        public long TvNsec;
    }

    [DllImport("libc", EntryPoint = "recvmmsg", SetLastError = true)]
    internal static extern int Recvmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags, TimeSpec* timeout);

    internal static bool AbiSupported =>
        sizeof(IoVec) == 16 && sizeof(MsgHdr) == 56 && sizeof(Mmsghdr) == 64 && sizeof(TimeSpec) == 16;

    internal static bool SymbolAvailable()
    {
        try
        {
            if (!NativeLibrary.TryLoad("libc", out IntPtr libc)) return false;
            try { return NativeLibrary.TryGetExport(libc, "recvmmsg", out _); }
            finally { NativeLibrary.Free(libc); }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException)
        {
            return false;
        }
    }
}

/// <summary>
/// Linux recvmmsg receive batch for one connected UDP exit socket. The connected socket keeps the kernel
/// source address handling implicit; slots are preallocated unmanaged memory and are copied into the caller's
/// buffer one datagram at a time. recvmmsg uses MSG_WAITFORONE with a 100 ms relative timeout so it blocks
/// for the first datagram, drains everything already queued, and lets the relay pump observe cancellation.
/// Creation is Linux-only, ABI-checked, symbol-checked, and globally capped so fallback stays bounded.
/// </summary>
internal sealed unsafe class LinuxUdpExitBatchReceiver : IDisposable
{
    internal const int BatchSize = 16;
    internal const int WaitTimeoutMs = 100;
    private const int MaxActiveReceivers = 64;
    private static int s_active;

    private readonly int _fd;
    private readonly int _slotStride;
    private byte* _buffer;
    private LinuxUdpExitNative.IoVec* _iov;
    private LinuxUdpExitNative.Mmsghdr* _vec;
    private readonly int[] _lengths = new int[BatchSize];
    private int _next;
    private int _count;
    private bool _disposed;

    private LinuxUdpExitBatchReceiver(int fd, int maxDatagramBytes)
    {
        _fd = fd;
        _slotStride = Math.Clamp(maxDatagramBytes + 1, 2048, 65536);
        _buffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)BatchSize * _slotStride));
        _iov = (LinuxUdpExitNative.IoVec*)NativeMemory.AllocZeroed((nuint)(BatchSize * sizeof(LinuxUdpExitNative.IoVec)));
        _vec = (LinuxUdpExitNative.Mmsghdr*)NativeMemory.AllocZeroed((nuint)(BatchSize * sizeof(LinuxUdpExitNative.Mmsghdr)));
        for (int i = 0; i < BatchSize; i++)
        {
            _iov[i].Base = _buffer + (long)i * _slotStride;
            _iov[i].Length = (nuint)_slotStride;
            _vec[i].Header.Name = null;
            _vec[i].Header.NameLen = 0;
            _vec[i].Header.Iov = &_iov[i];
            _vec[i].Header.IovLen = 1;
            _vec[i].Header.Control = null;
            _vec[i].Header.ControlLen = 0;
            _vec[i].Header.Flags = 0;
            _vec[i].MsgLen = 0;
        }
    }

    internal static LinuxUdpExitBatchReceiver? TryCreate(Socket socket, int maxDatagramBytes)
    {
        if (!OperatingSystem.IsLinux() || !LinuxUdpExitNative.AbiSupported || !LinuxUdpExitNative.SymbolAvailable()) return null;
        int active = Interlocked.Increment(ref s_active);
        if (active > MaxActiveReceivers)
        {
            Interlocked.Decrement(ref s_active);
            return null;
        }
        try
        {
            int fd = (int)socket.Handle;
            if (fd < 0) throw new InvalidOperationException("Socket handle is not an open file descriptor.");
            Interlocked.Increment(ref UdpExitTelemetryCounters.LinuxBatchReceivers);
            return new LinuxUdpExitBatchReceiver(fd, maxDatagramBytes);
        }
        catch
        {
            Interlocked.Decrement(ref s_active);
            throw;
        }
    }

    /// <summary>Bounded EINTR retry decision shared by Fill and unit tests.</summary>
    internal static bool ShouldRetryReceiveError(int errno, long nowMs, long deadlineMs, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (nowMs >= deadlineMs) return false;
        return errno == LinuxUdpExitNative.EINTR;
    }

    internal bool TryReceiveNext(Span<byte> destination, CancellationToken cancellationToken, out UdpExitReceiveResult result)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(LinuxUdpExitBatchReceiver));
        cancellationToken.ThrowIfCancellationRequested();
        if (_next >= _count)
        {
            _next = 0;
            _count = 0;
            if (!Fill(cancellationToken))
            {
                result = default;
                return false;
            }
        }
        int slot = _next++;
        int length = _lengths[slot];
        if (length > destination.Length)
        {
            result = new UdpExitReceiveResult(0, true);
            return true;
        }
        new ReadOnlySpan<byte>(_buffer + (long)slot * _slotStride, length).CopyTo(destination);
        Interlocked.Increment(ref UdpExitTelemetryCounters.LinuxBatchDatagrams);
        result = new UdpExitReceiveResult(length, false);
        return true;
    }

    private bool Fill(CancellationToken cancellationToken)
    {
        long deadline = Environment.TickCount64 + WaitTimeoutMs;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            long remainingMs = deadline - Environment.TickCount64;
            if (remainingMs <= 0) return false;
            // recvmmsg expects a relative timeout pointer and may update it; reinitialize for every wait.
            // Retry time is charged against the same 100 ms deadline so continuous EINTR stays bounded.
            var timeout = new LinuxUdpExitNative.TimeSpec
            {
                TvSec = remainingMs / 1000,
                TvNsec = (remainingMs % 1000) * 1_000_000L,
            };
            for (int i = 0; i < BatchSize; i++)
            {
                _vec[i].Header.Control = null;
                _vec[i].Header.ControlLen = 0;
                _vec[i].Header.Flags = 0;
                _vec[i].MsgLen = 0;
            }
            int n = LinuxUdpExitNative.Recvmmsg(_fd, _vec, BatchSize, LinuxUdpExitNative.MSG_WAITFORONE, &timeout);
            Interlocked.Increment(ref UdpExitTelemetryCounters.LinuxBatchRecvmmsgCalls);
            if (n > 0)
            {
                for (int i = 0; i < n; i++) _lengths[i] = (int)_vec[i].MsgLen;
                _count = n;
                _next = 0;
                return true;
            }
            if (n == 0) return false;
            int errno = Marshal.GetLastPInvokeError();
            if (n < 0 && ShouldRetryReceiveError(errno, Environment.TickCount64, deadline, cancellationToken)) continue;
            if (n < 0 && (errno == LinuxUdpExitNative.EINTR || errno == LinuxUdpExitNative.EAGAIN)) return false;
            if (n < 0 && errno == LinuxUdpExitNative.ECONNREFUSED)
                throw new SocketException((int)SocketError.ConnectionRefused);
            throw new IOException("recvmmsg on the connected UDP exit socket failed: errno=" + errno + " (" + Marshal.GetPInvokeErrorMessage(errno) + ")");
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_buffer != null) { NativeMemory.Free(_buffer); _buffer = null; }
        if (_iov != null) { NativeMemory.Free(_iov); _iov = null; }
        if (_vec != null) { NativeMemory.Free(_vec); _vec = null; }
        Interlocked.Decrement(ref s_active);
    }
}
