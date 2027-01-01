using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Lingran.StreamCore;

/// <summary>Thrown when a batched send could not deliver every requested datagram. DatagramsSent is the exact
/// successfully handed-to-kernel prefix so callers can account for partial progress.</summary>
internal sealed class BatchSendException : IOException
{
    public int DatagramsSent { get; }
    public bool TimedOut { get; }
    public bool Aborted { get; }

    public BatchSendException(string message, int datagramsSent, bool timedOut, bool aborted, Exception? inner = null)
        : base(message, inner)
    {
        DatagramsSent = datagramsSent;
        TimedOut = timedOut;
        Aborted = aborted;
    }
}

/// <summary>Platform-independent bounded retry state machine for LinuxUdpBatchSocket.SendBatch. Kept separate
/// so partial progress, EINTR/EAGAIN/ENOBUFS, timeout and stop-abort paths are unit-testable without a Linux socket.</summary>
internal static class LinuxBatchSendCore
{
    public const int DefaultMaxBackpressureRetries = 256;
    public const int DefaultTimeoutMs = 50;

    public static int Send(int count, Func<int, int, (int Sent, int Errno)> attempt, Func<bool>? shouldStop,
        long startTicks, Func<long> nowTicks, long frequency, int maxBackpressureRetries, int timeoutMs, Action<int> wait)
    {
        if (count < 0) throw new ArgumentOutOfRangeException(nameof(count));
        if (maxBackpressureRetries < 0) throw new ArgumentOutOfRangeException(nameof(maxBackpressureRetries));
        if (timeoutMs < 0) throw new ArgumentOutOfRangeException(nameof(timeoutMs));
        if (frequency <= 0) throw new ArgumentOutOfRangeException(nameof(frequency));
        int offset = 0;
        int retries = 0;
        while (offset < count)
        {
            if (shouldStop is not null && shouldStop())
                throw new BatchSendException($"sendmmsg aborted by session stop after sending {offset}/{count} datagrams.", offset, timedOut: false, aborted: true);
            (int n, int errno) = attempt(offset, count - offset);
            if (n > 0)
            {
                offset += Math.Min(n, count - offset);
                continue;
            }
            if (n == 0)
                throw new BatchSendException($"sendmmsg returned 0 after sending {offset}/{count} datagrams.", offset, timedOut: false, aborted: false);
            if (errno == LinuxUdp.EINTR) continue;
            if (errno == LinuxUdp.EAGAIN || errno == LinuxUdp.ENOBUFS)
            {
                retries++;
                double elapsedMs = (nowTicks() - startTicks) * 1000.0 / frequency;
                if (retries > maxBackpressureRetries || elapsedMs >= timeoutMs)
                    throw new BatchSendException($"sendmmsg backpressure timeout after {retries} retries and {elapsedMs:F1} ms; sent {offset}/{count} datagrams.", offset, timedOut: true, aborted: false);
                wait(retries);
                continue;
            }
            throw new BatchSendException($"sendmmsg failed: errno={errno} ({Marshal.GetPInvokeErrorMessage(errno)}) after sending {offset}/{count} datagrams.", offset, timedOut: false, aborted: false);
        }
        return offset;
    }
}

/// <summary>Maps actual batch-send progress to cell-complete session statistics: slot order is data/parity/repair
/// packets first, then an optional report, then an optional keepalive.</summary>
internal static class BatchSendAccounting
{
    public static (int DatagramsSent, int ReportsSent) FromProgress(int totalSlots, int datagramsSent, int packetCount, bool reportIncluded)
    {
        int actual = Math.Clamp(datagramsSent, 0, Math.Max(0, totalSlots));
        int reports = reportIncluded && actual > packetCount ? 1 : 0;
        return (actual, reports);
    }
}

internal static unsafe class LinuxUdp
{
    public const int EINTR = 4;
    public const int EAGAIN = 11;
    public const int ENOBUFS = 105;
    public const int ECONNREFUSED = 111;
    public const int MSG_DONTWAIT = 0x40;
    public const int MSG_CTRUNC = 0x8;
    public const int MSG_TRUNC = 0x20;
    public const int SOL_UDP = 17;
    public const int UDP_SEGMENT = 103;
    public const int UDP_GRO = 104;
    public const int EINVAL = 22;
    public const int ENOSYS = 38;
    public const int EMSGSIZE = 90;
    public const int ENOPROTOOPT = 92;
    public const int EOPNOTSUPP = 95;

    [StructLayout(LayoutKind.Sequential)]
    public struct IoVec
    {
        public void* Base;
        public nuint Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MsgHdr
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
    public struct Mmsghdr
    {
        public MsgHdr Header;
        public uint MsgLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Cmsghdr
    {
        public nuint Len;
        public int Level;
        public int Type;
    }

    [DllImport("libc", EntryPoint = "sendmmsg", SetLastError = true)]
    public static extern int Sendmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags);

    [DllImport("libc", EntryPoint = "recvmmsg", SetLastError = true)]
    public static extern int Recvmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags, void* timeout);

    [DllImport("libc", EntryPoint = "sendmsg", SetLastError = true)]
    public static extern nint Sendmsg(int fd, MsgHdr* msg, int flags);

    [DllImport("libc", EntryPoint = "recvmsg", SetLastError = true)]
    public static extern nint Recvmsg(int fd, MsgHdr* msg, int flags);

    [DllImport("libc", EntryPoint = "setsockopt", SetLastError = true)]
    public static extern int Setsockopt(int fd, int level, int optionName, void* optionValue, uint optionLength);

    public static bool AbiSupported => sizeof(IoVec) == 16 && sizeof(MsgHdr) == 56 && sizeof(Mmsghdr) == 64;
    public static bool CmsgAbiSupported => sizeof(Cmsghdr) == 16;
    public const int ControlBufferBytes = 64;
    // Linux UDP GSO accepts at most a 64 KiB logical payload per sendmsg. A 128-packet burst of
    // equal-sized StreamCore packets exceeds that, so split GSO runs rather than risk EMSGSIZE.
    public const int MaxGsoPayloadBytes = 65535;
    public const int MaxGsoSegments = 64;
}

/// <summary>Pure planning helper for equal-sized UDP_SEGMENT runs; kept platform independent for tests.</summary>
internal static class LinuxGsoGrouping
{
    public static int EqualLengthRunLength(int[] lengths, int start, int count)
    {
        if (lengths is null) throw new ArgumentNullException(nameof(lengths));
        if (start < 0 || start > count || count > lengths.Length) throw new ArgumentOutOfRangeException(nameof(start));
        if (start == count) return 0;
        int first = lengths[start];
        int end = start + 1;
        while (end < count && lengths[end] == first) end++;
        return end - start;
    }
}

/// <summary>
/// Optional Linux sendmmsg/recvmmsg transport for a connected IPv4/IPv6 UDP socket. All packet and message-vector
/// storage is unmanaged and preallocated, so the hot path has no GC allocation and no per-packet pinning. The socket
/// stays blocking for send/backpressure semantics; receive uses MSG_DONTWAIT so an empty queue costs one EAGAIN.
/// On non-Linux or when ABI/layout checks fail, TryCreate returns null and callers keep the managed path.
/// </summary>
internal sealed unsafe class LinuxUdpBatchSocket : IDisposable
{
    private readonly Socket _socket;
    private int _fd;
    private readonly int _maxBatch;
    private readonly int _sendSlotBytes;
    private readonly int _recvSlotBytes;
    private readonly int _recvSlotCount;
    private readonly int[] _sendOffsets;
    private readonly int[] _sendLengths;
    private readonly int[] _recvGso;
    private readonly bool[] _recvTruncated;
    private byte* _sendBuffer;
    private byte* _recvBuffer;
    private byte* _recvControl;
    private byte* _sendControl;
    private LinuxUdp.IoVec* _sendIov;
    private LinuxUdp.IoVec* _recvIov;
    private LinuxUdp.Mmsghdr* _sendVec;
    private LinuxUdp.Mmsghdr* _recvVec;
    private readonly int[] _lengths;
    private int _sendCursor;
    private bool _gsoEnabled;
    private bool _groEnabled;
    private bool _disposed;

    public int MaxBatch => _maxBatch;
    public int MaxReceiveBatch => _recvSlotCount;
    public bool GsoEnabled => _gsoEnabled;
    public bool GroEnabled => _groEnabled;
    public long SendmmsgCalls { get; private set; }
    public long RecvmmsgCalls { get; private set; }
    public long PartialSends { get; private set; }
    public long GsoSendmsgCalls { get; private set; }
    public long GroDatagrams { get; private set; }

    private LinuxUdpBatchSocket(Socket socket, int maxBatch, int sendSlotBytes, int recvSlotBytes, bool enableUdpOffload)
    {
        _socket = socket;
        _fd = (int)socket.Handle;
        if (_fd < 0) throw new InvalidOperationException("Socket handle is not an open file descriptor.");
        // Non-blocking sendmmsg makes backpressure an EAGAIN handled by the bounded/cancellable retry loop
        // below instead of an uninterruptible kernel wait. Receives already use MSG_DONTWAIT.
        socket.Blocking = false;
        _maxBatch = maxBatch;
        _sendSlotBytes = sendSlotBytes;
        _recvSlotBytes = recvSlotBytes;
        _lengths = new int[maxBatch];
        _sendOffsets = new int[maxBatch];
        _sendLengths = new int[maxBatch];
        _recvGso = new int[maxBatch];
        _recvTruncated = new bool[maxBatch];

        // UDP_SEGMENT is a sendmsg cmsg feature. Do not set the socket-wide default gso_size: sending
        // unmodified datagrams through a socket with a nonzero default could split them unexpectedly.
        // Instead probe lazily on the first GSO send and permanently fall back to sendmmsg on
        // EINVAL/ENOPROTOOPT/EOPNOTSUPP/ENOSYS. UDP_GRO is explicitly enabled and enabled only when
        // the kernel accepts the option.
        if (enableUdpOffload && LinuxUdp.CmsgAbiSupported)
        {
            _gsoEnabled = true;
            int enableGro = 1;
            _groEnabled = LinuxUdp.Setsockopt(_fd, LinuxUdp.SOL_UDP, LinuxUdp.UDP_GRO, &enableGro, sizeof(int)) == 0;
        }
        // A GRO-coalesced message can contain many datagrams; use a bounded number of larger receive
        // slots so a coalesced payload is never truncated into a bogus packet. The receive vector is
        // independent from the send batch size.
        int recvStride = _groEnabled ? Math.Max(recvSlotBytes, 131072) : recvSlotBytes;
        _recvSlotCount = _groEnabled ? Math.Min(maxBatch, 8) : maxBatch;
        _recvSlotBytes = recvStride;

        _sendBuffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)maxBatch * sendSlotBytes));
        _recvBuffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)_recvSlotCount * recvStride));
        _sendIov = (LinuxUdp.IoVec*)NativeMemory.AllocZeroed((nuint)((long)maxBatch * sizeof(LinuxUdp.IoVec)));
        _recvIov = (LinuxUdp.IoVec*)NativeMemory.AllocZeroed((nuint)((long)maxBatch * sizeof(LinuxUdp.IoVec)));
        _sendVec = (LinuxUdp.Mmsghdr*)NativeMemory.AllocZeroed((nuint)((long)maxBatch * sizeof(LinuxUdp.Mmsghdr)));
        _recvVec = (LinuxUdp.Mmsghdr*)NativeMemory.AllocZeroed((nuint)((long)maxBatch * sizeof(LinuxUdp.Mmsghdr)));
        if (_gsoEnabled)
            _sendControl = (byte*)NativeMemory.AllocZeroed(LinuxUdp.ControlBufferBytes);
        if (_groEnabled)
            _recvControl = (byte*)NativeMemory.AllocZeroed((nuint)((long)_recvSlotCount * LinuxUdp.ControlBufferBytes));
        for (int i = 0; i < maxBatch; i++)
        {
            _sendIov[i].Base = _sendBuffer + (long)i * sendSlotBytes;
            _sendIov[i].Length = (nuint)sendSlotBytes;
            _sendVec[i].Header.Name = null;
            _sendVec[i].Header.NameLen = 0;
            _sendVec[i].Header.Iov = &_sendIov[i];
            _sendVec[i].Header.IovLen = 1;
            _sendVec[i].Header.Control = null;
            _sendVec[i].Header.ControlLen = 0;
            _sendVec[i].Header.Flags = 0;
            _sendVec[i].MsgLen = 0;
            if (i < _recvSlotCount)
            {
                _recvIov[i].Base = _recvBuffer + (long)i * recvStride;
                _recvIov[i].Length = (nuint)recvStride;
                _recvVec[i].Header.Name = null;
                _recvVec[i].Header.NameLen = 0;
                _recvVec[i].Header.Iov = &_recvIov[i];
                _recvVec[i].Header.IovLen = 1;
                _recvVec[i].Header.Control = null;
                _recvVec[i].Header.ControlLen = 0;
                _recvVec[i].Header.Flags = 0;
                _recvVec[i].MsgLen = 0;
            }
        }
    }

    public static LinuxUdpBatchSocket? TryCreate(Socket socket, int maxBatch, int sendSlotBytes, int recvSlotBytes, bool enableUdpOffload = false)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (!OperatingSystem.IsLinux() || !LinuxUdp.AbiSupported) return null;
        if (maxBatch < 1 || maxBatch > 256) throw new ArgumentOutOfRangeException(nameof(maxBatch));
        if (sendSlotBytes < 1 || recvSlotBytes < 1) throw new ArgumentOutOfRangeException(nameof(sendSlotBytes));
        try
        {
            if (!NativeLibrary.TryLoad("libc", out IntPtr libc)) return null;
            try
            {
                // Resolve both symbols up front so a libc without sendmmsg/recvmmsg falls back cleanly in
                // auto mode instead of throwing DllNotFound/EntryPointNotFound on the first hot-path call.
                if (!NativeLibrary.TryGetExport(libc, "sendmmsg", out _) || !NativeLibrary.TryGetExport(libc, "recvmmsg", out _))
                    return null;
                if (enableUdpOffload)
                {
                    bool offloadSymbols = LinuxUdp.CmsgAbiSupported
                        && NativeLibrary.TryGetExport(libc, "sendmsg", out _)
                        && NativeLibrary.TryGetExport(libc, "setsockopt", out _);
                    if (!offloadSymbols) enableUdpOffload = false;
                }
            }
            finally
            {
                NativeLibrary.Free(libc);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException)
        {
            return null;
        }
        return new LinuxUdpBatchSocket(socket, maxBatch, sendSlotBytes, recvSlotBytes, enableUdpOffload);
    }

    public Span<byte> SendSlot(int index)
    {
        if ((uint)index >= (uint)_maxBatch) throw new ArgumentOutOfRangeException(nameof(index));
        if (index == 0) _sendCursor = 0;
        int offset = _sendCursor;
        if (offset > _maxBatch * _sendSlotBytes - _sendSlotBytes) throw new ArgumentOutOfRangeException(nameof(index));
        _sendOffsets[index] = offset;
        _sendLengths[index] = _sendSlotBytes;
        _sendIov[index].Base = _sendBuffer + offset;
        _sendIov[index].Length = (nuint)_sendSlotBytes;
        _sendCursor = offset + _sendSlotBytes;
        return new Span<byte>(_sendBuffer + offset, _sendSlotBytes);
    }

    /// <summary>Send slot with an explicit datagram length (supports variable-size selftests).</summary>
    public Span<byte> SendSlot(int index, int length)
    {
        if ((uint)index >= (uint)_maxBatch) throw new ArgumentOutOfRangeException(nameof(index));
        if (length < 1 || length > _sendSlotBytes) throw new ArgumentOutOfRangeException(nameof(length));
        if (index == 0) _sendCursor = 0;
        int offset = _sendCursor;
        if (offset > (long)_maxBatch * _sendSlotBytes - length) throw new ArgumentOutOfRangeException(nameof(length));
        _sendOffsets[index] = offset;
        _sendLengths[index] = length;
        _sendIov[index].Base = _sendBuffer + offset;
        _sendIov[index].Length = (nuint)length;
        _sendCursor = offset + length;
        return new Span<byte>(_sendBuffer + offset, length);
    }

    public ReadOnlySpan<byte> ReceivedSpan(int index, out int length)
    {
        if ((uint)index >= (uint)_maxBatch) throw new ArgumentOutOfRangeException(nameof(index));
        length = _lengths[index];
        return new ReadOnlySpan<byte>(_recvBuffer + (long)index * _recvSlotBytes, Math.Max(0, length));
    }

    public int LengthAt(int index) => _lengths[index];
    public bool ReceivedTruncated(int index) => _recvTruncated[index];
    public int ReceivedSegmentCount(int index)
    {
        int length = _lengths[index];
        int gso = _recvGso[index];
        if (length <= 0) return 0;
        return gso > 0 && gso < length ? (length + gso - 1) / gso : 1;
    }

    public ReadOnlySpan<byte> ReceivedSegmentSpan(int index, int segment, out int length)
    {
        int total = _lengths[index];
        if (total <= 0 || segment < 0) { length = 0; return default; }
        int gso = _recvGso[index];
        if (gso > 0 && gso < total)
        {
            long offset = (long)segment * gso;
            if (offset >= total) { length = 0; return default; }
            length = (int)Math.Min(gso, total - offset);
            return new ReadOnlySpan<byte>(_recvBuffer + (long)index * _recvSlotBytes + offset, length);
        }
        if (segment != 0) { length = 0; return default; }
        length = total;
        return new ReadOnlySpan<byte>(_recvBuffer + (long)index * _recvSlotBytes, length);
    }

    /// <summary>Sends the first count slots built by SendSlot. Returns the number of datagrams sent (equal to count on
    /// success). Handles partial sendmmsg counts and EINTR; transient EAGAIN/ENOBUFS retries are bounded by both a retry
    /// count and a wall-clock timeout, and stop requests abort promptly. On failure throws BatchSendException with the
    /// exact successfully sent prefix.</summary>
    public int SendBatch(int count, Func<bool>? shouldStop = null, int maxBackpressureRetries = LinuxBatchSendCore.DefaultMaxBackpressureRetries, int timeoutMs = LinuxBatchSendCore.DefaultTimeoutMs)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(LinuxUdpBatchSocket));
        if (count < 0 || count > _maxBatch) throw new ArgumentOutOfRangeException(nameof(count));
        if (count == 0) return 0;
        long frequency = Stopwatch.Frequency;
        int offset = 0;
        while (offset < count)
        {
            if (_gsoEnabled)
            {
                int run = LinuxGsoGrouping.EqualLengthRunLength(_sendLengths, offset, count);
                int maxRun = LinuxUdp.MaxGsoPayloadBytes / _sendLengths[offset];
                if (maxRun > LinuxUdp.MaxGsoSegments) maxRun = LinuxUdp.MaxGsoSegments;
                if (run > maxRun) run = Math.Max(1, maxRun);
                if (run >= 2 && _sendLengths[offset] <= ushort.MaxValue)
                {
                    int next = TrySendGsoRun(offset, run, _sendLengths[offset], shouldStop, maxBackpressureRetries, timeoutMs, frequency);
                    if (next >= 0)
                    {
                        offset = next;
                        continue;
                    }
                    // UDP_SEGMENT was rejected by this kernel; _gsoEnabled is now false and the
                    // datagrams (all unsent on error) fall through to sendmmsg below.
                }
                else
                {
                    offset = SendMmsgSpan(offset, run, shouldStop, maxBackpressureRetries, timeoutMs, frequency);
                    continue;
                }
            }
            offset = SendMmsgSpan(offset, count - offset, shouldStop, maxBackpressureRetries, timeoutMs, frequency);
        }
        return count;
    }

    private int SendMmsgSpan(int start, int count, Func<bool>? shouldStop, int maxBackpressureRetries, int timeoutMs, long frequency)
    {
        long startTicks = Stopwatch.GetTimestamp();
        try
        {
            int sent = LinuxBatchSendCore.Send(count,
            (offset, remaining) =>
            {
                int n = LinuxUdp.Sendmmsg(_fd, _sendVec + start + offset, (uint)remaining, 0);
                SendmmsgCalls++;
                if (n > 0 && n < remaining) PartialSends++;
                return (n, n < 0 ? Marshal.GetLastPInvokeError() : 0);
            },
            shouldStop, startTicks, () => Stopwatch.GetTimestamp(), frequency, maxBackpressureRetries, timeoutMs,
            BackpressureWait);
            return start + sent;
        }
        catch (BatchSendException ex)
        {
            throw new BatchSendException(ex.Message, start + ex.DatagramsSent, ex.TimedOut, ex.Aborted, ex);
        }
    }

    /// <summary>Sends one contiguous run of equal-length slots with a UDP_SEGMENT cmsg. Returns the next slot
    /// index, or -1 when this kernel rejects UDP_SEGMENT and sendmmsg fallback should handle the run.</summary>
    private int TrySendGsoRun(int offset, int run, int segmentLength, Func<bool>? shouldStop, int maxBackpressureRetries, int timeoutMs, long frequency)
    {
        long total = (long)run * segmentLength;
        if (total > int.MaxValue) throw new BatchSendException("UDP_SEGMENT payload exceeds the kernel sendmsg limit.", offset, timedOut: false, aborted: false);
        byte* ctrl = _sendControl;
        if (ctrl == null)
        {
            _gsoEnabled = false;
            return -1;
        }
        LinuxUdp.IoVec* iov = &_sendIov[offset];
        nuint originalLength = iov->Length;
        iov->Length = (nuint)total;
        new Span<byte>(ctrl, LinuxUdp.ControlBufferBytes).Clear();
        LinuxUdp.Cmsghdr* cmsg = (LinuxUdp.Cmsghdr*)ctrl;
        cmsg->Len = 18;
        cmsg->Level = LinuxUdp.SOL_UDP;
        cmsg->Type = LinuxUdp.UDP_SEGMENT;
        *(ushort*)(ctrl + 16) = (ushort)segmentLength;
        LinuxUdp.MsgHdr header = default;
        header.Iov = iov;
        header.IovLen = 1;
        header.Control = ctrl;
        header.ControlLen = 24;
        header.Flags = 0;
        long startTicks = Stopwatch.GetTimestamp();
        int retries = 0;
        try
        {
            while (true)
            {
                if (shouldStop?.Invoke() == true)
                    throw new BatchSendException($"sendmsg(UDP_SEGMENT) aborted by session stop after sending {offset} datagrams.", offset, timedOut: false, aborted: true);
                nint result = LinuxUdp.Sendmsg(_fd, &header, 0);
                GsoSendmsgCalls++;
                if (result == (nint)total) return offset + run;
                if (result < 0)
                {
                    int errno = Marshal.GetLastPInvokeError();
                    if (errno == LinuxUdp.EINTR) continue;
                    if (errno == LinuxUdp.EAGAIN || errno == LinuxUdp.ENOBUFS)
                    {
                        retries++;
                        double elapsedMs = (Stopwatch.GetTimestamp() - startTicks) * 1000.0 / frequency;
                        if (retries > maxBackpressureRetries || elapsedMs >= timeoutMs)
                            throw new BatchSendException($"sendmsg(UDP_SEGMENT) backpressure timeout after {retries} retries and {elapsedMs:F1} ms; sent {offset}/{offset + run} datagrams.", offset, timedOut: true, aborted: false);
                        BackpressureWait(retries);
                        continue;
                    }
                    if (errno is LinuxUdp.EINVAL or LinuxUdp.EMSGSIZE or LinuxUdp.ENOPROTOOPT or LinuxUdp.EOPNOTSUPP or LinuxUdp.ENOSYS)
                    {
                        _gsoEnabled = false;
                        return -1;
                    }
                    throw new BatchSendException($"sendmsg(UDP_SEGMENT) failed: errno={errno} ({Marshal.GetPInvokeErrorMessage(errno)}) after sending {offset} datagrams.", offset, timedOut: false, aborted: false);
                }
                int datagrams = (int)(result / segmentLength);
                throw new BatchSendException($"sendmsg(UDP_SEGMENT) returned {result}/{total} bytes; sent {offset + datagrams} datagrams.", offset + datagrams, timedOut: false, aborted: false);
            }
        }
        finally
        {
            iov->Length = originalLength;
        }
    }

    private static void BackpressureWait(int retry)
    {
        if (retry <= 8) Thread.SpinWait(32);
        else if ((retry & 31) == 0) Thread.Sleep(0);
        else Thread.SpinWait(16);
    }

    /// <summary>Non-blocking receive batch into the internal pinned-native receive slots. Returns 0 when empty (EAGAIN).</summary>
    public int ReceiveBatch(int maxCount)
    {
        int n = ReceiveBatchInto(_recvBuffer, _recvSlotBytes, maxCount);
        return n;
    }

    /// <summary>
    /// Non-blocking receive batch writing slot i at destination + i*slotStride (used to receive directly into an SPSC ring
    /// without an extra copy). Callers read lengths via LengthAt. Returns 0 when empty (EAGAIN).
    /// </summary>
    public int ReceiveBatchInto(byte* destination, int slotStride, int maxCount)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(LinuxUdpBatchSocket));
        if (maxCount <= 0) return 0;
        if (maxCount > _recvSlotCount) maxCount = _recvSlotCount;
        if (slotStride < 1) throw new ArgumentOutOfRangeException(nameof(slotStride));
        if (slotStride != _recvSlotBytes) throw new ArgumentOutOfRangeException(nameof(slotStride), "slotStride must equal the configured receive slot size.");
        for (int i = 0; i < maxCount; i++)
        {
            _recvIov[i].Base = destination + (long)i * slotStride;
            _recvIov[i].Length = (nuint)slotStride;
            _recvVec[i].Header.Flags = 0;
            if (_groEnabled)
            {
                byte* control = _recvControl + (long)i * LinuxUdp.ControlBufferBytes;
                new Span<byte>(control, LinuxUdp.ControlBufferBytes).Clear();
                _recvVec[i].Header.Control = control;
                _recvVec[i].Header.ControlLen = LinuxUdp.ControlBufferBytes;
            }
            else
            {
                _recvVec[i].Header.Control = null;
                _recvVec[i].Header.ControlLen = 0;
            }
            _recvVec[i].MsgLen = 0;
        }
        while (true)
        {
            int n = LinuxUdp.Recvmmsg(_fd, _recvVec, (uint)maxCount, LinuxUdp.MSG_DONTWAIT, null);
            RecvmmsgCalls++;
            if (n > 0)
            {
                for (int i = 0; i < n; i++)
                {
                    _lengths[i] = (int)_recvVec[i].MsgLen;
                    _recvGso[i] = 0;
                    int flags = _recvVec[i].Header.Flags;
                    // Also drop messages whose control metadata was truncated: losing UDP_GRO would make
                    // us interpret one coalesced payload as a single StreamCore datagram.
                    _recvTruncated[i] = (flags & (LinuxUdp.MSG_TRUNC | LinuxUdp.MSG_CTRUNC)) != 0;
                    if (!_groEnabled || _recvTruncated[i] || (flags & LinuxUdp.MSG_CTRUNC) != 0) continue;
                    int controlLength = (int)_recvVec[i].Header.ControlLen;
                    if (controlLength > LinuxUdp.ControlBufferBytes) controlLength = LinuxUdp.ControlBufferBytes;
                    byte* control = _recvControl + (long)i * LinuxUdp.ControlBufferBytes;
                    int cursor = 0;
                    while (cursor + 16 <= controlLength)
                    {
                        LinuxUdp.Cmsghdr* cmsg = (LinuxUdp.Cmsghdr*)(control + cursor);
                        nuint len = cmsg->Len;
                        if (len < 16 || (long)cursor + (long)len > controlLength) break;
                        if (cmsg->Level == LinuxUdp.SOL_UDP && cmsg->Type == LinuxUdp.UDP_GRO && len >= 18)
                        {
                            int gso = *(ushort*)(control + cursor + 16);
                            if (gso > 0)
                            {
                                _recvGso[i] = gso;
                                if (gso < _lengths[i])
                                {
                                    int extra = (_lengths[i] + gso - 1) / gso - 1;
                                    if (extra > 0) GroDatagrams += extra;
                                }
                            }
                            break;
                        }
                        cursor += (int)(((len + 7) & ~(nuint)7));
                    }
                }
                return n;
            }
            if (n == 0) return 0;
            int errno = Marshal.GetLastPInvokeError();
            if (errno == LinuxUdp.EINTR) continue;
            if (errno == LinuxUdp.EAGAIN) return 0;
            if (errno == LinuxUdp.ECONNREFUSED) throw new SocketException((int)SocketError.ConnectionRefused);
            throw new IOException("recvmmsg failed: errno=" + errno + " (" + Marshal.GetPInvokeErrorMessage(errno) + ")");
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _fd = -1;
        if (_sendBuffer != null) { NativeMemory.Free(_sendBuffer); _sendBuffer = null; }
        if (_recvBuffer != null) { NativeMemory.Free(_recvBuffer); _recvBuffer = null; }
        if (_recvControl != null) { NativeMemory.Free(_recvControl); _recvControl = null; }
        if (_sendControl != null) { NativeMemory.Free(_sendControl); _sendControl = null; }
        if (_sendIov != null) { NativeMemory.Free(_sendIov); _sendIov = null; }
        if (_recvIov != null) { NativeMemory.Free(_recvIov); _recvIov = null; }
        if (_sendVec != null) { NativeMemory.Free(_sendVec); _sendVec = null; }
        if (_recvVec != null) { NativeMemory.Free(_recvVec); _recvVec = null; }
    }
}

/// <summary>
/// Single-producer/single-consumer ring of preallocated packet slots. The receiver I/O thread writes directly into ring
/// slots (recvmmsg or Socket.Receive) and publishes; the protocol/decode thread peeks, consumes, and releases in order.
/// Only Volatile index hand-offs are needed: the payload and length of a slot are written before published is raised,
/// and the producer never reuses a slot until consumed is raised. No locks and no per-packet allocation.
/// </summary>
internal sealed unsafe class SpscPacketRing : IDisposable
{
    private readonly int _capacity;
    private readonly int _mask;
    private readonly int _slotStride;
    private readonly byte[] _backing;
    private GCHandle _pin;
    private byte* _pointer;
    private readonly int[] _lengths;
    private readonly long[] _arrivalUs;
    private int _published;
    private int _consumed;
    private bool _disposed;

    public SpscPacketRing(int capacity, int slotStride)
    {
        if (capacity < 16 || (capacity & (capacity - 1)) != 0) throw new ArgumentOutOfRangeException(nameof(capacity));
        if (slotStride < 64) throw new ArgumentOutOfRangeException(nameof(slotStride));
        _capacity = capacity;
        _mask = capacity - 1;
        _slotStride = slotStride;
        _backing = GC.AllocateArray<byte>(capacity * slotStride, pinned: true);
        _pin = GCHandle.Alloc(_backing, GCHandleType.Pinned);
        _pointer = (byte*)_pin.AddrOfPinnedObject();
        _lengths = new int[capacity];
        _arrivalUs = new long[capacity];
    }

    public int Capacity => _capacity;
    public int SlotStride => _slotStride;
    public byte[] Backing => _backing;
    public byte* Pointer => _pointer;
    public int WriteIndex => Volatile.Read(ref _published);
    public int ReadIndex => Volatile.Read(ref _consumed);
    public int FreeSlots => _capacity - (Volatile.Read(ref _published) - Volatile.Read(ref _consumed));
    public int Available => Volatile.Read(ref _published) - Volatile.Read(ref _consumed);
    public int ContiguousWriteSlots => _capacity - (Volatile.Read(ref _published) & _mask);
    public int SlotOffset(int absoluteIndex) => (absoluteIndex & _mask) * _slotStride;
    public byte* SlotPointer(int absoluteIndex) => _pointer + (long)(absoluteIndex & _mask) * _slotStride;

    /// <summary>Producer only: record the length for a slot at absolute index (before Publish).</summary>
    public void SetLength(int absoluteIndex, int length) => _lengths[absoluteIndex & _mask] = length;

    /// <summary>Producer only: publish count newly written slots with their arrival timestamp (microseconds).</summary>
    public void Publish(int count, long arrivalUs)
    {
        int w = _published;
        for (int i = 0; i < count; i++) _arrivalUs[(w + i) & _mask] = arrivalUs;
        Volatile.Write(ref _published, w + count);
    }

    /// <summary>Consumer only: look at the oldest unread packet without releasing its slot.</summary>
    public bool TryPeek(out ReadOnlySpan<byte> packet, out long arrivalUs)
    {
        int r = _consumed;
        int p = Volatile.Read(ref _published);
        if (r >= p)
        {
            packet = default;
            arrivalUs = 0;
            return false;
        }
        int idx = r & _mask;
        packet = new ReadOnlySpan<byte>(_pointer + (long)idx * _slotStride, _lengths[idx]);
        arrivalUs = _arrivalUs[idx];
        return true;
    }

    /// <summary>Consumer only: release the slot previously observed with TryPeek (after all reads of the span are done).</summary>
    public void Release() => Volatile.Write(ref _consumed, _consumed + 1);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_pin.IsAllocated) _pin.Free();
        _pointer = null;
    }
}
