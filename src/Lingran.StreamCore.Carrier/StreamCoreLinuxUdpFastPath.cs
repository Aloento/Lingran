using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Lingran.StreamCore.Carrier;

/// <summary>Exact-number-of-datagrams send failure for the shared-socket fast path.</summary>
internal sealed class StreamCoreUdpBatchSendException : IOException
{
    internal StreamCoreUdpBatchSendException(string message, int datagramsSent, Exception? inner = null)
        : base(message, inner)
    {
        DatagramsSent = datagramsSent;
    }

    internal int DatagramsSent { get; }
}

/// <summary>Linux x86_64/arm64 libc ABI used by the shared-socket fast path.</summary>
internal static unsafe class LinuxSharedUdpNative
{
    internal const int EINTR = 4;
    internal const int EAGAIN = 11;
    internal const int ENOBUFS = 105;
    internal const int ECONNREFUSED = 111;
    internal const int EINVAL = 22;
    internal const int ENOSYS = 38;
    internal const int EMSGSIZE = 90;
    internal const int ENOPROTOOPT = 92;
    internal const int EOPNOTSUPP = 95;
    internal const int MSG_DONTWAIT = 0x40;
    internal const int MSG_TRUNC = 0x20;
    internal const int MSG_CTRUNC = 0x8;
    internal const int SOL_UDP = 17;
    internal const int UDP_SEGMENT = 103;
    internal const int UDP_GRO = 104;
    internal const ushort AF_INET = 2;
    internal const ushort AF_INET6 = 10;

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
    internal struct Cmsghdr
    {
        public nuint Len;
        public int Level;
        public int Type;
    }

    [DllImport("libc", EntryPoint = "recvmmsg", SetLastError = true)]
    internal static extern int Recvmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags, void* timeout);

    [DllImport("libc", EntryPoint = "sendmmsg", SetLastError = true)]
    internal static extern int Sendmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags);

    [DllImport("libc", EntryPoint = "sendmsg", SetLastError = true)]
    internal static extern nint Sendmsg(int fd, MsgHdr* msg, int flags);

    [DllImport("libc", EntryPoint = "setsockopt", SetLastError = true)]
    internal static extern int Setsockopt(int fd, int level, int optionName, void* optionValue, uint optionLength);

    internal static bool AbiSupported => sizeof(IoVec) == 16 && sizeof(MsgHdr) == 56 && sizeof(Mmsghdr) == 64 && sizeof(Cmsghdr) == 16;
}

/// <summary>
/// Pure C# libc fast path for the single unconnected shared StreamCore UDP listener. Receives batches with
/// recvmmsg (optionally parsing UDP_GRO control messages and splitting every coalesced payload into
/// independent datagrams before demux/AEAD/replay processing) and sends per-session batches with sendmmsg,
/// optionally using one sendmsg with a UDP_SEGMENT control message when every datagram in the batch has the
/// same length. Nothing here changes packet boundaries visible to StreamCore, TLS, StreamCore admission, AEAD or replay
/// checks. Non-Linux hosts, missing libc symbols, ABI-size mismatches and kernel option errors all fall back
/// to the existing managed Socket path.
/// </summary>
internal sealed unsafe class StreamCoreLinuxSharedUdp : IDisposable
{
    internal const string ModeName = "linux-recvmmsg-sendmmsg";
    internal const int MaxBatch = 32;
    private const int MaxReceivePayloadBytes = 131072;
    private const int MaxSendPayloadBytes = 65536;
    private const int ControlBufferBytes = 64;
    private const int SockaddrStorageBytes = 128;
    private const int MaxBackpressureRetries = 256;
    private const int BackpressureTimeoutMs = 50;
    private const int MaxGsoPayloadBytes = 65535;
    private const int MaxGsoSegments = 64;

    private readonly int _fd;
    private readonly StreamCoreUdpCounters _counters;
    private readonly int _receiveBatchCount = MaxBatch;
    private readonly object _sendGate = new();
    private readonly int[] _recvLengths = new int[MaxBatch];
    private readonly int[] _recvGso = new int[MaxBatch];
    private readonly bool[] _recvTruncated = new bool[MaxBatch];
    private readonly int[] _sendLengths = new int[MaxBatch];
    private byte* _recvBuffer;
    private byte* _recvControl;
    private byte* _recvNames;
    private LinuxSharedUdpNative.IoVec* _recvIov;
    private LinuxSharedUdpNative.Mmsghdr* _recvVec;
    private byte* _sendBuffer;
    private byte* _sendSockaddr;
    private byte* _sendControl;
    private LinuxSharedUdpNative.IoVec* _sendIov;
    private LinuxSharedUdpNative.Mmsghdr* _sendVec;
    private volatile bool _gsoEnabled;
    private volatile bool _groEnabled;
    private bool _disposed;

    internal bool GsoEnabled => _gsoEnabled;
    internal bool GroEnabled => _groEnabled;

    private StreamCoreLinuxSharedUdp(Socket socket, bool enableUdpOffload, StreamCoreUdpCounters counters)
    {
        _fd = (int)socket.Handle;
        if (_fd < 0) throw new InvalidOperationException("Socket handle is not an open file descriptor.");
        _counters = counters;
        if (enableUdpOffload)
        {
            // UDP_SEGMENT is a per-send cmsg. Do not set a socket-wide default gso_size: the first GSO
            // sendmsg probes kernel support and permanently falls back to sendmmsg on EINVAL/ENOPROTOOPT/
            // EOPNOTSUPP/ENOSYS. UDP_GRO is explicitly enabled only when setsockopt accepts it.
            _gsoEnabled = true;
            int enableGro = 1;
            _groEnabled = LinuxSharedUdpNative.Setsockopt(_fd, LinuxSharedUdpNative.SOL_UDP, LinuxSharedUdpNative.UDP_GRO, &enableGro, sizeof(int)) == 0;
        }
        _recvBuffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)_receiveBatchCount * MaxReceivePayloadBytes));
        _recvControl = (byte*)NativeMemory.AllocZeroed((nuint)((long)_receiveBatchCount * ControlBufferBytes));
        _recvNames = (byte*)NativeMemory.AllocZeroed((nuint)((long)_receiveBatchCount * SockaddrStorageBytes));
        _recvIov = (LinuxSharedUdpNative.IoVec*)NativeMemory.AllocZeroed((nuint)((long)_receiveBatchCount * sizeof(LinuxSharedUdpNative.IoVec)));
        _recvVec = (LinuxSharedUdpNative.Mmsghdr*)NativeMemory.AllocZeroed((nuint)((long)_receiveBatchCount * sizeof(LinuxSharedUdpNative.Mmsghdr)));
        _sendBuffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)MaxBatch * MaxSendPayloadBytes));
        _sendSockaddr = (byte*)NativeMemory.AllocZeroed(SockaddrStorageBytes);
        _sendControl = (byte*)NativeMemory.AllocZeroed(ControlBufferBytes);
        _sendIov = (LinuxSharedUdpNative.IoVec*)NativeMemory.AllocZeroed((nuint)((long)MaxBatch * sizeof(LinuxSharedUdpNative.IoVec)));
        _sendVec = (LinuxSharedUdpNative.Mmsghdr*)NativeMemory.AllocZeroed((nuint)((long)MaxBatch * sizeof(LinuxSharedUdpNative.Mmsghdr)));
        for (int i = 0; i < _receiveBatchCount; i++)
        {
            _recvIov[i].Base = _recvBuffer + (long)i * MaxReceivePayloadBytes;
            _recvIov[i].Length = MaxReceivePayloadBytes;
            _recvVec[i].Header.Name = _recvNames + (long)i * SockaddrStorageBytes;
            _recvVec[i].Header.NameLen = SockaddrStorageBytes;
            _recvVec[i].Header.Iov = &_recvIov[i];
            _recvVec[i].Header.IovLen = 1;
            _recvVec[i].Header.Control = _recvControl + (long)i * ControlBufferBytes;
            _recvVec[i].Header.ControlLen = ControlBufferBytes;
        }
        for (int i = 0; i < MaxBatch; i++)
        {
            _sendVec[i].Header.Name = _sendSockaddr;
            _sendVec[i].Header.Iov = &_sendIov[i];
            _sendVec[i].Header.IovLen = 1;
        }
    }

    internal static StreamCoreLinuxSharedUdp? TryCreate(Socket socket, StreamCoreUdpServerOptions options, StreamCoreUdpCounters counters)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(counters);
        if (!options.EnableLinuxUdpFastPath) return null;
        if (!OperatingSystem.IsLinux() || !LinuxSharedUdpNative.AbiSupported) return null;
        bool enableUdpOffload = options.EnableLinuxUdpOffload;
        try
        {
            if (!NativeLibrary.TryLoad("libc", out IntPtr libc)) return null;
            try
            {
                if (!NativeLibrary.TryGetExport(libc, "recvmmsg", out _) || !NativeLibrary.TryGetExport(libc, "sendmmsg", out _))
                    return null;
                if (enableUdpOffload && (!NativeLibrary.TryGetExport(libc, "sendmsg", out _) || !NativeLibrary.TryGetExport(libc, "setsockopt", out _)))
                    enableUdpOffload = false;
            }
            finally { NativeLibrary.Free(libc); }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException)
        {
            return null;
        }
        try
        {
            return new StreamCoreLinuxSharedUdp(socket, enableUdpOffload, counters);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException or InvalidOperationException or IOException or SocketException)
        {
            return null;
        }
    }

    internal int ReceiveBatch()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        for (int i = 0; i < _receiveBatchCount; i++)
        {
            _recvVec[i].Header.Flags = 0;
            _recvVec[i].Header.NameLen = SockaddrStorageBytes;
            _recvVec[i].Header.ControlLen = ControlBufferBytes;
            _recvVec[i].MsgLen = 0;
            new Span<byte>(_recvControl + (long)i * ControlBufferBytes, ControlBufferBytes).Clear();
        }
        while (true)
        {
            int n = LinuxSharedUdpNative.Recvmmsg(_fd, _recvVec, (uint)_receiveBatchCount, LinuxSharedUdpNative.MSG_DONTWAIT, null);
            Interlocked.Increment(ref _counters.UdpRecvmmsgCalls);
            if (n > 0)
            {
                for (int i = 0; i < n; i++)
                {
                    _recvLengths[i] = (int)_recvVec[i].MsgLen;
                    int flags = _recvVec[i].Header.Flags;
                    // MSG_CTRUNC can hide UDP_GRO metadata; never hand a coalesced payload to the demux as
                    // if it were one datagram when the ancillary data did not fit.
                    _recvTruncated[i] = (flags & (LinuxSharedUdpNative.MSG_TRUNC | LinuxSharedUdpNative.MSG_CTRUNC)) != 0;
                    _recvGso[i] = 0;
                    if (_groEnabled && !_recvTruncated[i] && (flags & LinuxSharedUdpNative.MSG_CTRUNC) == 0)
                        ParseGso(i);
                }
                return n;
            }
            if (n == 0) return 0;
            int errno = Marshal.GetLastPInvokeError();
            if (errno == LinuxSharedUdpNative.EINTR) continue;
            if (errno == LinuxSharedUdpNative.EAGAIN) return 0;
            if (errno == LinuxSharedUdpNative.ECONNREFUSED) throw new SocketException((int)SocketError.ConnectionRefused);
            throw new IOException("recvmmsg failed: errno=" + errno + " (" + Marshal.GetPInvokeErrorMessage(errno) + ")");
        }
    }

    private void ParseGso(int index)
    {
        int controlLength = (int)_recvVec[index].Header.ControlLen;
        if (controlLength > ControlBufferBytes) controlLength = ControlBufferBytes;
        byte* control = _recvControl + (long)index * ControlBufferBytes;
        int cursor = 0;
        while (cursor + 16 <= controlLength)
        {
            LinuxSharedUdpNative.Cmsghdr* cmsg = (LinuxSharedUdpNative.Cmsghdr*)(control + cursor);
            nuint len = cmsg->Len;
            if (len < 16 || (long)cursor + (long)len > controlLength) break;
            if (cmsg->Level == LinuxSharedUdpNative.SOL_UDP && cmsg->Type == LinuxSharedUdpNative.UDP_GRO && len >= 18)
            {
                int gso = *(ushort*)(control + cursor + 16);
                if (gso > 0 && gso < _recvLengths[index])
                {
                    _recvGso[index] = gso;
                    int extra = (_recvLengths[index] + gso - 1) / gso - 1;
                    if (extra > 0) Interlocked.Add(ref _counters.UdpGroDatagrams, extra);
                }
                break;
            }
            cursor += (int)((len + 7) & ~(nuint)7);
        }
    }

    internal ReadOnlySpan<byte> ReceivedSpan(int index, out int length)
    {
        length = 0;
        if ((uint)index >= (uint)_receiveBatchCount || _recvTruncated[index] || _recvLengths[index] <= 0) return default;
        length = _recvLengths[index];
        return new ReadOnlySpan<byte>(_recvBuffer + (long)index * MaxReceivePayloadBytes, length);
    }

    internal bool ReceivedTruncated(int index) => _recvTruncated[index];

    internal int ReceivedSegmentCount(int index)
    {
        int length = _recvLengths[index];
        int gso = _recvGso[index];
        if (length <= 0 || _recvTruncated[index]) return 0;
        return gso > 0 && gso < length ? (length + gso - 1) / gso : 1;
    }

    internal ReadOnlySpan<byte> ReceivedSegmentSpan(int index, int segment, out int length)
    {
        length = 0;
        if ((uint)index >= (uint)_receiveBatchCount || _recvTruncated[index] || segment < 0) return default;
        int total = _recvLengths[index];
        if (total <= 0) return default;
        int gso = _recvGso[index];
        if (gso > 0 && gso < total)
        {
            long offset = (long)segment * gso;
            if (offset >= total) return default;
            length = (int)Math.Min(gso, total - offset);
            return new ReadOnlySpan<byte>(_recvBuffer + (long)index * MaxReceivePayloadBytes + offset, length);
        }
        if (segment != 0) return default;
        length = total;
        return new ReadOnlySpan<byte>(_recvBuffer + (long)index * MaxReceivePayloadBytes, length);
    }

    internal bool TryGetRemoteEndPoint(int index, out IPEndPoint? endPoint)
    {
        endPoint = null;
        if ((uint)index >= (uint)_receiveBatchCount) return false;
        byte* pointer = _recvNames + (long)index * SockaddrStorageBytes;
        ReadOnlySpan<byte> raw = new ReadOnlySpan<byte>(pointer, SockaddrStorageBytes);
        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(raw[..2]);
        ushort port = BinaryPrimitives.ReadUInt16BigEndian(raw.Slice(2, 2));
        if (family == LinuxSharedUdpNative.AF_INET)
        {
            endPoint = new IPEndPoint(new IPAddress(raw.Slice(4, 4)), port);
            return true;
        }
        if (family == LinuxSharedUdpNative.AF_INET6)
        {
            Span<byte> addressBytes = stackalloc byte[16];
            raw.Slice(8, 16).CopyTo(addressBytes);
            uint scopeId = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(24, 4));
            endPoint = new IPEndPoint(new IPAddress(addressBytes, scopeId), port);
            return true;
        }
        return false;
    }

    internal int SendBatch(IPEndPoint remoteEndPoint, IReadOnlyList<OutboundDatagramSegment> datagrams)
    {
        lock (_sendGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ArgumentNullException.ThrowIfNull(remoteEndPoint);
            int count = datagrams.Count;
            if (count == 0) return 0;
            if (count > MaxBatch) throw new ArgumentOutOfRangeException(nameof(datagrams));
            int addressLength = WriteSockaddr(_sendSockaddr, remoteEndPoint);
            int cursor = 0;
            int firstLength = datagrams[0].Length;
            bool sameLength = true;
            for (int i = 0; i < count; i++)
            {
                byte[] buffer = datagrams[i].Buffer;
                int length = datagrams[i].Length;
                if (length < 1 || length > MaxSendPayloadBytes || length > buffer.Length)
                    throw new StreamCoreUdpBatchSendException("Datagram length is outside the shared UDP fast-path staging limit.", i);
                if (i > 0 && length != firstLength) sameLength = false;
                buffer.AsSpan(0, length).CopyTo(new Span<byte>(_sendBuffer + cursor, length));
                _sendLengths[i] = length;
                _sendIov[i].Base = _sendBuffer + cursor;
                _sendIov[i].Length = (nuint)length;
                _sendVec[i].Header.NameLen = (uint)addressLength;
                _sendVec[i].Header.Control = null;
                _sendVec[i].Header.ControlLen = 0;
                _sendVec[i].Header.Flags = 0;
                _sendVec[i].MsgLen = 0;
                cursor += length;
            }
            if (_gsoEnabled && count >= 2 && sameLength && firstLength <= ushort.MaxValue
                && count <= MaxGsoSegments && (long)count * firstLength <= MaxGsoPayloadBytes)
            {
                int next = TrySendGso(count, firstLength, addressLength);
                if (next >= 0) return next;
            }
            return SendMmsg(count);
        }
    }

    private int TrySendGso(int count, int segmentLength, int addressLength)
    {
        long total = (long)count * segmentLength;
        if (total > int.MaxValue) return -1;
        byte* ctrl = _sendControl;
        new Span<byte>(ctrl, ControlBufferBytes).Clear();
        LinuxSharedUdpNative.Cmsghdr* cmsg = (LinuxSharedUdpNative.Cmsghdr*)ctrl;
        cmsg->Len = 18;
        cmsg->Level = LinuxSharedUdpNative.SOL_UDP;
        cmsg->Type = LinuxSharedUdpNative.UDP_SEGMENT;
        *(ushort*)(ctrl + 16) = (ushort)segmentLength;
        LinuxSharedUdpNative.MsgHdr header = default;
        header.Name = _sendSockaddr;
        header.NameLen = (uint)addressLength;
        LinuxSharedUdpNative.IoVec* iov = &_sendIov[0];
        header.Iov = iov;
        header.IovLen = 1;
        header.Control = ctrl;
        header.ControlLen = 24;
        header.Flags = 0;
        nuint originalLength = iov->Length;
        iov->Length = (nuint)total;
        long startTicks = Stopwatch.GetTimestamp();
        long frequency = Stopwatch.Frequency;
        int retries = 0;
        try
        {
            while (true)
            {
                nint result = LinuxSharedUdpNative.Sendmsg(_fd, &header, LinuxSharedUdpNative.MSG_DONTWAIT);
                Interlocked.Increment(ref _counters.UdpGsoSendmsgCalls);
                if (result == (nint)total) return count;
                if (result < 0)
                {
                    int errno = Marshal.GetLastPInvokeError();
                    if (errno == LinuxSharedUdpNative.EINTR) continue;
                    if (errno == LinuxSharedUdpNative.EAGAIN || errno == LinuxSharedUdpNative.ENOBUFS)
                    {
                        retries++;
                        double elapsedMs = (Stopwatch.GetTimestamp() - startTicks) * 1000.0 / frequency;
                        if (retries > MaxBackpressureRetries || elapsedMs >= BackpressureTimeoutMs)
                            throw new StreamCoreUdpBatchSendException($"sendmsg(UDP_SEGMENT) backpressure timeout after {retries} retries and {elapsedMs:F1} ms; sent 0/{count} datagrams.", 0);
                        WaitForBackpressure(retries);
                        continue;
                    }
                    if (errno is LinuxSharedUdpNative.EINVAL or LinuxSharedUdpNative.EMSGSIZE or LinuxSharedUdpNative.ENOPROTOOPT or LinuxSharedUdpNative.EOPNOTSUPP or LinuxSharedUdpNative.ENOSYS)
                    {
                        _gsoEnabled = false;
                        Interlocked.Increment(ref _counters.UdpOffloadFallbacks);
                        return -1;
                    }
                    throw new StreamCoreUdpBatchSendException($"sendmsg(UDP_SEGMENT) failed: errno={errno} ({Marshal.GetPInvokeErrorMessage(errno)}); sent 0/{count} datagrams.", 0);
                }
                int datagrams = (int)(result / segmentLength);
                throw new StreamCoreUdpBatchSendException($"sendmsg(UDP_SEGMENT) returned {result}/{total} bytes; sent {datagrams}/{count} datagrams.", datagrams);
            }
        }
        finally
        {
            iov->Length = originalLength;
        }
    }

    private int SendMmsg(int count)
    {
        int sent = 0;
        int retries = 0;
        long startTicks = Stopwatch.GetTimestamp();
        long frequency = Stopwatch.Frequency;
        while (sent < count)
        {
            int n = LinuxSharedUdpNative.Sendmmsg(_fd, _sendVec + sent, (uint)(count - sent), LinuxSharedUdpNative.MSG_DONTWAIT);
            Interlocked.Increment(ref _counters.UdpSendmmsgCalls);
            if (n > 0)
            {
                sent += n;
                continue;
            }
            if (n == 0)
                throw new StreamCoreUdpBatchSendException($"sendmmsg returned 0 after sending {sent}/{count} datagrams.", sent);
            int errno = Marshal.GetLastPInvokeError();
            if (errno == LinuxSharedUdpNative.EINTR) continue;
            if (errno == LinuxSharedUdpNative.EAGAIN || errno == LinuxSharedUdpNative.ENOBUFS)
            {
                retries++;
                double elapsedMs = (Stopwatch.GetTimestamp() - startTicks) * 1000.0 / frequency;
                if (retries > MaxBackpressureRetries || elapsedMs >= BackpressureTimeoutMs)
                    throw new StreamCoreUdpBatchSendException($"sendmmsg backpressure timeout after {retries} retries and {elapsedMs:F1} ms; sent {sent}/{count} datagrams.", sent);
                WaitForBackpressure(retries);
                continue;
            }
            throw new StreamCoreUdpBatchSendException($"sendmmsg failed: errno={errno} ({Marshal.GetPInvokeErrorMessage(errno)}) after sending {sent}/{count} datagrams.", sent);
        }
        return sent;
    }

    private static void WaitForBackpressure(int retry)
    {
        if (retry <= 8) Thread.SpinWait(32);
        else if ((retry & 31) == 0) Thread.Sleep(0);
        else Thread.SpinWait(16);
    }

    private static int WriteSockaddr(byte* destination, IPEndPoint remoteEndPoint)
    {
        Span<byte> raw = new Span<byte>(destination, SockaddrStorageBytes);
        raw.Clear();
        Span<byte> addressBytes = stackalloc byte[16];
        IPAddress address = remoteEndPoint.Address;
        if (!address.TryWriteBytes(addressBytes, out int length))
            throw new ArgumentException("Unsupported remote address.", nameof(remoteEndPoint));
        if (address.AddressFamily == AddressFamily.InterNetwork && length == 4)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(raw[..2], LinuxSharedUdpNative.AF_INET);
            BinaryPrimitives.WriteUInt16BigEndian(raw.Slice(2, 2), checked((ushort)remoteEndPoint.Port));
            addressBytes[..4].CopyTo(raw.Slice(4, 4));
            return 16;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && length == 16)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(raw[..2], LinuxSharedUdpNative.AF_INET6);
            BinaryPrimitives.WriteUInt16BigEndian(raw.Slice(2, 2), checked((ushort)remoteEndPoint.Port));
            addressBytes.CopyTo(raw.Slice(8, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(raw.Slice(24, 4), (uint)address.ScopeId);
            return 28;
        }
        throw new ArgumentException("Only IPv4 and IPv6 remotes are supported.", nameof(remoteEndPoint));
    }

    public void Dispose()
    {
        lock (_sendGate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_recvBuffer != null) { NativeMemory.Free(_recvBuffer); _recvBuffer = null; }
            if (_recvControl != null) { NativeMemory.Free(_recvControl); _recvControl = null; }
            if (_recvNames != null) { NativeMemory.Free(_recvNames); _recvNames = null; }
            if (_recvIov != null) { NativeMemory.Free(_recvIov); _recvIov = null; }
            if (_recvVec != null) { NativeMemory.Free(_recvVec); _recvVec = null; }
            if (_sendBuffer != null) { NativeMemory.Free(_sendBuffer); _sendBuffer = null; }
            if (_sendSockaddr != null) { NativeMemory.Free(_sendSockaddr); _sendSockaddr = null; }
            if (_sendControl != null) { NativeMemory.Free(_sendControl); _sendControl = null; }
            if (_sendIov != null) { NativeMemory.Free(_sendIov); _sendIov = null; }
            if (_sendVec != null) { NativeMemory.Free(_sendVec); _sendVec = null; }
        }
    }
}
