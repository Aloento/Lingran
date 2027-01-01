using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Lingran.Entry;

/// <summary>Per-process counters for the SOCKS5 UDP relay; read by the opt-in QuicStreams telemetry sampler.</summary>
internal static class UdpRelayTelemetryCounters
{
    internal static long AssociationsStarted;
    internal static long AssociationsActive;
    internal static long DatagramsFromClient;
    internal static long BytesFromClient;
    internal static long DatagramsToClient;
    internal static long BytesToClient;
    internal static long SourceRejected;
    internal static long MalformedDropped;
    internal static long OversizeDropped;
    internal static long HeaderCacheHits;
    internal static long HeaderCacheMisses;
    internal static long FlowDispatches;
    internal static long FlowFailures;
    internal static long RelaysClosed;
    internal static long RecvErrors;
    internal static long SendErrors;
    internal static long LinuxBatchAssociations;
    internal static long LinuxBatchActive;
    internal static long LinuxBatchRecvCalls;
    internal static long LinuxBatchRecvDatagrams;
    internal static long LinuxBatchRecvTimeouts;
    internal static long LinuxBatchSendCalls;
    internal static long LinuxBatchSendDatagrams;
    internal static long LinuxBatchSendBackpressureTimeouts;
    internal static long LinuxBatchFallbacks;
    internal static long RawCleanupTimeouts;
    internal static long LinuxBatchAbandoned;
    internal static long PendingQueueDrops;
}

internal readonly struct UdpRelayEndpointKey : IEquatable<UdpRelayEndpointKey>
{
    internal UdpRelayEndpointKey(ushort family, ushort port, uint scopeId, int addressLength, ulong address0, ulong address1)
    {
        Family = family;
        Port = port;
        ScopeId = scopeId;
        AddressLength = addressLength;
        Address0 = address0;
        Address1 = address1;
    }

    internal ushort Family { get; }
    internal ushort Port { get; }
    internal uint ScopeId { get; }
    internal int AddressLength { get; }
    internal ulong Address0 { get; }
    internal ulong Address1 { get; }

    internal static UdpRelayEndpointKey FromEndPoint(IPEndPoint endpoint)
    {
        IPAddress address = EntrySourceAcl.Normalize(endpoint.Address);
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int length)) return default;
        return FromBytes(address.AddressFamily == AddressFamily.InterNetwork ? (ushort)2 : (ushort)10,
            (ushort)endpoint.Port, address.AddressFamily == AddressFamily.InterNetworkV6 ? (uint)address.ScopeId : 0u,
            bytes[..length]);
    }

    internal static bool TryRead(ReadOnlySpan<byte> raw, out UdpRelayEndpointKey key)
    {
        key = default;
        if (raw.Length < 16) return false;
        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(raw[..2]);
        ushort port = BinaryPrimitives.ReadUInt16BigEndian(raw.Slice(2, 2));
        if (family == 2)
        {
            key = FromBytes(2, port, 0, raw.Slice(4, 4));
            return true;
        }
        if (family == 10)
        {
            if (raw.Length < 28) return false;
            uint scope = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(24, 4));
            key = FromBytes(10, port, scope, raw.Slice(8, 16));
            return true;
        }
        return false;
    }

    private static UdpRelayEndpointKey FromBytes(ushort family, ushort port, uint scopeId, ReadOnlySpan<byte> address)
    {
        // Match EntrySourceAcl.Normalize: an IPv4-mapped IPv6 address is the same peer as its IPv4 form.
        if (family == 10 && address.Length == 16 && address[..10].IndexOfAnyExcept((byte)0) < 0
            && address[10] == 0xff && address[11] == 0xff)
        {
            Span<byte> mapped = stackalloc byte[4];
            address.Slice(12, 4).CopyTo(mapped);
            return FromBytes(2, port, 0, mapped);
        }
        ulong a0 = 0;
        ulong a1 = 0;
        if (address.Length >= 8)
        {
            a0 = BinaryPrimitives.ReadUInt64BigEndian(address[..8]);
            if (address.Length > 8) a1 = BinaryPrimitives.ReadUInt64BigEndian(address[8..16]);
        }
        else
        {
            Span<byte> padded = stackalloc byte[8];
            address.CopyTo(padded);
            a0 = BinaryPrimitives.ReadUInt64BigEndian(padded);
        }
        return new UdpRelayEndpointKey(family, port, scopeId, address.Length, a0, a1);
    }

    internal bool SameAddress(UdpRelayEndpointKey other)
        => Family == other.Family && AddressLength == other.AddressLength && Address0 == other.Address0 && Address1 == other.Address1 && ScopeId == other.ScopeId;

    internal bool MatchesPeer(UdpRelayEndpointKey peer, int requestedPort)
        => SameAddress(peer) && (requestedPort == 0 || Port == requestedPort);

    public bool Equals(UdpRelayEndpointKey other) => SameAddress(other) && Port == other.Port;
    public override bool Equals(object? obj) => obj is UdpRelayEndpointKey other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Family, Port, ScopeId, Address0, Address1, AddressLength);

    internal IPEndPoint ToEndPoint()
    {
        Span<byte> bytes = stackalloc byte[16];
        if (AddressLength == 4)
        {
            BinaryPrimitives.WriteUInt32BigEndian(bytes[..4], (uint)(Address0 >> 32));
            return new IPEndPoint(new IPAddress(bytes[..4]), Port);
        }
        BinaryPrimitives.WriteUInt64BigEndian(bytes[..8], Address0);
        BinaryPrimitives.WriteUInt64BigEndian(bytes[8..16], Address1);
        return new IPEndPoint(new IPAddress(bytes, ScopeId), Port);
    }
}

internal static class UdpRelaySockaddr
{
    internal static int Write(Span<byte> destination, IPEndPoint endpoint)
    {
        if (destination.Length < 28) throw new ArgumentException("sockaddr storage must be at least 28 bytes", nameof(destination));
        destination[..28].Clear();
        IPAddress address = EntrySourceAcl.Normalize(endpoint.Address);
        Span<byte> raw = stackalloc byte[16];
        if (!address.TryWriteBytes(raw, out int length)) throw new ArgumentException("unsupported endpoint address family", nameof(endpoint));
        if (address.AddressFamily == AddressFamily.InterNetwork && length == 4)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(destination[..2], 2);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2, 2), (ushort)endpoint.Port);
            raw[..4].CopyTo(destination.Slice(4, 4));
            return 16;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && length == 16)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(destination[..2], 10);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2, 2), (ushort)endpoint.Port);
            raw[..16].CopyTo(destination.Slice(8, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(24, 4), (uint)address.ScopeId);
            return 28;
        }
        throw new ArgumentException("unsupported endpoint address family", nameof(endpoint));
    }
}

internal static unsafe class LinuxUdpRelayNative
{
    internal const int EINTR = 4;
    internal const int EAGAIN = 11;
    internal const int ENOBUFS = 105;
    internal const int ECONNREFUSED = 111;
    internal const int MSG_WAITFORONE = 0x10000;
    internal const int MSG_DONTWAIT = 0x40;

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

    [DllImport("libc", EntryPoint = "sendmmsg", SetLastError = true)]
    internal static extern int Sendmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags);

    [DllImport("libc", EntryPoint = "recvmmsg", SetLastError = true)]
    internal static extern int Recvmmsg(int fd, Mmsghdr* msgvec, uint vlen, int flags, void* timeout);

    internal static bool AbiSupported => sizeof(IoVec) == 16 && sizeof(MsgHdr) == 56 && sizeof(Mmsghdr) == 64;

    internal static bool SymbolsAvailable()
    {
        try
        {
            if (!NativeLibrary.TryLoad("libc", out IntPtr libc)) return false;
            try
            {
                return NativeLibrary.TryGetExport(libc, "sendmmsg", out _) && NativeLibrary.TryGetExport(libc, "recvmmsg", out _);
            }
            finally { NativeLibrary.Free(libc); }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException)
        {
            return false;
        }
    }
}

/// <summary>
/// Linux sendmmsg/recvmmsg relay batch for one unconnected SOCKS5 UDP association. Receive stores the kernel
/// source sockaddr beside each preallocated slot and send uses one pinned destination sockaddr. Every call is
/// ABI-checked at creation; non-Linux hosts, missing libc exports, or a exceeded global receiver budget return
/// null and the association keeps the managed SocketAsyncEventArgs path unchanged.
/// </summary>
internal sealed unsafe class LinuxUdpRelayBatch : IDisposable
{
    internal const int BatchSize = 16;
    internal const int ReceiveTimeoutMs = 100;
    internal const int SendBackpressureTimeoutMs = 100;
    internal const int PumpDrainTimeoutMs = 2000;
    private const int MaxActive = 64;
    private static int s_active;

    private readonly int _fd;
    private readonly int _stride;
    private byte* _recvBuffer;
    private byte* _sendBuffer;
    private LinuxUdpRelayNative.IoVec* _recvIov;
    private LinuxUdpRelayNative.IoVec* _sendIov;
    private LinuxUdpRelayNative.Mmsghdr* _recvVec;
    private LinuxUdpRelayNative.Mmsghdr* _sendVec;
    private byte* _recvNames;
    private byte* _sendName;
    private readonly int[] _recvLengths = new int[BatchSize];
    private readonly int[] _recvNameLengths = new int[BatchSize];
    private readonly byte[] _recvNameBytes = new byte[BatchSize * 28];
    private bool _disposed;

    private LinuxUdpRelayBatch(Socket socket, int fd, int maxDatagramBytes)
    {
        _fd = fd;
        _stride = Math.Clamp(maxDatagramBytes + 1, 2048, 65536);
        _recvBuffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)BatchSize * _stride));
        _sendBuffer = (byte*)NativeMemory.AllocZeroed((nuint)((long)BatchSize * _stride));
        _recvIov = (LinuxUdpRelayNative.IoVec*)NativeMemory.AllocZeroed((nuint)(BatchSize * sizeof(LinuxUdpRelayNative.IoVec)));
        _sendIov = (LinuxUdpRelayNative.IoVec*)NativeMemory.AllocZeroed((nuint)(BatchSize * sizeof(LinuxUdpRelayNative.IoVec)));
        _recvVec = (LinuxUdpRelayNative.Mmsghdr*)NativeMemory.AllocZeroed((nuint)(BatchSize * sizeof(LinuxUdpRelayNative.Mmsghdr)));
        _sendVec = (LinuxUdpRelayNative.Mmsghdr*)NativeMemory.AllocZeroed((nuint)(BatchSize * sizeof(LinuxUdpRelayNative.Mmsghdr)));
        _recvNames = (byte*)NativeMemory.AllocZeroed((nuint)(BatchSize * 28));
        _sendName = (byte*)NativeMemory.AllocZeroed(28);
        for (int i = 0; i < BatchSize; i++)
        {
            _recvIov[i].Base = _recvBuffer + (long)i * _stride;
            _recvIov[i].Length = (nuint)_stride;
            _recvVec[i].Header.Name = _recvNames + (long)i * 28;
            _recvVec[i].Header.NameLen = 28;
            _recvVec[i].Header.Iov = &_recvIov[i];
            _recvVec[i].Header.IovLen = 1;
            _sendIov[i].Base = _sendBuffer + (long)i * _stride;
            _sendIov[i].Length = (nuint)_stride;
            _sendVec[i].Header.Iov = &_sendIov[i];
            _sendVec[i].Header.IovLen = 1;
        }
    }

    internal object SendGate { get; } = new();

    internal int Stride => _stride;

    internal static LinuxUdpRelayBatch? TryCreate(Socket socket, int maxDatagramBytes)
    {
        if (!OperatingSystem.IsLinux() || !LinuxUdpRelayNative.AbiSupported || !LinuxUdpRelayNative.SymbolsAvailable()) return null;
        int active = Interlocked.Increment(ref s_active);
        if (active > MaxActive)
        {
            Interlocked.Decrement(ref s_active);
            return null;
        }
        try
        {
            int fd = (int)socket.Handle;
            if (fd < 0) throw new InvalidOperationException("Socket handle is not an open file descriptor.");
            var batch = new LinuxUdpRelayBatch(socket, fd, maxDatagramBytes);
            Interlocked.Increment(ref UdpRelayTelemetryCounters.LinuxBatchAssociations);
            Interlocked.Increment(ref UdpRelayTelemetryCounters.LinuxBatchActive);
            return batch;
        }
        catch
        {
            Interlocked.Decrement(ref s_active);
            throw;
        }
    }

    internal void ConfigureSendDestination(IPEndPoint endpoint)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(LinuxUdpRelayBatch));
        Span<byte> raw = new Span<byte>(_sendName, 28);
        int length = UdpRelaySockaddr.Write(raw, endpoint);
        for (int i = 0; i < BatchSize; i++)
        {
            _sendVec[i].Header.Name = _sendName;
            _sendVec[i].Header.NameLen = (uint)length;
            _sendVec[i].Header.Flags = 0;
            _sendVec[i].Header.Control = null;
            _sendVec[i].Header.ControlLen = 0;
        }
    }

    /// <summary>Bounded EINTR retry decision shared by ReceiveBatch and unit tests.</summary>
    internal static bool ShouldRetryReceiveError(int errno, long nowMs, long deadlineMs, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (nowMs >= deadlineMs) return false;
        return errno == LinuxUdpRelayNative.EINTR;
    }

    internal int ReceiveBatch(CancellationToken cancellationToken = default)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(LinuxUdpRelayBatch));
        cancellationToken.ThrowIfCancellationRequested();
        long deadline = Environment.TickCount64 + ReceiveTimeoutMs;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            for (int i = 0; i < BatchSize; i++)
            {
                _recvIov[i].Length = (nuint)_stride;
                _recvVec[i].Header.Name = _recvNames + (long)i * 28;
                _recvVec[i].Header.NameLen = 28;
                _recvVec[i].Header.Flags = 0;
                _recvVec[i].Header.Control = null;
                _recvVec[i].Header.ControlLen = 0;
                _recvVec[i].MsgLen = 0;
            }
            int n = LinuxUdpRelayNative.Recvmmsg(_fd, _recvVec, BatchSize, LinuxUdpRelayNative.MSG_WAITFORONE, null);
            if (n > 0)
            {
                for (int i = 0; i < n; i++)
                {
                    _recvLengths[i] = (int)_recvVec[i].MsgLen;
                    _recvNameLengths[i] = (int)_recvVec[i].Header.NameLen;
                    int nameLength = Math.Min(_recvNameLengths[i], 28);
                    if (nameLength > 0)
                        new ReadOnlySpan<byte>(_recvNames + (long)i * 28, nameLength).CopyTo(_recvNameBytes.AsSpan(i * 28, nameLength));
                }
                Interlocked.Increment(ref UdpRelayTelemetryCounters.LinuxBatchRecvCalls);
                Interlocked.Add(ref UdpRelayTelemetryCounters.LinuxBatchRecvDatagrams, n);
                return n;
            }
            int errno = Marshal.GetLastPInvokeError();
            if (n < 0 && ShouldRetryReceiveError(errno, Environment.TickCount64, deadline, cancellationToken)) continue;
            if (n == 0 || (n < 0 && (errno == LinuxUdpRelayNative.EAGAIN || errno == LinuxUdpRelayNative.EINTR)))
            {
                // EINTR retries share ReceiveTimeoutMs; after the deadline treat it as a bounded timeout.
                Interlocked.Increment(ref UdpRelayTelemetryCounters.LinuxBatchRecvTimeouts);
                return 0;
            }
            if (n < 0 && errno == LinuxUdpRelayNative.ECONNREFUSED) return 0;
            Interlocked.Increment(ref UdpRelayTelemetryCounters.RecvErrors);
            throw new IOException("recvmmsg on the SOCKS5 UDP relay socket failed: errno=" + errno + " (" + Marshal.GetPInvokeErrorMessage(errno) + ")");
        }
    }

    internal ReadOnlySpan<byte> ReceivedSpan(int index, out UdpRelayEndpointKey remote, out int nameLength)
    {
        if ((uint)index >= (uint)BatchSize) throw new ArgumentOutOfRangeException(nameof(index));
        nameLength = Math.Min(_recvNameLengths[index], 28);
        if (!UdpRelayEndpointKey.TryRead(_recvNameBytes.AsSpan(index * 28, nameLength), out remote)) remote = default;
        return new ReadOnlySpan<byte>(_recvBuffer + (long)index * _stride, _recvLengths[index]);
    }

    internal bool RemoteKeyValid(int index) => _recvNameLengths[index] >= 16 && UdpRelayEndpointKey.TryRead(_recvNameBytes.AsSpan(index * 28, Math.Min(_recvNameLengths[index], 28)), out _);

    internal Span<byte> SendSlot(int index)
    {
        if ((uint)index >= (uint)BatchSize) throw new ArgumentOutOfRangeException(nameof(index));
        return new Span<byte>(_sendBuffer + (long)index * _stride, _stride);
    }

    internal void SetSendLength(int index, int length)
    {
        if ((uint)index >= (uint)BatchSize) throw new ArgumentOutOfRangeException(nameof(index));
        if (length < 1 || length > _stride) throw new ArgumentOutOfRangeException(nameof(length));
        _sendIov[index].Length = (nuint)length;
    }

    /// <summary>
    /// Bounded retry decision shared by the Linux batch send loop and unit tests. Retryable transient errors
    /// are only retried before the deadline; cancellation always throws before a retry.
    /// </summary>
    internal static bool ShouldRetrySendError(int errno, long nowMs, long deadlineMs, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (nowMs >= deadlineMs) return false;
        return errno == LinuxUdpRelayNative.EINTR || errno == LinuxUdpRelayNative.EAGAIN || errno == LinuxUdpRelayNative.ENOBUFS;
    }

    /// <summary>
    /// Sends under the association send gate with MSG_DONTWAIT. EAGAIN/ENOBUFS wait at most
    /// <see cref="SendBackpressureTimeoutMs"/> using cancellation-aware 1 ms waits, then throw so the pump is
    /// retired instead of hanging cleanup. EINTR is retried until the same deadline. Diagnostics count each
    /// datagram exactly once.
    /// </summary>
    internal void SendBatchLocked(int count, CancellationToken cancellationToken)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(LinuxUdpRelayBatch));
        if (count < 1 || count > BatchSize) throw new ArgumentOutOfRangeException(nameof(count));
        cancellationToken.ThrowIfCancellationRequested();
        long deadline = Environment.TickCount64 + SendBackpressureTimeoutMs;
        int offset = 0;
        while (offset < count)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int n = LinuxUdpRelayNative.Sendmmsg(_fd, _sendVec + offset, (uint)(count - offset), LinuxUdpRelayNative.MSG_DONTWAIT);
            Interlocked.Increment(ref UdpRelayTelemetryCounters.LinuxBatchSendCalls);
            if (n > 0)
            {
                offset += n;
                Interlocked.Add(ref UdpRelayTelemetryCounters.LinuxBatchSendDatagrams, n);
                continue;
            }
            int errno = n < 0 ? Marshal.GetLastPInvokeError() : 0;
            if (n < 0 && ShouldRetrySendError(errno, Environment.TickCount64, deadline, cancellationToken))
            {
                if (errno == LinuxUdpRelayNative.EINTR) continue;
                if (cancellationToken.CanBeCanceled)
                {
                    if (cancellationToken.WaitHandle.WaitOne(1)) throw new OperationCanceledException(cancellationToken);
                }
                else
                {
                    Thread.Sleep(1);
                }
                continue;
            }
            if (errno == LinuxUdpRelayNative.EAGAIN || errno == LinuxUdpRelayNative.ENOBUFS)
                Interlocked.Increment(ref UdpRelayTelemetryCounters.LinuxBatchSendBackpressureTimeouts);
            Interlocked.Increment(ref UdpRelayTelemetryCounters.SendErrors);
            throw new IOException("sendmmsg on the SOCKS5 UDP relay socket failed or exceeded the bounded non-blocking retry: n=" + n + " errno=" + errno + " (" + Marshal.GetPInvokeErrorMessage(errno) + ")");
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_recvBuffer != null) { NativeMemory.Free(_recvBuffer); _recvBuffer = null; }
        if (_sendBuffer != null) { NativeMemory.Free(_sendBuffer); _sendBuffer = null; }
        if (_recvIov != null) { NativeMemory.Free(_recvIov); _recvIov = null; }
        if (_sendIov != null) { NativeMemory.Free(_sendIov); _sendIov = null; }
        if (_recvVec != null) { NativeMemory.Free(_recvVec); _recvVec = null; }
        if (_sendVec != null) { NativeMemory.Free(_sendVec); _sendVec = null; }
        if (_recvNames != null) { NativeMemory.Free(_recvNames); _recvNames = null; }
        if (_sendName != null) { NativeMemory.Free(_sendName); _sendName = null; }
        Interlocked.Decrement(ref s_active);
        Interlocked.Decrement(ref UdpRelayTelemetryCounters.LinuxBatchActive);
    }
}
