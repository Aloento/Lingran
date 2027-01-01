using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Lingran.UdpCarrier;

/// <summary>UDP I/O backend for one connected datagram socket. Auto prefers Linux batched syscalls and silently falls back to managed Socket I/O.</summary>
public enum LucUdpIoMode { Auto = 0, Managed = 1, Batch = 2 }

public delegate void LucDatagramHandler(ReadOnlySpan<byte> datagram, long nowUs);

/// <summary>Snapshot of one endpoint's I/O counters (safe to read after Dispose).</summary>
public sealed class LucUdpIoCounters
{
    public string RequestedMode { get; init; } = "auto";
    public string EffectiveMode { get; init; } = "managed-socket";
    public bool NativeBatchUsed { get; init; }
    public int BatchSize { get; init; }
    public long SendCalls { get; init; }
    public long SendMessages { get; init; }
    public long RecvCalls { get; init; }
    public long RecvMessages { get; init; }
    public long PartialSendCalls { get; init; }
    public long SendWouldBlock { get; init; }
    public long SendRetries { get; init; }
    public long SendQueueDrops { get; init; }
    public long TruncatedDatagrams { get; init; }
    public long QueuedSendMessages { get; init; }
    public long SendErrors { get; init; }
    public long RecvErrors { get; init; }
}

/// <summary>
/// Batched UDP transport for a connected, non-blocking datagram socket. The constructor rejects a
/// blocking socket (Socket.Blocking = true) instead of silently changing blocking semantics or risking
/// a blocking receive; the caller owns socket configuration. Linux uses glibc's existing sendmmsg/recvmmsg
/// symbols through NativeLibrary/TryGetExport (no custom native code, no bundled binaries); all other
/// platforms and unsupported ABIs use the managed non-blocking Socket path. Sends are queued by EnqueueSend
/// and flushed in batches with MSG_DONTWAIT; a partial send advances the queue and the remainder is kept
/// for the next flush. EAGAIN/ENOBUFS/WouldBlock never block: they return immediately with the queue
/// preserved. Interrupted (EINTR) and ConnectionReset retries are bounded to MaxInterruptedRetries (8)
/// consecutive errors per call on both native and managed paths; exceeding the bound throws IOException
/// and cancellation is checked before every retry. Dispose frees only this wrapper's native staging memory;
/// the owner still owns and closes the Socket. Instances are safe for one driver thread plus a concurrent
/// Dispose (all entry points lock). The receive handler runs under that lock and must not call Dispose or
/// close the socket.
/// </summary>
public sealed unsafe class LucUdpBatchIo : IDisposable
{
    public const int MaxBatchLimit = 256;
    private const int EINTR = 4;
    private const int EAGAIN = 11;
    private const int ENOBUFS = 105;
    private const int ECONNREFUSED = 111;
    private const int MSG_DONTWAIT = 0x40;
    private const int MSG_TRUNC = 0x20;
    private const int MaxInterruptedRetries = 8;

    [StructLayout(LayoutKind.Sequential)]
    private struct IoVec { public void* Base; public nuint Length; }

    [StructLayout(LayoutKind.Sequential)]
    private struct MsgHdr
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
    private struct Mmsghdr { public MsgHdr Header; public uint MsgLen; }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SendmmsgFn(int fd, Mmsghdr* msgvec, uint vlen, int flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int RecvmmsgFn(int fd, Mmsghdr* msgvec, uint vlen, int flags, void* timeout);

    private sealed class NativeApi
    {
        public SendmmsgFn Send = null!;
        public RecvmmsgFn Recv = null!;
        public string LibraryPath = "";
    }

    private static readonly Lazy<(NativeApi? Api, string Reason)> Native = new(ProbeNative, isThreadSafe: true);

    private static (NativeApi? Api, string Reason) ProbeNative()
    {
        if (!OperatingSystem.IsLinux()) return (null, "sendmmsg/recvmmsg require Linux");
        Architecture arch = RuntimeInformation.ProcessArchitecture;
        if (arch is not (Architecture.X64 or Architecture.Arm64)) return (null, $"unsupported Linux architecture {arch}");
        if (sizeof(IoVec) != 16 || sizeof(MsgHdr) != 56 || sizeof(Mmsghdr) != 64 || sizeof(nuint) != 8)
            return (null, $"unexpected libc msghdr ABI (iov={sizeof(IoVec)}, msghdr={sizeof(MsgHdr)}, mmsghdr={sizeof(Mmsghdr)})");
        foreach (string name in new[] { "libc", "libc.so.6" })
        {
            if (!NativeLibrary.TryLoad(name, out IntPtr handle)) continue;
            try
            {
                if (!NativeLibrary.TryGetExport(handle, "sendmmsg", out IntPtr sendPtr) ||
                    !NativeLibrary.TryGetExport(handle, "recvmmsg", out IntPtr recvPtr))
                {
                    continue;
                }
                return (new NativeApi
                {
                    Send = Marshal.GetDelegateForFunctionPointer<SendmmsgFn>(sendPtr),
                    Recv = Marshal.GetDelegateForFunctionPointer<RecvmmsgFn>(recvPtr),
                    LibraryPath = name,
                }, "");
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException)
            {
                // Try the next libc soname; fall through to managed I/O if none works.
            }
        }
        return (null, "libc does not export sendmmsg/recvmmsg");
    }

    /// <summary>True on Linux x64/arm64 when libc exports both batched symbols and the msghdr layout matches.</summary>
    public static bool IsNativeBatchAvailable => Native.Value.Api != null;
    /// <summary>Human-readable reason when native batching is unavailable; empty when available.</summary>
    public static string NativeBatchUnavailableReason => Native.Value.Reason;

    private readonly Socket _socket;
    private readonly LucUdpIoMode _requestedMode;
    private readonly bool _native;
    private readonly int _fd;
    private readonly int _maxBatch;
    private readonly int _maxDatagramBytes;
    private readonly int _sendQueueCapacity;
    private readonly byte[][] _sendSlots;
    private readonly int[] _sendLengths;
    private readonly byte[] _managedRecvBuffer;
    private readonly Func<byte[], int, int, SocketFlags, int>? _managedSend;
    private readonly Func<byte[], int, int, SocketFlags, int>? _managedReceive;
    private readonly Func<byte[], int, int, SocketFlags, int> _defaultSend;
    private readonly Func<byte[], int, int, SocketFlags, int> _defaultReceive;
    private int _sendHead;
    private int _sendCount;

    private Mmsghdr* _sendVec;
    private Mmsghdr* _recvVec;
    private IoVec* _sendIov;
    private IoVec* _recvIov;
    private byte* _sendStage;
    private byte* _recvStage;
    private bool _disposed;

    private long _sendCalls;
    private long _sendMessages;
    private long _recvCalls;
    private long _recvMessages;
    private long _partialSendCalls;
    private long _sendWouldBlock;
    private long _sendRetries;
    private long _sendQueueDrops;
    private long _truncated;
    private long _sendErrors;
    private long _recvErrors;

    public LucUdpBatchIo(Socket socket, LucUdpIoMode mode = LucUdpIoMode.Auto, int maxBatch = 64, int maxDatagramBytes = 2048, int sendQueueCapacity = 1024)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (socket.SocketType != SocketType.Dgram) throw new ArgumentException("LucUdpBatchIo requires a datagram socket.", nameof(socket));
        if (!socket.Connected) throw new ArgumentException("LucUdpBatchIo requires a connected datagram socket.", nameof(socket));
        if (socket.Blocking) throw new ArgumentException("LucUdpBatchIo requires a non-blocking socket (Blocking = false); the owner must configure the socket before constructing the wrapper.", nameof(socket));
        if (maxBatch is < 1 or > MaxBatchLimit) throw new ArgumentOutOfRangeException(nameof(maxBatch), $"maxBatch must be 1..{MaxBatchLimit}.");
        if (maxDatagramBytes is < 64 or > 65535) throw new ArgumentOutOfRangeException(nameof(maxDatagramBytes), "maxDatagramBytes must be 64..65535.");
        if (sendQueueCapacity is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(sendQueueCapacity), "sendQueueCapacity must be 1..65536.");
        NativeApi? api = Native.Value.Api;
        if (mode == LucUdpIoMode.Batch && api == null) throw new PlatformNotSupportedException("LUC batch UDP I/O unavailable: " + Native.Value.Reason);
        _socket = socket;
        // Cache the instance method-group conversions once. Evaluating `_socket.Send` /
        // `_socket.Receive` inside the hot flush/receive loops allocates a fresh delegate on
        // every call (a delegate cannot be shared across instance targets by the compiler).
        _defaultSend = socket.Send;
        _defaultReceive = socket.Receive;
        _requestedMode = mode;
        _native = mode != LucUdpIoMode.Managed && api != null;
        _fd = (int)socket.Handle;
        _maxBatch = maxBatch;
        _maxDatagramBytes = maxDatagramBytes;
        _sendQueueCapacity = sendQueueCapacity;
        _sendSlots = new byte[sendQueueCapacity][];
        _sendLengths = new int[sendQueueCapacity];
        _managedRecvBuffer = new byte[maxDatagramBytes];
        if (_native)
        {
            nuint stage = (nuint)maxBatch * (nuint)maxDatagramBytes;
            _sendVec = (Mmsghdr*)NativeMemory.AllocZeroed((nuint)(sizeof(Mmsghdr) * maxBatch));
            _recvVec = (Mmsghdr*)NativeMemory.AllocZeroed((nuint)(sizeof(Mmsghdr) * maxBatch));
            _sendIov = (IoVec*)NativeMemory.AllocZeroed((nuint)(sizeof(IoVec) * maxBatch));
            _recvIov = (IoVec*)NativeMemory.AllocZeroed((nuint)(sizeof(IoVec) * maxBatch));
            _sendStage = (byte*)NativeMemory.AllocZeroed(stage);
            _recvStage = (byte*)NativeMemory.AllocZeroed(stage);
        }
    }

    /// <summary>Test seam: substitutes only the managed Socket.Send/Receive calls so retry/cancellation policy can be exercised without real signals or ICMP errors.</summary>
    internal LucUdpBatchIo(Socket socket, LucUdpIoMode mode, int maxBatch, int maxDatagramBytes, int sendQueueCapacity,
        Func<byte[], int, int, SocketFlags, int> managedSend, Func<byte[], int, int, SocketFlags, int> managedReceive)
        : this(socket, mode, maxBatch, maxDatagramBytes, sendQueueCapacity)
    {
        _managedSend = managedSend;
        _managedReceive = managedReceive;
    }

    public string EffectiveMode => _native ? "linux-batch" : "managed-socket";
    public bool NativeBatchUsed => _native;
    public int MaxBatch => _maxBatch;
    public int MaxDatagramBytes => _maxDatagramBytes;
    public int QueuedSendMessages { get { lock (this) return _sendCount; } }

    /// <summary>Queues one datagram for the next FlushSend batch. Returns false and counts a drop when the bounded send queue is full.</summary>
    public bool EnqueueSend(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > _maxDatagramBytes) throw new ArgumentException($"datagram length {datagram.Length} exceeds maxDatagramBytes {_maxDatagramBytes}.", nameof(datagram));
        lock (this)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_sendCount >= _sendQueueCapacity)
            {
                _sendQueueDrops++;
                return false;
            }
            int index = (_sendHead + _sendCount) % _sendQueueCapacity;
            byte[] slot = _sendSlots[index] ??= new byte[_maxDatagramBytes];
            datagram.CopyTo(slot.AsSpan(0, datagram.Length));
            _sendLengths[index] = datagram.Length;
            _sendCount++;
            return true;
        }
    }

    private void AdvanceSend(int count)
    {
        _sendHead = (_sendHead + count) % _sendQueueCapacity;
        _sendCount -= count;
        _sendMessages += count;
        if (_sendCount == 0) _sendHead = 0;
    }

    /// <summary>
    /// Sends queued datagrams without blocking. Batched mode issues sendmmsg(MSG_DONTWAIT) over up to
    /// MaxBatch datagrams per call; short returns are accepted and retried for the remainder. EINTR and
    /// managed ConnectionReset retries are bounded (8 consecutive per call), EAGAIN/ENOBUFS/WouldBlock
    /// stop the flush with the unsent tail preserved, and cancellation is checked before every send/retry.
    /// Returns the number of datagrams handed to the kernel by this call.
    /// </summary>
    public int FlushSend(CancellationToken cancellationToken = default)
    {
        lock (this)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_sendCount == 0) return 0;
            int handedOff = 0;
            if (!_native)
            {
                int consecutiveRetries = 0;
                while (_sendCount > 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int index = _sendHead;
                    int length = _sendLengths[index];
                    byte[] slot = _sendSlots[index] ?? Array.Empty<byte>();
                    try
                    {
                        _sendCalls++;
                        Func<byte[], int, int, SocketFlags, int> send = _managedSend ?? _defaultSend;
                        send(slot, 0, length, SocketFlags.None);
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.WouldBlock or SocketError.NoBufferSpaceAvailable)
                    {
                        _sendWouldBlock++;
                        break;
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
                    {
                        // ICMP port-unreachable on a previous datagram: count it and drop this datagram,
                        // but never retry/reset indefinitely within one call.
                        _sendErrors++;
                        if (++consecutiveRetries > MaxInterruptedRetries)
                            throw new IOException("managed UDP send failed: too many consecutive ConnectionReset errors", ex);
                        AdvanceSend(1);
                        handedOff++;
                        cancellationToken.ThrowIfCancellationRequested();
                        continue;
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode == SocketError.Interrupted)
                    {
                        _sendRetries++;
                        if (++consecutiveRetries > MaxInterruptedRetries)
                            throw new IOException("managed UDP send failed: too many consecutive Interrupted errors", ex);
                        continue;
                    }
                    catch (SocketException ex)
                    {
                        _sendErrors++;
                        throw new IOException($"managed UDP send failed: {ex.SocketErrorCode}", ex);
                    }
                    AdvanceSend(1);
                    handedOff++;
                    consecutiveRetries = 0;
                }
                return handedOff;
            }
            NativeApi api = Native.Value.Api!;
            int interrupted = 0;
            while (_sendCount > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int n = Math.Min(_sendCount, _maxBatch);
                for (int i = 0; i < n; i++)
                {
                    int index = (_sendHead + i) % _sendQueueCapacity;
                    int length = _sendLengths[index];
                    byte[] slot = _sendSlots[index] ?? Array.Empty<byte>();
                    byte* dest = _sendStage + (nint)i * _maxDatagramBytes;
                    if (length > 0) slot.AsSpan(0, length).CopyTo(new Span<byte>(dest, length));
                    _sendIov[i].Base = dest;
                    _sendIov[i].Length = (nuint)length;
                    Mmsghdr* vec = &_sendVec[i];
                    vec->Header.Name = null;
                    vec->Header.NameLen = 0;
                    vec->Header.Iov = &_sendIov[i];
                    vec->Header.IovLen = 1;
                    vec->Header.Control = null;
                    vec->Header.ControlLen = 0;
                    vec->Header.Flags = 0;
                    vec->MsgLen = 0;
                }
                _sendCalls++;
                int rc = api.Send(_fd, _sendVec, (uint)n, MSG_DONTWAIT);
                if (rc > 0)
                {
                    interrupted = 0;
                    if (rc < n) _partialSendCalls++;
                    AdvanceSend(rc);
                    handedOff += rc;
                    continue;
                }
                if (rc == 0) break;
                int errno = Marshal.GetLastPInvokeError();
                if (errno == EINTR && interrupted++ < MaxInterruptedRetries)
                {
                    _sendRetries++;
                    continue;
                }
                if (errno is EAGAIN or ENOBUFS)
                {
                    _sendWouldBlock++;
                    break;
                }
                _sendErrors++;
                throw new IOException($"sendmmsg failed: errno={errno}");
            }
            return handedOff;
        }
    }

    /// <summary>
    /// Receives up to MaxBatch datagrams without blocking (recvmmsg MSG_DONTWAIT on Linux, non-blocking
    /// Socket.Receive otherwise) and dispatches each complete datagram. Native truncation (MSG_TRUNC) is
    /// counted and skipped; the managed path cannot detect truncation through Socket.Receive. Managed
    /// Interrupted/ConnectionReset retries are bounded (8 consecutive per call), WouldBlock ends the call,
    /// and cancellation is checked before every receive/retry. The constructor rejects blocking sockets.
    /// </summary>
    public int ReceiveBatch(long nowUs, LucDatagramHandler handler, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handler);
        lock (this)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_native)
            {
                int received = 0;
                int consecutiveRetries = 0;
                while (received < _maxBatch)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    // Empty non-blocking polls are the common idle case. Socket.Receive signals
                    // WouldBlock by throwing a SocketException on every call, which makes a tight
                    // poll loop pay exception dispatch for every empty poll. Check Available first
                    // on the real socket (never on the injected test seam) so emptiness costs no
                    // exception. A datagram that arrives after this check is simply picked up on
                    // the next poll.
                    if (_managedReceive is null && _socket.Available == 0) break;
                    int n;
                    try
                    {
                        Func<byte[], int, int, SocketFlags, int> receive = _managedReceive ?? _defaultReceive;
                        n = receive(_managedRecvBuffer, 0, _maxDatagramBytes, SocketFlags.None);
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock)
                    {
                        break;
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.Interrupted or SocketError.ConnectionReset)
                    {
                        _recvErrors++;
                        if (++consecutiveRetries > MaxInterruptedRetries)
                            throw new IOException($"managed UDP receive failed: too many consecutive {ex.SocketErrorCode} errors", ex);
                        continue;
                    }
                    catch (SocketException ex)
                    {
                        _recvErrors++;
                        throw new IOException($"managed UDP receive failed: {ex.SocketErrorCode}", ex);
                    }
                    consecutiveRetries = 0;
                    if (n > _maxDatagramBytes) n = _maxDatagramBytes;
                    received++;
                    handler(_managedRecvBuffer.AsSpan(0, n), nowUs);
                }
                if (received > 0)
                {
                    _recvCalls++;
                    _recvMessages += received;
                }
                return received;
            }
            NativeApi api = Native.Value.Api!;
            int total = 0;
            int interrupted = 0;
            while (total < _maxBatch)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int n = _maxBatch;
                for (int i = 0; i < n; i++)
                {
                    _recvIov[i].Base = _recvStage + (nint)i * _maxDatagramBytes;
                    _recvIov[i].Length = (nuint)_maxDatagramBytes;
                    Mmsghdr* vec = &_recvVec[i];
                    vec->Header.Name = null;
                    vec->Header.NameLen = 0;
                    vec->Header.Iov = &_recvIov[i];
                    vec->Header.IovLen = 1;
                    vec->Header.Control = null;
                    vec->Header.ControlLen = 0;
                    vec->Header.Flags = 0;
                    vec->MsgLen = 0;
                }
                _recvCalls++;
                int rc = api.Recv(_fd, _recvVec, (uint)n, MSG_DONTWAIT, null);
                if (rc < 0)
                {
                    int errno = Marshal.GetLastPInvokeError();
                    if (errno == EINTR && interrupted++ < MaxInterruptedRetries) { _recvErrors++; continue; }
                    if (errno == EAGAIN) break;
                    if (errno == ECONNREFUSED)
                    {
                        _recvErrors++;
                        throw new SocketException((int)SocketError.ConnectionRefused);
                    }
                    _recvErrors++;
                    throw new IOException($"recvmmsg failed: errno={errno}");
                }
                interrupted = 0;
                if (rc == 0) break;
                for (int i = 0; i < rc; i++)
                {
                    Mmsghdr* vec = &_recvVec[i];
                    long len = vec->MsgLen;
                    bool truncated = (vec->Header.Flags & MSG_TRUNC) != 0 || len > _maxDatagramBytes;
                    if (truncated)
                    {
                        _truncated++;
                        continue;
                    }
                    total++;
                    _recvMessages++;
                    handler(new ReadOnlySpan<byte>(_recvStage + (nint)i * _maxDatagramBytes, (int)len), nowUs);
                }
                if (rc < n) break;
            }
            return total;
        }
    }

    public LucUdpIoCounters Snapshot()
    {
        lock (this)
        {
            return new LucUdpIoCounters
            {
                RequestedMode = _requestedMode.ToString().ToLowerInvariant(),
                EffectiveMode = EffectiveMode,
                NativeBatchUsed = _native,
                BatchSize = _maxBatch,
                SendCalls = _sendCalls,
                SendMessages = _sendMessages,
                RecvCalls = _recvCalls,
                RecvMessages = _recvMessages,
                PartialSendCalls = _partialSendCalls,
                SendWouldBlock = _sendWouldBlock,
                SendRetries = _sendRetries,
                SendQueueDrops = _sendQueueDrops,
                TruncatedDatagrams = _truncated,
                QueuedSendMessages = _sendCount,
                SendErrors = _sendErrors,
                RecvErrors = _recvErrors,
            };
        }
    }

    public void Dispose()
    {
        lock (this)
        {
            if (_disposed) return;
            _disposed = true;
            // Never close the Socket here: the owner outlives this wrapper and may reuse it.
            if (_native)
            {
                NativeMemory.Free(_sendVec);
                NativeMemory.Free(_recvVec);
                NativeMemory.Free(_sendIov);
                NativeMemory.Free(_recvIov);
                NativeMemory.Free(_sendStage);
                NativeMemory.Free(_recvStage);
                _sendVec = null;
                _recvVec = null;
                _sendIov = null;
                _recvIov = null;
                _sendStage = null;
                _recvStage = null;
            }
            for (int i = 0; i < _sendSlots.Length; i++) _sendSlots[i] = Array.Empty<byte>();
            _sendCount = 0;
            _sendHead = 0;
        }
    }
}
