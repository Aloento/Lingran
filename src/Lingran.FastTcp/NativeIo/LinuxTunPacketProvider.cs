using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Lingran.FastTcp.Linux;

namespace Lingran.FastTcp.NativeIo;

/// <summary>
/// Linux L3 packet provider over an existing TUN device (/dev/net/tun, IFF_TUN | IFF_NO_PI, IPv4 and IPv6).
/// The operator creates the interface and routes inside an isolated network namespace; this provider never creates
/// interfaces or changes routing. It sets O_NONBLOCK and drains multiple already-queued packets per ReceiveBatch;
/// SendBatch loops one TUN write per packet (the TUN read/write ABI has no multi-packet batched syscall in this
/// path). Requires root or CAP_NET_ADMIN and fails closed with the real errno when that privilege is missing.
/// </summary>
public sealed unsafe class LinuxTunPacketProvider : INativePacketProvider
{
    private const int POLLIN = 1;
    private const int POLLOUT = 4;
    private const int EINTR = 4;
    private const int EAGAIN = 11;
    private const int EWOULDBLOCK = 11;
    private const int F_GETFL = 3;
    private const int F_SETFL = 4;
    private const int O_NONBLOCK = 0x800;

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd
    {
        public int Fd;
        public short Events;
        public short Revents;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int poll(PollFd* fds, nuint nfds, int timeout);

    [DllImport("libc", SetLastError = true)]
    private static extern int fcntl(int fd, int command, int argument);

    [DllImport("libc", SetLastError = true)]
    private static extern nint read(int fd, void* buffer, nuint count);

    [DllImport("libc", SetLastError = true)]
    private static extern nint write(int fd, void* buffer, nuint count);

    [DllImport("libc", SetLastError = true)]
    private static extern uint if_nametoindex([MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    private readonly LinuxTunDevice _device;
    private readonly int _fd;
    private readonly uint _interfaceIndex;
    private readonly object _receiveGate = new();
    private readonly object _sendGate = new();
    private readonly byte[] _scratch = new byte[MaxPacketBytes];
    private int _disposed;

    public const int MaxPacketBytes = 65535;

    public LinuxTunPacketProvider(string interfaceName)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("LinuxTunPacketProvider requires Linux (/dev/net/tun) and root or CAP_NET_ADMIN; nothing was opened on this host.");
        }

        LinuxPacketRingLayout.ValidateInterfaceName(interfaceName);
        InterfaceName = interfaceName;
        _device = LinuxTunDevice.Open(interfaceName);
        _fd = _device.FileDescriptor;
        try
        {
            int flags = fcntl(_fd, F_GETFL, 0);
            if (flags < 0)
            {
                throw NativeError("fcntl(F_GETFL)");
            }

            if (fcntl(_fd, F_SETFL, flags | O_NONBLOCK) < 0)
            {
                throw NativeError("fcntl(F_SETFL, O_NONBLOCK)");
            }

            _interfaceIndex = if_nametoindex(interfaceName);
        }
        catch
        {
            _device.Dispose();
            _fd = -1;
            throw;
        }
    }

    public string Name => "linux-tun";
    public string InterfaceName { get; }
    public NativePacketProviderCapabilities Capabilities => NativePacketProviderCapabilities.Layer3
        | NativePacketProviderCapabilities.Ipv4
        | NativePacketProviderCapabilities.Ipv6
        | NativePacketProviderCapabilities.BatchReceive
        | NativePacketProviderCapabilities.BatchSend
        | NativePacketProviderCapabilities.RequiresElevation;
    int INativePacketProvider.MaxPacketBytes => MaxPacketBytes;

    public int ReceiveBatch(Span<NativePacketBuffer> destination, int timeoutMilliseconds, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return 0;
        if (timeoutMilliseconds < -1) throw new ArgumentOutOfRangeException(nameof(timeoutMilliseconds), timeoutMilliseconds, "timeoutMilliseconds must be -1 (block), 0 (poll) or positive.");
        if (destination.Length == 0) return 0;
        for (int index = 0; index < destination.Length; index++)
        {
            if (destination[index].Storage.Length == 0)
            {
                throw new ArgumentException("Every receive buffer must have non-empty Storage.", nameof(destination));
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        Stopwatch? elapsed = timeoutMilliseconds < 0 ? null : Stopwatch.StartNew();
        lock (_receiveGate)
        {
            while (true)
            {
                if (Volatile.Read(ref _disposed) != 0) return 0;
                cancellationToken.ThrowIfCancellationRequested();
                int received = Drain(destination, cancellationToken);
                if (received > 0 || timeoutMilliseconds == 0)
                {
                    return received;
                }

                int wait = 100;
                if (elapsed is not null)
                {
                    int remaining = timeoutMilliseconds - (int)elapsed.ElapsedMilliseconds;
                    if (remaining <= 0) return 0;
                    wait = Math.Min(wait, remaining);
                }

                PollFd descriptor = new() { Fd = _fd, Events = POLLIN };
                int ready = poll(&descriptor, 1, wait);
                if (ready < 0)
                {
                    int errno = Marshal.GetLastPInvokeError();
                    if (errno == EINTR) continue;
                    throw NativeError("poll(POLLIN)", errno);
                }

                if (ready == 0 && elapsed is not null && elapsed.ElapsedMilliseconds >= timeoutMilliseconds)
                {
                    return 0;
                }
            }
        }
    }

    public int SendBatch(ReadOnlySpan<NativePacketView> packets, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (packets.Length == 0) return 0;
        lock (_sendGate)
        {
            for (int index = 0; index < packets.Length; index++)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                cancellationToken.ThrowIfCancellationRequested();
                ReadOnlyMemory<byte> data = packets[index].Data;
                if (data.IsEmpty) throw new ArgumentException("A packet must not be empty.", nameof(packets));
                if (data.Length > MaxPacketBytes)
                {
                    throw new ArgumentException($"A TUN packet must not exceed {MaxPacketBytes} bytes.", nameof(packets));
                }

                WritePacket(data, cancellationToken);
            }

            return packets.Length;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        lock (_sendGate)
        {
            lock (_receiveGate)
            {
                _device.Dispose();
            }
        }
    }

    private int Drain(Span<NativePacketBuffer> destination, CancellationToken cancellationToken)
    {
        int received = 0;
        while (received < destination.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            NativePacketBuffer buffer = destination[received];
            int count = ReadOne(buffer.Storage, out int originalLength, out bool truncated, out int errno);
            if (count > 0)
            {
                buffer.Length = count;
                buffer.Metadata = new NativePacketMetadata
                {
                    Loopback = false,
                    Outbound = false,
                    IsIpv6 = count > 0 && (buffer.Storage.Span[0] >> 4) == 6,
                    Truncated = truncated,
                    InterfaceIndex = _interfaceIndex,
                    OriginalLength = originalLength,
                };
                destination[received] = buffer;
                received++;
                continue;
            }

            if (count == 0)
            {
                continue;
            }

            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            throw NativeError("read(/dev/net/tun)", errno);
        }

        return received;
    }

    private int ReadOne(Memory<byte> storage, out int originalLength, out bool truncated, out int errno)
    {
        originalLength = 0;
        truncated = false;
        errno = 0;
        if (MemoryMarshal.TryGetArray(storage, out ArraySegment<byte> segment) && segment.Array is not null && segment.Count >= MaxPacketBytes)
        {
            nint count;
            fixed (byte* pointer = &segment.Array[segment.Offset])
            {
                count = read(_fd, pointer, (nuint)segment.Count);
            }

            if (count < 0)
            {
                errno = Marshal.GetLastPInvokeError();
                return -1;
            }

            originalLength = (int)count;
            return originalLength;
        }

        nint scratchCount;
        fixed (byte* pointer = _scratch)
        {
            scratchCount = read(_fd, pointer, (nuint)_scratch.Length);
        }

        if (scratchCount < 0)
        {
            errno = Marshal.GetLastPInvokeError();
            return -1;
        }

        originalLength = (int)scratchCount;
        int copied = Math.Min(originalLength, storage.Length);
        _scratch.AsSpan(0, copied).CopyTo(storage.Span);
        truncated = copied < originalLength;
        return copied;
    }

    private void WritePacket(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        while (true)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            cancellationToken.ThrowIfCancellationRequested();
            if (MemoryMarshal.TryGetArray(data, out ArraySegment<byte> segment) && segment.Array is not null && segment.Offset >= 0 && segment.Count > 0)
            {
                nint count;
                fixed (byte* pointer = &segment.Array[segment.Offset])
                {
                    count = write(_fd, pointer, (nuint)segment.Count);
                }

                if (count == segment.Count)
                {
                    return;
                }

                if (count < 0)
                {
                    int errno = Marshal.GetLastPInvokeError();
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                    {
                        WaitWritable(cancellationToken);
                        continue;
                    }

                    throw NativeError("write(/dev/net/tun)", errno);
                }

                throw new IOException($"TUN write returned {count} of {segment.Count} bytes; a raw IP packet must be written as one packet.");
            }
            else
            {
                WritePacket(data.ToArray(), cancellationToken);
                return;
            }
        }
    }

    private void WaitWritable(CancellationToken cancellationToken)
    {
        while (true)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            cancellationToken.ThrowIfCancellationRequested();
            PollFd descriptor = new() { Fd = _fd, Events = POLLOUT };
            int ready = poll(&descriptor, 1, 100);
            if (ready > 0) return;
            if (ready < 0)
            {
                int errno = Marshal.GetLastPInvokeError();
                if (errno == EINTR) continue;
                throw NativeError("poll(POLLOUT)", errno);
            }
        }
    }

    private static IOException NativeError(string operation, int errno)
    {
        return new IOException(operation + " failed with errno " + errno + " (" + new Win32Exception(errno).Message + ").");
    }

    private static IOException NativeError(string operation)
    {
        return NativeError(operation, Marshal.GetLastPInvokeError());
    }
}