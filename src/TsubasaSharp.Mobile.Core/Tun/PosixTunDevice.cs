using System.Runtime.InteropServices;
using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>
/// Single-packet TUN device over an owned POSIX file descriptor, typically the fd returned by
/// Android VpnService.Builder.establish(). One read/write moves exactly one IP packet. Reads
/// poll(2) the descriptor in bounded 100 ms slices so managed cancellation is observed even
/// while the tunnel is idle (a raw blocking read(2) on a TUN fd is not interruptible by a
/// CancellationToken). Dispose closes the fd once; an in-flight read then returns 0 or throws
/// <see cref="ObjectDisposedException"/>. Supported on Android and Linux only.
/// </summary>
public sealed class PosixTunDevice : IL3TunDevice
{
    private const short PollIn = 0x001;
    private const short PollErr = 0x008;
    private const short PollHup = 0x010;
    private const short PollNval = 0x020;
    private const int Interrupted = 4;
    private const int WouldBlock = 11; // Linux and Android EAGAIN == EWOULDBLOCK.
    private const int PollSliceMilliseconds = 100;

    private int _fd;
    private int _disposed;

    /// <summary>Takes ownership of <paramref name="fileDescriptor"/>; it is closed by <see cref="DisposeAsync"/>.</summary>
    public PosixTunDevice(int fileDescriptor, string name, int mtu)
    {
        if (!OperatingSystem.IsAndroid() && !OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("PosixTunDevice requires an Android or Linux libc.");
        if (fileDescriptor < 0)
            throw new ArgumentOutOfRangeException(nameof(fileDescriptor), "A non-negative POSIX file descriptor is required.");
        if (string.IsNullOrWhiteSpace(name) || name.Length > 32)
            throw new ArgumentException("A TUN device name of 1 to 32 characters is required.", nameof(name));
        if (mtu is < 576 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(mtu), "The MTU must be between 576 and 65535.");
        _fd = fileDescriptor;
        Name = name;
        Mtu = mtu;
    }

    /// <inheritdoc />
    public string Name { get; }

    /// <inheritdoc />
    public int Mtu { get; }

    /// <summary>Whether the descriptor has been closed.</summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <inheritdoc />
    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int fd = Volatile.Read(ref _fd);
            if (fd < 0) return 0;
            if (buffer.IsEmpty) return 0;
            var poll = new PollFileDescriptor { File = fd, Events = PollIn };
            int ready = Poll(ref poll, 1, PollSliceMilliseconds);
            if (ready < 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error == Interrupted) continue;
                if (Volatile.Read(ref _fd) < 0) return 0;
                throw new IOException($"poll(2) on the TUN descriptor failed with errno {error}.");
            }
            if (ready == 0)
            {
                await Task.Yield();
                continue;
            }
            if ((poll.Occurred & PollNval) != 0)
                throw new IOException("The TUN descriptor is not valid.");
            if ((poll.Occurred & PollIn) == 0 && (poll.Occurred & (PollErr | PollHup)) != 0)
                return 0;
            nint count = Read(fd, ref MemoryMarshal.GetReference(buffer.Span), (nuint)buffer.Length);
            if (count > 0) return checked((int)count);
            if (count == 0) return 0;
            int readError = Marshal.GetLastPInvokeError();
            if (readError == Interrupted) continue;
            if (readError == WouldBlock)
            {
                await Task.Delay(1, cancellationToken).ConfigureAwait(false);
                continue;
            }
            if (Volatile.Read(ref _fd) < 0) return 0;
            throw new IOException($"read(2) from the TUN descriptor failed with errno {readError}.");
        }
    }

    /// <inheritdoc />
    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.IsEmpty) return ValueTask.CompletedTask;
        int fd = Volatile.Read(ref _fd);
        if (fd < 0) throw new ObjectDisposedException(nameof(PosixTunDevice));
        while (true)
        {
            nint written = Write(fd, ref MemoryMarshal.GetReference(packet.Span), (nuint)packet.Length);
            if (written == packet.Length) return ValueTask.CompletedTask;
            if (written < 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error == Interrupted) continue;
                throw new IOException($"write(2) to the TUN descriptor failed with errno {error}.");
            }
            throw new IOException($"write(2) accepted {written} of {packet.Length} bytes; a TUN write must carry one complete packet.");
        }
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0) _ = Close(fd);
        GC.SuppressFinalize(this);
        return ValueTask.CompletedTask;
    }

    /// <summary>Finalizer closes a descriptor that was never disposed; process exit closes it regardless.</summary>
    ~PosixTunDevice()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            int fd = Interlocked.Exchange(ref _fd, -1);
            if (fd >= 0) _ = Close(fd);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFileDescriptor
    {
        public int File;
        public short Events;
        public short Occurred;
    }

    [DllImport("libc", EntryPoint = "poll", SetLastError = true)]
    private static extern int Poll(ref PollFileDescriptor descriptors, nuint count, int timeoutMilliseconds);

    [DllImport("libc", EntryPoint = "read", SetLastError = true)]
    private static extern nint Read(int fd, ref byte buffer, nuint count);

    [DllImport("libc", EntryPoint = "write", SetLastError = true)]
    private static extern nint Write(int fd, ref byte buffer, nuint count);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int Close(int fd);
}
