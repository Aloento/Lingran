using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Lingran.FastTcp.Transparent;

namespace Lingran.FastTcp.Linux;

/// <summary>
/// C# libc P/Invoke over a Linux TUN device (/dev/net/tun). This is the Linux counterpart to the WinDivert channel:
/// routing/TUN steering must deliver intercepted TCP segments here, and replies written back are injected as packets.
/// Requires CAP_NET_ADMIN or root plus iproute2 setup ("ip tuntap add dev ... mode tun", "ip link set ... up",
/// "ip route add ... dev ...") performed by the operator/runbook; nothing here installs routes or uses nftables.
/// Untested on this Windows host: kept as the prepared C# path, not evidence of Linux operation.
/// </summary>
public sealed class LinuxTunDevice : IDisposable
{
    private const int ORdwr = 2;
    private const int OCloexec = 0x80000;
    private const ulong TunSetIff = 0x400454ca;
    private const short IffTun = 0x0001;
    private const short IffNoPi = 0x1000;

    [DllImport("libc", SetLastError = true)]
    private static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", SetLastError = true)]
    private static extern int ioctl(int fd, ulong request, byte[] argument);

    [DllImport("libc", SetLastError = true)]
    private static extern int close(int fd);

    [DllImport("libc", SetLastError = true)]
    internal static extern nint read(int fd, byte[] buffer, nuint count);

    [DllImport("libc", SetLastError = true)]
    internal static extern nint write(int fd, byte[] buffer, nuint count);

    private int _fd;

    private LinuxTunDevice(int fd)
    {
        _fd = fd;
    }

    public int FileDescriptor => _fd;

    /// <summary>Opens /dev/net/tun and attaches a TUN interface with the requested name (IFF_TUN | IFF_NO_PI).</summary>
    public static LinuxTunDevice Open(string interfaceName)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("Linux TUN is supported only on Linux; this prepared path requires root/CAP_NET_ADMIN and iproute2 setup.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(interfaceName);
        byte[] nameBytes = System.Text.Encoding.UTF8.GetBytes(interfaceName);
        if (nameBytes.Length is < 1 or > 15)
        {
            throw new ArgumentException("A Linux interface name must be 1..15 UTF-8 bytes.", nameof(interfaceName));
        }

        int fd = open("/dev/net/tun", ORdwr | OCloexec);
        if (fd < 0)
        {
            int error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, $"open('/dev/net/tun') failed with errno {error} ({new Win32Exception(error).Message}). Root or CAP_NET_ADMIN and the tun kernel module are required.");
        }

        try
        {
            // struct ifreq is 40 bytes on Linux: ifr_name[16] then the union, where ifr_flags is the first short.
            byte[] request = new byte[40];
            nameBytes.CopyTo(request, 0);
            short flags = (short)(IffTun | IffNoPi);
            MemoryMarshal.Write(request.AsSpan(16, 2), in flags);
            if (ioctl(fd, TunSetIff, request) != 0)
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, $"ioctl(TUNSETIFF, '{interfaceName}') failed with errno {error} ({new Win32Exception(error).Message}).");
            }
        }
        catch
        {
            _ = close(fd);
            throw;
        }

        return new LinuxTunDevice(fd);
    }

    public void Dispose()
    {
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0)
        {
            _ = close(fd);
        }
    }
}

/// <summary>
/// Packet channel over a Linux TUN device for the shared transparent front end. Captured segments are returned to
/// the FastTcp engine; replies are written as raw IP packets (Linux TUN has no loopback-direction flag, so the
/// loopback hint is ignored). Routing/nftables steering remains operator configuration and is not verified here.
/// </summary>
public sealed class LinuxTunPacketChannel : IPacketChannel
{
    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd
    {
        public int Fd;
        public short Events;
        public short Revents;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int poll([In, Out] PollFd[] fds, nuint nfds, int timeout);

    private const short PollIn = 1;

    private readonly LinuxTunDevice _device;
    private readonly Channel<CapturedPacket> _received = Channel.CreateUnbounded<CapturedPacket>(new UnboundedChannelOptions
    {
        SingleWriter = true,
        SingleReader = true,
    });
    private readonly Thread _receiveThread;
    private readonly object _writeGate = new();
    private volatile bool _stopping;
    private int _disposed;

    public LinuxTunPacketChannel(string interfaceName)
    {
        _device = LinuxTunDevice.Open(interfaceName);
        _receiveThread = new Thread(ReceiveLoop)
        {
            IsBackground = true,
            Name = "Lingran.FastTcp.LinuxTun.Receive",
        };
        _receiveThread.Start();
    }

    public async ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken)
    {
        return await _received.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
    }

    public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(packet);
        lock (_writeGate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                throw new ObjectDisposedException(nameof(LinuxTunPacketChannel));
            }

            nint written = LinuxTunDevice.write(_device.FileDescriptor, packet, (nuint)packet.Length);
            if (written != packet.Length)
            {
                int error = Marshal.GetLastWin32Error();
                throw new IOException($"TUN write failed: wrote {written} of {packet.Length} bytes, errno {error} ({new Win32Exception(error).Message}).");
            }
        }

        return ValueTask.CompletedTask;
    }

    private void ReceiveLoop()
    {
        byte[] buffer = new byte[65535];
        PollFd[] pollSet = [new PollFd { Fd = _device.FileDescriptor, Events = PollIn }];
        try
        {
            while (!_stopping)
            {
                int ready = poll(pollSet, 1, 100);
                if (ready == 0)
                {
                    continue;
                }

                if (ready < 0)
                {
                    int errno = Marshal.GetLastWin32Error();
                    if (errno == 4) // EINTR
                    {
                        continue;
                    }

                    throw new IOException($"TUN poll failed with errno {errno} ({new Win32Exception(errno).Message}).");
                }

                nint count = LinuxTunDevice.read(_device.FileDescriptor, buffer, (nuint)buffer.Length);
                if (count < 0)
                {
                    int errno = Marshal.GetLastWin32Error();
                    if (errno == 4)
                    {
                        continue;
                    }

                    throw new IOException($"TUN read failed with errno {errno} ({new Win32Exception(errno).Message}).");
                }

                if (count == 0)
                {
                    continue;
                }

                if (!_received.Writer.TryWrite(new CapturedPacket(buffer.AsSpan(0, (int)count).ToArray(), Loopback: false)))
                {
                    break;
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
        if (Thread.CurrentThread != _receiveThread)
        {
            _ = _receiveThread.Join(TimeSpan.FromSeconds(5));
        }

        try
        {
            lock (_writeGate)
            {
                _device.Dispose();
            }
        }
        finally
        {
            _received.Writer.TryComplete();
        }

        return ValueTask.CompletedTask;
    }
}
