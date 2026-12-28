using TsubasaSharp.V1.Tun.Packets;

namespace TsubasaSharp.V1.Tun.Linux;

/// <summary>
/// A Linux /dev/net/tun packet device opened with IFF_TUN | IFF_NO_PI. One successful read returns one complete IP
/// packet; one write submits one validated complete IP packet. The device does not interpret transport headers,
/// reassemble fragments, or split GSO/TSO/GRO buffers. Unsupported feature flags are rejected at open.
/// </summary>
public sealed class LinuxTunDevice : ITunDevice
{
    public const int MaximumIpHeaderBytes = 40;
    internal const string DefaultDevicePath = "/dev/net/tun";
    internal const short InterfaceFlags = IffTun | IffNoPi;
    internal const int OpenFlags = ORdWr | ONonBlock | OCloseOnExec;

    private const int ORdWr = 0x0002;
    private const int ONonBlock = 0x0800;
    private const int OCloseOnExec = 0x80000;
    private const short IffTun = 0x0001;
    private const short IffNoPi = 0x1000;
    private const short PollIn = 0x001;
    private const short PollOut = 0x004;
    private const short PollErrorMask = 0x008 | 0x010 | 0x020;
    private const int ErrIntr = 4;
    private const int ErrAgain = 11;
    private const int PollTimeoutMilliseconds = 50;

    private readonly ILinuxTunNative _native;
    private readonly SemaphoreSlim _readGate = new(1, 1);
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly CancellationTokenSource _disposeSource = new();
    private readonly TaskCompletionSource _disposeCompletion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _fd;
    private int _disposeStarted;

    private LinuxTunDevice(ILinuxTunNative native, int fd, string name, int mtu)
    {
        _native = native;
        _fd = fd;
        Name = name;
        Mtu = mtu;
        MaxPacketBytes = checked(mtu + MaximumIpHeaderBytes);
    }

    public string Name { get; }
    public int Mtu { get; }
    public int MaxPacketBytes { get; }

    /// <summary>Opens the Linux TUN device. Other operating systems fail explicitly with PlatformNotSupportedException.</summary>
    public static LinuxTunDevice Open(LinuxTunOpenOptions? options = null)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("The real TUN device layer is implemented only for Linux /dev/net/tun; this operating system has no implemented TUN backend.");
        }
        return OpenCore(options ?? new LinuxTunOpenOptions(), LinuxTunNative.Instance, DefaultDevicePath);
    }

    internal static LinuxTunDevice OpenCore(LinuxTunOpenOptions options, ILinuxTunNative native, string devicePath)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(native);
        ArgumentException.ThrowIfNullOrEmpty(devicePath);
        options.Validate();

        int fd = native.Open(devicePath, OpenFlags);
        if (fd < 0)
        {
            int errno = native.LastError;
            throw new TunDeviceException("open", errno, $"Opening Linux TUN device {devicePath} failed with errno {errno}.");
        }
        try
        {
            int result = native.ConfigureInterface(fd, options.InterfaceName, InterfaceFlags, out string actualName);
            if (result < 0)
            {
                int errno = native.LastError;
                throw new TunDeviceException("ioctl", errno, $"Configuring Linux TUN interface (TUNSETIFF IFF_TUN | IFF_NO_PI) failed with errno {errno}.");
            }
            if (actualName.Length == 0)
            {
                actualName = options.InterfaceName;
            }
            LinuxInterfaceName.Validate(actualName, nameof(actualName));
            return new LinuxTunDevice(native, fd, actualName, options.Mtu);
        }
        catch
        {
            native.Close(fd);
            throw;
        }
    }

    public async ValueTask<ParsedIpPacket> ReadPacketAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
        using CancellationTokenSource linked = CreateLinkedSource(cancellationToken);
        bool acquired = false;
        try
        {
            try
            {
                await _readGate.WaitAsync(linked.Token).ConfigureAwait(false);
                acquired = true;
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
                int fd = Volatile.Read(ref _fd);
                byte[] buffer = new byte[MaxPacketBytes];
                int length = await Task.Run(() => ReadOnePacket(fd, buffer, linked.Token), CancellationToken.None).ConfigureAwait(false);
                return IpPacketParser.ParseSingle(buffer.AsSpan(0, length));
            }
            catch (OperationCanceledException) when (IsDisposedCancellation(cancellationToken))
            {
                throw CreateDisposedException();
            }
        }
        finally
        {
            if (acquired)
            {
                _readGate.Release();
            }
        }
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        ParsedIpPacket parsed = IpPacketParser.ParseSingle(packet.Span);
        if (parsed.TotalLength > MaxPacketBytes)
        {
            throw new ArgumentException($"Packet length {parsed.TotalLength} exceeds the configured TUN packet boundary {MaxPacketBytes} (MTU {Mtu} plus an IP header allowance).", nameof(packet));
        }

        using CancellationTokenSource linked = CreateLinkedSource(cancellationToken);
        bool acquired = false;
        try
        {
            try
            {
                await _writeGate.WaitAsync(linked.Token).ConfigureAwait(false);
                acquired = true;
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
                int fd = Volatile.Read(ref _fd);
                await Task.Run(() => WriteOnePacket(fd, packet, linked.Token), CancellationToken.None).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (IsDisposedCancellation(cancellationToken))
            {
                throw CreateDisposedException();
            }
        }
        finally
        {
            if (acquired)
            {
                _writeGate.Release();
            }
        }
    }

    private CancellationTokenSource CreateLinkedSource(CancellationToken cancellationToken)
    {
        try
        {
            return CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeSource.Token);
        }
        catch (ObjectDisposedException)
        {
            throw CreateDisposedException();
        }
    }

    private bool IsDisposedCancellation(CancellationToken callerToken)
    {
        return Volatile.Read(ref _disposeStarted) != 0 && !callerToken.IsCancellationRequested;
    }

    private ObjectDisposedException CreateDisposedException()
    {
        return new ObjectDisposedException(nameof(LinuxTunDevice), "The Linux TUN device has been disposed.");
    }

    private int ReadOnePacket(int fd, byte[] buffer, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count = _native.Read(fd, buffer);
            if (count > 0)
            {
                return count;
            }
            if (count == 0)
            {
                throw new TunDeviceException("read", null, "Linux TUN read returned end-of-file (zero bytes) instead of one IP packet.");
            }
            int errno = _native.LastError;
            if (errno == ErrIntr)
            {
                continue;
            }
            if (errno == ErrAgain)
            {
                WaitForReady(fd, PollIn, "read", cancellationToken);
                continue;
            }
            throw new TunDeviceException("read", errno, $"Reading one packet from Linux TUN failed with errno {errno}.");
        }
    }

    private void WriteOnePacket(int fd, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < packet.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count = _native.Write(fd, packet.Span[offset..]);
            if (count > 0)
            {
                offset += count;
                continue;
            }
            if (count == 0)
            {
                throw new TunDeviceException("write", null, $"Linux TUN write made no progress after {offset} of {packet.Length} bytes.");
            }
            int errno = _native.LastError;
            if (errno == ErrIntr)
            {
                continue;
            }
            if (errno == ErrAgain)
            {
                WaitForReady(fd, PollOut, "write", cancellationToken);
                continue;
            }
            throw new TunDeviceException("write", errno, $"Writing one complete packet to Linux TUN failed with errno {errno} after {offset} bytes.");
        }
    }

    private void WaitForReady(int fd, short events, string operation, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int revents = _native.Poll(fd, events, PollTimeoutMilliseconds);
            if (revents < 0)
            {
                int errno = _native.LastError;
                if (errno == ErrIntr)
                {
                    continue;
                }
                throw new TunDeviceException("poll", errno, $"Polling Linux TUN for {operation} readiness failed with errno {errno}.");
            }
            if ((revents & PollErrorMask) != 0)
            {
                throw new TunDeviceException("poll", null, $"Linux TUN poll reported an error or hang-up condition (revents 0x{revents:X}) while waiting for {operation} readiness.");
            }
            if ((revents & events) != 0)
            {
                return;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeStarted, 1) != 0)
        {
            await _disposeCompletion.Task.ConfigureAwait(false);
            return;
        }
        try
        {
            _disposeSource.Cancel();
            await _readGate.WaitAsync().ConfigureAwait(false);
            try
            {
                await _writeGate.WaitAsync().ConfigureAwait(false);
                try
                {
                    int fd = Interlocked.Exchange(ref _fd, -1);
                    if (fd >= 0)
                    {
                        _native.Close(fd);
                    }
                }
                finally
                {
                    _writeGate.Release();
                }
            }
            finally
            {
                _readGate.Release();
            }
            _disposeSource.Dispose();
            _disposeCompletion.TrySetResult();
        }
        catch (Exception exception)
        {
            _disposeCompletion.TrySetException(exception);
            throw;
        }
        finally
        {
            GC.SuppressFinalize(this);
        }
    }

    public void Dispose()
    {
        DisposeAsync().AsTask().GetAwaiter().GetResult();
    }
}
