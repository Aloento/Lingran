using System.Runtime.Versioning;
using TsubasaSharp.Tun.Packets;
using LegacyTunDeviceException = TsubasaSharp.Tun.Primitives.TunDeviceException;
using LegacyTunDeviceOptions = TsubasaSharp.Tun.Primitives.TunDeviceOptions;
using LegacyWintunDevice = TsubasaSharp.Tun.Primitives.WindowsWintunDevice;

namespace TsubasaSharp.Tun.Windows;

/// <summary>
/// A Windows Wintun adapter with the strict V1 single-packet contract. It reuses the preserved Wintun device and
/// the official wintun.dll session; this class adds only packet-boundary validation, error translation, exclusive
/// read/write gates and orderly disposal. It never interprets transport headers or reassembles/splits packets.
/// </summary>
public sealed class WindowsTunDevice : ITunDevice
{
    public const int MaximumIpHeaderBytes = 40;

    private readonly IWindowsTunBackend _backend;
    private readonly SemaphoreSlim _readGate = new(1, 1);
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly CancellationTokenSource _disposeSource = new();
    private readonly TaskCompletionSource _disposeCompletion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _disposeStarted;

    private WindowsTunDevice(IWindowsTunBackend backend, string name, int mtu)
    {
        _backend = backend;
        Name = name;
        Mtu = mtu;
        MaxPacketBytes = checked(mtu + MaximumIpHeaderBytes);
    }

    public string Name { get; }
    public int Mtu { get; }
    public int MaxPacketBytes { get; }

    /// <summary>
    /// Opens an existing Wintun adapter or creates a new one, then starts one Wintun session. Other operating
    /// systems fail explicitly with PlatformNotSupportedException. Addresses, MTU and routes are not configured.
    /// </summary>
    public static WindowsTunDevice Open(WindowsTunOpenOptions? options = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WindowsTunDevice requires Windows and the official Wintun DLL; this operating system has no Windows TUN backend.");
        }

        return OpenCore(options ?? new WindowsTunOpenOptions(), OpenWintunBackend);
    }

    internal static WindowsTunDevice OpenCore(WindowsTunOpenOptions options, Func<LegacyTunDeviceOptions, IWindowsTunBackend> openBackend)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(openBackend);
        options.Validate();

        IWindowsTunBackend? backend = null;
        try
        {
            backend = openBackend(options.ToLegacyOptions());
            if (backend is null)
            {
                throw new InvalidOperationException("The Windows TUN backend factory returned null.");
            }

            WindowsTunDevice device = new(backend, options.InterfaceName!, options.Mtu);
            backend = null;
            return device;
        }
        catch (LegacyTunDeviceException exception)
        {
            throw Translate("open", exception);
        }
        finally
        {
            if (backend is not null)
            {
                backend.Dispose();
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static IWindowsTunBackend OpenWintunBackend(LegacyTunDeviceOptions options)
    {
        try
        {
            return new WintunDeviceBackend(LegacyWintunDevice.Open(options));
        }
        catch (LegacyTunDeviceException exception)
        {
            throw Translate("open", exception);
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
                byte[] buffer = new byte[MaxPacketBytes];
                int length;
                try
                {
                    length = await _backend.ReadPacketAsync(buffer, linked.Token).ConfigureAwait(false);
                }
                catch (LegacyTunDeviceException exception)
                {
                    throw Translate("read", exception);
                }

                if (length == 0)
                {
                    ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0 && !cancellationToken.IsCancellationRequested, this);
                    cancellationToken.ThrowIfCancellationRequested();
                    throw new TunDeviceException("read", null, "The Wintun session ended before returning one complete IP packet (read returned 0 bytes).");
                }

                if (length == -1)
                {
                    throw new TunDeviceException("read", null, $"The Wintun packet does not fit in the configured TUN packet boundary of {MaxPacketBytes} bytes (MTU {Mtu} plus an IP header allowance); it was not returned as a truncated packet.");
                }

                if (length < 0 || length > buffer.Length)
                {
                    throw new TunDeviceException("read", null, $"The Wintun backend reported an invalid packet length of {length} bytes for a {buffer.Length}-byte buffer.");
                }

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
                try
                {
                    await _backend.WritePacketAsync(packet, linked.Token).ConfigureAwait(false);
                }
                catch (LegacyTunDeviceException exception)
                {
                    throw Translate("write", exception);
                }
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
        return new ObjectDisposedException(nameof(WindowsTunDevice), "The Windows Wintun device has been disposed.");
    }

    private static TunDeviceException Translate(string operation, LegacyTunDeviceException exception)
    {
        int? errorCode = exception.NativeErrorCode == 0 ? null : exception.NativeErrorCode;
        return new TunDeviceException(operation, errorCode, exception.Message, exception);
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
                    await _backend.DisposeAsync().ConfigureAwait(false);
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
