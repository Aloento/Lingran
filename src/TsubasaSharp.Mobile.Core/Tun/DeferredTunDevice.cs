using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>
/// An <see cref="IL3TunDevice"/> placeholder passed to L3QuicClientSession before the OS TUN exists.
/// The session reads/writes it only after Active; the host binds the real fd-backed device from its
/// beforeConfirm hook. Until bound, Name is "tun-pending", Mtu is 0 and packet access fails closed
/// with InvalidOperationException instead of pretending to carry traffic. Bind once; disposal is
/// idempotent and disposes the bound device.
/// </summary>
public sealed class DeferredTunDevice : IL3TunDevice
{
    private readonly object _gate = new();
    private IL3TunDevice? _inner;
    private bool _bound;
    private bool _disposed;

    /// <inheritdoc />
    public string Name
    {
        get
        {
            lock (_gate)
            {
                return _inner?.Name ?? "tun-pending";
            }
        }
    }

    /// <inheritdoc />
    public int Mtu
    {
        get
        {
            lock (_gate)
            {
                return _inner?.Mtu ?? 0;
            }
        }
    }

    /// <summary>Whether a real device has been bound.</summary>
    public bool IsBound
    {
        get
        {
            lock (_gate)
            {
                return _bound;
            }
        }
    }

    /// <summary>Whether this placeholder has been disposed.</summary>
    public bool IsDisposed
    {
        get
        {
            lock (_gate)
            {
                return _disposed;
            }
        }
    }

    /// <summary>Binds the real TUN device exactly once; the placeholder becomes its owner.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="device"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The placeholder was already disposed.</exception>
    /// <exception cref="InvalidOperationException">A device was already bound.</exception>
    public void Bind(IL3TunDevice device)
    {
        ArgumentNullException.ThrowIfNull(device);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_bound) throw new InvalidOperationException("A TUN device is already bound.");
            _inner = device;
            _bound = true;
        }
    }

    /// <inheritdoc />
    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        BoundDevice().ReadPacketAsync(buffer, cancellationToken);

    /// <inheritdoc />
    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
        BoundDevice().WritePacketAsync(packet, cancellationToken);

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        IL3TunDevice? inner;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _bound = false;
            inner = _inner;
            _inner = null;
        }
        if (inner is not null) await inner.DisposeAsync().ConfigureAwait(false);
    }

    private IL3TunDevice BoundDevice()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_bound || _inner is null)
                throw new InvalidOperationException("The TUN device is not bound yet; the beforeConfirm hook must establish it before packets move.");
            return _inner;
        }
    }
}
