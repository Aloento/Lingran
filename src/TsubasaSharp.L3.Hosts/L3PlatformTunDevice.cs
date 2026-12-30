using TsubasaSharp.Client.Net;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Adapts the reusable platform TUN packet device (Linux /dev/net/tun, Windows Wintun, macOS utun) to the
/// L3 packet interface. It only moves IP packets; addresses, routes and MTU remain owned by the caller.
/// </summary>
public sealed class L3PlatformTunDevice : IL3TunDevice
{
    private readonly ITunDevice _inner;
    private readonly bool _ownsInner;
    private int _disposed;

    public L3PlatformTunDevice(ITunDevice inner, string? name, int mtu, bool ownsInner = true)
    {
        ArgumentNullException.ThrowIfNull(inner);
        if (string.IsNullOrWhiteSpace(name) || name.Contains('\0')) throw new ArgumentException("A non-empty interface name is required.", nameof(name));
        if (mtu < L3Protocol.MinMtu || mtu > L3Protocol.MaxMtu) throw new ArgumentOutOfRangeException(nameof(mtu));
        _inner = inner;
        _ownsInner = ownsInner;
        Name = name;
        Mtu = mtu;
    }

    public string Name { get; }
    public int Mtu { get; }

    /// <summary>Opens the platform TUN device. On Linux <paramref name="interfaceName"/> may be null to let the kernel assign a name.</summary>
    public static L3PlatformTunDevice Open(string? interfaceName, int mtu, bool ownsInner = true)
    {
        if (!TunDeviceFactory.IsSupported) throw new PlatformNotSupportedException("No TUN implementation is available for this platform.");
        ITunDevice inner = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = interfaceName });
        try
        {
            string? actual = inner.InterfaceName ?? interfaceName;
            if (string.IsNullOrWhiteSpace(actual)) throw new InvalidOperationException("The platform TUN device did not report an interface name; an explicit name is required.");
            return new L3PlatformTunDevice(inner, actual, mtu, ownsInner);
        }
        catch
        {
            inner.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        int read = await _inner.ReadPacketAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read == 0) throw new IOException("The platform TUN device was closed.");
        if (read < 0 || read > buffer.Length) throw new IOException($"The platform TUN device returned an invalid packet length {read}.");
        return read;
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (packet.Length is < 1 || packet.Length > Mtu) throw new ArgumentException("A TUN write must be one complete IP packet within the interface MTU.", nameof(packet));
        await _inner.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_ownsInner) await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
