using System.Runtime.Versioning;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.Tun.Windows;

/// <summary>The narrow device surface WindowsTunDevice needs; the production implementation wraps the preserved Wintun device.</summary>
internal interface IWindowsTunBackend : IAsyncDisposable, IDisposable
{
    ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}

[SupportedOSPlatform("windows")]
internal sealed class WintunDeviceBackend : IWindowsTunBackend
{
    private readonly WindowsWintunDevice _device;

    public WintunDeviceBackend(WindowsWintunDevice device)
    {
        ArgumentNullException.ThrowIfNull(device);
        _device = device;
    }

    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        return _device.ReadPacketAsync(buffer, cancellationToken);
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        return _device.WritePacketAsync(packet, cancellationToken);
    }

    public ValueTask DisposeAsync() => _device.DisposeAsync();

    public void Dispose() => _device.Dispose();
}
