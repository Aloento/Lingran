namespace Lingran.L3;

/// <summary>Single-packet TUN device contract used by mobile VPN services.</summary>
public interface IL3TunDevice : IAsyncDisposable
{
    /// <summary>Interface name reported by the operating system.</summary>
    string Name { get; }
    /// <summary>Maximum packet size accepted by the interface.</summary>
    int Mtu { get; }
    /// <summary>Reads one packet into the buffer; zero means the device closed or failed.</summary>
    ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
    /// <summary>Writes one complete packet to the device.</summary>
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}
