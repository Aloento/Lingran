namespace TsubasaSharp.L3;

/// <summary>
/// TEMPORARY build-compatible seam. Mirrors v1/agent/l3-core's TsubasaSharp.L3.IL3TunDevice
/// (Name, Mtu, ReadPacketAsync, WritePacketAsync) so the Android fd device can be written and
/// compiled before that branch merges. Delete this file and reference the real TsubasaSharp.L3
/// project once it lands; platform TUN devices must keep implementing this exact shape.
/// Single-packet TUN contract used by the L3 session layer. Reads return one complete IP packet
/// (never an offload aggregate); writes must consume one complete IP packet. Implementations
/// own the OS device and do not belong to the tunnel protocol.
/// </summary>
public interface IL3TunDevice : IAsyncDisposable
{
    string Name { get; }
    int Mtu { get; }

    /// <summary>Reads one packet into <paramref name="buffer"/>; zero means the device closed/failed.</summary>
    ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);

    /// <summary>Writes one complete packet to the device.</summary>
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}
