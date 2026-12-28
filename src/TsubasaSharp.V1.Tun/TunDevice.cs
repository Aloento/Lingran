using TsubasaSharp.V1.Tun.Packets;

namespace TsubasaSharp.V1.Tun;

/// <summary>A Linux TUN operation failed. Errno is the captured Linux errno when a native syscall failed.</summary>
public sealed class TunDeviceException : IOException
{
    public string Operation { get; }
    public int? Errno { get; }

    public TunDeviceException(string operation, int? errno, string message)
        : base(message)
    {
        Operation = operation;
        Errno = errno;
    }
}

/// <summary>
/// OS-facing single-packet TUN contract. ReadPacketAsync returns exactly one parsed complete IP packet. WritePacketAsync
/// accepts exactly one complete IP packet and rejects empty, truncated, malformed, or multi-packet input before any
/// native write. Implementations must preserve packet bytes unchanged and observe cancellation and disposal.
/// </summary>
public interface ITunDevice : IAsyncDisposable, IDisposable
{
    string Name { get; }
    int Mtu { get; }
    int MaxPacketBytes { get; }
    ValueTask<ParsedIpPacket> ReadPacketAsync(CancellationToken cancellationToken = default);
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}
