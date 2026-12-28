using TsubasaSharp.V1.Tun.Packets;

namespace TsubasaSharp.V1.Tun;

/// <summary>A TUN device operation failed. Errno is the captured Linux errno or Windows error code when a native call reported one.</summary>
public sealed class TunDeviceException : IOException
{
    /// <summary>The operation that failed, such as open, read or write.</summary>
    public string Operation { get; }

    /// <summary>The Linux errno or Win32 error code when available; null when no single native error code applies.</summary>
    public int? Errno { get; }

    public TunDeviceException(string operation, int? errno, string message)
        : base(message)
    {
        Operation = operation;
        Errno = errno;
    }

    public TunDeviceException(string operation, int? errno, string message, Exception? innerException)
        : base(message, innerException)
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
