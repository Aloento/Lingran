using System.Buffers.Binary;

namespace Lingran.FastTcp.NativeIo;

/// <summary>
/// Capability flags for a native packet provider. The FastTCP native-I/O providers are L3 IP packet providers
/// (Linux TUN and WinDivert network layer); TUN requires root/CAP_NET_ADMIN, WinDivert requires an elevated
/// Administrator token and the bundled or a configured official WinDivert installation.
/// </summary>
[Flags]
public enum NativePacketProviderCapabilities
{
    None = 0,
    Layer3 = 1 << 0,
    Layer2 = 1 << 1,
    Ipv4 = 1 << 2,
    Ipv6 = 1 << 3,
    BatchReceive = 1 << 4,
    BatchSend = 1 << 5,
    LoopbackMetadata = 1 << 6,
    RequiresElevation = 1 << 7,
}

/// <summary>
/// Provider-neutral metadata attached to a received or sent packet. It deliberately contains no provider-specific
/// pointer or object so callers can copy it freely. WinDivert fills Loopback/Outbound/InterfaceIndex/
/// ProviderTimestamp/ProviderFlags from WINDIVERT_ADDRESS; Linux TUN fills InterfaceIndex and IsIpv6.
/// </summary>
public readonly record struct NativePacketMetadata
{
    public bool Loopback { get; init; }
    public bool Outbound { get; init; }
    public bool IsIpv6 { get; init; }
    public bool Truncated { get; init; }
    public uint InterfaceIndex { get; init; }
    public int OriginalLength { get; init; }
    public long ProviderTimestamp { get; init; }
    public uint ProviderFlags { get; init; }

    public static NativePacketMetadata FromPacket(ReadOnlySpan<byte> packet, bool loopback = false)
    {
        return new NativePacketMetadata
        {
            Loopback = loopback,
            IsIpv6 = packet.Length > 0 && (packet[0] >> 4) == 6,
            OriginalLength = packet.Length,
        };
    }
}

/// <summary>
/// Reusable caller-owned receive buffer. The provider writes at most Storage.Length bytes and sets Length (bytes
/// received) and Metadata. Callers should normally provide Storage of at least MaxPacketBytes when packet lossless
/// truncation reporting is not wanted; smaller buffers are accepted and set Metadata.Truncated when necessary.
/// This is a mutable struct by design so a batch can be allocated once and reused without per-packet allocations.
/// </summary>
public struct NativePacketBuffer
{
    public NativePacketBuffer(Memory<byte> storage)
    {
        Storage = storage;
        Length = 0;
        Metadata = default;
    }

    public Memory<byte> Storage { get; }
    public int Length { get; set; }
    public NativePacketMetadata Metadata { get; set; }

    public readonly ReadOnlyMemory<byte> Packet
    {
        get
        {
            if ((uint)Length > (uint)Storage.Length)
            {
                throw new InvalidOperationException("NativePacketBuffer.Length exceeds Storage.Length.");
            }

            return Storage.Slice(0, Length);
        }
    }

    public readonly NativePacketView AsView() => new(Packet, Metadata);
}

/// <summary>Caller-owned send view. The memory must stay valid for the duration of SendBatch.</summary>
public readonly struct NativePacketView
{
    public NativePacketView(ReadOnlyMemory<byte> data, NativePacketMetadata metadata = default)
    {
        Data = data;
        Metadata = metadata;
    }

    public ReadOnlyMemory<byte> Data { get; }
    public NativePacketMetadata Metadata { get; }
}

/// <summary>
/// Provider-neutral native packet I/O seam for FastTCP raw-packet carriers/listeners. Methods are synchronous so
/// hot receive/send loops can reuse buffers without async state allocations; callers run them on their own worker
/// threads and pass cancellation tokens where blocking is possible.
/// Contract:
/// - ReceiveBatch drains up to destination.Length packets. timeoutMilliseconds: -1 blocks until a packet or
///   disposal, 0 only drains already-available packets, positive waits at most that many milliseconds; returns 0
///   on timeout or after Dispose (never fabricates packets).
/// - SendBatch sends the provided packets in order and returns the number fully accepted by the provider; failures
///   throw instead of silently claiming success.
/// - Implementations are not safe for multiple concurrent receive consumers or concurrent send callers unless
///   documented otherwise; Dispose unblocks pending receives and releases the native handle.
/// </summary>
public interface INativePacketProvider : IDisposable
{
    string Name { get; }
    NativePacketProviderCapabilities Capabilities { get; }
    int MaxPacketBytes { get; }
    int ReceiveBatch(Span<NativePacketBuffer> destination, int timeoutMilliseconds, CancellationToken cancellationToken = default);
    int SendBatch(ReadOnlySpan<NativePacketView> packets, CancellationToken cancellationToken = default);
}