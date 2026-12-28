using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.V1.Gateway;

/// <summary>Where the L3 adapter writes complete, validated reply packets.</summary>
public interface IGatewayL3PacketSink
{
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);
}

/// <summary>
/// Thin adapter onto the retained kernel gateway runtime. The runtime performs real TUN writes,
/// routing, NAT, full-cone and hairpin rules; this class adds no second NAT or route path.
/// </summary>
public sealed class KernelGatewayPacketSink : IGatewayL3PacketSink
{
    private readonly IKernelGatewayRuntime _runtime;

    public KernelGatewayPacketSink(IKernelGatewayRuntime runtime)
    {
        ArgumentNullException.ThrowIfNull(runtime);
        _runtime = runtime;
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        => _runtime.WritePacketAsync(packet, cancellationToken);
}
