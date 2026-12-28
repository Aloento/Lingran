namespace TsubasaSharp.V1.Gateway;

/// <summary>
/// Server-side attachment model. The A/B choice is not made by this package and neither value is a
/// claim that the model is approved or complete.
/// </summary>
public enum GatewayFlowAttachmentModel
{
    /// <summary>Candidate A: ReliableIpPackets carried as complete IP packets to/from a gateway TUN.</summary>
    ReliableIpPacketsToTun,

    /// <summary>Candidate B: ReliableBytes terminated by an audited local TCP stack and an outbound TCP socket.</summary>
    ReliableBytesToTcp,
}

/// <summary>
/// Model-neutral host seam for whichever server-side L3 attachment is chosen after the A/B decision.
/// This package currently implements only the candidate-A attachment (GatewayL3Adapter) and provides
/// no model-B terminator or outbound socket implementation. Each model keeps its own admission and
/// binding API; this seam covers polling, fault state, and model identification only.
/// </summary>
public interface IGatewayFlowAttachment
{
    GatewayFlowAttachmentModel Model { get; }
    bool IsFaulted { get; }
    ValueTask<int> PumpAsync(CancellationToken cancellationToken = default);
}
