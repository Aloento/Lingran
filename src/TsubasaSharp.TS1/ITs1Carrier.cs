namespace TsubasaSharp.TS1;

public enum Ts1CarrierSendResult
{
    Accepted = 0,
    Closed = 1,
}

/// <summary>
/// Carrier adapter contract (spec §10.1). The carrier owns congestion control and the byte allowance;
/// TS1 only sends a packet when its whole encoded length fits the current allowance.
/// </summary>
public interface ITs1Carrier
{
    /// <summary>Fixed session MPS (>= 64), shared by both directions.</summary>
    int Mps { get; }

    /// <summary>Current non-negative byte allowance granted by carrier congestion control.</summary>
    int GetTxAllowanceBytes();

    /// <summary>Hands exactly one encoded TS1 Packet to the carrier. Synchronously deducts allowance.</summary>
    ValueTask<Ts1CarrierSendResult> SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default);

    /// <summary>Completes when allowance may have changed, the carrier closed, or cancellation was requested.</summary>
    ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default);
}
