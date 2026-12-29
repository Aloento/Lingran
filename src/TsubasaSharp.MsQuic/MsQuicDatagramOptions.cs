namespace TsubasaSharp.MsQuic;

/// <summary>
/// Explicit bounds for the experimental TS1 unreliable-message DATAGRAM path. These bounds apply
/// only when a direct-MsQuic carrier or host is opted into that path; the default framed stream
/// carrier is unchanged. The send budget limits unresolved wrapper send operations, not bytes on
/// the wire and not congestion control.
/// </summary>
public sealed class MsQuicDatagramOptions
{
    /// <summary>Default bytes of TS1 packet payload allowed across unresolved datagram sends (1 MiB).</summary>
    public const int DefaultSendWindowBytes = 1024 * 1024;
    /// <summary>Smallest permitted send window. It must also be at least the session Mps.</summary>
    public const int MinimumSendWindowBytes = 64;
    /// <summary>Largest permitted send window (16 MiB). This rejects the stale multi-tens-of-MiB queueing regime.</summary>
    public const int MaximumSendWindowBytes = 16 * 1024 * 1024;
    /// <summary>Default maximum number of unresolved datagram send operations (256).</summary>
    public const int DefaultMaxOutstandingSends = 256;
    /// <summary>Largest permitted number of unresolved datagram send operations (4096).</summary>
    public const int MaximumOutstandingSends = 4096;
    /// <summary>Default bound for the wrapper's receive-datagram channel (64).</summary>
    public const int DefaultReceiveQueueCapacity = 64;
    /// <summary>Largest permitted wrapper receive-datagram queue (1024).</summary>
    public const int MaximumReceiveQueueCapacity = 1024;

    /// <summary>
    /// Bytes of full TS1 packet payload reserved for datagram-bearing packets until the wrapper's
    /// SendDatagramAsync task completes. A mixed packet reserves its whole length even though only
    /// its DataMessage records travel in the DATAGRAM. Range 64..16 MiB and at least the carrier Mps.
    /// </summary>
    public int SendWindowBytes { get; init; } = DefaultSendWindowBytes;

    /// <summary>Maximum unresolved wrapper datagram sends. Range 1..4096.</summary>
    public int MaxOutstandingSends { get; init; } = DefaultMaxOutstandingSends;

    /// <summary>Bound passed to the MsQuic wrapper's inbound datagram channel. Range 1..1024.</summary>
    public int ReceiveQueueCapacity { get; init; } = DefaultReceiveQueueCapacity;

    /// <summary>Validates the bounds for use with a DATAGRAM-capable connection.</summary>
    /// <exception cref="ArgumentOutOfRangeException">A bound is outside its supported range.</exception>
    public void Validate()
    {
        if (SendWindowBytes is < MinimumSendWindowBytes or > MaximumSendWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(SendWindowBytes),
                "Datagram SendWindowBytes must be between 64 and 16777216 bytes.");
        if (MaxOutstandingSends is < 1 or > MaximumOutstandingSends)
            throw new ArgumentOutOfRangeException(nameof(MaxOutstandingSends),
                "Datagram MaxOutstandingSends must be between 1 and 4096.");
        if (ReceiveQueueCapacity is < 1 or > MaximumReceiveQueueCapacity)
            throw new ArgumentOutOfRangeException(nameof(ReceiveQueueCapacity),
                "Datagram ReceiveQueueCapacity must be between 1 and 1024.");
    }

    /// <inheritdoc />
    public override string ToString() =>
        $"MsQuicDatagramOptions {{ SendWindowBytes = {SendWindowBytes}, MaxOutstandingSends = {MaxOutstandingSends}, ReceiveQueueCapacity = {ReceiveQueueCapacity} }}";
}
