using TsubasaSharp.ClientHost;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.V1.HttpLane.Bond;

namespace TsubasaSharp.ClientHost.Http2;

/// <summary>
/// Experimental node composition that opens a fixed number of independently owned HTTPS HTTP/2 lane handlers
/// through one <see cref="BondCarrierFactory"/>. It is produced only by
/// <see cref="HttpLaneClientHostComposer.BindBonded"/>; the default single-lane path is unchanged.
/// </summary>
public sealed class HttpLaneBondedNodeBinding
{
    internal HttpLaneBondedNodeBinding(
        string nodeId,
        Uri endpoint,
        BondCarrierFactory carrierFactory,
        IReadOnlyList<HttpLaneCarrierFactory> childCarrierFactories,
        HttpLaneAuthenticationGate authenticationGate,
        ClientHostExit exit,
        int maxPacketSize,
        int outboundQueueCapacity,
        int maxWriteBatchBytes,
        int initialHttp2StreamWindowSize,
        int laneCount,
        int inboundWindowPackets)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        CarrierFactory = carrierFactory;
        ChildCarrierFactories = Array.AsReadOnly(childCarrierFactories.ToArray());
        AuthenticationGate = authenticationGate;
        Exit = exit;
        MaxPacketSize = maxPacketSize;
        OutboundQueueCapacity = outboundQueueCapacity;
        MaxWriteBatchBytes = maxWriteBatchBytes;
        InitialHttp2StreamWindowSize = initialHttp2StreamWindowSize;
        LaneCount = laneCount;
        InboundWindowPackets = inboundWindowPackets;
    }

    /// <summary>The plan node id this binding belongs to.</summary>
    public string NodeId { get; }
    /// <summary>The validated endpoint produced by appending the lane path to the node's endpoint path.</summary>
    public Uri Endpoint { get; }
    /// <summary>The single composite carrier factory for this node.</summary>
    public BondCarrierFactory CarrierFactory { get; }
    /// <summary>The N per-lane owned-handler carrier factories in lane index order.</summary>
    public IReadOnlyList<HttpLaneCarrierFactory> ChildCarrierFactories { get; }
    /// <summary>The node-bound authentication gate shared with the composite carrier factory.</summary>
    public HttpLaneAuthenticationGate AuthenticationGate { get; }
    /// <summary>The client host exit carrying exactly the composite carrier factory and the node gate.</summary>
    public ClientHostExit Exit { get; }
    /// <summary>The validated maximum TS1 packet payload size passed to each child factory.</summary>
    public int MaxPacketSize { get; }
    /// <summary>The validated outbound queue capacity passed to each child factory.</summary>
    public int OutboundQueueCapacity { get; }
    /// <summary>The validated largest coalesced write passed to each child factory.</summary>
    public int MaxWriteBatchBytes { get; }
    /// <summary>The validated per-stream receive window passed to each child factory.</summary>
    public int InitialHttp2StreamWindowSize { get; }
    /// <summary>The exact fixed number of independently connected lanes in this bond.</summary>
    public int LaneCount { get; }
    /// <summary>The bounded inbound reorder window in complete TS1 packets.</summary>
    public int InboundWindowPackets { get; }

    /// <summary>Returns a diagnostic description that never contains credential or group capability material.</summary>
    public override string ToString() =>
        $"HttpLaneBondedNodeBinding {{ NodeId = {NodeId}, Endpoint = {Endpoint.AbsoluteUri}, LaneCount = {LaneCount}, " +
        $"InboundWindowPackets = {InboundWindowPackets}, MaxPacketSize = {MaxPacketSize}, Credentials = [redacted] }}";
}
