using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.HttpLane.Hosting;

namespace TsubasaSharp.V1.ClientHost.Http2;

/// <summary>
/// One node's complete HTTP lane carrier composition: the mapped endpoint, the single owned-handler
/// carrier factory, the node-bound authentication gate, and the resulting <see cref="ClientHostExit"/>.
/// Instances are created only by <see cref="HttpLaneClientHostComposer"/>.
/// </summary>
public sealed class HttpLaneNodeBinding
{
    internal HttpLaneNodeBinding(
        string nodeId,
        Uri endpoint,
        HttpLaneCarrierFactory carrierFactory,
        HttpLaneAuthenticationGate authenticationGate,
        ClientHostExit exit,
        int maxPacketSize,
        int outboundQueueCapacity)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        CarrierFactory = carrierFactory;
        AuthenticationGate = authenticationGate;
        Exit = exit;
        MaxPacketSize = maxPacketSize;
        OutboundQueueCapacity = outboundQueueCapacity;
    }

    /// <summary>The plan node id this binding belongs to.</summary>
    public string NodeId { get; }

    /// <summary>The validated endpoint produced by appending the lane path to the node's endpoint path.</summary>
    public Uri Endpoint { get; }

    /// <summary>The single carrier factory for this node, using the lane's owned HTTPS HTTP/2 handler.</summary>
    public HttpLaneCarrierFactory CarrierFactory { get; }

    /// <summary>The authentication gate bound to the same node and credential as <see cref="CarrierFactory"/>.</summary>
    public HttpLaneAuthenticationGate AuthenticationGate { get; }

    /// <summary>The client host exit carrying exactly <see cref="CarrierFactory"/> and <see cref="AuthenticationGate"/>.</summary>
    public ClientHostExit Exit { get; }

    /// <summary>The validated maximum TS1 packet payload size passed to the carrier factory.</summary>
    public int MaxPacketSize { get; }

    /// <summary>The validated outbound lane queue capacity passed to the carrier factory.</summary>
    public int OutboundQueueCapacity { get; }

    /// <summary>Returns a diagnostic description that never contains credential material.</summary>
    public override string ToString() =>
        $"HttpLaneNodeBinding {{ NodeId = {NodeId}, Endpoint = {Endpoint.AbsoluteUri}, " +
        $"MaxPacketSize = {MaxPacketSize}, OutboundQueueCapacity = {OutboundQueueCapacity}, Credentials = [redacted] }}";
}
