using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.H3Client;

namespace TsubasaSharp.V1.ClientHost.H3;

/// <summary>
/// One node's complete HTTP/3 TS1 carrier composition: the mapped endpoint, the single helper-backed
/// carrier factory, the node-bound authentication gate, and the resulting <see cref="ClientHostExit"/>.
/// Instances are created only by <see cref="H3ClientHostComposer"/>.
/// </summary>
public sealed class H3ClientNodeBinding
{
    internal H3ClientNodeBinding(
        string nodeId,
        Uri endpoint,
        string serverName,
        H3ClientCarrierFactory carrierFactory,
        H3ClientAuthenticationGate authenticationGate,
        ClientHostExit exit,
        int maxPacketSize,
        int quicInitialPacketSize,
        int datagramPayloadCapability)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        ServerName = serverName;
        CarrierFactory = carrierFactory;
        AuthenticationGate = authenticationGate;
        Exit = exit;
        MaxPacketSize = maxPacketSize;
        QuicInitialPacketSize = quicInitialPacketSize;
        DatagramPayloadCapability = datagramPayloadCapability;
    }

    /// <summary>The plan node id this binding belongs to.</summary>
    public string NodeId { get; }

    /// <summary>The validated endpoint produced by appending the lane path to the node's endpoint path.</summary>
    public Uri Endpoint { get; }

    /// <summary>The explicit TLS server name sent to the helper (and used for hostname validation).</summary>
    public string ServerName { get; }

    /// <summary>The single standards-only HTTP/3 helper carrier factory for this node.</summary>
    public H3ClientCarrierFactory CarrierFactory { get; }

    /// <summary>The authentication gate bound to the same node and credential as <see cref="CarrierFactory"/>.</summary>
    public H3ClientAuthenticationGate AuthenticationGate { get; }

    /// <summary>The client host exit carrying exactly <see cref="CarrierFactory"/> and <see cref="AuthenticationGate"/>.</summary>
    public ClientHostExit Exit { get; }

    /// <summary>The validated maximum TS1 packet payload size passed to the carrier factory.</summary>
    public int MaxPacketSize { get; }

    /// <summary>The validated QUIC InitialPacketSize passed to the helper.</summary>
    public int QuicInitialPacketSize { get; }

    /// <summary>The fixed quic-go datagram payload capability for the configured initial QUIC packet size.</summary>
    public int DatagramPayloadCapability { get; }

    /// <summary>Returns a diagnostic description that never contains credential material.</summary>
    public override string ToString() =>
        $"H3ClientNodeBinding {{ NodeId = {NodeId}, Endpoint = {Endpoint.AbsoluteUri}, ServerName = {ServerName}, " +
        $"MaxPacketSize = {MaxPacketSize}, QuicInitialPacketSize = {QuicInitialPacketSize}, Credentials = [redacted] }}";
}
