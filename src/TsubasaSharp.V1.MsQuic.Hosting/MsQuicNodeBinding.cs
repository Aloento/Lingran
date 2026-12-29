using TsubasaSharp.ClientHost;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>One composed direct MsQuic node binding. It never contains credential material.</summary>
public sealed class MsQuicNodeBinding
{
    internal MsQuicNodeBinding(string nodeId, Uri endpoint, string serverName, MsQuicCarrierFactory carrierFactory, MsQuicAuthenticationGate authenticationGate, ClientHostExit exit)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        ServerName = serverName;
        CarrierFactory = carrierFactory;
        AuthenticationGate = authenticationGate;
        Exit = exit;
    }

    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The node endpoint; its host and port select the direct QUIC target and its path is not sent.</summary>
    public Uri Endpoint { get; }
    /// <summary>The explicit TLS hostname / SNI used for this node.</summary>
    public string ServerName { get; }
    /// <summary>The one direct MsQuic carrier factory for this node.</summary>
    public MsQuicCarrierFactory CarrierFactory { get; }
    /// <summary>The node-bound authentication gate for this node.</summary>
    public MsQuicAuthenticationGate AuthenticationGate { get; }
    /// <summary>The ClientHostExit wiring this node to the composer.</summary>
    public ClientHostExit Exit { get; }

    /// <inheritdoc />
    public override string ToString() => $"direct MsQuic node binding {NodeId}";
}