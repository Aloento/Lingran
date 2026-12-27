using System.Net;

namespace TsubasaSharp.V1.Entry;

/// <summary>
/// One client request translated into a policy-neutral flow description. The entry library makes no
/// routing decision: it records what the client asked for and hands the request to the single
/// explicitly injected <see cref="IEntryFlowDispatcher"/>. It never resolves a domain and never
/// dials a destination itself.
/// </summary>
public sealed class EntryFlowRequest
{
    /// <summary>Creates a validated flow request.</summary>
    /// <param name="protocol">The local entry protocol that produced the request.</param>
    /// <param name="transport">The transport requested for the remote destination.</param>
    /// <param name="destination">The destination exactly as named by the client.</param>
    /// <param name="sourceEndPoint">The client's TCP peer endpoint for TCP flows; for a SOCKS5 UDP flow, the client's UDP source endpoint pinned for the association.</param>
    /// <param name="listenerEndPoint">The local listener endpoint that accepted the TCP connection.</param>
    public EntryFlowRequest(
        EntryProtocol protocol,
        EntryTransportProtocol transport,
        EntryDestination destination,
        IPEndPoint sourceEndPoint,
        IPEndPoint listenerEndPoint)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(sourceEndPoint);
        ArgumentNullException.ThrowIfNull(listenerEndPoint);
        if (!Enum.IsDefined(protocol))
            throw new ArgumentOutOfRangeException(nameof(protocol));
        if (!Enum.IsDefined(transport))
            throw new ArgumentOutOfRangeException(nameof(transport));

        bool valid = protocol switch
        {
            EntryProtocol.Socks5Connect => transport == EntryTransportProtocol.Tcp,
            EntryProtocol.Socks5UdpAssociate => transport == EntryTransportProtocol.Udp,
            EntryProtocol.HttpConnect => transport == EntryTransportProtocol.Tcp,
            _ => false,
        };
        if (!valid)
            throw new ArgumentException("The protocol and transport do not match.", nameof(transport));

        Protocol = protocol;
        Transport = transport;
        Destination = destination;
        SourceEndPoint = Copy(sourceEndPoint);
        ListenerEndPoint = Copy(listenerEndPoint);
    }

    /// <summary>The local entry protocol that produced the request.</summary>
    public EntryProtocol Protocol { get; }

    /// <summary>The transport requested for the remote destination.</summary>
    public EntryTransportProtocol Transport { get; }

    /// <summary>The destination exactly as named by the client.</summary>
    public EntryDestination Destination { get; }

    /// <summary>
    /// The client's TCP peer endpoint for TCP flows. For a SOCKS5 UDP flow this is the UDP source
    /// endpoint pinned for the association; IPv4-mapped forms are reduced to IPv4.
    /// </summary>
    public IPEndPoint SourceEndPoint { get; }

    /// <summary>The local endpoint of the accepted TCP connection.</summary>
    public IPEndPoint ListenerEndPoint { get; }

    /// <summary>The destination kind.</summary>
    public EntryTargetKind TargetKind => Destination.Kind;

    /// <summary>The client-provided destination host text, or canonical numeric address text.</summary>
    public string Host => Destination.Host;

    /// <summary>The parsed destination address for numeric destinations; otherwise null.</summary>
    public IPAddress? DestinationAddress => Destination.Address;

    /// <summary>The remote destination port.</summary>
    public int DestinationPort => Destination.Port;

    private static IPEndPoint Copy(IPEndPoint endpoint) => new(endpoint.Address, endpoint.Port);

    /// <inheritdoc />
    public override string ToString() => Protocol + "/" + Transport + " " + Destination;
}
