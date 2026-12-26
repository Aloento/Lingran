using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

/// <summary>One sealed relay datagram, with the local path binding needed by a socket transport.</summary>
public readonly record struct RelayDatagram(
    int Path,
    RelayEndpoint Local,
    RelayEndpoint Destination,
    int SourceSocket,
    ReadOnlyMemory<byte> Wire);

/// <summary>IO seam for relay paths. Implementations must not call Receive synchronously from Send.</summary>
public interface IRelayDatagramTransport
{
    void Send(RelayDatagram datagram);
}

/// <summary>Delegate adapter useful for hosts, tests, and deterministic simulators.</summary>
public sealed class RelayDatagramTransport : IRelayDatagramTransport
{
    private readonly Action<RelayDatagram> _send;

    public RelayDatagramTransport(Action<RelayDatagram> send)
    {
        ArgumentNullException.ThrowIfNull(send);
        _send = send;
    }

    public void Send(RelayDatagram datagram) => _send(datagram);
}
