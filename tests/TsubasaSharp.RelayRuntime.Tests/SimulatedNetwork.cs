using System.Net;
using TsubasaSharp.RelayPaths;
using TsubasaSharp.RelayRuntime;

namespace TsubasaSharp.RelayRuntime.Tests;

internal readonly record struct SimInbound(ReadOnlyMemory<byte> Wire, RelayEndpoint Remote, RelayEndpoint Local, int SourceSocket);

internal delegate void SimReceiver(SimInbound packet, TimeSpan now);

/// <summary>Deterministic FIFO network seam. It queues sends so auto-replies never recurse into Receive.</summary>
internal sealed class SimulatedNetwork : IRelayDatagramTransport
{
    private readonly Dictionary<RelayEndpoint, SimReceiver> _receivers = new();
    private readonly List<RelayDatagram> _queue = [];

    public Func<RelayDatagram, bool>? Drop { get; set; }
    public int Queued => _queue.Count;

    public void Bind(RelayEndpoint local, SimReceiver receiver) => _receivers.Add(local, receiver);

    public void Rebind(RelayEndpoint local, SimReceiver receiver) => _receivers[local] = receiver;

    public void Send(RelayDatagram datagram)
    {
        if (Drop?.Invoke(datagram) == true) return;
        _queue.Add(datagram with { Wire = datagram.Wire.ToArray() });
    }

    public List<RelayDatagram> TakeQueued()
    {
        var copy = _queue.ToList();
        _queue.Clear();
        return copy;
    }

    public bool Deliver(RelayDatagram datagram, TimeSpan now)
    {
        if (!_receivers.TryGetValue(datagram.Destination, out SimReceiver? receiver)) return false;
        receiver(new SimInbound(datagram.Wire, datagram.Local, datagram.Destination, datagram.SourceSocket), now);
        return true;
    }

    public int Pump(TimeSpan now)
    {
        int delivered = 0;
        while (_queue.Count > 0 && delivered < 10000)
        {
            RelayDatagram next = _queue[0];
            _queue.RemoveAt(0);
            if (Deliver(next, now)) delivered++;
            else throw new InvalidOperationException($"No receiver bound at {next.Destination}.");
        }

        if (_queue.Count != 0) throw new InvalidOperationException("The deterministic network pump did not settle.");
        return delivered;
    }
}

internal sealed class RuntimePair : IDisposable
{
    public static readonly RelayEndpoint C0 = new(IPAddress.Parse("127.0.0.1"), 41000);
    public static readonly RelayEndpoint C1 = new(IPAddress.Parse("127.0.0.1"), 41001);
    public static readonly RelayEndpoint S0 = new(IPAddress.Parse("127.0.0.1"), 42000);
    public static readonly RelayEndpoint S1 = new(IPAddress.Parse("127.0.0.1"), 42001);

    public SimulatedNetwork Network { get; } = new();
    public RelayPathSession Client { get; }
    public RelayPathSession Server { get; }

    public RuntimePair(RelayRuntimeOptions? clientOptions = null, RelayRuntimeOptions? serverOptions = null)
    {
        clientOptions ??= new RelayRuntimeOptions { SessionId = 7, MaxDatagramBytes = 1500, PathDeadAfter = TimeSpan.FromSeconds(4), ProbeEvery = TimeSpan.FromSeconds(1) };
        serverOptions ??= new RelayRuntimeOptions { SessionId = 7, Role = RelayRuntimeRole.Server, MaxDatagramBytes = 1500, PathDeadAfter = TimeSpan.FromSeconds(4), ProbeEvery = TimeSpan.FromSeconds(1) };
        Client = new RelayPathSession(clientOptions, Network);
        Server = new RelayPathSession(serverOptions, Network);
        Client.InstallKeys(0, Key(1), Key(2));
        Server.InstallKeys(0, Key(2), Key(1));
        Client.ConfigurePath(0, C0, S0, TimeSpan.Zero);
        Server.ConfigurePath(0, S0, C0, TimeSpan.Zero);
        Network.Bind(C0, (packet, now) => Client.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        Network.Bind(C1, (packet, now) => Client.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        Network.Bind(S0, (packet, now) => Server.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        Network.Bind(S1, (packet, now) => Server.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
    }

    public static byte[] Key(byte fill)
    {
        byte[] key = new byte[32];
        Array.Fill(key, fill);
        return key;
    }

    public void Dispose()
    {
        Client.Dispose();
        Server.Dispose();
    }
}

internal static class TestPacket
{
    public static byte[] Inner(params byte[] bytes) => bytes;
}
