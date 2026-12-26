using System.Net;
using TsubasaSharp.RelayPaths;
using Xunit;

namespace TsubasaSharp.RelayRuntime.Tests;

/// <summary>
/// Pure field-plane middle-chain evidence: downstream and upstream segments are distinct
/// RelayPathSession links with distinct keys. A middle client's own hop-0 measurement plus
/// the hop picture it received from the next hop becomes its reply below; the origin client
/// shifts each level once. No sockets, timers, crypto negotiation or product wiring are used.
/// </summary>
public sealed class MiddleHopParityTests
{
    private static RelayEndpoint Endpoint(int port) => new(IPAddress.Parse("127.0.0.1"), port);

    private static HopStatus OnWire(HopStatus status)
        => Assert.Single(RelayWireCodec.DecodeHops(RelayWireCodec.EncodeHops([status])));

    private static byte[] Key(byte fill)
    {
        byte[] key = new byte[32];
        Array.Fill(key, fill);
        return key;
    }

    [Fact]
    public void MiddleReportsOwnUpstreamSegmentAndBeyondAndReplacesLaterPicture()
    {
        var network = new SimulatedNetwork();
        RelayEndpoint originClient0 = Endpoint(43000);
        RelayEndpoint middleDown0 = Endpoint(43100);
        RelayEndpoint middleUp0 = Endpoint(43200);
        RelayEndpoint originServer0 = Endpoint(43300);
        RelayRuntimeOptions Options(uint session, RelayRuntimeRole role) => new()
        {
            SessionId = session,
            Role = role,
            MaxDatagramBytes = 1500,
            PathDeadAfter = TimeSpan.FromSeconds(4),
            ProbeEvery = TimeSpan.FromSeconds(1),
        };

        using var originClient = new RelayPathSession(Options(42, RelayRuntimeRole.Client), network);
        using var middleDown = new RelayPathSession(Options(42, RelayRuntimeRole.Relay), network);
        using var middleUp = new RelayPathSession(Options(41, RelayRuntimeRole.Client), network);
        using var originServer = new RelayPathSession(Options(41, RelayRuntimeRole.Server), network);
        originClient.InstallKeys(0, Key(1), Key(2));
        middleDown.InstallKeys(0, Key(2), Key(1));
        middleUp.InstallKeys(0, Key(3), Key(4));
        originServer.InstallKeys(0, Key(4), Key(3));
        TimeSpan start = TimeSpan.FromSeconds(10);
        originClient.ConfigurePath(0, originClient0, middleDown0, start);
        middleDown.ConfigurePath(0, middleDown0, originClient0, start);
        middleUp.ConfigurePath(0, middleUp0, originServer0, start);
        originServer.ConfigurePath(0, originServer0, middleUp0, start);
        network.Bind(originClient0, (packet, now) => originClient.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        network.Bind(middleDown0, (packet, now) => middleDown.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        network.Bind(middleUp0, (packet, now) => middleUp.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        network.Bind(originServer0, (packet, now) => originServer.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));

        var originOwn = new HopStatus(0, TimeSpan.FromMilliseconds(8), 0.00, 300_000, 1100, 1400);
        var middleOwn = new HopStatus(0, TimeSpan.FromMilliseconds(12), 0.01, 200_000, 1000, 1300);
        var beyond = new HopStatus(0, TimeSpan.FromMilliseconds(35), 0.02, 100_000, 900, 1200);
        originClient.SetOwnHop(originOwn);
        middleUp.SetOwnHop(middleOwn);
        originServer.SetHopsProvider(() => [beyond]);

        // The middle's client asks the next hop first. Its reply has the next hop's own
        // upstream at relative hop 0; receiving it shifts that entry to hop 1 locally.
        Assert.True(middleUp.AskHops(start));
        Assert.Equal(1, middleUp.Tick(start).DatagramsSent);
        network.Pump(start);
        Assert.Equal(1, middleUp.HopChain.CachedCount);
        Assert.Equal([middleOwn with { Hop = 0 }, OnWire(beyond) with { Hop = 1 }], middleUp.Hops);

        // A middle relays the upward measurement it already holds, unchanged. Its own
        // segment is hop 0 relative to itself and the next hop's statuses follow.
        middleDown.SetHopsProvider(() => middleUp.Hops);
        Assert.True(originClient.AskHops(start));
        Assert.Equal(1, originClient.Tick(start).DatagramsSent);
        network.Pump(start);
        Assert.Equal(2, originClient.HopChain.CachedCount);
        Assert.Equal(
            [originOwn, OnWire(middleOwn) with { Hop = 1 }, OnWire(beyond) with { Hop = 2 }],
            originClient.Hops);
        Assert.False(originClient.Controller.HopsOutstanding);

        // A later answer is a complete replacement learned through the same middle.
        var replacement = new HopStatus(0, TimeSpan.FromMilliseconds(55), 0.04, 75_000, 800, 1100);
        originServer.SetHopsProvider(() => [replacement]);
        TimeSpan later = start + TimeSpan.FromMilliseconds(250);
        Assert.True(middleUp.AskHops(later));
        Assert.Equal(1, middleUp.Tick(later).DatagramsSent);
        network.Pump(later);
        Assert.Equal([middleOwn, OnWire(replacement) with { Hop = 1 }], middleUp.Hops);
        later += TimeSpan.FromMilliseconds(250);
        Assert.True(originClient.AskHops(later));
        Assert.Equal(1, originClient.Tick(later).DatagramsSent);
        network.Pump(later);
        Assert.Equal(2, originClient.HopChain.CachedCount);
        Assert.Equal(
            [originOwn, OnWire(middleOwn) with { Hop = 1 }, OnWire(replacement) with { Hop = 2 }],
            originClient.Hops);
    }
}
