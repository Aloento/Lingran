using System.Net;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class MultiKeyLookServerFrontTests
{
    private static readonly DateTimeOffset BaseTime = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly IPEndPoint Remote = new(IPAddress.Parse("203.0.113.7"), 443);
    private const ulong Caps = ProtocolV2.BaselineCapabilities;

    private static byte[] Key(byte start)
        => Enumerable.Range(0, 32).Select(i => (byte)(start + i * 11)).ToArray();

    [Fact]
    public void NamedKey_IsSelectedFromOneSharedFlight_AndSelectsTheServerShaper()
    {
        byte[][] keys = [Key(1), Key(2), Key(3)];
        byte[] selected = keys[1];
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(keys, Caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(selected, "named.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();

        Assert.Equal(3, front.KeyCount);
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        Assert.Equal(1, front.ActiveFlights);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.Equal(1, answer.KeyIndex);
        Assert.Equal(1, front.ActiveFlights);
        Assert.NotNull(answer.Session);
        Assert.NotNull(answer.NegotiatedSession);
        foreach (byte[] datagram in answer.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            Assert.NotEqual(QuicLookHandshakeStatus.Failed, status);
            if (status == QuicLookHandshakeStatus.Completed) break;
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        Assert.Equal(answer.SessionId, client.SessionId);
        Assert.Equal(answer.NegotiatedSession.ClientToServerKey, client.NegotiatedSession!.ClientToServerKey);

        byte[] copy = front.CopyPreSharedKey(1);
        Assert.Equal(selected, copy);
        copy[0] ^= 0xff;
        Assert.Equal(selected, front.CopyPreSharedKey(1));

        QuicLookDataShaper serverShaper = front.CreateServerShaper(answer.KeyIndex);
        QuicLookDataShaper clientShaper = new(selected, client: true, shortHeaders: true);
        byte[] inner = Enumerable.Repeat((byte)0x5a, 64).ToArray();
        byte[] wrapped = clientShaper.Wrap(inner);
        Assert.True(serverShaper.ShortHeaders);
        Assert.True(serverShaper.TryUnwrap(wrapped, out byte[] decoded));
        Assert.Equal(inner, decoded);
        Assert.False(front.CreateServerShaper(0).TryUnwrap(wrapped, out _));

        clock.Now = clock.Now.AddMilliseconds(QuicLookServerFront.ResendGapMilliseconds);
        QuicLookServerAnswer repeat = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Repeat, repeat.Verdict);
        Assert.Equal(1, repeat.KeyIndex);
        Assert.Null(repeat.Session);
        Assert.Equal(answer.Datagrams, repeat.Datagrams);
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void UnknownKey_ProducesNoLookFlightOrSession()
    {
        byte[][] keys = [Key(1), Key(2)];
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(keys, Caps, new SequenceRandom(0x33, 1), clock);
        using var unknownClient = new QuicLookClientHandshake(Key(9), "unknown.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = unknownClient.Resend();

        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        Assert.Equal(1, front.ActiveFlights);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.NotOurs, answer.Verdict);
        Assert.Equal(-1, answer.KeyIndex);
        Assert.Empty(answer.Datagrams);
        Assert.Null(answer.Session);
        Assert.Null(answer.NegotiatedSession);
        Assert.Equal(2, answer.SiteDatagrams.Count);
        Assert.Contains(flight[0], answer.SiteDatagrams);
        Assert.Contains(flight[1], answer.SiteDatagrams);
        Assert.Equal(1, front.ActiveFlights);

        // The rejected flight stays terminal and never turns into a look reply.
        QuicLookServerAnswer again = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.NotOurs, again.Verdict);
        Assert.Equal(-1, again.KeyIndex);
        Assert.Empty(again.Datagrams);
        Assert.Single(again.SiteDatagrams);
        Assert.Equal(flight[1], again.SiteDatagrams[0]);
        Assert.Equal(1, front.ActiveFlights);

        // An unknown flight does not poison the sender or create per-key front state.
        using var namedClient = new QuicLookClientHandshake(keys[0], "known.test", Caps, 1250, new SequenceRandom(0x19, 1), clock);
        byte[][] namedFlight = namedClient.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, namedFlight[0]).Verdict);
        QuicLookServerAnswer namedAnswer = front.Offer(Remote, namedFlight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, namedAnswer.Verdict);
        Assert.Equal(0, namedAnswer.KeyIndex);
        Assert.NotNull(namedAnswer.Session);
        namedAnswer.Session!.Dispose();
    }

    [Fact]
    public void SingleKeyOverload_ReportsKeyZero()
    {
        byte[] key = Key(4);
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(key, Caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(key, "single.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.Equal(0, answer.KeyIndex);
        Assert.Equal(1, front.KeyCount);
        answer.Session!.Dispose();
    }

    [Fact]
    public void ReturnedPath_UsesSelectedKeyForFlowConnectionId()
    {
        byte[][] keys = [Key(1), Key(2)];
        byte[] selected = keys[1];
        var clock = new FixedTimeProvider(BaseTime);
        const uint requested = 0x01020304;
        using var front = new QuicLookServerFront(keys, Caps, new SequenceRandom(0x33, 1), clock, here: _ => true);
        using var client = new QuicLookClientHandshake(selected, "path.test", Caps, 1250, new SequenceRandom(0x11, 0), clock,
            path: new QuicLookPathJoin(requested, 9, Back: true));
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.Equal(1, answer.KeyIndex);
        Assert.Null(answer.Session);
        Assert.Null(answer.NegotiatedSession);
        Assert.Equal(new QuicLookPathJoin(requested, 9, true), answer.Path);
        foreach (byte[] datagram in answer.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            Assert.NotEqual(QuicLookHandshakeStatus.Failed, status);
            if (status == QuicLookHandshakeStatus.Completed) break;
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        Assert.Equal(QuicLookDataShaper.DeriveFlowConnectionId(selected, client.EphemeralClientPublicKey, requested, 9),
            client.ServerSourceConnectionId.ToArray());
        Assert.NotEqual(QuicLookDataShaper.DeriveFlowConnectionId(keys[0], client.EphemeralClientPublicKey, requested, 9),
            client.ServerSourceConnectionId.ToArray());
        client.Session!.Dispose();
    }

    [Fact]
    public void ConstructorAndKeyAccessors_RejectInvalidCredentialLists()
    {
        Assert.Throws<ArgumentNullException>(() => new QuicLookServerFront((IReadOnlyList<byte[]>)null!, Caps));
        Assert.Throws<ArgumentException>(() => new QuicLookServerFront(Array.Empty<byte[]>(), Caps));
        Assert.Throws<ArgumentException>(() => new QuicLookServerFront(new byte[][] { Key(1), null! }, Caps));
        Assert.Throws<ArgumentException>(() => new QuicLookServerFront(new byte[][] { new byte[16] }, Caps));
        using var front = new QuicLookServerFront(new byte[][] { Key(1) }, Caps);
        Assert.Throws<ArgumentOutOfRangeException>(() => front.CopyPreSharedKey(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => front.CopyPreSharedKey(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => front.CreateServerShaper(1));
    }
};
