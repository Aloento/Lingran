using TsubasaSharp.Protocol;
using TsubasaSharp.Crypto;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class LookTwoKeysTests
{
    private static readonly DateTimeOffset BaseTime = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly System.Net.IPEndPoint Remote = new(System.Net.IPAddress.Parse("203.0.113.7"), 443);
    private const ulong OldCaps = ProtocolV2.BaselineCapabilities;
    private static readonly ulong TwoKeyCaps = OldCaps | ProtocolV2.CapTwoKeys;

    private static byte[] Psk(byte start) => Enumerable.Range(0, 32).Select(i => (byte)(start + i * 7)).ToArray();

    private static QuicLookClientHandshake Complete(byte[] psk, string serverName, ulong offered, ulong serverCaps)
    {
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(psk, serverCaps, new SequenceRandom(0x33, 1), clock);
        var client = new QuicLookClientHandshake(psk, serverName, offered, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        foreach (byte[] datagram in answer.Datagrams) client.Receive(datagram);
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        return client;
    }

    [Fact]
    public void FirstContactKeepsCompatibilityShare_ThenBrowserStyleIsUsedForKnownServer()
    {
        byte[] psk = Psk(0x31);
        string name = "two-keys-" + Guid.NewGuid().ToString("N") + ".test";

        using (QuicLookClientHandshake first = Complete(psk, name, TwoKeyCaps, TwoKeyCaps))
        {
            Assert.False(first.UsesTwoKeys);
            Assert.True(LookClientHelloParser.TryParse(first.ClientHello, out LookParsedClientHello? hello, out string? error), error);
            Assert.NotNull(hello);
            Assert.True(hello.UsesOldKeyShareStyle);
            Assert.Equal(hello.EphemeralClientPublicKey, hello.X25519Share);
            // The server's authenticated answer advertises CapTwoKeys, but this first
            // handshake did not claim it and must not negotiate it.
            Assert.NotEqual(0UL, first.PeerCapabilities & ProtocolV2.CapTwoKeys);
            Assert.Equal(0UL, first.LocalCapabilities & ProtocolV2.CapTwoKeys);
        }

        using (QuicLookClientHandshake second = Complete(psk, name, TwoKeyCaps, TwoKeyCaps))
        {
            Assert.True(second.UsesTwoKeys);
            Assert.True(LookClientHelloParser.TryParse(second.ClientHello, out LookParsedClientHello? hello, out string? error), error);
            Assert.NotNull(hello);
            Assert.False(hello.UsesOldKeyShareStyle);
            Assert.NotEqual(hello.EphemeralClientPublicKey, hello.X25519Share);
            Assert.Equal(second.X25519Share, hello.X25519Share);
            Assert.Equal(0, second.X25519Share.Count(static b => b == 0));
            Assert.NotEqual(0UL, second.LocalCapabilities & ProtocolV2.CapTwoKeys);
            Assert.NotEqual(0UL, second.PeerCapabilities & ProtocolV2.CapTwoKeys);
        }
    }

    [Fact]
    public void ServerWithoutTwoKeys_NeverReceivesIndependentShare_AndNeverTeachesIt()
    {
        byte[] psk = Psk(0x57);
        string name = "old-server-" + Guid.NewGuid().ToString("N") + ".test";
        for (int i = 0; i < 2; i++)
        {
            using QuicLookClientHandshake client = Complete(psk, name, TwoKeyCaps, OldCaps);
            Assert.False(client.UsesTwoKeys);
            Assert.True(LookClientHelloParser.TryParse(client.ClientHello, out LookParsedClientHello? hello, out string? error), error);
            Assert.NotNull(hello);
            Assert.True(hello.UsesOldKeyShareStyle);
            Assert.Equal(0UL, client.PeerCapabilities & ProtocolV2.CapTwoKeys);
        }
    }

    [Fact]
    public void ServerTraitCache_IsScopedByPasswordAndServerName()
    {
        byte[] psk = Psk(0x73);
        string name = "scope-" + Guid.NewGuid().ToString("N") + ".test";
        using (Complete(psk, name, TwoKeyCaps, TwoKeyCaps)) { }
        using QuicLookClientHandshake otherPassword = Complete(Psk(0x79), name, TwoKeyCaps, TwoKeyCaps);
        Assert.False(otherPassword.UsesTwoKeys);
        using QuicLookClientHandshake otherName = Complete(psk, "other-" + name, TwoKeyCaps, TwoKeyCaps);
        Assert.False(otherName.UsesTwoKeys);
        using QuicLookClientHandshake cached = Complete(psk, name, TwoKeyCaps, TwoKeyCaps);
        Assert.True(cached.UsesTwoKeys);
    }

    [Fact]
    public void EchEncapsulatedKey_IsNonZeroAndVariesPerHello()
    {
        var r1 = QuicLookHybridInit.Create(Psk(0x19), "ech-one.test", OldCaps, 144, new SequenceRandom(0x22, 0), BaseTime.ToUnixTimeSeconds());
        var r2 = QuicLookHybridInit.Create(Psk(0x19), "ech-two.test", OldCaps, 144, new SequenceRandom(0x23, 0), BaseTime.ToUnixTimeSeconds());
        Assert.True(LookClientHelloParser.TryParse(r1.ClientHello, out LookParsedClientHello? h1, out string? e1), e1);
        Assert.True(LookClientHelloParser.TryParse(r2.ClientHello, out LookParsedClientHello? h2, out string? e2), e2);
        Assert.NotNull(h1); Assert.NotNull(h2);
        byte[] enc1 = h1.Extensions[0xfe0d].AsSpan(8, 32).ToArray();
        byte[] enc2 = h2.Extensions[0xfe0d].AsSpan(8, 32).ToArray();
        Assert.Contains(enc1, static b => b != 0);
        Assert.NotEqual(enc1, enc2);
    }
}
