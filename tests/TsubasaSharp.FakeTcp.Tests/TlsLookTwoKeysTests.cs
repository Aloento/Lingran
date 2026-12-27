using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.FakeTcp.Tests;

public sealed class TlsLookTwoKeysTests
{
    private static (byte[] Hybrid, byte[] Standalone) Shares(TlsLookClientHandshake client)
    {
        byte[] record = client.Hello.SelectMany(static segment => segment).ToArray();
        Assert.True(TlsLookWire.TryCutRecord(record, out byte type, out ReadOnlySpan<byte> body, out ReadOnlySpan<byte> trailing));
        Assert.Equal(TlsLookWire.ContentTypeHandshake, type);
        Assert.Equal(0, trailing.Length);
        Assert.True(TlsLookWire.TryParseClientHello(body, out TlsLookClientHello? hello));
        Assert.NotNull(hello);
        var shares = TlsLookWire.KeyShares(hello!);
        byte[] hybrid = Assert.Single(shares, static share => share.Group == TlsLookWire.GroupX25519MlKem768).Key;
        byte[] standalone = Assert.Single(shares, static share => share.Group == TlsLookWire.GroupX25519).Key;
        return (hybrid, standalone);
    }

    [Fact]
    public void TLSClient_FirstContactIsOldStyle_ThenLearnsAndOffersIndependentShare()
    {
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        string name = "two-keys-" + Guid.NewGuid().ToString("N") + ".test";
        ManualTimeProvider time = new();
        ulong offered = TlsLookClientOptions.DefaultCapabilities | ProtocolV2.CapTwoKeys;

        for (int contact = 0; contact < 2; contact++)
        {
            TlsLookClientHandshake client = new(psk, name, new TlsLookClientOptions { TimeProvider = time, Capabilities = offered });
            TlsLookServer server = new(new TlsLookServerOptions { PreSharedKeys = [psk], TimeProvider = time, Capabilities = offered });
            var (hybrid, standalone) = Shares(client);
            if (contact == 0)
            {
                Assert.False(client.UsesTwoKeys);
                Assert.Equal(hybrid[^32..], standalone);
            }
            else
            {
                Assert.True(client.UsesTwoKeys);
                Assert.Equal(32, standalone.Length);
                Assert.NotEqual(hybrid[^32..], standalone);
                Assert.Contains(standalone, static value => value != 0);
            }

            TlsLookServerResult accepted = server.AcceptClientHello(client.Hello.SelectMany(static segment => segment).ToArray());
            Assert.Equal(TlsLookServerVerdict.Answered, accepted.Verdict);
            Assert.Equal(TlsLookHandshakeError.None, accepted.Error);
            TlsLookServerAnswer answer = Assert.IsType<TlsLookServerAnswer>(accepted.Answer);
            Assert.Equal(TlsLookClientVerdict.Completed, client.Receive(answer.Segments[0]).Verdict);

            TlsLookNegotiatedSession clientSession = Assert.IsType<TlsLookNegotiatedSession>(client.NegotiatedSession);
            TlsLookNegotiatedSession serverSession = Assert.IsType<TlsLookNegotiatedSession>(answer.NegotiatedSession);
            Assert.Equal(hybrid[^32..], clientSession.ClientEphemeralPublicKey);
            Assert.Equal(hybrid[^32..], serverSession.ClientEphemeralPublicKey);
            Assert.NotEqual(0UL, clientSession.PeerCapabilities & ProtocolV2.CapTwoKeys);
            Assert.NotEqual(0UL, serverSession.LocalCapabilities & ProtocolV2.CapTwoKeys);
            if (contact == 0)
            {
                Assert.Equal(0UL, clientSession.LocalCapabilities & ProtocolV2.CapTwoKeys);
                Assert.Equal(0UL, serverSession.PeerCapabilities & ProtocolV2.CapTwoKeys);
                Assert.Equal(0UL, clientSession.NegotiatedCapabilities & ProtocolV2.CapTwoKeys);
            }
            else
            {
                Assert.NotEqual(0UL, clientSession.LocalCapabilities & ProtocolV2.CapTwoKeys);
                Assert.NotEqual(0UL, serverSession.PeerCapabilities & ProtocolV2.CapTwoKeys);
                Assert.NotEqual(0UL, clientSession.NegotiatedCapabilities & ProtocolV2.CapTwoKeys);
                Assert.NotEqual(0UL, serverSession.NegotiatedCapabilities & ProtocolV2.CapTwoKeys);
            }
            ((Session)answer.Session!).Dispose();
        }
    }
}