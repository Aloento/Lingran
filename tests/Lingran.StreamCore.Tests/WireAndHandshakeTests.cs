using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class WireAndHandshakeTests
{
    private static (StreamCoreSessionId id, byte[] nonce, byte[] hello) MakeHello(byte[]? cookie = null)
    {
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        byte[] hello = new byte[StreamCoreWire.HeaderBytes + 16 + (cookie?.Length ?? 0)];
        var ctx = new StreamCoreSessionContext(id, StreamCoreRole.Initiator);
        WireFormat.WriteHeader(hello, StreamCorePacketKind.Hello, ctx, 0, (ushort)(16 + (cookie?.Length ?? 0)), 1, 0, 0, 0, 0, 0);
        nonce.CopyTo(hello.AsSpan(StreamCoreWire.HeaderBytes, 16));
        cookie?.CopyTo(hello.AsSpan(StreamCoreWire.HeaderBytes + 16));
        return (id, nonce, hello);
    }

    [Fact]
    public void ConfigGeometryAndValidation()
    {
        var cfg = new ProtocolConfig();
        cfg.Validate();
        Assert.Equal(40, StreamCoreWire.HeaderBytes);
        Assert.Equal(1412, cfg.SymbolBytes);
        Assert.Equal(1452, cfg.PacketWireBytes);
        Assert.Equal(1480, cfg.DatagramBytes);
        Assert.True(cfg.DatagramBytes <= cfg.MtuBytes);
        Assert.Equal(48, cfg.Ipv6UdpHeaderBytes);
        Assert.Equal(1500, cfg.Ipv6DatagramBytes);
        Assert.True(cfg.Ipv6DatagramBytes <= cfg.MtuBytes);
        Assert.Equal(90368, cfg.AppBytesPerBlock);
        Assert.True(cfg.AdaptiveParity);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { SymbolBytes = 1500 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { SymbolBytes = 1413 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MaxReceiveBufferBytes = 1000 }.Validate());
        // v2 IPv6 framing needs 1500 bytes at the new symbol size: anything below the MTU is rejected.
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MtuBytes = 1499 }.Validate());
        new ProtocolConfig { MtuBytes = 1500 }.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BaseParityRows = 1, MaxExtraRepairRows = 32, AdaptiveParity = false }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowBytes = 1000 }.Validate());
    }

    [Fact]
    public void SessionIdRandomAndRoundtrip()
    {
        StreamCoreSessionId a = StreamCoreSessionId.CreateRandom();
        StreamCoreSessionId b = StreamCoreSessionId.CreateRandom();
        Assert.False(a.IsZero);
        Assert.NotEqual(a, b);
        byte[] bytes = new byte[16];
        a.WriteTo(bytes);
        Assert.Equal(a, new StreamCoreSessionId(bytes));
        Assert.Equal(32, a.ToString().Length);
        Assert.Throws<ArgumentException>(() => new StreamCoreSessionContext(default, StreamCoreRole.Initiator).Validate());
    }

    [Fact]
    public void PublicPacketInfoValidatesMagicVersionAndLength()
    {
        var ctx = new StreamCoreSessionContext(StreamCoreSessionId.CreateRandom(), StreamCoreRole.Initiator);
        byte[] packet = new byte[StreamCoreWire.HeaderBytes + 8];
        WireFormat.WriteHeader(packet, StreamCorePacketKind.KeepAlive, ctx, 0, 8, 7, 0, 0, 0, 0, 0);
        Assert.True(StreamCoreWire.TryParsePacketInfo(packet, out StreamCorePacketInfo info));
        Assert.Equal(StreamCorePacketKind.KeepAlive, info.Kind);
        Assert.Equal(ctx.SessionId, info.SessionId);
        Assert.Equal(StreamCoreRole.Initiator, info.Direction);
        Assert.Equal(7u, info.Sequence);
        Assert.Equal(8, info.PayloadLength);
        byte[] wrongVersion = packet.ToArray(); wrongVersion[2] = 1;
        Assert.False(StreamCoreWire.TryParsePacketInfo(wrongVersion, out _));
        byte[] badLength = packet.ToArray(); badLength[22] = 9;
        Assert.False(StreamCoreWire.TryParsePacketInfo(badLength, out _));
        byte[] badDirection = packet.ToArray(); badDirection[20] = 2;
        Assert.False(StreamCoreWire.TryParsePacketInfo(badDirection, out _));
        Assert.False(StreamCoreWire.TryParsePacketInfo(packet.AsSpan(0, 39), out _));
        byte[] zeroSession = packet.ToArray(); zeroSession.AsSpan(4, 16).Clear();
        Assert.False(StreamCoreWire.TryParsePacketInfo(zeroSession, out _));
    }

    [Fact]
    public void HandshakeCookieRetryAcceptProofAndPending()
    {
        var remote = new IPEndPoint(IPAddress.Parse("198.51.100.9"), 45678);
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using var server = new StreamCoreHandshakeServer(new StreamCoreHandshakeServerOptions { CookieSecret = secret, MaxPendingHandshakes = 1, MaxRequestsPerIpPerSecond = 100, PerIpBurst = 100 });
        var (id, nonce, hello) = MakeHello();
        byte[] response = new byte[256];
        StreamCoreHandshakeDecision retry = server.ProcessDatagram(hello, remote, 1000, response);
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, retry.Action);
        Assert.Equal(56, retry.ResponseLength);
        Assert.True(retry.ResponseLength <= 3 * hello.Length);
        Assert.Null(retry.AcceptedContext);
        Assert.Equal(0, server.PendingHandshakes);
        Assert.True(WireFormat.TryParseHeader(response.AsSpan(0, retry.ResponseLength), out PacketHeader retryHeader));
        Assert.Equal(StreamCorePacketKind.Retry, retryHeader.Kind);
        Assert.Equal(id, retryHeader.SessionId);
        Assert.Equal(StreamCoreRole.Responder, retryHeader.Direction);
        byte[] cookie = response.AsSpan(StreamCoreWire.HeaderBytes, 16).ToArray();
        var (_, _, helloWithCookie) = MakeHello(cookie);
        // Use the original sessionId/nonce with cookie to satisfy the address-bound HMAC.
        helloWithCookie = new byte[StreamCoreWire.HeaderBytes + 32];
        WireFormat.WriteHeader(helloWithCookie, StreamCorePacketKind.Hello, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), 0, 32, 1, 0, 0, 0, 0, 0);
        nonce.CopyTo(helloWithCookie.AsSpan(StreamCoreWire.HeaderBytes, 16));
        cookie.CopyTo(helloWithCookie.AsSpan(StreamCoreWire.HeaderBytes + 16, 16));
        // Wrong cookie for the same session is dropped and allocates no pending entry.
        byte[] bad = helloWithCookie.ToArray(); bad[^1] ^= 0x01;
        Assert.Equal(StreamCoreHandshakeAction.Drop, server.ProcessDatagram(bad, remote, 1001, response).Action);
        Assert.Equal(0, server.PendingHandshakes);
        // Cookie is bound to the remote endpoint: same packet from another IP/port is dropped.
        Assert.Equal(StreamCoreHandshakeAction.Drop, server.ProcessDatagram(helloWithCookie, new IPEndPoint(IPAddress.Parse("198.51.100.10"), 45678), 1002, response).Action);
        StreamCoreHandshakeDecision accept = server.ProcessDatagram(helloWithCookie, remote, 1003, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, accept.Action);
        Assert.Equal(88, accept.ResponseLength);
        Assert.NotNull(accept.AcceptedContext);
        Assert.Equal(id, accept.AcceptedContext!.Value.SessionId);
        Assert.Equal(StreamCoreRole.Responder, accept.AcceptedContext.Value.LocalRole);
        Assert.Equal(1, server.PendingHandshakes);
        Assert.True(WireFormat.TryParseHeader(response.AsSpan(0, accept.ResponseLength), out PacketHeader acceptHeader));
        Assert.Equal(StreamCorePacketKind.Accept, acceptHeader.Kind);
        byte[] proof = response.AsSpan(StreamCoreWire.HeaderBytes + 32, 16).ToArray();
        byte[] sid = new byte[16]; id.WriteTo(sid);
        var label = "TS-v2-accept\0"u8.ToArray();
        byte[] proofInput = new byte[label.Length + 16 + 16];
        label.CopyTo(proofInput.AsSpan());
        sid.CopyTo(proofInput.AsSpan(label.Length)); cookie.CopyTo(proofInput.AsSpan(label.Length + 16));
        Assert.Equal(proof, HMACSHA256.HashData(nonce, proofInput).AsSpan(0, 16).ToArray());
        byte[] firstAccept = response.AsSpan(0, accept.ResponseLength).ToArray();
        // While still pending, a retransmitted valid-cookie Hello resends the identical Accept without allocating.
        StreamCoreHandshakeDecision retransmitPending = server.ProcessDatagram(helloWithCookie, remote, 1004, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, retransmitPending.Action);
        Assert.Equal(firstAccept, response.AsSpan(0, retransmitPending.ResponseLength).ToArray());
        Assert.Equal(1, server.PendingHandshakes);
        // A second distinct validated session is rejected while the pending table is at its cap of 1.
        var (id2, nonce2, hello2) = MakeHello();
        StreamCoreHandshakeDecision retry2 = server.ProcessDatagram(hello2, remote, 1010, response);
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, retry2.Action);
        byte[] cookie2 = response.AsSpan(StreamCoreWire.HeaderBytes, 16).ToArray();
        byte[] h2 = new byte[StreamCoreWire.HeaderBytes + 32];
        WireFormat.WriteHeader(h2, StreamCorePacketKind.Hello, new StreamCoreSessionContext(id2, StreamCoreRole.Initiator), 0, 32, 1, 0, 0, 0, 0, 0);
        nonce2.CopyTo(h2.AsSpan(StreamCoreWire.HeaderBytes, 16)); cookie2.CopyTo(h2.AsSpan(StreamCoreWire.HeaderBytes + 16, 16));
        Assert.Equal(StreamCoreHandshakeAction.Drop, server.ProcessDatagram(h2, remote, 1011, response).Action);
        Assert.Equal(1, server.PendingHandshakes);
        Assert.True(server.TryTakePending(id, out StreamCoreSessionContext taken));
        Assert.Equal(id, taken.SessionId);
        Assert.Equal(0, server.PendingHandshakes);
        Assert.False(server.TryTakePending(id, out _));
        // After take, the consumed SessionId is a bounded replay tombstone: a valid-cookie Hello replay regenerates
        // the identical Accept as a response-only replay (null context, no second pending allocation or session).
        StreamCoreHandshakeDecision replayAccept = server.ProcessDatagram(helloWithCookie, remote, 2000, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, replayAccept.Action);
        Assert.Equal(88, replayAccept.ResponseLength);
        Assert.Equal(firstAccept, response.AsSpan(0, replayAccept.ResponseLength).ToArray());
        Assert.Null(replayAccept.AcceptedContext);
        Assert.Equal(0, server.PendingHandshakes);
        Assert.False(server.TryTakePending(id, out _));
        // The consumed tombstone does not hold pending capacity: a distinct validated session is accepted now.
        StreamCoreHandshakeDecision accepted2 = server.ProcessDatagram(h2, remote, 2001, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, accepted2.Action);
        Assert.Equal(id2, accepted2.AcceptedContext!.Value.SessionId);
        Assert.Equal(1, server.PendingHandshakes);
        Assert.True(server.TryTakePending(id2, out _));
        StreamCoreHandshakeDecision replay2 = server.ProcessDatagram(h2, remote, 2002, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, replay2.Action);
        Assert.Null(replay2.AcceptedContext);
        Assert.Equal(0, server.PendingHandshakes);
        // Explicit cleanup reclaims consumed tombstones without needing new traffic; the first SessionId can then allocate once again.
        server.Cleanup(7000);
        StreamCoreHandshakeDecision acceptedAgain = server.ProcessDatagram(helloWithCookie, remote, 7001, response);
        Assert.Equal(StreamCoreHandshakeAction.SendAccept, acceptedAgain.Action);
        Assert.NotNull(acceptedAgain.AcceptedContext);
        Assert.Equal(firstAccept, response.AsSpan(0, acceptedAgain.ResponseLength).ToArray());
        Assert.Equal(1, server.PendingHandshakes);
        Assert.True(server.TryTakePending(id, out _));
        server.Cleanup(20000);
        Assert.Equal(0, server.PendingHandshakes);
        Assert.False(server.TryTakePending(id, out _));
        Assert.False(server.TryTakePending(id2, out _));
    }

    [Fact]
    public void HandshakePerIpRateLimitBounded()
    {
        var remote = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 5000);
        using var server = new StreamCoreHandshakeServer(new StreamCoreHandshakeServerOptions { MaxRequestsPerIpPerSecond = 1, PerIpBurst = 1, MaxTrackedIps = 64 });
        byte[] response = new byte[256];
        var (_, _, hello1) = MakeHello();
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, server.ProcessDatagram(hello1, remote, 0, response).Action);
        var (_, _, hello2) = MakeHello();
        Assert.Equal(StreamCoreHandshakeAction.Drop, server.ProcessDatagram(hello2, remote, 1, response).Action);
        Assert.Equal(StreamCoreHandshakeAction.Drop, server.ProcessDatagram(hello2, remote, 999, response).Action);
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, server.ProcessDatagram(hello2, remote, 1000, response).Action);
        // Other source IPs have independent buckets; tracked IP table is bounded and evicts oldest.
        for (int i = 0; i < 32; i++)
        {
            var other = new IPEndPoint(IPAddress.Parse("203.0.114." + (i + 1)), 6000);
            server.ProcessDatagram(hello1, other, 1000 + i, response);
        }
        Assert.Equal(StreamCoreHandshakeAction.Drop, server.ProcessDatagram(hello1, remote, 1100, response).Action);
        Assert.Equal(StreamCoreHandshakeAction.SendRetry, server.ProcessDatagram(hello1, remote, 2000, response).Action);
    }

    [Fact]
    public async Task HandshakeOverConnectedUdpRoundtrip()
    {
        var (a, b) = TestSupport.CreateUdpPair();
        try
        {
            Task<StreamCoreSessionContext> clientTask = StreamCoreHandshake.ConnectAsync(a);
            Task<StreamCoreSessionContext> serverTask = StreamCoreHandshake.AcceptAsync(b);
            StreamCoreSessionContext[] contexts = await Task.WhenAll(clientTask, serverTask).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(contexts[0].SessionId, contexts[1].SessionId);
            Assert.Equal(StreamCoreRole.Initiator, contexts[0].LocalRole);
            Assert.Equal(StreamCoreRole.Responder, contexts[1].LocalRole);
            Assert.Equal(contexts[0].PeerRole, contexts[1].LocalRole);
        }
        finally { a.Dispose(); b.Dispose(); }
    }

    [Fact]
    public async Task HandshakeTimesOutWithoutServer()
    {
        var (a, b) = TestSupport.CreateUdpPair();
        try
        {
            await Assert.ThrowsAsync<TimeoutException>(() => StreamCoreHandshake.ConnectAsync(a, new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 120, RetransmitMs = 20 }));
        }
        finally { a.Dispose(); b.Dispose(); }
    }
}
