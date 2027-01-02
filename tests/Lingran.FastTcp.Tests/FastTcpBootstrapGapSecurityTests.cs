using System.Net;
using System.Security.Cryptography;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpBootstrapGapSecurityTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");

    private sealed class CaptureDatagramTransport : IStreamCoreDatagramTransport
    {
        private readonly object _gate = new();
        private readonly List<byte[]> _sent = [];
        private readonly TaskCompletionSource _firstSend = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task FirstSend => _firstSend.Task;

        public byte[][] Snapshot()
        {
            lock (_gate) return _sent.ToArray();
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            lock (_gate) _sent.Add(datagram.ToArray());
            _firstSend.TrySetResult();
            return ValueTask.CompletedTask;
        }

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static FastTcpPacket Parse(byte[] raw)
    {
        Assert.True(FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _));
        return packet;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 3000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition() && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.True(condition(), "Condition was not reached before the timeout.");
    }

    private static uint Handshake(FastTcpAppearanceServer server, Queue<byte[]> queue, IPEndPoint client, uint clientIsn)
    {
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildPacket(client, ServerV4, clientIsn, 0, FastTcpFlags.Syn, default,
            FastTcpAppearanceCodec.DefaultWindow, FastTcpAppearanceCodec.BuildSynOptions()));
        FastTcpPacket synAck = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        return synAck.SequenceNumber;
    }

    private static byte[] Record(byte[] admissionKey, uint clientIsn, uint serverIsn, uint sequence, IPEndPoint client, byte[] inner)
    {
        byte[] lookKey = FastTcpTlsRecordLook.DeriveFlowMaskKey(admissionKey, clientIsn, serverIsn, client, ServerV4);
        byte[] record = new byte[FastTcpTlsRecordLook.GetEncodedLength(inner.Length)];
        FastTcpTlsRecordLook.EncodeInto(record, inner, lookKey, isIpv6: false, sequence: sequence);
        return record;
    }

    private static byte[] StreamCoreHello()
    {
        byte[] hello = new byte[64];
        hello[0] = (byte)'T'; hello[1] = (byte)'S'; hello[2] = 3; hello[3] = 1;
        RandomNumberGenerator.Fill(hello.AsSpan(4));
        return hello;
    }

    private static async Task<byte[]> CaptureRealHelloAsync()
    {
        var capture = new CaptureDatagramTransport();
        using var cts = new CancellationTokenSource();
        Task<StreamCoreSessionContext> pending = StreamCoreHandshake.ConnectAsync(capture,
            new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 5_000, RetransmitMs = 250 }, cts.Token);
        await capture.FirstSend.WaitAsync(TimeSpan.FromSeconds(2));
        byte[] hello = capture.Snapshot()[0];
        cts.Cancel();
        try { await pending; } catch (OperationCanceledException) { }
        Assert.Equal(56, hello.Length);
        return hello;
    }

    [Fact]
    public async Task GapBeforeTokenOnlyAcknowledgesExpectedSequenceAndNeverPromotesOrReachesCover()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var backend = new RecordingPassiveCoverBackend();
        var queue = new Queue<byte[]>();
        FastTcpAppearanceServerOptions options = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, backend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        await using var server = new FastTcpAppearanceServer(options, queue.Enqueue);
        await Task.CompletedTask;
        var client = new IPEndPoint(ClientV4, 45920);
        const uint clientIsn = 5000;
        uint clientNext = unchecked(clientIsn + 1);
        uint serverIsn = Handshake(server, queue, client, clientIsn);
        uint serverNext = unchecked(serverIsn + 1);
        queue.Clear();

        FastTcpBootstrapTokenIssueResult ticket = authority.Issue(ClientV4, ServerV4.Port);
        byte[] tokenFrame = FastTcpBootstrapWire.Encode(ticket.Ticket!.Token);
        byte[] tokenRecord = Record(admissionKey, clientIsn, serverIsn, clientNext, client, tokenFrame);
        uint helloSeq = unchecked(clientNext + (uint)tokenRecord.Length);
        byte[] gappedHello = Record(admissionKey, clientIsn, serverIsn, helloSeq, client, StreamCoreHello());

        // The segment after the lost token prefix is answered with the expected sequence only: nothing is
        // redeemed, promoted, rejected or diverted to cover.
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, helloSeq, serverNext, gappedHello));
        FastTcpPacket ack = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Ack, ack.Flags);
        Assert.Equal(clientNext, ack.AcknowledgmentNumber);
        Assert.Equal(serverNext, ack.SequenceNumber);
        Assert.Empty(queue);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(1, server.PendingFlowCount);
        Assert.Equal(0, server.BootstrapTokensAccepted);
        Assert.Equal(0, server.BootstrapTokenRejections);
        Assert.Equal(0, server.CoverBackendConnections);
        Assert.Equal(0, server.CoverResponses);
        Assert.Equal(0, backend.Connections);
        Assert.Equal(0, authority.RedeemedTokenCount);
        Assert.Equal(1, authority.OutstandingTokenCount);

        // A gapped non-token record is also only ACKed; it must neither consume nor reject the still-valid ticket.
        uint garbageSeq = unchecked(helloSeq + 7);
        byte[] gappedGarbage = Record(admissionKey, clientIsn, serverIsn, garbageSeq, client, [0x17, 1, 2, 3, 4, 5, 6, 7]);
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, garbageSeq, serverNext, gappedGarbage));
        FastTcpPacket ack2 = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Ack, ack2.Flags);
        Assert.Equal(clientNext, ack2.AcknowledgmentNumber);
        Assert.Empty(queue);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(0, server.BootstrapTokenRejections);
        Assert.Equal(0, server.CoverBackendConnections);
        Assert.Equal(0, backend.Connections);
        Assert.Equal(1, server.PendingFlowCount);

        // The genuine retransmitted token is accepted once, and only then does the contiguous Hello promote.
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, clientNext, serverNext, tokenRecord));
        FastTcpPacket tokenAck = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Ack, tokenAck.Flags);
        Assert.Equal(helloSeq, tokenAck.AcknowledgmentNumber);
        Assert.Equal(1, authority.RedeemedTokenCount);
        Assert.Equal(1, server.BootstrapTokensAccepted);
        Assert.Equal(0, server.AcceptedSessions);
        byte[] helloRecord = Record(admissionKey, clientIsn, serverIsn, helloSeq, client, StreamCoreHello());
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, helloSeq, serverNext, helloRecord));
        Assert.Equal(1, server.AcceptedSessions);
        Assert.Equal(0, server.PendingFlowCount);
        Assert.Equal(0, server.CoverBackendConnections);
        Assert.Equal(0, backend.Connections);
    }

    [Fact]
    public async Task AcceptedTokenWithGappedNonHelloIsNotPromoted_AndGappedHelloStillNeedsValidCookie()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var backend = new RecordingPassiveCoverBackend();
        var queue = new Queue<byte[]>();
        FastTcpAppearanceServerOptions options = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, backend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        await using var server = new FastTcpStreamCoreServer(options, queue.Enqueue);
        var client = new IPEndPoint(ClientV4, 45921);
        const uint clientIsn = 6000;
        uint clientNext = unchecked(clientIsn + 1);
        uint serverIsn = Handshake(server.Appearance, queue, client, clientIsn);
        uint serverNext = unchecked(serverIsn + 1);
        queue.Clear();

        FastTcpBootstrapTokenIssueResult ticket = authority.Issue(ClientV4, ServerV4.Port);
        byte[] tokenRecord = Record(admissionKey, clientIsn, serverIsn, clientNext,
            client, FastTcpBootstrapWire.Encode(ticket.Ticket!.Token));
        uint afterToken = unchecked(clientNext + (uint)tokenRecord.Length);
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, clientNext, serverNext, tokenRecord));
        Assert.Equal(1, server.Appearance.BootstrapTokensAccepted);
        Assert.Equal(1, server.Appearance.PendingFlowCount);
        queue.Clear();

        // After the token was accepted, a gapped non-StreamCore record must not promote the flow or reach cover.
        uint nonHelloSeq = unchecked(afterToken + 5);
        byte[] gappedNonHello = Record(admissionKey, clientIsn, serverIsn, nonHelloSeq, client, [0x17, 1, 2, 3, 4, 5, 6, 7]);
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, nonHelloSeq, serverNext, gappedNonHello));
        Assert.Equal(0, server.Appearance.AcceptedSessions);
        Assert.Equal(1, server.Appearance.PendingFlowCount);
        Assert.Empty(queue);
        Assert.Equal(0, server.Appearance.CoverBackendConnections);
        Assert.Equal(0, backend.Connections);

        // A gapped StreamCore-looking record promotes the appearance session (the cookie layer must validate it).
        byte[] realHello = await CaptureRealHelloAsync();
        byte[] forgedHelloWithCookie = [.. realHello, .. RandomNumberGenerator.GetBytes(16)];
        uint forgedSeq = unchecked(afterToken + 11);
        byte[] forgedRecord = Record(admissionKey, clientIsn, serverIsn, forgedSeq, client, forgedHelloWithCookie);
        using var acceptCts = new CancellationTokenSource();
        Task<FastTcpStreamCoreAcceptedSession> acceptTask = server.AcceptAsync(acceptCts.Token).AsTask();
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, forgedSeq, serverNext, forgedRecord));
        await WaitUntilAsync(() => server.Appearance.AcceptedSessions == 1);
        await WaitUntilAsync(() => server.HandshakeDroppedDatagrams >= 1);
        Assert.Equal(1, authority.RedeemedTokenCount);
        Assert.Equal(0, server.Appearance.CoverBackendConnections);
        Assert.Equal(0, backend.Connections);
        Assert.Equal(0, server.HandshakeCompletions);

        // A malformed StreamCore frame after the forged cookie is dropped as well.
        uint malformedSeq = unchecked(forgedSeq + (uint)forgedRecord.Length);
        byte[] malformedRecord = Record(admissionKey, clientIsn, serverIsn, malformedSeq, client, StreamCoreHello());
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, ServerV4, malformedSeq, serverNext, malformedRecord));
        await WaitUntilAsync(() => server.HandshakeDroppedDatagrams >= 2);
        await Task.Delay(150);
        Assert.False(acceptTask.IsCompleted, "A forged cookie or malformed Hello reached StreamCore acceptance.");
        Assert.Equal(0, server.HandshakeCompletions);

        acceptCts.Cancel();
        try { await acceptTask; } catch (OperationCanceledException) { }
    }
}
