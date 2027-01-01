using System.Threading.Channels;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class ReportAuthenticationTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private static ProtocolConfig Config(int payloadBytes = 800) => TestSupport.DirectConfig(
        symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2,
        repairMaxPerReport: 4, repairBytesPerReport: 20 * 140, repairBytesPerSecond: 200 * 140, flowWindowBytes: 1 << 20);

    private static (StreamSender sender, StreamReceiver receiver, ByteRingBuffer sendRing, ByteRingBuffer recvRing, StreamCoreSessionContext senderCtx, StreamCoreSessionContext receiverCtx, ProtocolConfig cfg) Harness(int payloadBytes)
    {
        ProtocolConfig cfg = Config(payloadBytes);
        var pair = TestSupport.CreateDirectPair(cfg);
        return (pair.sender, pair.receiver, pair.sendRing, pair.recvRing, pair.senderCtx, pair.receiverCtx, cfg);
    }

    private static byte[] BuildUnsignedReport(ProtocolConfig cfg, StreamCoreSessionContext ctx, uint seq, byte flags, uint largest, uint deliveredBlockId, ulong deliveredAppBytes, params ReportEntry[] entries)
    {
        byte[] report = new byte[StreamCoreWire.ReportLength(entries.Length) + StreamCoreWire.ReportAuthTagBytes];
        WireFormat.WriteReportFixed(report.AsSpan(0, StreamCoreWire.ReportLength(entries.Length)), entries.Length, ctx, flags, seq, largest, largest, deliveredBlockId, deliveredAppBytes);
        for (int i = 0; i < entries.Length; i++) WireFormat.WriteReportEntry(report, i, entries[i]);
        return report;
    }

    private static byte[] Signed(byte[] buffer, int untaggedLength, byte[]? key = null)
    {
        byte[] signed = new byte[untaggedLength + StreamCoreWire.ReportAuthTagBytes];
        Array.Copy(buffer, signed, untaggedLength);
        ReportAuthentication.SignReport(signed, untaggedLength, key ?? Key);
        return signed;
    }

    [Fact]
    public void SignedReportAccepted_ReplayBadTagUntaggedAndMalformedLengthsRejected()
    {
        const int payloadBytes = 4000;
        var h = Harness(payloadBytes);
        h.sender.EnableReportAuthentication(Key);
        h.sendRing.Write(TestSupport.MakePattern(81, payloadBytes));
        h.sendRing.CompleteWriting();
        TestSupport.PumpOnce(h.sender, h.receiver, h.cfg, 2000,
            drop: p => p.BlockId == 0, deliverReports: false);
        byte[] buffer = new byte[StreamCoreWire.ReportLength(h.cfg.MaxReportEntries) + StreamCoreWire.ReportAuthTagBytes];
        int len = h.receiver.BuildReport(buffer);
        Assert.True(len > StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes);
        byte[] valid = Signed(buffer, len);
        Assert.True(WireFormat.TryParseReport(valid, out _));
        h.sender.ProcessReport(10_000, valid);
        Assert.Equal(1, h.sender.ReportsReceived);
        Assert.Equal(0, h.sender.ReportAuthenticationFailures);
        // Exact replay is rejected as replay.
        h.sender.ProcessReport(20_000, valid);
        Assert.Equal(1, h.sender.ReportsReceived);
        Assert.Equal(1, h.sender.ReplayReports);
        // Tampered tag.
        byte[] tampered = (byte[])valid.Clone(); tampered[^1] ^= 0x01;
        h.sender.ProcessReport(30_000, tampered);
        Assert.Equal(1, h.sender.ReportAuthenticationFailures);
        // Untagged report after authentication was enabled.
        h.sender.ProcessReport(40_000, buffer.AsSpan(0, len).ToArray());
        Assert.Equal(1, h.sender.ReportAuthenticationFailures);
        Assert.Equal(1, h.sender.ReportAuthenticationPreKeyRejections);
        // Truncated tag and trailing extra bytes are both rejected before any state change.
        h.sender.ProcessReport(50_000, valid.AsSpan(0, valid.Length - 1).ToArray());
        Assert.Equal(2, h.sender.ReportAuthenticationFailures);
        byte[] extended = valid.Concat(new byte[] { 0 }).ToArray();
        h.sender.ProcessReport(60_000, extended);
        Assert.Equal(3, h.sender.ReportAuthenticationFailures);
        Assert.Equal(1, h.sender.ReportAuthenticationPreKeyRejections);
        Assert.Equal(1, h.sender.ReportsReceived);
        Assert.Equal(0, h.sender.RepairQueueCount);
        // A fresh signed report with the next sequence and valid tag is still accepted.
        byte[] nextUnsigned = new byte[buffer.Length];
        int nextLen = h.receiver.BuildReport(nextUnsigned);
        h.sender.ProcessReport(70_000, Signed(nextUnsigned, nextLen));
        Assert.Equal(2, h.sender.ReportsReceived);
        Assert.Equal(3, h.sender.ReportAuthenticationFailures);
        // Signing buffer validation and wrong-key verification.
        Assert.Throws<ArgumentException>(() => ReportAuthentication.SignReport(new byte[10], 5, Key));
        Assert.Throws<ArgumentException>(() => ReportAuthentication.SignReport(new byte[len + 16], len, new byte[31]));
        byte[] wrongKey = new byte[32]; Array.Fill(wrongKey, (byte)0xAA);
        Assert.False(ReportAuthentication.TryVerifyReport(valid, wrongKey));
    }

    [Fact]
    public void ForgedEndAckBeforeEnable_IsClearedByEnableAndNeedsValidTagAfter()
    {
        const int payloadBytes = 800;
        var h = Harness(payloadBytes);
        h.sendRing.Write(TestSupport.MakePattern(82, payloadBytes));
        h.sendRing.CompleteWriting();
        TestSupport.PumpOnce(h.sender, h.receiver, h.cfg, 2000, drop: _ => true, deliverReports: false);
        Assert.True(h.sender.EndAnnounced);
        Assert.Equal(payloadBytes, (int)h.sender.GeneratedAppBytes);
        // Untrusted bootstrap forged END ack: historically this sets IsFullyDelivered even though no receiver delivered data.
        byte[] forgedAck = BuildUnsignedReport(h.cfg, h.receiverCtx, 5, WireFormat.FlagEndAcknowledged, 0, h.sender.EndBlockIdExclusive, (ulong)h.sender.GeneratedAppBytes);
        h.sender.ProcessReport(10_000, forgedAck.AsSpan(0, StreamCoreWire.ReportLength(0)));
        Assert.True(h.sender.PeerEndAcknowledged);
        Assert.True(h.sender.IsFullyDelivered);
        // Enabling authentication resets the forged bootstrap acknowledgement and progress state.
        h.sender.EnableReportAuthentication(Key);
        Assert.False(h.sender.PeerEndAcknowledged);
        Assert.False(h.sender.IsFullyDelivered);
        Assert.Equal(0u, h.sender.DeliveredBlockId);
        Assert.Equal(0L, h.sender.ConsumedAppBytes);
        // Same untagged forged END ack after enable is rejected.
        byte[] afterUnsigned = BuildUnsignedReport(h.cfg, h.receiverCtx, 6, WireFormat.FlagEndAcknowledged, 0, h.sender.EndBlockIdExclusive, (ulong)h.sender.GeneratedAppBytes);
        h.sender.ProcessReport(20_000, afterUnsigned.AsSpan(0, StreamCoreWire.ReportLength(0)));
        Assert.Equal(0, h.sender.ReportAuthenticationFailures);
        Assert.Equal(1, h.sender.ReportAuthenticationPreKeyRejections);
        Assert.False(h.sender.PeerEndAcknowledged);
        Assert.False(h.sender.IsFullyDelivered);
        // A signed END ack with sequence 1 is accepted after the reset even though bootstrap saw sequence 5.
        byte[] signedAck = BuildUnsignedReport(h.cfg, h.receiverCtx, 1, WireFormat.FlagEndAcknowledged, 0, h.sender.EndBlockIdExclusive, (ulong)h.sender.GeneratedAppBytes);
        byte[] signedFrame = Signed(signedAck, StreamCoreWire.ReportLength(0));
        // Waiting age/watermark is not needed for ack-only zero-entry report; sender processes ack directly.
        h.sender.ProcessReport(30_000, signedFrame);
        Assert.Equal(0, h.sender.ReportAuthenticationFailures);
        Assert.True(h.sender.PeerEndAcknowledged);
        Assert.True(h.sender.IsFullyDelivered);
        // Tampered signed END ack after ack reset cannot blindly be replayed with another sequence.
        byte[] badTag = (byte[])signedFrame.Clone(); badTag[^1] ^= 0x80;
        h.sender.ProcessReport(40_000, badTag);
        Assert.Equal(1, h.sender.ReportAuthenticationFailures);
        Assert.Equal(1, h.sender.ReportAuthenticationPreKeyRejections);
    }

    [Fact]
    public void BootstrapSequencePoisoningDoesNotBlockRecoveryAndEnableResetsReplayCounter()
    {
        var h = Harness(800);
        // A flagged report cannot be trusted while no authentication key is configured.
        byte[] flagged = BuildUnsignedReport(h.cfg, h.receiverCtx, 1, 0, 0, 0, 0);
        byte[] preSigned = Signed(flagged, StreamCoreWire.ReportLength(0));
        h.sender.ProcessReport(10_000, preSigned);
        Assert.Equal(0, h.sender.ReportAuthenticationFailures);
        Assert.Equal(1, h.sender.ReportAuthenticationPreKeyRejections);
        Assert.Equal(0, h.sender.ReportsReceived);
        // A single unauthenticated bootstrap packet with ReportSeq=uint.MaxValue must not poison bootstrap reports.
        byte[] poison = BuildUnsignedReport(h.cfg, h.receiverCtx, uint.MaxValue, 0, 0, 0, 0);
        h.sender.ProcessReport(20_000, poison.AsSpan(0, StreamCoreWire.ReportLength(0)));
        Assert.Equal(0, h.sender.ReportsReceived);
        Assert.Equal(1, h.sender.InvalidReports);
        byte[] bootstrap = BuildUnsignedReport(h.cfg, h.receiverCtx, 1, 0, 0, 0, 0);
        h.sender.ProcessReport(30_000, bootstrap.AsSpan(0, StreamCoreWire.ReportLength(0)));
        Assert.Equal(1, h.sender.ReportsReceived);
        // Enabling authentication resets the replay baseline, so a new signed report starting at sequence 1 is accepted.
        h.sender.EnableReportAuthentication(Key);
        byte[] unsignedAuth = BuildUnsignedReport(h.cfg, h.receiverCtx, 1, 0, 0, 0, 0);
        byte[] signedAuth = Signed(unsignedAuth, StreamCoreWire.ReportLength(0));
        h.sender.ProcessReport(40_000, signedAuth);
        Assert.Equal(2, h.sender.ReportsReceived);
        h.sender.ProcessReport(50_000, signedAuth);
        Assert.Equal(1, h.sender.ReplayReports);
        // Authenticated reports use the strict monotonic sequence check; an authenticated future sequence is authentic
        // peer behavior and is not the unauthenticated poisoning vector.
        byte[] unsignedFuture = BuildUnsignedReport(h.cfg, h.receiverCtx, uint.MaxValue, 0, 0, 0, 0);
        byte[] signedFuture = Signed(unsignedFuture, StreamCoreWire.ReportLength(0));
        h.sender.ProcessReport(60_000, signedFuture);
        Assert.Equal(3, h.sender.ReportsReceived);
        byte[] unsignedNext = BuildUnsignedReport(h.cfg, h.receiverCtx, 2, 0, 0, 0, 0);
        h.sender.ProcessReport(70_000, Signed(unsignedNext, StreamCoreWire.ReportLength(0)));
        Assert.Equal(2, h.sender.ReplayReports);
        Assert.Equal(1, h.sender.InvalidReports);
    }

    [Fact]
    public async Task GatedSession_SendsNoReportsBeforeEnable_ThenAuthenticatesAfterKeyInstalled()
    {
        var cfg = new ProtocolConfig
        {
            K = 16, SymbolBytes = 512, BaseParityRows = 4, MaxExtraRepairRows = 4, AdaptiveParity = false,
            TailFlushMs = 1, KeepAliveIntervalMs = 0, WarmupDurationMs = 0, ReportIntervalMs = 5,
            BurstPackets = 32, PrequeuePackets = 192, MaxSendBufferBytes = 1 << 20, MaxReceiveBufferBytes = 1 << 20,
            FlowWindowBytes = 4 << 20, CloseTimeoutMs = 2000, InitialRateMbps = 200, FloorMbps = 100,
        };
        cfg.Validate();
        var id = StreamCoreSessionId.CreateRandom();
        var tx = new MemoryTransport(); var ty = new MemoryTransport(); tx.Peer = ty; ty.Peer = tx;
        await using var client = new StreamCoreDuplexSession(tx, new StreamCoreSessionContext(id, StreamCoreRole.Initiator),
            cfg, leaveTransportOpen: false, requireReportAuthentication: true);
        await using var server = new StreamCoreDuplexSession(ty, new StreamCoreSessionContext(id, StreamCoreRole.Responder),
            cfg, leaveTransportOpen: false, requireReportAuthentication: true);
        byte[] payload = TestSupport.MakePattern(93, 4000);
        await client.Stream.WriteAsync(payload);
        await client.Stream.FlushAsync();
        await Task.Delay(60);
        var beforeC = client.GetStats(); var beforeS = server.GetStats();
        // Without reports the FEC/data path still carries data, but no REPORT is built or transmitted pre-enable.
        Assert.Equal(0, beforeC.ReportsBuilt + beforeS.ReportsBuilt);
        Assert.Equal(0, beforeC.ReportsReceived + beforeS.ReportsReceived);
        Assert.True(beforeS.AppBytesReceived == payload.Length);
        client.EnableReportAuthentication(Key);
        server.EnableReportAuthentication(Key);
        await Task.Delay(100);
        var afterC = client.GetStats(); var afterS = server.GetStats();
        Assert.True(afterC.ReportAuthenticationEnabled && afterS.ReportAuthenticationEnabled);
        Assert.True(afterC.ReportsBuilt > 0 && afterS.ReportsBuilt > 0);
        Assert.True(afterC.ReportsReceived > 0 && afterS.ReportsReceived > 0);
        Assert.Equal(0, afterC.ReportAuthenticationFailures + afterS.ReportAuthenticationFailures);
        Assert.Equal(0, afterC.InvalidReports + afterS.InvalidReports);
    }

    private sealed class MemoryTransport : IStreamCoreDatagramTransport
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false, AllowSynchronousContinuations = false });
        public MemoryTransport? Peer;
        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            byte[] datagram = await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            int count = Math.Min(buffer.Length, datagram.Length);
            datagram.AsSpan(0, count).CopyTo(buffer.Span);
            return count;
        }
        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Peer!._inbound.Writer.TryWrite(datagram.ToArray());
            return ValueTask.CompletedTask;
        }
        public ValueTask DisposeAsync() { _inbound.Writer.TryComplete(); return ValueTask.CompletedTask; }
    }

    [Fact]
    public async Task SessionTimerSignsReports_AndBothEndpointsAuthenticateExactFullDuplexStream()
    {
        var cfg = new ProtocolConfig
        {
            K = 16, SymbolBytes = 512, BaseParityRows = 4, MaxExtraRepairRows = 4, AdaptiveParity = false,
            TailFlushMs = 1, KeepAliveIntervalMs = 0, WarmupDurationMs = 0, ReportIntervalMs = 5,
            BurstPackets = 32, PrequeuePackets = 192, MaxSendBufferBytes = 1 << 20, MaxReceiveBufferBytes = 1 << 20,
            FlowWindowBytes = 4 << 20, CloseTimeoutMs = 2000, InitialRateMbps = 200, FloorMbps = 100,
        };
        cfg.Validate();
        var id = StreamCoreSessionId.CreateRandom();
        var tx = new MemoryTransport(); var ty = new MemoryTransport(); tx.Peer = ty; ty.Peer = tx;
        await using var client = new StreamCoreDuplexSession(tx, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        await using var server = new StreamCoreDuplexSession(ty, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);
        // Let both report timers run once untagged, then enable both endpoints and drain any in-flight untagged
        // bootstrap reports. From this baseline forward every accepted report must be HMAC-authenticated.
        await Task.Delay(30);
        client.EnableReportAuthentication(Key);
        server.EnableReportAuthentication(Key);
        await Task.Delay(80);
        var baselineC = client.GetStats(); var baselineS = server.GetStats();
        long bootstrapFailures = baselineC.ReportAuthenticationFailures + baselineS.ReportAuthenticationFailures;
        Assert.True(baselineC.ReportsReceived > 0 && baselineS.ReportsReceived > 0, "no signed reports accepted after enable");
        await Task.Delay(40);
        var steadyC = client.GetStats(); var steadyS = server.GetStats();
        Assert.Equal(bootstrapFailures, steadyC.ReportAuthenticationFailures + steadyS.ReportAuthenticationFailures);
        Assert.True(steadyC.ReportsReceived > baselineC.ReportsReceived && steadyS.ReportsReceived > baselineS.ReportsReceived);
        byte[] clientData = TestSupport.MakePattern(91, 150_000);
        byte[] serverData = TestSupport.MakePattern(92, 90_000);
        Task writerC = Task.Run(async () => { await client.Stream.WriteAsync(clientData); await client.Stream.CompleteWritingAsync(); });
        Task writerS = Task.Run(async () => { await server.Stream.WriteAsync(serverData); await server.Stream.CompleteWritingAsync(); });
        Task<byte[]> readerC = TestSupport.ReadToEndAsync(client.Stream, 15000);
        Task<byte[]> readerS = TestSupport.ReadToEndAsync(server.Stream, 15000);
        await Task.WhenAll(writerC, writerS, readerC, readerS).WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(serverData, await readerC);
        Assert.Equal(clientData, await readerS);
        for (int i = 0; i < 400 && !(client.GetStats().IsFullyDelivered && server.GetStats().IsFullyDelivered); i++) await Task.Delay(5);
        var cs = client.GetStats(); var ss = server.GetStats();
        Assert.True(cs.ReportAuthenticationEnabled && ss.ReportAuthenticationEnabled);
        Assert.Equal(bootstrapFailures, cs.ReportAuthenticationFailures + ss.ReportAuthenticationFailures);
        Assert.True(cs.IsFullyDelivered && ss.IsFullyDelivered);
        Assert.Equal(0, cs.InvalidPackets + cs.InvalidReports + cs.DuplicatePackets + ss.InvalidPackets + ss.InvalidReports + ss.DuplicatePackets);
        await Task.Delay(60);
        var cs2 = client.GetStats(); var ss2 = server.GetStats();
        Assert.Equal(bootstrapFailures, cs2.ReportAuthenticationFailures + ss2.ReportAuthenticationFailures);
        Assert.True(cs2.ReportsReceived > 0 && ss2.ReportsReceived > 0);
    }
}
