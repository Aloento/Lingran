namespace TsubasaSharp.QuicFec.Tests;

public sealed class FecSenderConformanceTests
{
    [Fact]
    public void Timer_flushed_partial_only_block_uses_block_local_width_and_is_self_contained()
    {
        var options = new QuicFecOptions
        {
            Enabled = true,
            TcpFec = true,
            UdpFec = false,
            MaxBlockK = 8,
            MaxParityR = 4,
            MaxSymbolBytes = 64,
            BlockFlushMs = 5,
            TargetResidual = 0.002,
            MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20,
            FlowWindowBytes = 1024 * 1024,
            ConnectionWindowBytes = 1024 * 1024,
            MaxBlocksAhead = 64,
        };
        var negotiated = new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.TcpFec, 8, 4, 64);
        var datagrams = new List<(FecDatagramHeader Header, byte[] Payload)>();
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(
            7, options, negotiated, symbolBytes: 64, srtMs: 60,
            datagram =>
            {
                Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out FecProtocolError error), error.ToString());
                datagrams.Add((header, datagram[QuicFecProtocol.DatagramHeaderLength..].ToArray()));
            },
            frame => controls.Add(frame),
            initialLossProbability: 0.05);
        byte[] source = [1, 2, 3, 4, 5];

        sender.Write(source, 0);
        Assert.Empty(datagrams);
        sender.Tick(5);

        Assert.Equal(2, datagrams.Count);
        (FecDatagramHeader dataHeader, byte[] dataPayload) = datagrams[0];
        Assert.Equal(FecDatagramType.Data, dataHeader.Type);
        Assert.Equal((ushort)5, dataHeader.SymbolBytes);
        Assert.Equal((ushort)5, dataHeader.DataLen);
        Assert.Equal((byte)0, dataHeader.BlockK);
        Assert.Equal(source, dataPayload);

        (FecDatagramHeader repairHeader, byte[] repairPayload) = datagrams[1];
        Assert.Equal(FecDatagramType.Repair, repairHeader.Type);
        Assert.Equal((ushort)5, repairHeader.SymbolBytes);
        Assert.Equal((ushort)0, repairHeader.DataLen);
        Assert.Equal((byte)1, repairHeader.BlockK);
        Assert.Equal((ushort)1, repairHeader.SymbolIndex);
        Assert.Equal(5, repairPayload.Length);

        FecSyncFrame sync = Assert.IsType<FecSyncFrame>(controls[0]);
        Assert.NotEqual(0u, sync.SentAtMs);
        FecBlockFrame block = Assert.IsType<FecBlockFrame>(Assert.Single(controls, f => f is FecBlockFrame));
        Assert.Equal((uint)0, block.BlockId);
        Assert.Equal((byte)1, block.BlockK);
        Assert.Equal((byte)1, block.ParityPlanned);

        sender.CompleteWrite(6);
        FecFinFrame fin = Assert.IsType<FecFinFrame>(controls[^1]);
        Assert.Equal((uint)0, fin.LastBlockId);
        Assert.Equal((ushort)0, fin.LastSymbolIndex);
        Assert.Equal((ushort)5, fin.LastDataLen);
    }

    [Fact]
    public void Parity_recovered_single_symbol_timer_block_is_delivered_before_fin()
    {
        var options = new QuicFecOptions
        {
            Enabled = true, TcpFec = true, UdpFec = false,
            MaxBlockK = 8, MaxParityR = 4, MaxSymbolBytes = 64,
            BlockFlushMs = 5, TargetResidual = 0.002, MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20, FlowWindowBytes = 1024 * 1024, ConnectionWindowBytes = 1024 * 1024, MaxBlocksAhead = 64,
        };
        var negotiated = new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.TcpFec, 8, 4, 64);
        var datagrams = new List<(FecDatagramHeader Header, byte[] Payload)>();
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 60, datagram =>
        {
            Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _));
            datagrams.Add((header, datagram[QuicFecProtocol.DatagramHeaderLength..].ToArray()));
        }, controls.Add, initialLossProbability: 0.05);
        byte[] source = [11, 22, 33, 44, 55];
        sender.Write(source, 0);
        sender.Tick(5);
        (FecDatagramHeader repairHeader, byte[] repairPayload) = Assert.Single(datagrams, d => d.Header.Type == FecDatagramType.Repair);
        Assert.Equal(FecDatagramType.Repair, repairHeader.Type);
        FecBlockFrame block = Assert.Single(controls, f => f is FecBlockFrame) as FecBlockFrame ?? throw new InvalidOperationException();

        var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
        var received = new List<byte>();
        int eofs = 0;
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60,
            data => { for (int i = 0; i < data.Length; i++) received.Add(data[i]); return true; },
            () => eofs++, _ => { }, credit);
        // Only the parity for block 0 arrives (original DATA lost); FIN has not been sent yet.
        var header = repairHeader;
        byte[] repair = new byte[header.TotalLength];
        FecDatagramCodec.Encode(header, repairPayload, repair);
        receiver.OnControlFrame(block, 1);
        Assert.Empty(received);
        receiver.OnDatagram(repair, 2);

        Assert.Equal(source, received);
        Assert.Equal(5L, receiver.DeliveredBytes);
        Assert.Equal(1, receiver.BlocksCompleted);
        Assert.Equal(0, eofs);
        Assert.Equal(0, receiver.RetainedBlockBytes);
        Assert.False(receiver.ProtocolViolation);
        receiver.Tick(30);
        Assert.Equal(source, received);
        Assert.Equal(0, eofs);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Single_short_symbol_eof_block_uses_block_local_width()
    {
        var options = new QuicFecOptions
        {
            Enabled = true, TcpFec = true, UdpFec = false,
            MaxBlockK = 8, MaxParityR = 4, MaxSymbolBytes = 64,
            BlockFlushMs = 5, TargetResidual = 0.002, MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20, FlowWindowBytes = 1024 * 1024, ConnectionWindowBytes = 1024 * 1024, MaxBlocksAhead = 64,
        };
        var negotiated = new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.TcpFec, 8, 4, 64);
        var datagrams = new List<(FecDatagramHeader Header, byte[] Payload)>();
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 60, datagram =>
        {
            Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _));
            datagrams.Add((header, datagram[QuicFecProtocol.DatagramHeaderLength..].ToArray()));
        }, controls.Add, initialLossProbability: 0.0);
        byte[] source = [1, 2, 3, 4, 5, 6, 7];
        sender.Write(source, 0);
        sender.CompleteWrite(1);

        (FecDatagramHeader dataHeader, byte[] dataPayload) = Assert.Single(datagrams);
        Assert.Equal(FecDatagramType.Data, dataHeader.Type);
        Assert.Equal((ushort)source.Length, dataHeader.SymbolBytes);
        Assert.Equal((ushort)source.Length, dataHeader.DataLen);
        Assert.Equal((byte)0, dataHeader.BlockK);
        Assert.Equal(source, dataPayload);
        FecBlockFrame block = Assert.IsType<FecBlockFrame>(controls[0]);
        Assert.Equal((byte)1, block.BlockK);
        Assert.IsType<FecSyncFrame>(controls[1]);
        FecFinFrame fin = Assert.IsType<FecFinFrame>(controls[2]);
        Assert.Equal((uint)0, fin.LastBlockId);
        Assert.Equal((ushort)0, fin.LastSymbolIndex);
        Assert.Equal((ushort)source.Length, fin.LastDataLen);
        Assert.Single(datagrams, d => d.Header.Type == FecDatagramType.Data);
        Assert.All(datagrams.Where(d => d.Header.Type == FecDatagramType.Data), d => Assert.Equal((ushort)source.Length, d.Header.SymbolBytes));
    }

    [Fact]
    public void Direct_retry_budget_refreshes_only_when_delivery_cursor_advances()
    {
        var options = new QuicFecOptions
        {
            Enabled = true, TcpFec = true, UdpFec = false,
            MaxBlockK = 8, MaxParityR = 0, MaxSymbolBytes = 64,
            BlockFlushMs = 5, TargetResidual = 0.002, MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20, HarqEnabled = false, DirectRetransmitEnabled = true,
            FlowWindowBytes = 1024 * 1024, ConnectionWindowBytes = 1024 * 1024, MaxBlocksAhead = 64,
        };
        var negotiated = new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.TcpFec, 8, 0, 64);
        byte[] payload = new byte[16 * 64];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)i;

        (CodedDatagramSender Sender, List<FecDatagramHeader> Data, List<FecControlFrame> Controls) Make()
        {
            var data = new List<FecDatagramHeader>();
            var controls = new List<FecControlFrame>();
            var sender = new CodedDatagramSender(7, options, negotiated, 64, 60, datagram =>
            {
                Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _));
                data.Add(header);
            }, controls.Add, initialLossProbability: 0.0);
            return (sender, data, controls);
        }

        static void AdvanceToExhaustion(CodedDatagramSender sender)
        {
            foreach (long now in new long[] { 240, 480, 960, 1920, 3840, 7680 })
            {
                sender.Tick(now);
                Assert.False(sender.IsAborted);
            }
        }

        // Direct retries require a settled REPORT-derived missing mask; before that a closed
        // block carries no retransmit mask. Prime both blocks at their 90 ms settled instant.
        static void SettleMissingMask(CodedDatagramSender sender) =>
            sender.OnControlFrame(new FecReportFrame(0, 0, 60, [new FecReportEntry(0, 0, 0), new FecReportEntry(1, 0, 0)]), 90);

        (CodedDatagramSender exhausted, List<FecDatagramHeader> exhaustedData, List<FecControlFrame> exhaustedControls) = Make();
        exhausted.Write(payload, 0);
        Assert.Equal(2, exhausted.UnackedBlockCount);
        exhausted.Tick(239);
        Assert.Equal(0, exhausted.DirectRetransmits);
        SettleMissingMask(exhausted);
        AdvanceToExhaustion(exhausted);
        Assert.Equal(96, exhausted.DirectRetransmits);
        exhausted.Tick(15360);
        Assert.True(exhausted.IsAborted);
        Assert.Contains(exhaustedControls, frame => frame is FecAbortFrame abort && abort.ErrorCode == 0x2002);

        (CodedDatagramSender refreshed, List<FecDatagramHeader> refreshedData, List<FecControlFrame> refreshedControls) = Make();
        refreshed.Write(payload, 0);
        SettleMissingMask(refreshed);
        AdvanceToExhaustion(refreshed);
        int dataBefore = refreshedData.Count;
        refreshed.OnControlFrame(new FecReportFrame(0, 1, 60, Array.Empty<FecReportEntry>()), 8000);
        refreshed.Tick(8240);
        Assert.False(refreshed.IsAborted);
        Assert.DoesNotContain(refreshedControls, frame => frame is FecAbortFrame);
        var retransmitted = refreshedData.Skip(dataBefore).ToList();
        Assert.Equal(8, retransmitted.Count);
        Assert.All(retransmitted, header => Assert.Equal(1u, header.BlockId));
        Assert.Equal(1, refreshed.UnackedBlockCount);
    }
}
