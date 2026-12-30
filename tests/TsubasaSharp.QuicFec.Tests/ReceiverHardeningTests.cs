namespace TsubasaSharp.QuicFec.Tests;

public sealed class ReceiverHardeningTests
{
    private static QuicFecOptions Options(byte maxBlockK = 64, byte maxParityR = 96, int flowWindow = 4 * 1024 * 1024)
    {
        return new QuicFecOptions
        {
            Enabled = true,
            TcpFec = true,
            UdpFec = false,
            MaxBlockK = maxBlockK,
            MaxParityR = maxParityR,
            MaxSymbolBytes = 1400,
            BlockFlushMs = 10,
            TargetResidual = 0.002,
            MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20,
            HarqEnabled = true,
            DirectRetransmitEnabled = true,
            FlowWindowBytes = flowWindow,
            ConnectionWindowBytes = Math.Min(8 * 1024 * 1024, Math.Max(flowWindow, flowWindow)),
            MaxBlocksAhead = 64,
        };
    }

    private static FecCapabilities Negotiated(byte maxBlockK = 64, byte maxParityR = 96, ushort maxSymbolBytes = 1400)
        => new(1, FecCapabilityFlags.TcpFec, maxBlockK, maxParityR, maxSymbolBytes);

    private static byte[] Data(uint blockId, byte blockK, ushort index, ushort symbolBytes, ushort dataLen, int fill = 0x5A)
    {
        byte[] payload = new byte[dataLen];
        Array.Fill(payload, (byte)fill);
        var header = new FecDatagramHeader(1, FecDatagramType.Data, FecDatagramMode.Tcp, blockK, 7, blockId, index, symbolBytes, dataLen, 0);
        byte[] datagram = new byte[header.TotalLength];
        FecDatagramCodec.Encode(header, payload, datagram);
        return datagram;
    }

    private static byte[] Repair(uint blockId, byte blockK, ushort index, ushort symbolBytes)
    {
        byte[] parity = new byte[symbolBytes];
        var header = new FecDatagramHeader(1, FecDatagramType.Repair, FecDatagramMode.Tcp, blockK, 7, blockId, index, symbolBytes, 0, 0);
        byte[] datagram = new byte[header.TotalLength];
        FecDatagramCodec.Encode(header, parity, datagram);
        return datagram;
    }

    private static CodedDatagramReceiver Receiver(
        QuicFecOptions options, FecCapabilities negotiated, out List<byte> delivered, out Func<int> eofCount, out int scopeMarker)
    {
        int eofs = 0;
        var bytes = new List<byte>();
        delivered = bytes;
        eofCount = () => eofs;
        scopeMarker = 0;
        return new CodedDatagramReceiver(7, options, negotiated, 60, data => { for (int i = 0; i < data.Length; i++) bytes.Add(data[i]); }, () => eofs++, _ => { });
    }

    [Fact]
    public void Data_blockK_above_negotiated_cap_is_dropped_without_allocating_or_throwing()
    {
        QuicFecOptions options = Options(maxBlockK: 64);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8);
        var receiver = Receiver(options, negotiated, out var delivered, out var eofs, out _);
        Assert.Equal(0, receiver.RetainedBlockBytes);

        byte[] datagram = Data(blockId: 0, blockK: 64, index: 0, symbolBytes: 64, dataLen: 64);
        receiver.OnDatagram(datagram, 0);

        Assert.Empty(delivered);
        Assert.Equal(0, eofs());
        Assert.False(receiver.ProtocolViolation);
        Assert.Equal(1, receiver.MalformedDrops);
        Assert.Equal(0, receiver.RetainedBlockBytes);
    }

    [Fact]
    public void Later_smaller_k_with_data_bits_outside_k_is_a_protocol_violation_not_an_exception()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 4);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 4);
        var receiver = Receiver(options, negotiated, out var delivered, out var eofs, out _);

        receiver.OnDatagram(Data(blockId: 0, blockK: 0, index: 5, symbolBytes: 64, dataLen: 64), 0);
        Assert.True(receiver.RetainedBlockBytes > 0);
        receiver.OnDatagram(Repair(blockId: 0, blockK: 2, index: 2, symbolBytes: 64), 5);

        Assert.True(receiver.ProtocolViolation);
        Assert.Equal(1, receiver.MalformedDrops);
        Assert.Empty(delivered);
        Assert.Equal(0, eofs());
        // Control metadata using the conflicting smaller k is rejected the same way.
        var receiver2 = Receiver(options, negotiated, out _, out _, out _);
        receiver2.OnDatagram(Data(blockId: 0, blockK: 0, index: 3, symbolBytes: 64, dataLen: 64), 0);
        receiver2.OnControlFrame(new FecBlockFrame(0, 2, 0), 5);
        Assert.True(receiver2.ProtocolViolation);
    }

    [Fact]
    public void Short_non_final_data_symbol_never_injects_zero_bytes()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 4);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 4);
        var receiver = Receiver(options, negotiated, out var delivered, out var eofs, out _);

        // K is unknown when the short non-final symbol arrives, so it is stored; delivery must reject it.
        receiver.OnDatagram(Data(blockId: 0, blockK: 0, index: 0, symbolBytes: 64, dataLen: 1), 0);
        receiver.OnDatagram(Data(blockId: 0, blockK: 0, index: 1, symbolBytes: 64, dataLen: 64), 1);
        receiver.OnControlFrame(new FecBlockFrame(0, 2, 0), 2);
        receiver.OnControlFrame(new FecFinFrame(0, 1, 64), 3);

        Assert.True(receiver.ProtocolViolation);
        Assert.Empty(delivered);
        Assert.Equal(0, eofs());
        Assert.False(receiver.EndOfStreamDelivered);

        // When K is already known the malformed datagram is dropped without touching the block.
        var receiver2 = Receiver(options, negotiated, out var delivered2, out var eofs2, out _);
        receiver2.OnDatagram(Data(blockId: 0, blockK: 2, index: 0, symbolBytes: 64, dataLen: 1), 0);
        Assert.Equal(1, receiver2.DataSymbolsReceived + receiver2.MalformedDrops);
        Assert.Equal(1, receiver2.MalformedDrops);
        receiver2.OnDatagram(Data(blockId: 0, blockK: 2, index: 1, symbolBytes: 64, dataLen: 64), 1);
        receiver2.OnControlFrame(new FecBlockFrame(0, 2, 0), 2);
        receiver2.OnControlFrame(new FecFinFrame(0, 1, 64), 3);
        Assert.Empty(delivered2);
        Assert.Equal(0, eofs2());
        Assert.False(receiver2.EndOfStreamDelivered);
        Assert.False(receiver2.ProtocolViolation);
    }

    [Fact]
    public void Empty_fin_eof_callback_and_final_report_are_idempotent_across_ticks()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 4);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 4);
        var reports = new List<FecControlFrame>();
        int eofs = 0;
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60, _ => { }, () => eofs++, frame => reports.Add(frame));

        receiver.OnControlFrame(new FecFinFrame(0, QuicFecProtocol.EmptyFinSymbolIndex, 0), 0);
        for (long now = 0; now <= 100; now += 5) receiver.Tick(now);

        Assert.True(receiver.EndOfStreamDelivered);
        Assert.Equal(1, eofs);
        Assert.Empty(reports);
        Assert.Equal(0, receiver.ReportCount);
        Assert.False(receiver.FinalReportPending);

        receiver.OnControlFrame(new FecFinFrame(0, QuicFecProtocol.EmptyFinSymbolIndex, 0), 105);
        Assert.True(receiver.ProtocolViolation);
        Assert.Equal(1, eofs);
        Assert.Empty(reports);
    }

    [Fact]
    public void Block_memory_is_bounded_before_allocation_and_counts_parity_buffers()
    {
        const int window = 1024 * 1024;
        QuicFecOptions options = Options(maxBlockK: 64, maxParityR: 96, flowWindow: window);
        FecCapabilities negotiated = Negotiated(maxBlockK: 64, maxParityR: 96, maxSymbolBytes: 1400);
        var receiver = Receiver(options, negotiated, out _, out _, out _);

        for (uint blockId = 0; blockId < 13; blockId++)
            receiver.OnDatagram(Data(blockId, blockK: 0, index: 0, symbolBytes: 1400, dataLen: 1400), blockId);

        Assert.True(receiver.RetainedBlockBytes > 0);
        Assert.True(receiver.RetainedBlockBytes <= receiver.ReceiveBlockBudgetBytes);
        Assert.True(receiver.MemoryDrops > 0);
        Assert.Equal(0, receiver.MalformedDrops);
        Assert.False(receiver.ProtocolViolation);

        // Parity rows grow the same budget. A block seeded with full parity must remain bounded.
        var parityReceiver = Receiver(options, negotiated, out _, out _, out _);
        for (uint blockId = 0; blockId < 13; blockId++)
            for (ushort p = 0; p < 32; p++)
                parityReceiver.OnDatagram(Repair(blockId, blockK: 64, index: (ushort)(64 + p), symbolBytes: 1400), blockId);
        Assert.True(parityReceiver.RetainedBlockBytes <= parityReceiver.ReceiveBlockBudgetBytes);
        Assert.True(parityReceiver.MemoryDrops > 0);
        Assert.False(parityReceiver.ProtocolViolation);
    }
}
