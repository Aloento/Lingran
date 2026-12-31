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
        return new CodedDatagramReceiver(7, options, negotiated, 60, data => { for (int i = 0; i < data.Length; i++) bytes.Add(data[i]); return true; }, () => eofs++, _ => { }, new FecReceiveCredit(options.ConnectionWindowBytes));
    }

    [Fact]
    public void Sync_request_with_no_retained_blocks_emits_a_cursor_report()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 8);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 8);
        var reports = new List<FecReportV2Frame>();
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60, _ => true, null,
            frame => reports.Add(Assert.IsType<FecReportV2Frame>(frame)), new FecReceiveCredit(options.ConnectionWindowBytes));
        Assert.Equal(0, receiver.ReportCount);
        receiver.OnControlFrame(new FecSyncFrame(123), 10);
        Assert.Empty(reports);
        receiver.Tick(15);
        FecReportV2Frame report = Assert.Single(reports);
        Assert.Equal(0u, report.CumBlockId);
        Assert.Empty(report.Entries);
        Assert.Empty(report.CompletedEntries);
        Assert.Equal(123u, report.EchoSentAtMs);
        Assert.Equal(1, receiver.ReportCount);
    }

    [Fact]
    public void Memory_dropped_delivery_cursor_is_reported_and_recovered_after_pressure_eases()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 8);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 8);
        var credit = new FecReceiveCredit(25000);
        // Occupy almost all of the shared connection receive ledger, modelling queued chunks
        // held by another flow on the same connection.
        Assert.Equal(23900, credit.TryAcquire(23900));
        var delivered = new List<byte[]>();
        var reports = new List<FecReportV2Frame>();
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60,
            data => { delivered.Add(data.ToArray()); return true; }, null,
            frame => reports.Add(Assert.IsType<FecReportV2Frame>(frame)), credit);

        for (ushort index = 0; index < 8; index++)
            receiver.OnDatagram(Data(blockId: 0, blockK: 8, index, symbolBytes: 64, dataLen: 64), index);
        Assert.Equal(1u, receiver.NextDeliverBlockId);
        Assert.Equal(8, delivered.Count);
        receiver.Tick(1000);
        Assert.NotEmpty(reports);
        // A second flow's queued chunks take more shared connection credit before the cursor
        // block arrives. The cursor is exempt from reserve headroom, but the hard ledger still
        // refuses an allocation that would actually exceed the connection window.
        Assert.Equal(600, credit.TryAcquire(600));

        // The cursor block has arrived, but the ledger cannot retain it.
        receiver.OnDatagram(Data(blockId: 1, blockK: 8, index: 0, symbolBytes: 64, dataLen: 64), 1010);
        Assert.Equal(1, receiver.MemoryDrops);
        Assert.Equal(0, receiver.RetainedBlockCount);
        int before = reports.Count;
        receiver.Tick(1020);
        Assert.Equal(before + 1, reports.Count);
        FecReportV2Frame report = reports[^1];
        FecReportV2Entry cursor = Assert.Single(report.Entries);
        Assert.Equal(1u, cursor.BlockId);
        Assert.Equal(0UL, cursor.DataReceivedMask);
        Assert.Equal(0, cursor.ParityReceivedCount);
        Assert.Equal(0, cursor.RawDataReceivedCount);
        Assert.Equal(0, cursor.RawParityReceivedCount);

        // Once the application/other flow releases credit, the cursor can be repaired from
        // parity without any DATA retransmission.
        credit.Release(24500);
        for (ushort parity = 0; parity < 8; parity++)
            receiver.OnDatagram(Repair(blockId: 1, blockK: 8, index: (ushort)(8 + parity), symbolBytes: 64), 1030 + parity);
        // A later FIN proves block 1 is not the final block, so its recovered last symbol
        // is emitted at W bytes; without that proof ordered delivery must wait for its length.
        receiver.OnControlFrame(new FecFinFrame(2, 7, 64), 1050);
        Assert.Equal(2u, receiver.NextDeliverBlockId);
        Assert.Equal(2, receiver.BlocksCompleted);
        Assert.Equal(16, delivered.Count);
        Assert.Equal(1024, receiver.DeliveredBytes);
        Assert.Equal(0, receiver.RetainedBlockBytes);
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Delivery_backpressure_retains_block_and_retries_on_tick_without_double_delivery()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 4);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 4);
        var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
        bool accept = false;
        int callbacks = 0;
        int eofs = 0;
        var bytes = new List<byte>();
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60, data =>
        {
            callbacks++;
            if (!accept) return false;
            for (int i = 0; i < data.Length; i++) bytes.Add(data[i]);
            return true;
        }, () => eofs++, _ => { }, credit);

        receiver.OnDatagram(Data(blockId: 0, blockK: 1, index: 0, symbolBytes: 64, dataLen: 64), 0);
        Assert.Empty(bytes);
        Assert.Equal(0L, receiver.DeliveredBytes);
        Assert.Equal(0, receiver.BlocksCompleted);
        Assert.True(receiver.RetainedBlockBytes > 0);
        Assert.True(credit.UsedBytes > 0);

        receiver.Tick(5);
        Assert.Empty(bytes);
        Assert.Equal(2, callbacks);
        Assert.True(receiver.RetainedBlockBytes > 0);

        accept = true;
        receiver.Tick(10);
        Assert.Equal(64, bytes.Count);
        Assert.Equal(64L, receiver.DeliveredBytes);
        Assert.Equal(1, receiver.BlocksCompleted);
        Assert.Equal(0, receiver.RetainedBlockBytes);
        Assert.Equal(0, credit.UsedBytes);
        Assert.Equal(0, eofs);

        receiver.Tick(15);
        Assert.Equal(64, bytes.Count);
        Assert.Equal(3, callbacks);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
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
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60, _ => true, () => eofs++, frame => reports.Add(frame), new FecReceiveCredit(options.ConnectionWindowBytes));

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

    [Fact]
    public void Two_receivers_sharing_connection_credit_stay_within_connection_window_and_release_on_dispose()
    {
        const int window = 1024 * 1024;
        QuicFecOptions options = Options(maxBlockK: 64, maxParityR: 96, flowWindow: window);
        FecCapabilities negotiated = Negotiated(maxBlockK: 64, maxParityR: 96, maxSymbolBytes: 1400);
        var credit = new FecReceiveCredit(window);
        var first = new CodedDatagramReceiver(7, options, negotiated, 60, _ => true, null, _ => { }, credit);
        var second = new CodedDatagramReceiver(7, options, negotiated, 60, _ => true, null, _ => { }, credit);

        for (uint blockId = 0; blockId < 13; blockId++)
        {
            first.OnDatagram(Data(blockId, blockK: 0, index: 0, symbolBytes: 1400, dataLen: 1400), blockId);
            second.OnDatagram(Data(blockId, blockK: 0, index: 0, symbolBytes: 1400, dataLen: 1400), blockId);
        }

        long total = first.RetainedBlockBytes + second.RetainedBlockBytes;
        Assert.True(first.RetainedBlockBytes > 0);
        Assert.True(second.RetainedBlockBytes > 0);
        Assert.True(total <= window, "Shared receive retention was " + total + " bytes, exceeding the connection window.");
        Assert.Equal(window, credit.LimitBytes);
        Assert.Equal(total, credit.UsedBytes);
        Assert.True(first.MemoryDrops + second.MemoryDrops > 0);
        Assert.False(credit.UsedBytes > credit.LimitBytes);

        first.Dispose();
        Assert.Equal(0, first.RetainedBlockBytes);
        Assert.Equal(second.RetainedBlockBytes, credit.UsedBytes);
        second.Dispose();
        Assert.Equal(0, second.RetainedBlockBytes);
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Non_empty_fin_with_sentinel_symbol_index_is_rejected()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 4);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 4);
        var receiver = Receiver(options, negotiated, out var delivered, out var eofs, out _);

        receiver.OnControlFrame(new FecFinFrame(1, QuicFecProtocol.EmptyFinSymbolIndex, 1), 0);

        Assert.True(receiver.ProtocolViolation);
        Assert.False(receiver.EndOfStreamDelivered);
        Assert.Empty(delivered);
        Assert.Equal(0, eofs());
        Assert.Throws<ArgumentException>(() => FecControlFrameCodec.Encode(new FecFinFrame(1, QuicFecProtocol.EmptyFinSymbolIndex, 1)));
        Assert.Throws<ArgumentException>(() => FecControlFrameCodec.Encode(new FecFinFrame(0, QuicFecProtocol.EmptyFinSymbolIndex, 1)));
    }

    [Fact]
    public void Random_malformed_datagrams_and_control_frames_never_throw_and_keep_credit_accounted()
    {
        const int window = 1024 * 1024;
        QuicFecOptions options = Options(maxBlockK: 16, maxParityR: 8, flowWindow: window);
        FecCapabilities negotiated = Negotiated(maxBlockK: 16, maxParityR: 8, maxSymbolBytes: 1400);
        var random = new Random(0x5EED);
        for (int iteration = 0; iteration < 64; iteration++)
        {
            var credit = new FecReceiveCredit(window);
            var receiver = new CodedDatagramReceiver(7, options, negotiated, 60, _ => true, null, _ => { }, credit);
            byte[] buffer = new byte[256];
            for (int step = 0; step < 128; step++)
            {
                int mode = random.Next(3);
                if (mode == 0)
                {
                    int length = random.Next(0, 96);
                    random.NextBytes(buffer.AsSpan(0, length));
                    receiver.OnDatagram(buffer.AsSpan(0, length), step);
                }
                else if (mode == 1)
                {
                    // Mostly structured headers with occasional valid length shape but random fields.
                    int w = random.Next(1, 32);
                    FecDatagramType type = (FecDatagramType)random.Next(0, 4);
                    FecDatagramMode datagramMode = (FecDatagramMode)random.Next(0, 4);
                    ushort dataLen = type == FecDatagramType.Data ? (ushort)random.Next(0, w + 1) : (ushort)0;
                    var header = new FecDatagramHeader(
                        (byte)random.Next(0, 3), type, datagramMode,
                        (byte)random.Next(0, 20), (uint)random.Next(5, 9), (uint)random.Next(0, 20),
                        (ushort)random.Next(0, 40), (ushort)w, dataLen, (ushort)0);
                    byte[] payload = new byte[Math.Max(0, header.PayloadLength)];
                    random.NextBytes(payload);
                    if (header.TotalLength <= 0 || header.TotalLength > 4096) continue;
                    byte[] datagram = new byte[header.TotalLength];
                    try { FecDatagramCodec.Encode(header, payload, datagram); }
                    catch (ArgumentException) { continue; }
                    receiver.OnDatagram(datagram, step);
                }
                else
                {
                    switch (random.Next(5))
                    {
                        case 0: receiver.OnControlFrame(new FecAbortFrame((uint)random.Next()), step); break;
                        case 1: receiver.OnControlFrame(new FecBlockFrame((uint)random.Next(0, 20), (byte)random.Next(0, 20), (byte)random.Next(0, 12)), step); break;
                        case 2: receiver.OnControlFrame(new FecFinFrame((uint)random.Next(0, 20), (ushort)random.Next(0, 65), (ushort)random.Next(0, 1401)), step); break;
                        case 3: receiver.OnControlFrame(new FecUdpReportFrame(0, 0, 0, 0, 0), step); break;
                        default: receiver.Tick(step); break;
                    }
                }
                Assert.Equal(receiver.RetainedBlockBytes, credit.UsedBytes);
                Assert.True(credit.UsedBytes <= window);
                Assert.True(receiver.RetainedBlockBytes <= receiver.ReceiveBlockBudgetBytes);
            }
            receiver.Dispose();
            Assert.Equal(0, receiver.RetainedBlockBytes);
            Assert.Equal(0, credit.UsedBytes);
            receiver.Dispose();
            Assert.Equal(0, credit.UsedBytes);
        }
    }

    [Fact]
    public void Codec_fuzz_random_datagrams_and_control_bytes_never_throw()
    {
        var random = new Random(0xC0DEC);
        byte[] buffer = new byte[128];
        for (int iteration = 0; iteration < 4096; iteration++)
        {
            int length = random.Next(0, buffer.Length);
            random.NextBytes(buffer.AsSpan(0, length));
            bool decoded = FecDatagramCodec.TryDecode(buffer.AsSpan(0, length), out var header, out _);
            if (decoded)
            {
                Assert.True(header.TotalLength == length);
                Assert.True(header.SymbolBytes <= 1400);
            }
            bool frameRead = FecControlFrameCodec.TryRead(buffer.AsSpan(0, length), out var frame, out int consumed, out _);
            if (frameRead)
            {
                Assert.NotNull(frame);
                Assert.InRange(consumed, 4, length);
            }
        }
    }

    [Fact]
    public async Task Concurrent_dispose_and_datagrams_never_throw_or_leak_shared_credit()
    {
        const int ledgerLimit = 128 * 1024 * 1024;
        var options = new QuicFecOptions
        {
            Enabled = true,
            TcpFec = true,
            UdpFec = false,
            MaxBlockK = 64,
            MaxParityR = 96,
            MaxSymbolBytes = 1400,
            BlockFlushMs = 10,
            TargetResidual = 0.002,
            MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20,
            HarqEnabled = true,
            DirectRetransmitEnabled = true,
            FlowWindowBytes = 64 * 1024 * 1024,
            ConnectionWindowBytes = ledgerLimit,
            MaxBlocksAhead = 512,
        };
        FecCapabilities negotiated = Negotiated(maxBlockK: 64, maxParityR: 96, maxSymbolBytes: 1400);
        byte[][] prefilled = Enumerable.Range(0, 120)
            .Select(blockId => Data((uint)blockId, blockK: 64, index: 0, symbolBytes: 1400, dataLen: 1400))
            .ToArray();
        byte[][] racedDatagrams = Enumerable.Range(120, 24)
            .Select(blockId => Data((uint)blockId, blockK: 64, index: 0, symbolBytes: 1400, dataLen: 1400))
            .ToArray();

        for (int trial = 0; trial < 80; trial++)
        {
            var credit = new FecReceiveCredit(ledgerLimit);
            var receiver = new CodedDatagramReceiver(
                7, options, negotiated, 60, _ => true, null, _ => { }, credit);
            foreach (byte[] datagram in prefilled) receiver.OnDatagram(datagram, 0);
            Assert.True(credit.UsedBytes > 0);

            using var barrier = new Barrier(2);
            Task<int> worker = Task.Run(() =>
            {
                barrier.SignalAndWait();
                int errors = 0;
                foreach (byte[] datagram in racedDatagrams)
                {
                    try { receiver.OnDatagram(datagram, 1); }
                    catch (Exception) { errors++; }
                }
                return errors;
            });
            Task disposer = Task.Run(() =>
            {
                barrier.SignalAndWait();
                receiver.Dispose();
            });
            await Task.WhenAll(worker, disposer);

            Assert.Equal(0, await worker);
            Assert.Equal(0, receiver.RetainedBlockBytes);
            Assert.Equal(0, credit.UsedBytes);
            receiver.Dispose();
            Assert.Equal(0, receiver.RetainedBlockBytes);
            Assert.Equal(0, credit.UsedBytes);
        }
    }

    [Fact]
    public void Out_of_order_blocks_leave_full_in_order_harq_parity_headroom()
    {
        const int window = 1024 * 1024;
        QuicFecOptions options = Options(maxBlockK: 16, maxParityR: 96, flowWindow: window);
        options.MaxSymbolBytes = 1200;
        FecCapabilities negotiated = Negotiated(maxBlockK: 16, maxParityR: 96, maxSymbolBytes: 1200);
        var credit = new FecReceiveCredit(window);
        long deliveredBytes = 0;
        var receiver = new CodedDatagramReceiver(
            7, options, negotiated, 60, data => { deliveredBytes += data.Length; return true; }, null, _ => { }, credit);

        uint accepted = 1;
        for (; accepted < 80; accepted++)
        {
            long dropsBefore = receiver.MemoryDrops;
            for (int symbol = 0; symbol < 16; symbol++)
            {
                receiver.OnDatagram(Data(accepted, blockK: 16, index: (ushort)symbol, symbolBytes: 1200, dataLen: 1200), 0);
            }
            if (receiver.MemoryDrops > dropsBefore) break;
        }
        Assert.True(receiver.MemoryDrops > 0, "Out-of-order blocks should have reached the per-flow receive budget.");
        Assert.True(accepted > 20);
        long retainedBefore = receiver.RetainedBlockBytes;
        Assert.True(retainedBefore > 0);

        // Block 0 is the in-order block. All of its data is missing and it needs a full block of
        // HARQ parity to decode; the out-of-order blocks must have left enough ledger headroom.
        receiver.OnControlFrame(new FecBlockFrame(0, 16, 16), 0);
        for (int seq = 0; seq < 16; seq++)
        {
            receiver.OnDatagram(Repair(blockId: 0, blockK: 16, index: (ushort)(16 + seq), symbolBytes: 1200), 0);
        }
        receiver.Tick(1);

        Assert.False(receiver.ProtocolViolation);
        Assert.Equal(1, receiver.BlocksDecoded);
        Assert.Equal(accepted, receiver.NextDeliverBlockId);
        Assert.Equal(deliveredBytes, (long)accepted * 16 * 1200);
        Assert.Equal(0, receiver.RetainedBlockBytes);
        Assert.Equal(receiver.RetainedBlockBytes, credit.UsedBytes);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Receiver_emits_ack_report_when_delivered_blocks_leave_no_pending_candidates()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 4);
        FecCapabilities negotiated = Negotiated(maxBlockK: 8, maxParityR: 4);
        var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
        var reports = new List<FecReportV2Frame>();
        long deliveredBytes = 0;
        var receiver = new CodedDatagramReceiver(
            7, options, negotiated, 60,
            data => { deliveredBytes += data.Length; return true; },
            null,
            frame => { if (frame is FecReportV2Frame report) reports.Add(report); },
            credit);

        receiver.OnDatagram(Data(blockId: 0, blockK: 1, index: 0, symbolBytes: 64, dataLen: 64), 0);
        receiver.OnDatagram(Data(blockId: 1, blockK: 1, index: 0, symbolBytes: 64, dataLen: 64), 1);
        Assert.Equal(128, deliveredBytes);
        Assert.Equal(0, receiver.RetainedBlockBytes);
        receiver.Tick(10);

        FecReportV2Frame ack = Assert.Single(reports);
        Assert.Equal(2u, ack.CumBlockId);
        Assert.Empty(ack.Entries);
        Assert.Equal(128UL, ack.DeliveredBytes);
        receiver.Tick(40);
        Assert.Single(reports);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }
}
