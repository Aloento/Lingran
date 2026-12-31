using System.Collections;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Reflection;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicFec.Tests;

public sealed class UdpFecBlockTests
{
    private sealed class DatagramSink
    {
        public List<byte[]> Datagrams { get; } = new();
        public void Send(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
        {
            byte[] datagram = new byte[first.Length + second.Length];
            first.CopyTo(datagram);
            second.CopyTo(datagram.AsSpan(first.Length));
            Datagrams.Add(datagram);
        }
    }

    private static byte[] Payload(byte seed, int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < length; i++) payload[i] = (byte)(seed + i * 7);
        return payload;
    }

    private static UdpFecOptions Options(UdpFecMode mode = UdpFecMode.Block, int k = 8, int r = 96,
        int symbolBytes = 600, int flushMs = 5, double overhead = 1.25, double initialLoss = 0.05,
        int smallBytes = 128, int maxBlocksAhead = 8, int flowWindowBytes = 1024 * 1024,
        int connectionWindowBytes = 8 * 1024 * 1024, double tailMinLoss = 0.005)
        => new()
        {
            Mode = mode,
            MaxBlockK = k,
            MaxParityR = r,
            MaxSymbolBytes = symbolBytes,
            BlockFlushMs = flushMs,
            MaxOverheadRatio = overhead,
            TargetResidual = 0.002,
            SmallDatagramBytes = smallBytes,
            TailMinLoss = tailMinLoss,
            MaxBlocksAhead = maxBlocksAhead,
            FlowWindowBytes = flowWindowBytes,
            ConnectionWindowBytes = connectionWindowBytes,
        };

    private static UdpFecSender NewSender(UdpFecOptions options, double initialLoss = 0.05, uint tag = 0x010203)
        => new(tag, options, options.ToCapabilities(), 1168, initialLoss);

    private static UdpFecReceiver NewReceiver(UdpFecOptions options, List<byte[]> delivered,
        FecReceiveCredit? credit = null, int srtMs = 120, int maxDatagrams = 1024, uint tag = 0x010203)
        => new(tag, options, options.ToCapabilities(), srtMs, credit ?? new FecReceiveCredit(options.ConnectionWindowBytes),
            payload =>
            {
                if (delivered.Count < maxDatagrams) delivered.Add(payload.ToArray());
            });

    private static List<UdpFecDatagramHeader> Headers(DatagramSink sink, out int dataCount, out int repairCount)
    {
        var headers = new List<UdpFecDatagramHeader>();
        dataCount = 0; repairCount = 0;
        foreach (byte[] datagram in sink.Datagrams)
        {
            Assert.True(UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out _, out _));
            headers.Add(header);
            if (header.Kind == 1) dataCount++;
            else if (header.Kind == 2) repairCount++;
        }
        return headers;
    }

    [Fact]
    public void Block_sender_emits_each_data_immediately_then_flushes_parity_at_full_k()
    {
        UdpFecOptions options = Options();
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => Payload((byte)(10 + i), 100)).ToArray();
        for (int i = 0; i < payloads.Length; i++)
        {
            Assert.True(sender.Send(payloads[i], 1000, sink.Send));
            if (i < payloads.Length - 1) Assert.Equal(i + 1, sink.Datagrams.Count);
            else Assert.True(sink.Datagrams.Count > payloads.Length);
            Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[i], out UdpFecDatagramHeader header, out int offset, out _));
            Assert.Equal(1, header.Kind);
            Assert.Equal(0, header.BlockK);
            Assert.Equal(0, header.BlockW);
            Assert.Equal((byte)i, header.SymbolIndex);
            Assert.Equal(100, header.InnerLength);
            Assert.Equal(payloads[i], sink.Datagrams[i].AsSpan(offset, 100).ToArray());
            Assert.True(header.BlockId == 0);
        }
        List<UdpFecDatagramHeader> headers = Headers(sink, out int dataCount, out int repairCount);
        int expectedRepair = FecRedundancy.ChooseRepairCount(8, sender.LossEstimate, options.TargetResidual,
            sender.EffectiveMaxParityR, options.MaxOverheadRatio);
        Assert.Equal(8, dataCount);
        Assert.Equal(expectedRepair, repairCount);
        Assert.InRange(expectedRepair, 1, Math.Min(10, sender.EffectiveMaxParityR));
        Assert.Equal(0, sender.PlainSent);
        Assert.Equal(8, sender.BlockEncoded);
        Assert.Equal(1, sender.BlocksClosed);
        Assert.Equal(0, sender.BlocksClosedByFlush);
        Assert.Equal(expectedRepair, sender.RepairSymbolsSent);
        Assert.Equal(expectedRepair, sender.BlockParitySymbolsSent);
        Assert.Equal(expectedRepair, sender.MaxParitySentInBlock);
        var rows = new HashSet<byte>();
        foreach (UdpFecDatagramHeader repair in headers.Where(h => h.Kind == 2))
        {
            Assert.Equal((byte)8, repair.BlockK);
            Assert.Equal((ushort)102, repair.BlockW);
            Assert.True(rows.Add(repair.SymbolIndex));
            Assert.True(repair.SymbolIndex < expectedRepair);
        }
        int beforeTick = sink.Datagrams.Count;
        sender.Tick(5000, sink.Send);
        Assert.Equal(beforeTick, sink.Datagrams.Count);
        Assert.Equal(1, sender.BlocksClosed);
    }

    [Fact]
    public void Block_loss_recovery_delivers_every_payload_once_without_retransmission()
    {
        UdpFecOptions options = Options();
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => Payload((byte)(20 + i), 110 + i)).ToArray();
        foreach (byte[] payload in payloads) Assert.True(sender.Send(payload, 1000, sink.Send));
        Assert.True(sender.RepairSymbolsSent > 0);
        int dataSeen = 0;
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered, srtMs: 120);
        // Reordered DATA arrival with the third DATA symbol dropped, then parity last.
        int[] dataOrder = [7, 6, 5, 4, 3, 1, 0];
        foreach (int index in dataOrder)
        {
            receiver.OnDatagram(sink.Datagrams[index], 1010);
            dataSeen++;
        }
        dataSeen++; // dropped symbol 2
        for (int i = 8; i < sink.Datagrams.Count; i++) receiver.OnDatagram(sink.Datagrams[i], 1010);
        Assert.Equal(8, dataSeen);
        Assert.Equal(8, delivered.Count);
        Assert.Equal(payloads.Select(p => Convert.ToHexString(p)).OrderBy(x => x), delivered.Select(p => Convert.ToHexString(p)).OrderBy(x => x));
        Assert.Equal(7, receiver.DirectDelivered);
        Assert.Equal(1, receiver.RecoveredDelivered);
        Assert.Equal(1, receiver.BlocksDecoded);
        Assert.Equal(1, receiver.BlocksCompleted);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.MalformedDrops);
        Assert.True(receiver.DuplicateDrops <= sink.Datagrams.Count - 8);
        Assert.Equal(32, receiver.RetainedBytes);
        int totalDatagrams = sink.Datagrams.Count;
        sender.Tick(2000, sink.Send);
        Assert.Equal(totalDatagrams, sink.Datagrams.Count);
        receiver.Tick(1010 + UdpFecProtocol.GetBlockDeadlineMs(120, 5) + 1);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(1, receiver.TombstonesExpired);
        receiver.Dispose();
        Assert.Equal(0, receiver.ConnectionCreditUsed);
    }

    [Fact]
    public void Partial_and_single_symbol_blocks_flush_by_deadline_and_recover()
    {
        UdpFecOptions options = Options(k: 8, symbolBytes: 600);
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[][] payloads = Enumerable.Range(0, 3).Select(i => Payload((byte)(40 + i), 70 + i)).ToArray();
        foreach (byte[] payload in payloads) Assert.True(sender.Send(payload, 1000, sink.Send));
        Assert.Equal(3, sink.Datagrams.Count);
        sender.Tick(1004, sink.Send);
        Assert.Equal(3, sink.Datagrams.Count);
        Assert.Equal(0, sender.BlocksClosed);
        sender.Tick(1005, sink.Send);
        Headers(sink, out _, out int repairCount);
        Assert.True(repairCount > 0);
        Assert.Equal(3, sender.BlockEncoded);
        Assert.Equal(1, sender.BlocksClosedByFlush);
        Assert.True(sink.Datagrams.Skip(3).All(d =>
        {
            Assert.True(UdpFecDatagramCodec.TryDecode(d, out UdpFecDatagramHeader h, out _, out _));
            return h.Kind == 2 && h.BlockK == 3 && h.BlockW == 74;
        }));
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered);
        for (int i = 0; i < sink.Datagrams.Count; i++)
        {
            Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[i], out UdpFecDatagramHeader h, out _, out _));
            if (h.Kind == 1 && h.SymbolIndex == 1) continue;
            receiver.OnDatagram(sink.Datagrams[i], 1005);
        }
        Assert.Equal(3, delivered.Count);
        Assert.Equal(2, receiver.DirectDelivered);
        Assert.Equal(1, receiver.RecoveredDelivered);
        Assert.Equal(1, receiver.BlocksDecoded);
        receiver.Dispose();
        Assert.Equal(0, receiver.ConnectionCreditUsed);

        // One DATA symbol flushed immediately as a k=1 block: DATA first, then its k=1 REPAIR.
        UdpFecSender single = NewSender(options);
        DatagramSink singleSink = new();
        byte[] one = Payload(99, 63);
        Assert.True(single.Send(one, 2000, singleSink.Send));
        single.Tick(2005, singleSink.Send);
        Assert.Equal(2, singleSink.Datagrams.Count);
        var singleHeaders = Headers(singleSink, out int singleData, out int singleRepair);
        Assert.Equal(1, singleData);
        Assert.Equal(1, singleRepair);
        Assert.Equal(0, singleHeaders[0].BlockK);
        Assert.Equal(0, singleHeaders[0].BlockW);
        Assert.Equal((byte)1, singleHeaders[1].BlockK);
        Assert.Equal((ushort)65, singleHeaders[1].BlockW);
        Assert.Equal((byte)0, singleHeaders[1].SymbolIndex);
        var deliveredBoth = new List<byte[]>();
        var receiverBoth = NewReceiver(options, deliveredBoth);
        receiverBoth.OnDatagram(singleSink.Datagrams[0], 2006);
        receiverBoth.OnDatagram(singleSink.Datagrams[1], 2006);
        Assert.Single(deliveredBoth);
        Assert.Equal(one, deliveredBoth[0]);
        Assert.Equal(1, receiverBoth.DirectDelivered);
        Assert.Equal(0, receiverBoth.RecoveredDelivered);
        Assert.Equal(1, receiverBoth.DuplicateDrops);
        Assert.Equal(0, receiverBoth.ActiveBlockCount);
        Assert.Equal(32, receiverBoth.RetainedBytes);
        receiverBoth.Dispose();

        var deliveredRepairOnly = new List<byte[]>();
        var receiverRepairOnly = NewReceiver(options, deliveredRepairOnly);
        receiverRepairOnly.OnDatagram(singleSink.Datagrams[1], 2006);
        Assert.Single(deliveredRepairOnly);
        Assert.Equal(one, deliveredRepairOnly[0]);
        Assert.Equal(1, receiverRepairOnly.RecoveredDelivered);
        receiverRepairOnly.OnDatagram(singleSink.Datagrams[0], 2007);
        Assert.Single(deliveredRepairOnly);
        Assert.Equal(1, receiverRepairOnly.DuplicateDrops);
        receiverRepairOnly.Dispose();
        Assert.Equal(0, receiverRepairOnly.ConnectionCreditUsed);
    }

    [Fact]
    public void Clean_link_block_mode_emits_only_plain_frames()
    {
        UdpFecOptions options = Options(initialLoss: 0.0);
        UdpFecSender sender = new(0x010203, options, options.ToCapabilities(), 1168, initialLossProbability: 0.0);
        DatagramSink sink = new();
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered, srtMs: 120);
        for (int i = 0; i < 20; i++)
        {
            byte[] payload = Payload((byte)i, 64 + i * 50);
            Assert.False(sender.Send(payload, 1000 + i, sink.Send));
            receiver.OnDatagram(sink.Datagrams[i], 1000 + i);
        }
        Assert.Equal(20, sink.Datagrams.Count);
        Assert.All(sink.Datagrams, d => Assert.Equal(0, d[0]));
        Assert.Equal(20, sender.PlainSent);
        Assert.Equal(0, sender.BlockEncoded);
        Assert.Equal(0, sender.DataSymbolsSent);
        Assert.Equal(0, sender.RepairSymbolsSent);
        Assert.Equal(20, receiver.PlainDelivered);
        Assert.Equal(0, receiver.DirectDelivered + receiver.RecoveredDelivered);
        Assert.Equal(0, receiver.RetainedBytes);
        receiver.Dispose();
        Assert.Equal(0, receiver.ConnectionCreditUsed);
    }

    [Fact]
    public void Both_mode_uses_tail_for_small_and_blocks_for_large_with_shared_block_ids()
    {
        UdpFecOptions options = Options(mode: UdpFecMode.Both, smallBytes: 64);
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[] small = Payload(1, 64);
        byte[] large = Payload(2, 200);
        Assert.True(sender.Send(small, 1000, sink.Send));
        Assert.Equal(2, sink.Datagrams.Count);
        Assert.Equal(1, sender.TailEncoded);
        Assert.Equal(0, sender.PlainSent);
        Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[0], out UdpFecDatagramHeader smallData, out _, out _));
        Assert.Equal(1, smallData.BlockK);
        Assert.Equal(0u, smallData.BlockId);
        Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[1], out UdpFecDatagramHeader smallRepair, out _, out _));
        Assert.Equal(2, smallRepair.Kind);
        Assert.Equal(0u, smallRepair.BlockId);
        Assert.True(sender.Send(large, 1002, sink.Send));
        Assert.Equal(3, sink.Datagrams.Count);
        Assert.Equal(1, sender.BlockEncoded);
        Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[2], out UdpFecDatagramHeader largeData, out _, out _));
        Assert.Equal(1, largeData.Kind);
        Assert.Equal(0, largeData.BlockK);
        Assert.Equal(1u, largeData.BlockId);
        sender.Tick(1007, sink.Send);
        Headers(sink, out _, out int repairs);
        Assert.True(repairs >= 2);
        Assert.Contains(sink.Datagrams.Skip(3), d =>
        {
            Assert.True(UdpFecDatagramCodec.TryDecode(d, out UdpFecDatagramHeader h, out _, out _));
            return h.Kind == 2 && h.BlockId == 1 && h.BlockK == 1;
        });
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered);
        foreach (byte[] datagram in sink.Datagrams) receiver.OnDatagram(datagram, 1007);
        Assert.Equal(2, delivered.Count);
        Assert.Contains(delivered, p => p.SequenceEqual(small));
        Assert.Contains(delivered, p => p.SequenceEqual(large));
        Assert.Equal(2, receiver.DuplicateDrops);
        Assert.Equal(0, receiver.MalformedDrops);
        receiver.Dispose();
    }

    [Fact]
    public void Adaptive_redundancy_is_measurable_and_bounded_by_config_and_capabilities()
    {
        UdpFecOptions lowRatio = Options(k: 8, overhead: 0.25, initialLoss: 0.05);
        UdpFecSender bounded = NewSender(lowRatio);
        DatagramSink sink = new();
        for (int i = 0; i < 8; i++) bounded.Send(Payload((byte)i, 50), 1000, sink.Send);
        Headers(sink, out _, out int rLow);
        Assert.Equal(FecRedundancy.ChooseRepairCount(8, bounded.LossEstimate, lowRatio.TargetResidual,
            bounded.EffectiveMaxParityR, lowRatio.MaxOverheadRatio), rLow);
        Assert.InRange(rLow, 1, 2);

        UdpFecOptions highRatio = Options(k: 8, overhead: 1.25, initialLoss: 0.20);
        UdpFecSender high = NewSender(highRatio, 0.20);
        DatagramSink highSink = new();
        for (int i = 0; i < 8; i++) high.Send(Payload((byte)i, 50), 1000, highSink.Send);
        Headers(highSink, out _, out int rHigh);
        Assert.True(rHigh > rLow);
        Assert.InRange(rHigh, 1, 10);
        Assert.Equal(FecRedundancy.ChooseRepairCount(8, high.LossEstimate, highRatio.TargetResidual,
            high.EffectiveMaxParityR, highRatio.MaxOverheadRatio), rHigh);

        UdpFecOptions capped = Options(k: 8, r: 2, overhead: 1.25, initialLoss: 0.20);
        UdpFecSender capSender = NewSender(capped, 0.20);
        DatagramSink cappedSink = new();
        for (int i = 0; i < 8; i++) capSender.Send(Payload((byte)i, 50), 1000, cappedSink.Send);
        Headers(cappedSink, out _, out int rCapped);
        Assert.InRange(rCapped, 1, 2);
        UdpFecOptions cap=Options(k: 8, symbolBytes: 64);
        FecCapabilities smaller = cap.ToCapabilities() with { MaxBlockK = 8, MaxParityR = 1, MaxSymbolBytes = 64 };
        UdpFecSender negotiated = new(1, Options(k: 16, r: 96, symbolBytes: 600, initialLoss: 0.2), smaller, 1168, 0.2);
        Assert.Equal(8, negotiated.EffectiveMaxBlockK);
        Assert.Equal(1, negotiated.EffectiveMaxParityR);
        Assert.Equal(64, negotiated.EffectiveMaxSymbolBytes);
        DatagramSink smallSink = new();
        for (int i = 0; i < 8; i++) negotiated.Send(Payload((byte)i, 30), 1000, smallSink.Send);
        Headers(smallSink, out _, out int rNegotiated);
        Assert.Equal(1, rNegotiated);

        UdpFecOptions noParity = Options(k: 8, r: 0, overhead: 1.25, initialLoss: 0.20);
        UdpFecSender zero = NewSender(noParity, 0.20);
        DatagramSink zeroSink = new();
        for (int i = 0; i < 8; i++) zero.Send(Payload((byte)i, 50), 1000, zeroSink.Send);
        Headers(zeroSink, out int zeroData, out int zeroRepair);
        Assert.Equal(8, zeroData);
        Assert.Equal(0, zeroRepair);

        UdpFecOptions adaptive = Options(k: 16, overhead: 1.25, initialLoss: 0.0);
        UdpFecSender observer = NewSender(adaptive, 0.0);
        Assert.Equal(0.0, observer.LossEstimate);
        observer.ObserveLossBlock(20, 100);
        double after = observer.LossEstimate;
        Assert.True(after > 0.05);
        DatagramSink afterSink = new();
        for (int i = 0; i < 16; i++) observer.Send(Payload((byte)i, 50), 2000, afterSink.Send);
        Headers(afterSink, out _, out int rAfter);
        Assert.Equal(FecRedundancy.ChooseRepairCount(16, after, adaptive.TargetResidual,
            observer.EffectiveMaxParityR, adaptive.MaxOverheadRatio), rAfter);
        Assert.InRange(rAfter, 1, 20);
        observer.ObserveLossBlock(0, 0);
        Assert.Equal(after, observer.LossEstimate);
        Assert.Throws<ArgumentOutOfRangeException>(() => observer.ObserveLossBlock(2, 1));
    }

    [Fact]
    public void Failed_block_expires_without_retransmission_or_abort()
    {
        UdpFecOptions options = Options(k: 8, r: 96, overhead: 0.25, initialLoss: 0.05);
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => Payload((byte)i, 80)).ToArray();
        foreach (byte[] payload in payloads) sender.Send(payload, 1000, sink.Send);
        Assert.True(sender.RepairSymbolsSent >= 1);
        int emitted = sink.Datagrams.Count;
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered);
        for (int i = 0; i < 8; i++)
        {
            if (i >= 6) continue;
            receiver.OnDatagram(sink.Datagrams[i], 1000);
        }
        Assert.Equal(6, delivered.Count);
        Assert.Equal(1, receiver.ActiveBlockCount);
        Assert.True(receiver.RetainedBytes > 0);
        int deadline = 1000 + UdpFecProtocol.GetBlockDeadlineMs(120, 5);
        receiver.Tick(deadline - 1);
        Assert.Equal(1, receiver.ActiveBlockCount);
        receiver.Tick(deadline);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(1, receiver.BlocksExpired);
        Assert.Equal(0, receiver.BlocksDecoded);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(6, delivered.Count);
        sender.Tick(deadline + 1000, sink.Send);
        Assert.Equal(emitted, sink.Datagrams.Count);
        // DATA that was lost and never recovered may arrive late: best-effort direct delivery only.
        foreach (byte[] datagram in sink.Datagrams.Skip(6).Take(2)) receiver.OnDatagram(datagram, deadline + 1000);
        Assert.Equal(8, delivered.Count);
        Assert.Equal(0, receiver.RecoveredDelivered);
        receiver.Dispose();
        Assert.Equal(0, receiver.ConnectionCreditUsed);
    }

    [Fact]
    public void Parity_first_reordered_arrival_recovers_missing_and_duplicates_are_suppressed()
    {
        UdpFecOptions options = Options(k: 8, symbolBytes: 500);
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => Payload((byte)(70 + i), 90 + i * 3)).ToArray();
        foreach (byte[] payload in payloads) sender.Send(payload, 3000, sink.Send);
        List<UdpFecDatagramHeader> headers = Headers(sink, out _, out int repairs);
        Assert.True(repairs > 0);
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered);
        for (int i = 8; i < sink.Datagrams.Count; i++) receiver.OnDatagram(sink.Datagrams[i], 3001);
        Assert.Empty(delivered);
        for (int i = 0; i < 8; i++)
        {
            if (i == 4) continue;
            receiver.OnDatagram(sink.Datagrams[i], 3002);
        }
        Assert.Equal(8, delivered.Count);
        Assert.Equal(8, receiver.DirectDelivered + receiver.RecoveredDelivered);
        Assert.True(receiver.RecoveredDelivered >= 1);
        Assert.Equal(1, receiver.BlocksDecoded);
        Assert.Equal(0, receiver.MalformedDrops);
        Assert.Equal(payloads.Select(p => Convert.ToHexString(p)).OrderBy(x => x), delivered.Select(p => Convert.ToHexString(p)).OrderBy(x => x));
        int duplicateBefore = (int)receiver.DuplicateDrops;
        receiver.OnDatagram(sink.Datagrams[8], 3003);
        receiver.OnDatagram(sink.Datagrams[0], 3003);
        Assert.Equal(8, delivered.Count);
        Assert.True(receiver.DuplicateDrops >= duplicateBefore + 2);
        Assert.Equal(0, receiver.ActiveBlockCount);
        receiver.Dispose();
    }

    [Fact]
    public void Shared_connection_ledger_bounds_and_release_on_dispose_and_expiry()
    {
        UdpFecOptions options = Options(k: 64, symbolBytes: 1400);
        // Two first symbols cost 2 * 3512 = 7024, one more fits (8080 <= 8200), two more do not.
        var credit = new FecReceiveCredit(8200);
        var delivered1 = new List<byte[]>();
        var delivered2 = new List<byte[]>();
        var receiver1 = NewReceiver(options, delivered1, credit);
        var receiver2 = NewReceiver(options, delivered2, credit, tag: 0x010203);
        byte[] parity = Payload(5, 600);
        byte[] repair0 = new byte[UdpFecProtocol.CodedHeaderLength + parity.Length];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 10, 0, 64, 600, parity, repair0);
        byte[] repair1 = new byte[repair0.Length];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 10, 1, 64, 600, parity, repair1);
        byte[] repair2 = new byte[repair0.Length];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 10, 2, 64, 600, parity, repair2);
        receiver1.OnDatagram(repair0, 1000);
        receiver2.OnDatagram(repair0, 1000);
        // ArrayPool<byte>.Shared rounds a 600-byte request up to a 1024-byte bucket, so each
        // stored parity symbol is charged 1024 + 32 bytes. The block reservation also includes
        // the DataLengths array header and payload.
        long blockBytes = 1024 + (64 + 96) * IntPtr.Size + 24 + 64 * sizeof(ushort);
        Assert.Equal(blockBytes + 1024 + 32, receiver1.RetainedBytes);
        Assert.Equal(receiver1.RetainedBytes + receiver2.RetainedBytes, credit.UsedBytes);
        receiver1.OnDatagram(repair1, 1000);
        Assert.Equal(blockBytes + 2 * (1024 + 32), receiver1.RetainedBytes);
        receiver1.OnDatagram(repair2, 1000);
        Assert.True(receiver1.MemoryDrops >= 1);
        Assert.True(receiver1.RetainedBytes + receiver2.RetainedBytes <= credit.LimitBytes);
        Assert.Equal(receiver1.RetainedBytes + receiver2.RetainedBytes, credit.UsedBytes);
        Assert.Equal(0, delivered1.Count + delivered2.Count);
        receiver1.Dispose();
        Assert.Equal(receiver2.RetainedBytes, credit.UsedBytes);
        receiver2.Dispose();
        Assert.Equal(0, credit.UsedBytes);
        Assert.Equal(0, receiver2.RetainedBytes);

        var expiryCredit = new FecReceiveCredit(8 * 1024 * 1024);
        var deliveredExpiry = new List<byte[]>();
        var expiring = NewReceiver(options, deliveredExpiry, expiryCredit, srtMs: 120);
        expiring.OnDatagram(repair0, 1000);
        Assert.True(expiring.RetainedBytes > 0);
        Assert.Equal(expiring.RetainedBytes, expiryCredit.UsedBytes);
        expiring.Tick(1000 + UdpFecProtocol.GetBlockDeadlineMs(120, 5));
        Assert.Equal(0, expiring.RetainedBytes);
        Assert.Equal(0, expiryCredit.UsedBytes);
        Assert.Equal(1, expiring.BlocksExpired);
        expiring.OnDatagram(repair0, 2000);
        Assert.Equal(0, expiring.ActiveBlockCount);
        Assert.Equal(0, expiring.RetainedBytes);
        expiring.Dispose();
        Assert.Equal(0, expiryCredit.UsedBytes);
    }

    [Fact]
    public void Per_flow_window_and_block_window_are_hard_bounds()
    {
        UdpFecOptions options = Options(k: 64, symbolBytes: 1400, maxBlocksAhead: 8, flowWindowBytes: 256 * 1024);
        var credit = new FecReceiveCredit(8 * 1024 * 1024);
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered, credit, srtMs: 120);
        byte[] payload = Payload(9, 600);
        byte[] datagram = new byte[UdpFecProtocol.CodedHeaderLength + payload.Length];
        for (uint blockId = 0; blockId < 8; blockId++)
        {
            for (int row = 0; row < 60; row++)
            {
                UdpFecDatagramCodec.EncodeRepair(0x010203, blockId, (byte)row, 64, 600, payload, datagram);
                receiver.OnDatagram(datagram, 1000);
            }
        }
        Assert.True(receiver.MemoryDrops > 0);
        Assert.True(receiver.RetainedBytes <= 256 * 1024);
        Assert.Equal(receiver.RetainedBytes, credit.UsedBytes);
        Assert.True(receiver.ActiveBlockCount <= 8);
        // Capacity bound with MaxBlocksAhead=1 accepts one block and drops a second coded block.
        UdpFecOptions one = Options(k: 8, symbolBytes: 600, maxBlocksAhead: 1, initialLoss: 0.05);
        var oneDelivered = new List<byte[]>();
        var small = NewReceiver(one, oneDelivered);
        byte[] repairPayload = Payload(6, 100);
        byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + 100];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 0, 0, 8, 100, repairPayload, repair);
        small.OnDatagram(repair, 1000);
        UdpFecDatagramCodec.EncodeRepair(0x010203, 1, 0, 8, 100, repairPayload, repair);
        small.OnDatagram(repair, 1000);
        Assert.Equal(1, small.ActiveBlockCount);
        Assert.True(small.CapacityDrops >= 1);
        small.Dispose();
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Malformed_unknown_conflicting_and_random_inputs_fail_closed_without_throwing()
    {
        UdpFecOptions options = Options(k: 8, symbolBytes: 80);
        var credit = new FecReceiveCredit(1024 * 1024);
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered, credit, maxDatagrams: 4096);
        byte[] validPayload = Payload(3, 40);
        byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + 80];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 0, 0, 8, 80, new byte[80], repair);
        receiver.OnDatagram(repair, 1000);
        long malformed = receiver.MalformedDrops;
        byte[] conflict = new byte[repair.Length];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 0, 0, 4, 80, new byte[80], conflict);
        receiver.OnDatagram(conflict, 1000);
        receiver.OnDatagram(repair, 1000);
        Assert.True(receiver.MalformedDrops >= malformed + 1);
        Assert.True(receiver.DuplicateDrops >= 1);
        byte[] foreign = new byte[repair.Length];
        UdpFecDatagramCodec.EncodeRepair(0x010204, 1, 0, 8, 80, new byte[80], foreign);
        long foreignBefore = receiver.ForeignFlowTagDrops;
        receiver.OnDatagram(foreign, 1000);
        Assert.Equal(foreignBefore + 1, receiver.ForeignFlowTagDrops);
        byte[] oversizeK = new byte[UdpFecProtocol.CodedHeaderLength + 80];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 2, 0, 16, 80, new byte[80], oversizeK);
        long unsupportedBefore = receiver.UnsupportedBlockDrops;
        receiver.OnDatagram(oversizeK, 1000);
        Assert.Equal(unsupportedBefore + 1, receiver.UnsupportedBlockDrops);
        byte[] oversizeW = new byte[UdpFecProtocol.CodedHeaderLength + 100];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 3, 0, 8, 100, new byte[100], oversizeW);
        long malformedBeforeW = receiver.MalformedDrops;
        receiver.OnDatagram(oversizeW, 1000);
        Assert.Equal(malformedBeforeW + 1, receiver.MalformedDrops);
        byte[] conflictingK = new byte[80];
        byte[] dataK0 = new byte[UdpFecProtocol.DataHeaderLength + 10];
        UdpFecDatagramCodec.EncodeData(0x010203, 5, 7, 0, 0, validPayload.AsSpan(0, 10), dataK0);
        receiver.OnDatagram(dataK0, 1000);
        byte[] repairSmallK = new byte[UdpFecProtocol.CodedHeaderLength + 40];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 5, 0, 4, 40, new byte[40], repairSmallK);
        receiver.OnDatagram(repairSmallK, 1000);
        Assert.True(receiver.BlockConflicts >= 1);
        Assert.True(receiver.MalformedDrops >= 1);
        foreach (byte[] bad in new[] { Array.Empty<byte>(), new byte[] { 3 }, new byte[] { 1, 0 }, new byte[] { 2, 1, 2, 3 }, validPayload })
            receiver.OnDatagram(bad, 1000);
        Random random = new(20261230);
        for (int i = 0; i < 1500; i++)
        {
            byte[] noise = new byte[random.Next(0, 220)];
            random.NextBytes(noise);
            if (noise.Length > 0 && i % 3 == 0) noise[0] = (byte)random.Next(0, 4);
            receiver.OnDatagram(noise, 1000);
        }
        receiver.Tick(3000);
        receiver.Dispose();
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        Assert.True(receiver.MalformedDrops + receiver.OutOfWindowDrops > 10);
    }

    [Fact]
    public void Block_deadline_formula_updates_only_new_blocks()
    {
        Assert.Equal(80, UdpFecProtocol.GetBlockDeadlineMs(0, 5));
        Assert.Equal(125, UdpFecProtocol.GetBlockDeadlineMs(60, 5));
        Assert.Equal(245, UdpFecProtocol.GetBlockDeadlineMs(120, 5));
        Assert.Equal(465, UdpFecProtocol.GetBlockDeadlineMs(230, 5));
        Assert.Equal(500, UdpFecProtocol.GetBlockDeadlineMs(300, 5));
        Assert.Equal(80, UdpFecProtocol.GetBlockDeadlineMs(10, 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecProtocol.GetBlockDeadlineMs(60, 0));
        UdpFecOptions options = Options(k: 8, symbolBytes: 600);
        var delivered = new List<byte[]>();
        var receiver = NewReceiver(options, delivered, srtMs: 60);
        byte[] payload = Payload(11, 50);
        byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + 52];
        byte[] parity = new byte[52];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 0, 0, 8, 52, parity, repair);
        receiver.OnDatagram(repair, 1000);
        receiver.Tick(1124);
        Assert.Equal(1, receiver.ActiveBlockCount);
        receiver.Tick(1125);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(1, receiver.BlocksExpired);
        receiver.UpdateSmoothedRtt(230);
        UdpFecDatagramCodec.EncodeRepair(0x010203, 1, 0, 8, 52, parity, repair);
        receiver.OnDatagram(repair, 2000);
        receiver.Tick(2464);
        Assert.Equal(1, receiver.ActiveBlockCount);
        receiver.Tick(2465);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(2, receiver.BlocksExpired);
        receiver.Dispose();
    }

    [Fact]
    public async Task Concurrent_dispose_with_incoming_symbols_never_throws_or_leaks_credit()
    {
        UdpFecOptions options = Options(k: 64, symbolBytes: 600);
        for (int trial = 0; trial < 20; trial++)
        {
            var credit = new FecReceiveCredit(4096);
            var delivered = new ConcurrentBag<byte[]>();
            var receiver = NewReceiver(options, new List<byte[]>(), credit, srtMs: 120);
            byte[] payload = Payload(1, 600);
            byte[][] datagrams = new byte[40][];
            for (int row = 0; row < datagrams.Length; row++)
            {
                datagrams[row] = new byte[UdpFecProtocol.CodedHeaderLength + 600];
                UdpFecDatagramCodec.EncodeRepair(0x010203, (uint)(row % 4), (byte)(row % 40), 64, 600, payload, datagrams[row]);
            }
            using var barrier = new Barrier(2);
            Task worker = Task.Run(() =>
            {
                barrier.SignalAndWait();
                foreach (byte[] datagram in datagrams) receiver.OnDatagram(datagram, 1000);
            });
            barrier.SignalAndWait();
            receiver.Dispose();
            await worker;
            Assert.Equal(0, receiver.RetainedBytes);
            Assert.Equal(0, credit.UsedBytes);
            Assert.Empty(delivered);
        }
    }

    [Fact]
    public void Sender_and_receiver_validate_options_caps_flows_and_plain_capacity()
    {
        UdpFecOptions options = Options(k: 8, symbolBytes: 64);
        FecCapabilities flags = options.ToCapabilities();
        Assert.Throws<ArgumentNullException>(() => new UdpFecSender(1, null!, flags, 1168));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecSender(0x01000000, options, flags, 1168));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecSender(1, options, flags, 75));
        Assert.Throws<ArgumentException>(() => new UdpFecSender(1, options, flags with { Flags = FecCapabilityFlags.TcpFec }, 1168));
        Assert.Throws<ArgumentNullException>(() => new UdpFecReceiver(1, options, flags, 120, null!, _ => { }));
        Assert.Throws<ArgumentNullException>(() => new UdpFecReceiver(1, options, flags, 120, new FecReceiveCredit(1024), null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecReceiver(1, options, flags, 70000, new FecReceiveCredit(1024), _ => { }));
        Assert.Throws<ArgumentException>(() => new UdpFecReceiver(1, options, flags with { MaxBlockK = 4 }, 120, new FecReceiveCredit(1024), _ => { }).Dispose());
        UdpFecSender sender = NewSender(options);
        DatagramSink sink = new();
        byte[] tooLarge = new byte[sender.MaxPlainPayload + 1];
        Assert.Throws<ArgumentOutOfRangeException>(() => sender.Send(tooLarge, 1000, sink.Send));
        Assert.Equal(1164, sender.MaxPlainPayload);
        Assert.Equal(62, sender.MaxCodedPayload);
        Assert.Throws<ArgumentOutOfRangeException>(() => sender.ObserveLossBlock(2, 1));
        Assert.Throws<ArgumentNullException>(() => sender.Send(ReadOnlySpan<byte>.Empty, 1000, null!));
        Assert.Throws<ArgumentNullException>(() => sender.Tick(1000, null!));
        var receiver = NewReceiver(options, new List<byte[]>());
        receiver.UpdateSmoothedRtt(60);
        Assert.Equal(85, receiver.RecoveryWindowMs);
        Assert.Throws<ArgumentOutOfRangeException>(() => receiver.UpdateSmoothedRtt(70000));
        receiver.Dispose();
        receiver.Dispose();
    }

    [Fact]
    public void Blocked_direct_data_is_never_redelivered_by_later_parity_for_capacity_or_ledger_failure()
    {
        const uint tag = 0x010203;
        const int k = 8;
        const int w = 102;
        byte[][] payloads = Enumerable.Range(0, k).Select(i => Payload((byte)(30 + i), 100)).ToArray();
        byte[] vectors = new byte[k * w];
        for (int i = 0; i < k; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(vectors.AsSpan(i * w, 2), 100);
            payloads[i].CopyTo(vectors.AsSpan(i * w + 2, 100));
        }
        byte[] parity = new byte[k * w];
        CauchyReedSolomon.Encode(k, k, w, vectors, parity);
        byte[] MakeData(uint blockId, byte symbol)
        {
            byte[] datagram = new byte[UdpFecProtocol.DataHeaderLength + 100];
            UdpFecDatagramCodec.EncodeData(tag, blockId, symbol, 0, 0, payloads[symbol], datagram);
            return datagram;
        }
        byte[] MakeRepair(uint blockId, byte row)
        {
            byte[] datagram = new byte[UdpFecProtocol.CodedHeaderLength + w];
            UdpFecDatagramCodec.EncodeRepair(tag, blockId, row, k, w, parity.AsSpan(row * w, w), datagram);
            return datagram;
        }

        // Capacity failure: a dummy block occupies the only slot when DATA arrives. The direct
        // delivery is still remembered as closed, so REPAIR after the slot frees cannot decode
        // and deliver the same symbol a second time.
        UdpFecOptions oneSlot = Options(k: k, symbolBytes: 600, maxBlocksAhead: 1);
        var capacityDelivered = new List<byte[]>();
        var capacityCredit = new FecReceiveCredit(8 * 1024 * 1024);
        var capacityReceiver = NewReceiver(oneSlot, capacityDelivered, capacityCredit, srtMs: 120);
        byte[] dummy = new byte[UdpFecProtocol.CodedHeaderLength + 102];
        UdpFecDatagramCodec.EncodeRepair(tag, 1, 0, k, 102, new byte[102], dummy);
        capacityReceiver.OnDatagram(dummy, 1000);
        Assert.Equal(1, capacityReceiver.ActiveBlockCount);
        capacityReceiver.OnDatagram(MakeData(2, 0), 1000);
        Assert.True(capacityReceiver.CapacityDrops >= 1);
        Assert.Single(capacityDelivered);
        Assert.Equal(payloads[0], capacityDelivered[0]);
        capacityReceiver.Tick(1000 + UdpFecProtocol.GetBlockDeadlineMs(120, 5));
        Assert.Equal(0, capacityReceiver.ActiveBlockCount);
        long outOfWindow = capacityReceiver.OutOfWindowDrops;
        for (int row = 0; row < k; row++) capacityReceiver.OnDatagram(MakeRepair(2, (byte)row), 1300);
        Assert.Single(capacityDelivered);
        Assert.Equal(0, capacityReceiver.ActiveBlockCount);
        Assert.Equal(0, capacityReceiver.RetainedBytes);
        Assert.Equal(0, capacityReceiver.RecoveredDelivered);
        Assert.Equal(0, capacityReceiver.BlocksDecoded);
        Assert.True(capacityReceiver.OutOfWindowDrops >= outOfWindow + k);
        capacityReceiver.Dispose();
        Assert.Equal(0, capacityCredit.UsedBytes);

        // Ledger failure: the block metadata reservation itself exceeds the tiny shared ledger.
        var ledgerDelivered = new List<byte[]>();
        var tinyCredit = new FecReceiveCredit(1024);
        var ledgerReceiver = NewReceiver(oneSlot, ledgerDelivered, tinyCredit, srtMs: 120);
        ledgerReceiver.OnDatagram(MakeData(1, 0), 1000);
        Assert.True(ledgerReceiver.MemoryDrops >= 1);
        Assert.Single(ledgerDelivered);
        Assert.Equal(payloads[0], ledgerDelivered[0]);
        long ledgerOutOfWindow = ledgerReceiver.OutOfWindowDrops;
        for (int row = 0; row < k; row++) ledgerReceiver.OnDatagram(MakeRepair(1, (byte)row), 1000);
        Assert.Single(ledgerDelivered);
        Assert.Equal(0, ledgerReceiver.ActiveBlockCount);
        Assert.Equal(0, ledgerReceiver.RetainedBytes);
        Assert.Equal(0, ledgerReceiver.RecoveredDelivered);
        Assert.Equal(0, tinyCredit.UsedBytes);
        Assert.True(ledgerReceiver.OutOfWindowDrops >= ledgerOutOfWindow + k);
        ledgerReceiver.Dispose();
        Assert.Equal(0, tinyCredit.UsedBytes);
    }

    [Fact]
    public void Single_symbol_late_and_too_old_datagrams_follow_closed_and_window_gates()
    {
        const uint tag = 0x010203;
        const int payloadLength = 60;
        ushort w = (ushort)(payloadLength + 2);
        byte[] payload = Payload(9, payloadLength);
        byte[] data = new byte[UdpFecProtocol.DataHeaderLength + payloadLength];
        UdpFecDatagramCodec.EncodeData(tag, 0, 0, 1, w, payload, data);
        byte[] parity = new byte[w];
        BinaryPrimitives.WriteUInt16BigEndian(parity.AsSpan(0, 2), (ushort)payloadLength);
        payload.CopyTo(parity.AsSpan(2));
        byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + w];
        UdpFecDatagramCodec.EncodeRepair(tag, 0, 0, 1, w, parity, repair);

        var delivered = new List<byte[]>();
        var credit = new FecReceiveCredit(8 * 1024 * 1024);
        UdpFecReceiver receiver = NewReceiver(Options(k: 8, symbolBytes: 128), delivered, credit, srtMs: 120);
        receiver.OnDatagram(data, 1000);
        Assert.Single(delivered);
        Assert.Equal(1, receiver.DirectDelivered);
        Assert.Equal(1, receiver.TombstoneCount);
        Assert.True(receiver.ConnectionCreditUsed > 0);
        receiver.Tick(1000 + receiver.RecoveryWindowMs + 1);
        Assert.Equal(0, receiver.TombstoneCount);
        Assert.Equal(0, receiver.ConnectionCreditUsed);
        Assert.Equal(0, receiver.RetainedBytes);
        long outOfWindow = receiver.OutOfWindowDrops;

        // After tombstone expiry a late k=1 DATA is direct-only: no new tombstone, block, or credit.
        receiver.OnDatagram(data, 1400);
        Assert.Equal(2, delivered.Count);
        Assert.Equal(2, receiver.DirectDelivered);
        Assert.Equal(0, receiver.TombstoneCount);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.ConnectionCreditUsed);
        Assert.Equal(0, receiver.DuplicateDrops);

        // A late k=1 REPAIR for the closed block must not resurrect or re-deliver it.
        receiver.OnDatagram(repair, 1401);
        Assert.Equal(2, delivered.Count);
        Assert.Equal(0, receiver.RecoveredDelivered);
        Assert.Equal(0, receiver.BlocksDecoded);
        Assert.Equal(0, receiver.TombstoneCount);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.ConnectionCreditUsed);
        Assert.Equal(outOfWindow + 1, receiver.OutOfWindowDrops);
        receiver.Dispose();
        Assert.Equal(0, receiver.ConnectionCreditUsed);

        // Too-old k=1 DATA/REPAIR for a block that was never delivered/closed: DATA is best-effort
        // direct without state/tombstone; REPAIR is dropped out of window.
        var oldDelivered = new List<byte[]>();
        UdpFecReceiver windowed = NewReceiver(Options(k: 8, symbolBytes: 128, maxBlocksAhead: 8), oldDelivered, credit, srtMs: 120);
        byte[] newest = new byte[UdpFecProtocol.DataHeaderLength + payloadLength];
        UdpFecDatagramCodec.EncodeData(tag, 20, 0, 1, w, payload, newest);
        windowed.OnDatagram(newest, 2000);
        Assert.Single(oldDelivered);
        Assert.Equal(1, windowed.TombstoneCount);
        long oldOut = windowed.OutOfWindowDrops;
        byte[] tooOldData = new byte[UdpFecProtocol.DataHeaderLength + payloadLength];
        UdpFecDatagramCodec.EncodeData(tag, 1, 0, 1, w, payload, tooOldData);
        byte[] tooOldRepair = new byte[UdpFecProtocol.CodedHeaderLength + w];
        UdpFecDatagramCodec.EncodeRepair(tag, 1, 0, 1, w, parity, tooOldRepair);
        windowed.OnDatagram(tooOldData, 2001);
        Assert.Equal(2, oldDelivered.Count);
        Assert.Equal(2, windowed.DirectDelivered);
        Assert.Equal(oldOut + 1, windowed.OutOfWindowDrops);
        Assert.Equal(1, windowed.TombstoneCount);
        Assert.Equal(0, windowed.ActiveBlockCount);
        windowed.OnDatagram(tooOldRepair, 2002);
        Assert.Equal(2, oldDelivered.Count);
        Assert.Equal(0, windowed.RecoveredDelivered);
        Assert.Equal(0, windowed.BlocksDecoded);
        Assert.Equal(oldOut + 2, windowed.OutOfWindowDrops);
        Assert.Equal(1, windowed.TombstoneCount);
        Assert.Equal(0, windowed.ActiveBlockCount);
        windowed.Tick(2000 + windowed.RecoveryWindowMs + 1);
        Assert.Equal(0, windowed.ConnectionCreditUsed);
        windowed.Dispose();
    }

    [Fact]
    public void Late_data_for_completed_expired_or_closed_blocks_is_delivered_directly_without_state_or_credit()
    {
        const uint tag = 0x010203;
        const int k = 8;
        const int w = 102;
        byte[][] payloads = Enumerable.Range(0, k).Select(i => Payload((byte)(50 + i), 100)).ToArray();
        byte[][] data = new byte[k][];
        for (int i = 0; i < k; i++)
        {
            data[i] = new byte[UdpFecProtocol.DataHeaderLength + 100];
            UdpFecDatagramCodec.EncodeData(tag, 0, (byte)i, 0, 0, payloads[i], data[i]);
        }
        byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + w];
        UdpFecDatagramCodec.EncodeRepair(tag, 0, 0, k, w, new byte[w], repair);
        UdpFecOptions options = Options(k: k, symbolBytes: 600);
        var delivered = new List<byte[]>();
        var credit = new FecReceiveCredit(8 * 1024 * 1024);
        var receiver = NewReceiver(options, delivered, credit, srtMs: 120);
        for (int i = 0; i < k; i++) receiver.OnDatagram(data[i], 1000);
        // Before any known-shape REPAIR, k/W is unknown so DATA alone cannot complete/release the block.
        Assert.Equal(1, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.BlocksCompleted);
        Assert.True(receiver.RetainedBytes > 0);
        receiver.OnDatagram(repair, 1000);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(1, receiver.BlocksCompleted);
        Assert.Equal(k, delivered.Count);
        long deadline = 1000 + UdpFecProtocol.GetBlockDeadlineMs(120, 5);
        receiver.Tick(deadline + 1);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        long outBefore = receiver.OutOfWindowDrops;
        byte[] late = new byte[UdpFecProtocol.DataHeaderLength + 100];
        UdpFecDatagramCodec.EncodeData(tag, 0, 3, k, w, payloads[3], late);
        receiver.OnDatagram(late, deadline + 10);
        receiver.OnDatagram(late, deadline + 11);
        receiver.OnDatagram(late, deadline + 12);
        Assert.Equal(k + 3, delivered.Count);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        Assert.Equal(outBefore, receiver.OutOfWindowDrops);
        Assert.Equal(0, receiver.BlocksDecoded);

        // Expired block: DATA creates state, expiry releases it; late DATA must not recreate it.
        byte[] lateBlock1 = new byte[UdpFecProtocol.DataHeaderLength + 100];
        UdpFecDatagramCodec.EncodeData(tag, 1, 0, 0, 0, payloads[0], lateBlock1);
        receiver.OnDatagram(lateBlock1, 2000);
        Assert.Equal(1, receiver.ActiveBlockCount);
        Assert.True(receiver.RetainedBytes > 0);
        receiver.Tick(2000 + UdpFecProtocol.GetBlockDeadlineMs(120, 5) + 1);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        int deliveredBeforeExpired = delivered.Count;
        receiver.OnDatagram(lateBlock1, 2300);
        Assert.Equal(deliveredBeforeExpired + 1, delivered.Count);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);

        // Invalid/conflicting shape drops the block and marks it closed; late DATA stays direct-only.
        byte[] conflictData = new byte[UdpFecProtocol.DataHeaderLength + 100];
        UdpFecDatagramCodec.EncodeData(tag, 2, 7, 0, 0, payloads[0], conflictData);
        byte[] conflictRepair = new byte[UdpFecProtocol.CodedHeaderLength + w];
        UdpFecDatagramCodec.EncodeRepair(tag, 2, 0, 4, w, new byte[w], conflictRepair);
        receiver.OnDatagram(conflictData, 3000);
        receiver.OnDatagram(conflictRepair, 3000);
        Assert.True(receiver.BlockConflicts >= 1);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        int deliveredBeforeReplay = delivered.Count;
        receiver.OnDatagram(conflictData, 3100);
        receiver.OnDatagram(conflictData, 3101);
        Assert.Equal(deliveredBeforeReplay + 2, delivered.Count);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Default_parity_policy_meets_target_residual_for_full_k64_blocks_up_to_40_percent_loss()
    {
        UdpFecOptions defaults = new();
        Assert.Equal(UdpFecMode.Both, defaults.Mode);
        Assert.Equal(1.25, defaults.MaxOverheadRatio);
        Assert.Equal(1.25, UdpFecProtocol.DefaultMaxOverheadRatio);
        double[] losses = { 0.0, 0.005, 0.01, 0.02, 0.05, 0.10, 0.20, 0.40 };
        int[] expected = { 0, 3, 4, 6, 10, 17, 31, 70 };
        for (int i = 0; i < losses.Length; i++)
        {
            int r = FecRedundancy.ChooseRepairCount(64, losses[i], defaults.TargetResidual,
                defaults.MaxParityR, defaults.MaxOverheadRatio, out bool met);
            Assert.True(met, "default policy must meet targetResidual at loss " + losses[i]);
            Assert.Equal(expected[i], r);
        }
        // The previous 0.25 default capped r at 16, which misses the 0.002 target from 10% loss onward.
        int capped = FecRedundancy.ChooseRepairCount(64, 0.10, defaults.TargetResidual,
            defaults.MaxParityR, 0.25, out bool cappedMet);
        Assert.Equal(16, capped);
        Assert.False(cappedMet);
    }

    [Fact]
    public void Default_both_mode_block_protects_bulk_at_20_percent_loss_and_releases_pooled_buffers()
    {
        UdpFecOptions options = new() { Enabled = true };
        Assert.Equal(UdpFecMode.Both, options.Mode);
        UdpFecSender sender = new(0x010203, options, options.ToCapabilities(), 1439,
            initialLossProbability: 0.20, lossWindowBlocks: 8);
        DatagramSink sink = new();
        byte[][] payloads = Enumerable.Range(0, 64).Select(i => Payload((byte)(40 + i), 1100)).ToArray();
        for (int i = 0; i < payloads.Length; i++)
            Assert.True(sender.Send(payloads[i], 1000, sink.Send));
        int expectedRepair = FecRedundancy.ChooseRepairCount(64, 0.20, options.TargetResidual,
            sender.EffectiveMaxParityR, options.MaxOverheadRatio, out bool met);
        Assert.True(met);
        Assert.Equal(31, expectedRepair);
        Assert.Equal(64, sender.BlockEncoded);
        Assert.Equal(1, sender.BlocksClosed);
        Assert.Equal(expectedRepair, sender.RepairSymbolsSent);
        Assert.Equal(64 + expectedRepair, sink.Datagrams.Count);
        Assert.Equal(0, sender.TailEncoded);

        var delivered = new List<byte[]>();
        var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
        UdpFecReceiver receiver = NewReceiver(options, delivered, credit, srtMs: 120, maxDatagrams: 128);
        int droppedData = 0, droppedParity = 0, sequence = 0;
        foreach (byte[] datagram in sink.Datagrams)
        {
            Assert.True(UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out _, out _));
            bool drop = header.Kind == 1 ? header.SymbolIndex % 5 == 0 : header.SymbolIndex % 7 == 0;
            if (drop)
            {
                if (header.Kind == 1) droppedData++; else droppedParity++;
                continue;
            }
            receiver.OnDatagram(datagram, 2000 + sequence++);
        }
        Assert.Equal(13, droppedData);
        Assert.Equal((expectedRepair + 6) / 7, droppedParity);
        Assert.Equal(64, delivered.Count);
        Assert.Equal(64, receiver.DirectDelivered + receiver.RecoveredDelivered);
        Assert.True(receiver.RecoveredDelivered >= 13);
        Assert.Equal(1, receiver.BlocksDecoded);
        Assert.Equal(0, receiver.MalformedDrops);
        Assert.Equal(0, receiver.ActiveBlockCount);
        Assert.Equal(0, credit.UsedBytes - receiver.RetainedBytes);
        Assert.Equal(payloads.Select(Convert.ToHexString).OrderBy(x => x, StringComparer.Ordinal),
            delivered.Select(Convert.ToHexString).OrderBy(x => x, StringComparer.Ordinal));
        receiver.Tick(5000);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    private static long LiveRentedSymbolBytes(UdpFecReceiver receiver, out int arrays)
    {
        FieldInfo blocksField = typeof(UdpFecReceiver).GetField("_blocks", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var blocks = (IDictionary)blocksField.GetValue(receiver)!;
        long total = 0;
        int count = 0;
        foreach (DictionaryEntry entry in blocks)
        {
            object block = entry.Value!;
            foreach (string propertyName in new[] { "Data", "Parity" })
            {
                PropertyInfo property = block.GetType().GetProperty(propertyName,
                    BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;
                foreach (byte[]? buffer in (byte[]?[])property.GetValue(block)!)
                {
                    if (buffer is null) continue;
                    total += buffer.Length;
                    count++;
                }
            }
        }
        arrays = count;
        return total;
    }

    [Fact]
    public void Parity_symbols_are_charged_at_array_pool_bucket_size_for_1100_byte_payload()
    {
        UdpFecOptions options = Options(k: 64, symbolBytes: 1400, flowWindowBytes: 262144, connectionWindowBytes: 1024 * 1024);
        var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
        var receiver = NewReceiver(options, new List<byte[]>(), credit);
        // A 1100-byte payload plus its 2-byte length prefix is a 1102-byte symbol; ArrayPool
        // returns a 2048-byte array for that request.
        byte[] parity = Payload(7, 1102);
        long blockBytes = 1024 + (64 + 96) * IntPtr.Size + 24 + 64 * sizeof(ushort);
        for (int row = 0; row < 3; row++)
        {
            byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + parity.Length];
            UdpFecDatagramCodec.EncodeRepair(0x010203, 20, (byte)row, 64, (ushort)parity.Length, parity, repair);
            receiver.OnDatagram(repair, 1000);
            long actual = LiveRentedSymbolBytes(receiver, out int arrays);
            Assert.Equal(row + 1, arrays);
            Assert.Equal(2048L * (row + 1), actual);
            Assert.Equal(blockBytes + (row + 1) * (2048 + 32), receiver.RetainedBytes);
            Assert.Equal(receiver.RetainedBytes, credit.UsedBytes);
            Assert.True(receiver.RetainedBytes >= actual);
        }
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Array_pool_bucket_widths_round_to_next_power_of_two_boundary()
    {
        (int Width, int Bucket)[] cases = { (1022, 1024), (1024, 1024), (1025, 2048), (1102, 2048), (1400, 2048) };
        long blockBytes = 1024 + (64 + 96) * IntPtr.Size + 24 + 64 * sizeof(ushort);
        foreach ((int width, int bucket) in cases)
        {
            UdpFecOptions options = Options(k: 64, symbolBytes: 1400, flowWindowBytes: 262144, connectionWindowBytes: 1024 * 1024);
            var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
            var receiver = NewReceiver(options, new List<byte[]>(), credit);
            byte[] parity = Payload(3, width);
            byte[] repair = new byte[UdpFecProtocol.CodedHeaderLength + width];
            UdpFecDatagramCodec.EncodeRepair(0x010203, 30, 0, 64, (ushort)width, parity, repair);
            receiver.OnDatagram(repair, 1000);
            long actual = LiveRentedSymbolBytes(receiver, out int arrays);
            Assert.Equal(1, arrays);
            Assert.Equal(bucket, actual);
            Assert.Equal(blockBytes + bucket + 32, receiver.RetainedBytes);
            Assert.Equal(receiver.RetainedBytes, credit.UsedBytes);
            receiver.Dispose();
            Assert.Equal(0, credit.UsedBytes);
        }
    }

    [Fact]
    public void Flow_window_bounds_bucket_charged_retained_arrays_for_1100_byte_data()
    {
        UdpFecOptions options = Options(k: 64, symbolBytes: 1400, flowWindowBytes: 262144, connectionWindowBytes: 1024 * 1024);
        var delivered = new List<byte[]>();
        var credit = new FecReceiveCredit(options.ConnectionWindowBytes);
        UdpFecReceiver receiver = NewReceiver(options, delivered, credit, srtMs: 120, maxDatagrams: 512);
        UdpFecSender sender = NewSender(options, initialLoss: 0.05);
        DatagramSink sink = new();
        byte[] payload = Payload(11, 1100);
        for (int i = 0; i < 4 * 64; i++) Assert.True(sender.Send(payload, 1000, sink.Send));
        Assert.Equal(4, sender.BlocksClosed);
        foreach (byte[] datagram in sink.Datagrams)
        {
            Assert.True(UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out _, out _));
            if (header.Kind == 1) receiver.OnDatagram(datagram, 2000);
        }
        Assert.Equal(256, delivered.Count);
        Assert.Equal(256, receiver.DirectDelivered);
        Assert.True(receiver.MemoryDrops >= 1);
        Assert.InRange(receiver.RetainedBytes, 1L, 262144L);
        Assert.Equal(receiver.RetainedBytes, credit.UsedBytes);
        long rented = LiveRentedSymbolBytes(receiver, out int arrays);
        Assert.True(arrays > 0);
        Assert.InRange(rented, 1L, 262144L);
        Assert.True(rented <= receiver.RetainedBytes);
        receiver.Tick(100000);
        Assert.Equal(0, receiver.RetainedBytes);
        Assert.Equal(0, credit.UsedBytes);
        Assert.Equal(0, LiveRentedSymbolBytes(receiver, out arrays));
        Assert.Equal(0, arrays);
        receiver.Dispose();
        Assert.Equal(0, credit.UsedBytes);
    }

    [Fact]
    public void Default_parity_budget_is_only_met_for_full_k64_blocks_at_40_percent_loss()
    {
        (int K, int R, bool Met, double Failure)[] cases =
        {
            (8, 10, false, 0.057647),
            (16, 20, false, 0.019974),
            (32, 40, false, 0.002697),
            (64, 70, true, 0.001593),
        };
        foreach ((int k, int r, bool met, double failure) in cases)
        {
            int chosen = FecRedundancy.ChooseRepairCount(k, 0.40, 0.002, 96, 1.25, out bool targetMet);
            Assert.Equal(r, chosen);
            Assert.Equal(met, targetMet);
            Assert.InRange(FecRedundancy.BlockFailureProbability(k, chosen, 0.40), failure - 2e-6, failure + 2e-6);
        }
        int r50 = FecRedundancy.ChooseRepairCount(64, 0.50, 0.002, 96, 1.25, out bool met50);
        Assert.Equal(80, r50);
        Assert.False(met50);
        Assert.InRange(FecRedundancy.BlockFailureProbability(64, r50, 0.50), 0.07816, 0.07818);
        // Even allowing the full maxParityR=96 at 50% loss leaves failure above the 0.002 target.
        Assert.InRange(FecRedundancy.BlockFailureProbability(64, 96, 0.50), 0.0043, 0.0046);
    }

    [Fact]
    public void Estimator_upper_bound_adds_parity_rows_and_half_loss_reports_target_unmet()
    {
        UdpFecOptions defaults = new() { Enabled = true };
        UdpFecSender estimateSender = new(0x010203, defaults, defaults.ToCapabilities(), 1439,
            initialLossProbability: 0.05, lossWindowBlocks: 8);
        // Eight blocks of 13/64 losses: the Wilson upper bound is above the exact 20.3125% rate.
        for (int i = 0; i < 8; i++) estimateSender.ObserveLossBlock(13, 64);
        Assert.InRange(estimateSender.LossEstimate, 0.23, 0.25);
        int estimatedRepairs = FecRedundancy.ChooseRepairCount(64, estimateSender.LossEstimate, defaults.TargetResidual,
            estimateSender.EffectiveMaxParityR, defaults.MaxOverheadRatio, out bool estimatedTargetMet);
        Assert.Equal(37, estimatedRepairs);
        Assert.True(estimatedTargetMet);
        DatagramSink estimateSink = new();
        byte[][] payloads = Enumerable.Range(0, 64).Select(i => Payload((byte)(60 + i), 1100)).ToArray();
        for (int i = 0; i < payloads.Length; i++)
            Assert.True(estimateSender.Send(payloads[i], 1000, estimateSink.Send));
        Assert.Equal(1, estimateSender.BlocksClosed);
        Assert.Equal(37, estimateSender.RepairSymbolsSent);
        Assert.Equal(64 + 37, estimateSink.Datagrams.Count);
        Assert.Equal(0, estimateSender.TargetUnmetBlocks);

        UdpFecOptions partialOptions = Options(k: 8, r: 96, symbolBytes: 600, overhead: 1.25);
        UdpFecSender partialSender = NewSender(partialOptions, initialLoss: 0.40);
        DatagramSink partialSink = new();
        byte[] partialPayload = Payload(5, 500);
        for (int i = 0; i < 8; i++) Assert.True(partialSender.Send(partialPayload, 1000, partialSink.Send));
        Assert.Equal(1, partialSender.BlocksClosed);
        Assert.Equal(10, partialSender.MaxParitySentInBlock);
        Assert.Equal(1, partialSender.TargetUnmetBlocks);

        UdpFecSender halfSender = new(0x010203, defaults, defaults.ToCapabilities(), 1439,
            initialLossProbability: 0.50, lossWindowBlocks: 32);
        DatagramSink halfSink = new();
        for (int i = 0; i < 64; i++) Assert.True(halfSender.Send(payloads[i], 1000, halfSink.Send));
        Assert.Equal(1, halfSender.BlocksClosed);
        Assert.Equal(80, halfSender.MaxParitySentInBlock);
        Assert.Equal(1, halfSender.TargetUnmetBlocks);
        Assert.Equal(64 + 80, halfSink.Datagrams.Count);
    }

    [Fact]
    public void Zero_parity_budget_reports_target_unmet_under_nonzero_loss()
    {
        UdpFecOptions defaults = new() { Enabled = true };
        foreach (double p in new[] { 0.0, 0.05, 0.40 })
        {
            foreach ((int maxR, double overhead) in new[] { (0, defaults.MaxOverheadRatio), (defaults.MaxParityR, 0.0), (0, 0.0) })
            {
                int r = FecRedundancy.ChooseRepairCount(64, p, defaults.TargetResidual, maxR, overhead, out bool met);
                Assert.Equal(0, r);
                Assert.Equal(p == 0.0, met);
                if (p > 0.0)
                    Assert.True(FecRedundancy.BlockFailureProbability(64, 0, p) > defaults.TargetResidual);
            }
        }
        // A tiny but non-zero ratio rounds its parity budget down to r=0 and must also report unmet.
        int smallBudget = FecRedundancy.ChooseRepairCount(64, 0.40, defaults.TargetResidual, 96, 0.01, out bool smallMet);
        Assert.Equal(0, smallBudget);
        Assert.False(smallMet);
    }

    [Fact]
    public void Sender_counts_zero_budget_blocks_as_target_unmet()
    {
        (string Label, UdpFecOptions Options, double Loss)[] cases =
        {
            ("maxParityR=0 loss-5", Options(k: 64, r: 0, symbolBytes: 1400), 0.05),
            ("maxParityR=0 loss-40", Options(k: 64, r: 0, symbolBytes: 1400), 0.40),
            ("maxOverheadRatio=0 loss-5", Options(k: 64, r: 96, symbolBytes: 1400, overhead: 0.0), 0.05),
            ("maxOverheadRatio=0 loss-40", Options(k: 64, r: 96, symbolBytes: 1400, overhead: 0.0), 0.40),
        };
        foreach ((string label, UdpFecOptions options, double loss) in cases)
        {
            UdpFecSender sender = NewSender(options, initialLoss: loss);
            DatagramSink sink = new();
            byte[] payload = Payload(9, 1100);
            for (int i = 0; i < 64; i++) Assert.True(sender.Send(payload, 1000, sink.Send), label);
            Assert.Equal(1, sender.BlocksClosed);
            Assert.Equal(0, sender.RepairSymbolsSent);
            Assert.Equal(64, sender.DataSymbolsSent);
            Assert.Equal(64, sink.Datagrams.Count);
            Assert.Equal(1, sender.TargetUnmetBlocks);
        }
    }
}
