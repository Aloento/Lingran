using System.Buffers.Binary;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicFec.Tests;

public sealed class UdpFecTailTests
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

    [Fact]
    public void Options_default_disabled_and_validate_ranges_and_block_modes()
    {
        UdpFecOptions options = new();
        Assert.False(options.Enabled);
        Assert.Equal(UdpFecMode.Tail, options.Mode);
        Assert.Equal(128, options.SmallDatagramBytes);
        Assert.Equal(200, options.SmallMaxPacketsPerSecond);
        Assert.Equal(0.005, options.TailMinLoss);
        Assert.False(options.AllowPlainFallback);
        options.Validate();
        FecCapabilities caps = options.ToCapabilities();
        Assert.Equal(FecCapabilityFlags.UdpFec, caps.Flags);
        Assert.True(caps.SupportsUdp);
        Assert.False(caps.SupportsTcp);
        Assert.Equal(64, options.MaxBlockK);
        Assert.Equal(96, options.MaxParityR);
        Assert.Equal(1400, options.MaxSymbolBytes);
        Assert.Equal(5, options.BlockFlushMs);
        Assert.Equal(0.002, options.TargetResidual);
        Assert.Equal(0.25, options.MaxOverheadRatio);
        Assert.Equal(50, options.ReportIntervalMs);
        Assert.Equal(1024 * 1024, options.FlowWindowBytes);
        Assert.Equal(8 * 1024 * 1024, options.ConnectionWindowBytes);
        Assert.Equal(8, options.MaxBlocksAhead);
        new UdpFecOptions { Mode = UdpFecMode.Block }.Validate();
        new UdpFecOptions { Mode = UdpFecMode.Both }.Validate();
        Assert.Equal(16, new UdpFecOptions { MaxBlockK = 16, MaxParityR = 12, MaxSymbolBytes = 1000 }.ToCapabilities().MaxBlockK);
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { MaxBlockK = 7 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { MaxBlockK = 65 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { MaxParityR = 97 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { MaxSymbolBytes = 63 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { BlockFlushMs = 21 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { TargetResidual = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { MaxOverheadRatio = 1.26 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { ReportIntervalMs = 19 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { FlowWindowBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { ConnectionWindowBytes = 512 * 1024, FlowWindowBytes = 256 * 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { FlowWindowBytes = 2 * 1024 * 1024, ConnectionWindowBytes = 1024 * 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { MaxBlocksAhead = 33 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { SmallDatagramBytes = 1401 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { SmallMaxPacketsPerSecond = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { TailMinLoss = 0.21 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecOptions { TailMinLoss = double.NaN }.Validate());
    }

    [Fact]
    public void Clean_link_emits_only_plain_frames_without_repair()
    {
        DatagramSink sink = new();
        UdpFecTailSender sender = new(0x123456, new UdpFecOptions(), 1168);
        byte[] payload = Payload(3, 64);
        Assert.False(sender.Send(payload, 1000, sink.Send));
        Assert.Equal(0, sender.LossEstimate);
        Assert.Single(sink.Datagrams);
        byte[] datagram = sink.Datagrams[0];
        Assert.Equal(0, datagram[0]);
        Assert.Equal(new byte[] { 0x12, 0x34, 0x56 }, datagram[1..4]);
        Assert.Equal(payload, datagram[4..]);
        Assert.Equal(1, sender.PlainSent);
        Assert.Equal(0, sender.TailEncoded);
        Assert.Equal(0, sender.RepairSymbolsSent);
        Assert.Equal(0, sender.TailQuotaSuppressed);
    }

    [Fact]
    public void Lossy_link_emits_data_and_repair_back_to_back_with_expected_layout()
    {
        DatagramSink sink = new();
        UdpFecTailSender sender = new(0xABCDEF, new UdpFecOptions(), 1168, initialLossProbability: 0.05);
        byte[] payload = Payload(9, 64);
        Assert.True(sender.Send(payload, 1000, sink.Send));
        Assert.Equal(2, sink.Datagrams.Count);
        byte[] data = sink.Datagrams[0];
        byte[] repair = sink.Datagrams[1];
        Assert.Equal(14 + 64, data.Length);
        Assert.Equal(12 + 66, repair.Length);
        Assert.True(UdpFecDatagramCodec.TryDecode(data, out UdpFecDatagramHeader dh, out int doff, out _));
        Assert.Equal(new UdpFecDatagramHeader(1, 0xABCDEF, 0, 0, 1, 66, 64), dh);
        Assert.Equal(14, doff);
        Assert.Equal(payload, data[14..]);
        Assert.True(UdpFecDatagramCodec.TryDecode(repair, out UdpFecDatagramHeader rh, out int roff, out _));
        Assert.Equal(new UdpFecDatagramHeader(2, 0xABCDEF, 0, 0, 1, 66, 0), rh);
        Assert.Equal(12, roff);
        Assert.Equal((ushort)64, BinaryPrimitives.ReadUInt16BigEndian(repair.AsSpan(12, 2)));
        Assert.Equal(payload, repair[14..]);
        Assert.Equal(1, sender.TailEncoded);
        Assert.Equal(1, sender.DataSymbolsSent);
        Assert.Equal(1, sender.RepairSymbolsSent);
        Assert.Equal(0, sender.PlainSent);
        Assert.True(sender.Send(payload, 1000, sink.Send));
        Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[2], out UdpFecDatagramHeader next, out _, out _));
        Assert.Equal(1u, next.BlockId);
        Assert.Equal(0u, dh.BlockId);
    }

    [Fact]
    public void Zero_length_payload_is_supported_in_plain_and_tail_formats()
    {
        DatagramSink sink = new();
        UdpFecTailSender sender = new(7, new UdpFecOptions(), 1168, initialLossProbability: 0.05);
        Assert.True(sender.Send(ReadOnlySpan<byte>.Empty, 10, sink.Send));
        Assert.Equal(2, sink.Datagrams.Count);
        Assert.Equal(14, sink.Datagrams[0].Length);
        Assert.Equal(14, sink.Datagrams[1].Length);
        Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[0], out UdpFecDatagramHeader data, out _, out _));
        Assert.Equal(0, data.InnerLength);
        Assert.Equal(2, data.BlockW);
        Assert.Equal(1, sink.Datagrams[0][0]);
        Assert.Equal(1, sink.Datagrams[0][9]);
        Assert.True(UdpFecDatagramCodec.TryDecode(sink.Datagrams[1], out UdpFecDatagramHeader repair, out _, out _));
        Assert.Equal(1, repair.BlockK);
        Assert.Equal(2, repair.BlockW);
    }

    [Fact]
    public void Token_bucket_limits_tail_copies_and_refills_over_time()
    {
        DatagramSink sink = new();
        UdpFecTailSender sender = new(1, new UdpFecOptions { SmallMaxPacketsPerSecond = 1000 }, 1168, initialLossProbability: 0.05);
        byte[] payload = Payload(1, 32);
        for (int i = 0; i < 1000; i++) Assert.True(sender.Send(payload, 0, sink.Send));
        Assert.False(sender.Send(payload, 0, sink.Send));
        Assert.Equal(1000, sender.TailEncoded);
        Assert.Equal(1, sender.PlainSent);
        Assert.Equal(1, sender.TailQuotaSuppressed);
        Assert.Equal(2 * 1000 + 1, sink.Datagrams.Count);
        Assert.True(sender.Send(payload, 1, sink.Send));
        Assert.Equal(1001, sender.TailEncoded);
        Assert.Equal(1, sender.TailQuotaSuppressed);
    }

    [Fact]
    public void Large_datagrams_and_disabled_tail_size_always_use_plain()
    {
        DatagramSink sink = new();
        UdpFecTailSender sender = new(2, new UdpFecOptions(), 1168, initialLossProbability: 0.2);
        byte[] large = Payload(2, 129);
        Assert.False(sender.Send(large, 0, sink.Send));
        Assert.Single(sink.Datagrams);
        Assert.Equal(large, sink.Datagrams[0][4..]);
        Assert.Equal(1, sender.PlainSent);

        UdpFecTailSender disabled = new(3, new UdpFecOptions { SmallDatagramBytes = 0, TailMinLoss = 0 }, 1168, initialLossProbability: 0.2);
        sink.Datagrams.Clear();
        Assert.False(disabled.Send(new byte[1], 0, sink.Send));
        Assert.Single(sink.Datagrams);
        Assert.Equal(0, disabled.TailEncoded);
    }

    [Fact]
    public void Loss_estimator_threshold_controls_tail_trigger()
    {
        DatagramSink sink = new();
        UdpFecTailSender sender = new(4, new UdpFecOptions { TailMinLoss = 0.005 }, 1168, lossWindowBlocks: 2);
        byte[] payload = new byte[16];
        Assert.False(sender.Send(payload, 0, sink.Send));
        sender.ObserveLossBlock(0, 100);
        Assert.Equal(0, sender.LossEstimate);
        Assert.False(sender.Send(payload, 0, sink.Send));
        sender.ObserveLossBlock(5, 100);
        Assert.True(sender.LossEstimate >= 0.005);
        Assert.True(sender.Send(payload, 0, sink.Send));
        for (int i = 0; i < 60; i++)
        {
            sender.ObserveLossBlock(0, 100);
            if (sender.LossEstimate == 0) break;
        }
        Assert.Equal(0, sender.LossEstimate);
        Assert.False(sender.Send(payload, 0, sink.Send));
    }

    [Fact]
    public void Sender_rejects_invalid_configuration_and_oversized_payload()
    {
        Assert.Throws<ArgumentNullException>(() => new UdpFecTailSender(1, null!, 1168));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecTailSender(0x01000000, new UdpFecOptions(), 1168));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecTailSender(1, new UdpFecOptions(), 75));
        UdpFecTailSender sender = new(1, new UdpFecOptions(), 1168);
        Assert.Throws<ArgumentOutOfRangeException>(() => sender.Send(new byte[1165], 0, (_, _) => { }));
        Assert.Throws<ArgumentNullException>(() => sender.Send(new byte[1], 0, null!));
    }

    [Fact]
    public void Receiver_delivers_first_copy_once_and_prefers_immediate_delivery()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(0x445566, 120, payload => delivered.Add(payload.ToArray()));
        Assert.Equal(145, receiver.RecoveryWindowMs);
        byte[] payload = Payload(5, 64);
        DatagramSink sink = new();
        UdpFecTailSender sender = new(0x445566, new UdpFecOptions(), 1168, initialLossProbability: 0.05);
        Assert.True(sender.Send(payload, 1000, sink.Send));
        receiver.OnDatagram(sink.Datagrams[0], 1000);
        receiver.OnDatagram(sink.Datagrams[1], 1000);
        Assert.Single(delivered);
        Assert.Equal(payload, delivered[0]);
        Assert.Equal(1, receiver.DirectDelivered);
        Assert.Equal(0, receiver.RecoveredDelivered);
        Assert.Equal(1, receiver.DuplicateDrops);
        Assert.Equal(1, receiver.TombstoneCount);
        Assert.Equal(0, receiver.MalformedDrops);
    }

    [Fact]
    public void Receiver_delivers_repair_first_then_deduplicates_late_data()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(0x445566, 120, payload => delivered.Add(payload.ToArray()));
        byte[] payload = Payload(6, 64);
        DatagramSink sink = new();
        UdpFecTailSender sender = new(0x445566, new UdpFecOptions(), 1168, initialLossProbability: 0.05);
        sender.Send(payload, 0, sink.Send);
        receiver.OnDatagram(sink.Datagrams[1], 0);
        receiver.OnDatagram(sink.Datagrams[0], 10);
        Assert.Single(delivered);
        Assert.Equal(payload, delivered[0]);
        Assert.Equal(0, receiver.DirectDelivered);
        Assert.Equal(1, receiver.RecoveredDelivered);
        Assert.Equal(1, receiver.DuplicateDrops);
    }

    [Fact]
    public void Tombstones_expire_at_deadline_and_best_effort_allows_late_duplicate_after_expiry()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(1, 120, payload => delivered.Add(payload.ToArray()));
        byte[] payload = Payload(1, 8);
        byte[] data = new byte[14 + payload.Length];
        UdpFecDatagramCodec.EncodeData(1, 0, 0, 1, (ushort)(payload.Length + 2), payload, data);
        receiver.OnDatagram(data, 100);
        Assert.Equal(1, receiver.DirectDelivered);
        Assert.Equal(1, receiver.TombstoneCount);
        receiver.Tick(244);
        Assert.Equal(1, receiver.TombstoneCount);
        Assert.Equal(0, receiver.TombstonesExpired);
        receiver.Tick(245);
        Assert.Equal(0, receiver.TombstoneCount);
        Assert.Equal(1, receiver.TombstonesExpired);
        receiver.OnDatagram(data, 246);
        Assert.Equal(2, receiver.DirectDelivered);
        Assert.Equal(2, delivered.Count);
    }

    [Fact]
    public void Rtt_updates_change_only_new_deadlines()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(1, 120, payload => delivered.Add(payload.ToArray()));
        byte[] data = new byte[14];
        UdpFecDatagramCodec.EncodeData(1, 0, 0, 1, 2, ReadOnlySpan<byte>.Empty, data);
        receiver.OnDatagram(data, 0);
        Assert.Equal(145, receiver.RecoveryWindowMs);
        receiver.UpdateSmoothedRtt(0);
        Assert.Equal(50, receiver.RecoveryWindowMs);
        receiver.Tick(144);
        Assert.Equal(1, receiver.TombstoneCount);
        receiver.Tick(145);
        Assert.Equal(0, receiver.TombstoneCount);
        receiver.OnDatagram(data, 146);
        receiver.UpdateSmoothedRtt(1000);
        Assert.Equal(300, receiver.RecoveryWindowMs);
        receiver.OnDatagram(UpdateBlockId(data, 1), 146);
        receiver.Tick(245);
        Assert.Equal(1, receiver.TombstoneCount);
        receiver.Tick(446);
        Assert.Equal(0, receiver.TombstoneCount);
        Assert.Throws<ArgumentOutOfRangeException>(() => receiver.UpdateSmoothedRtt(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecTailReceiver(1, 70000, _ => { }));
    }

    private static byte[] UpdateBlockId(byte[] datagram, uint blockId)
    {
        byte[] copy = (byte[])datagram.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(copy.AsSpan(4, 4), blockId);
        return copy;
    }

    [Fact]
    public void Tombstone_capacity_is_hard_bounded_then_recovers_after_expiry()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(1, 60, payload => delivered.Add(payload.ToArray()), maxTombstones: 2);
        byte[] data = new byte[14];
        UdpFecDatagramCodec.EncodeData(1, 0, 0, 1, 2, ReadOnlySpan<byte>.Empty, data);
        receiver.OnDatagram(UpdateBlockId(data, 0), 0);
        receiver.OnDatagram(UpdateBlockId(data, 1), 0);
        receiver.OnDatagram(UpdateBlockId(data, 2), 0);
        Assert.Equal(2, delivered.Count);
        Assert.Equal(1, receiver.CapacityDrops);
        Assert.Equal(2, receiver.TombstoneCount);
        receiver.Tick(85);
        receiver.OnDatagram(UpdateBlockId(data, 3), 85);
        Assert.Equal(3, delivered.Count);
        Assert.Equal(1, receiver.CapacityDrops);
    }

    [Fact]
    public void Plain_foreign_malformed_and_unsupported_frames_are_counted_and_isolated()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(0x010203, 120, payload => delivered.Add(payload.ToArray()));
        DatagramSink sink = new();
        UdpFecTailSender sender = new(0x010203, new UdpFecOptions(), 1168);
        byte[] plainPayload = Payload(7, 50);
        sender.Send(plainPayload, 0, sink.Send);
        receiver.OnDatagram(sink.Datagrams[0], 0);
        Assert.Single(delivered);
        Assert.Equal(plainPayload, delivered[0]);
        Assert.Equal(1, receiver.PlainDelivered);

        byte[] zeroPlain = new byte[4];
        UdpFecDatagramCodec.EncodePlain(0x010203, ReadOnlySpan<byte>.Empty, zeroPlain);
        receiver.OnDatagram(zeroPlain, 0);
        Assert.Equal(2, receiver.PlainDelivered);
        Assert.Empty(delivered[1]);

        byte[] foreign = new byte[14 + 3];
        UdpFecDatagramCodec.EncodeData(0x010204, 0, 0, 1, 5, new byte[3], foreign);
        receiver.OnDatagram(foreign, 0);
        Assert.Equal(1, receiver.ForeignFlowTagDrops);

        receiver.OnDatagram(ReadOnlySpan<byte>.Empty, 0);
        receiver.OnDatagram(new byte[] { 9, 1, 2, 3 }, 0);
        receiver.OnDatagram(new byte[] { 1, 0, 0, 1 }, 0);
        Assert.Equal(3, receiver.MalformedDrops);

        byte[] dataWide = new byte[14 + 4];
        UdpFecDatagramCodec.EncodeData(0x010203, 0, 0, 1, 8, new byte[4], dataWide);
        receiver.OnDatagram(dataWide, 0);
        Assert.Equal(4, receiver.MalformedDrops);

        byte[] repairBadInner = new byte[12 + 4];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 1, 0, 1, 4, new byte[] { 0, 3, 0, 0 }, repairBadInner);
        receiver.OnDatagram(repairBadInner, 0);
        Assert.Equal(5, receiver.MalformedDrops);

        byte[] validK2 = new byte[14 + 2];
        UdpFecDatagramCodec.WriteDataHeader(validK2, 0x010203, 0, 0, 2, 4, 2);
        receiver.OnDatagram(validK2, 0);
        Assert.Equal(1, receiver.UnsupportedBlockDrops);
        byte[] repairK4 = new byte[12 + 4];
        UdpFecDatagramCodec.EncodeRepair(0x010203, 0, 0, 4, 4, new byte[4], repairK4);
        receiver.OnDatagram(repairK4, 0);
        Assert.Equal(2, receiver.UnsupportedBlockDrops);
        Assert.Equal(2, delivered.Count);
    }

    [Fact]
    public void Random_malformed_datagrams_never_throw_or_deliver_garbage()
    {
        List<byte[]> delivered = new();
        UdpFecTailReceiver receiver = new(0x123456, 120, payload => delivered.Add(payload.ToArray()));
        Random random = new(424242);
        for (int i = 0; i < 4096; i++)
        {
            int length = random.Next(0, 80);
            byte[] datagram = new byte[length];
            random.NextBytes(datagram);
            receiver.OnDatagram(datagram, i);
        }
        Assert.True(receiver.MalformedDrops > 0);
        Assert.Equal(receiver.PlainDelivered + receiver.DirectDelivered + receiver.RecoveredDelivered, delivered.Count);
        Assert.True(receiver.TombstoneCount <= UdpFecProtocol.MaxTailTombstones);
    }

    [Fact]
    public void Receiver_constructor_validates_arguments()
    {
        Assert.Throws<ArgumentNullException>(() => new UdpFecTailReceiver(1, 120, null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecTailReceiver(0x01000000, 120, _ => { }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecTailReceiver(1, 120, _ => { }, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new UdpFecTailReceiver(1, 120, _ => { }, 4097));
    }
}
