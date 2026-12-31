using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec.Tests;

public sealed class CdrlKernelTests
{
    private static QuicFecOptions CreateOptions(
        byte maxBlockK = 64,
        byte maxParityR = 96,
        bool harq = true,
        bool direct = true,
        double targetResidual = 0.002)
    {
        return new QuicFecOptions
        {
            Enabled = true,
            TcpFec = true,
            UdpFec = false,
            MaxBlockK = maxBlockK,
            MaxParityR = maxParityR,
            MaxSymbolBytes = 1200,
            BlockFlushMs = 10,
            TargetResidual = targetResidual,
            MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20,
            HarqEnabled = harq,
            DirectRetransmitEnabled = direct,
            FlowWindowBytes = 4 * 1024 * 1024,
            ConnectionWindowBytes = 8 * 1024 * 1024,
            MaxBlocksAhead = 64,
        };
    }

    private static FecCapabilities CreateNegotiated(byte maxBlockK = 64, byte maxParityR = 96)
    {
        return new FecCapabilities(1, FecCapabilityFlags.TcpFec, maxBlockK, maxParityR, 1200);
    }

    private sealed class LoopbackHarness
    {
        private readonly List<(long Due, byte[] Datagram)> _datagrams = new();
        private readonly List<(long Due, FecControlFrame Frame)> _controls = new();
        private readonly Random _random;
        private readonly double _lossProbability;
        private readonly Func<FecDatagramHeader, bool>? _dropPredicate;
        private readonly MemoryStream _received = new();

        public LoopbackHarness(
            QuicFecOptions options,
            FecCapabilities negotiated,
            int symbolBytes,
            int srtMs,
            int seed = 1,
            double lossProbability = 0.0,
            Func<FecDatagramHeader, bool>? dropPredicate = null,
            double initialLossProbability = 0.0)
        {
            _random = new Random(seed);
            _lossProbability = lossProbability;
            _dropPredicate = dropPredicate;
            Receiver = new CodedDatagramReceiver(7, options, negotiated, srtMs,
                data => { _received.Write(data); return true; },
                () => Eof = true,
                frame => _controls.Add((Now + 5, frame)),
                new FecReceiveCredit(options.ConnectionWindowBytes));
            Sender = new CodedDatagramSender(7, options, negotiated, symbolBytes, srtMs,
                SendDatagram,
                frame => _controls.Add((Now + 5, frame)),
                initialLossProbability);
        }

        public long Now { get; private set; }
        public bool Eof { get; private set; }
        public long Dropped { get; private set; }
        public CodedDatagramSender Sender { get; }
        public CodedDatagramReceiver Receiver { get; }
        public byte[] Received => _received.ToArray();

        private void SendDatagram(ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            if (FecDatagramCodec.TryDecode(copy, out FecDatagramHeader header, out _))
            {
                if ((_dropPredicate is not null && _dropPredicate(header)) || (_lossProbability > 0 && _random.NextDouble() < _lossProbability))
                {
                    Dropped++;
                    return;
                }
            }
            _datagrams.Add((Now + 5, copy));
        }

        private void DeliverControl(FecControlFrame frame)
        {
            if (frame is FecReportFrame or FecReportV2Frame or FecUdpReportFrame) Sender.OnControlFrame(frame, Now);
            else if (frame is FecAbortFrame)
            {
                Sender.OnControlFrame(frame, Now);
                Receiver.OnControlFrame(frame, Now);
            }
            else Receiver.OnControlFrame(frame, Now);
        }

        public void Advance(int milliseconds = 5)
        {
            Now += milliseconds;
            for (int guard = 0; guard < 100000; guard++)
            {
                int di = _datagrams.FindIndex(packet => packet.Due <= Now);
                if (di >= 0)
                {
                    byte[] datagram = _datagrams[di].Datagram;
                    _datagrams.RemoveAt(di);
                    Receiver.OnDatagram(datagram, Now);
                    continue;
                }
                int ci = _controls.FindIndex(packet => packet.Due <= Now);
                if (ci >= 0)
                {
                    FecControlFrame frame = _controls[ci].Frame;
                    _controls.RemoveAt(ci);
                    DeliverControl(frame);
                    continue;
                }
                break;
            }
            Sender.Tick(Now);
            Receiver.Tick(Now);
        }

        public bool RunUntil(Func<bool> condition, int maxMs = 20000, int step = 5)
        {
            while (!condition() && Now < maxMs) Advance(step);
            return condition();
        }
    }

    [Fact]
    public void Clean_loopback_delivers_exact_bytes_in_order_and_emits_eof()
    {
        QuicFecOptions options = CreateOptions();
        FecCapabilities negotiated = CreateNegotiated();
        var harness = new LoopbackHarness(options, negotiated, 128, 120, initialLossProbability: 0.0);
        byte[] payload = new byte[5000];
        new Random(5).NextBytes(payload);
        harness.Sender.Write(payload, harness.Now);
        harness.Sender.CompleteWrite(harness.Now);
        Assert.True(harness.RunUntil(() => harness.Eof && harness.Sender.UnackedBlockCount == 0, 2000));
        Assert.Equal(payload, harness.Received);
        Assert.True(harness.Eof);
        Assert.True(harness.Sender.IsCompleted);
        Assert.False(harness.Sender.IsAborted);
        Assert.Equal(0L, harness.Sender.RepairSymbolsSent);
        Assert.Equal(5000, harness.Receiver.DeliveredBytes);
        Assert.Equal(0L, harness.Receiver.BlocksDecoded);
        Assert.Equal(0L, harness.Receiver.MalformedDrops);
        Assert.Equal(0L, harness.Receiver.DuplicateDrops);
        Assert.False(harness.Receiver.ProtocolViolation);
        Assert.Equal(0L, harness.Dropped);
    }

    [Fact]
    public void Harq_additional_parity_recovers_before_direct_retransmit_deadline()
    {
        QuicFecOptions options = CreateOptions();
        FecCapabilities negotiated = CreateNegotiated();
        bool data3Dropped = false;
        bool Drop(FecDatagramHeader header)
        {
            if (header.Type == FecDatagramType.Data && header.SymbolIndex == 3 && !data3Dropped)
            {
                data3Dropped = true;
                return true;
            }
            return header.Type == FecDatagramType.Repair && header.ParitySeq < 10;
        }
        var harness = new LoopbackHarness(options, negotiated, 64, 500, seed: 2, dropPredicate: Drop, initialLossProbability: 0.05);
        byte[] payload = new byte[64 * 64];
        new Random(6).NextBytes(payload);
        harness.Sender.Write(payload, harness.Now);
        harness.Sender.CompleteWrite(harness.Now);
        Assert.True(harness.RunUntil(() => harness.Eof && harness.Sender.UnackedBlockCount == 0, 600));
        Assert.Equal(payload, harness.Received);
        Assert.Equal(1L, harness.Receiver.BlocksDecoded);
        Assert.Equal(0L, harness.Sender.DirectRetransmits);
        Assert.Equal(11L, harness.Sender.RepairSymbolsSent);
        Assert.True(harness.Eof);
        Assert.False(harness.Sender.IsAborted);
        Assert.False(harness.Receiver.ProtocolViolation);
        Assert.Equal(0L, harness.Receiver.MalformedDrops);
        Assert.True(harness.Receiver.ReportCount > 0);
    }

    [Fact]
    public void Direct_retransmit_recovers_when_parity_and_harq_are_disabled()
    {
        QuicFecOptions options = CreateOptions(maxBlockK: 8, maxParityR: 0, harq: false, direct: true);
        FecCapabilities negotiated = CreateNegotiated(maxBlockK: 8, maxParityR: 0);
        bool symbol2Dropped = false;
        bool Drop(FecDatagramHeader header)
        {
            if (header.Type == FecDatagramType.Data && header.SymbolIndex == 2 && !symbol2Dropped)
            {
                symbol2Dropped = true;
                return true;
            }
            return false;
        }
        var harness = new LoopbackHarness(options, negotiated, 128, 20, seed: 3, dropPredicate: Drop, initialLossProbability: 0.0);
        byte[] payload = new byte[8 * 128];
        new Random(7).NextBytes(payload);
        harness.Sender.Write(payload, harness.Now);
        harness.Sender.CompleteWrite(harness.Now);
        Assert.True(harness.RunUntil(() => harness.Eof && harness.Sender.UnackedBlockCount == 0, 600));
        Assert.Equal(payload, harness.Received);
        Assert.Equal(0L, harness.Sender.RepairSymbolsSent);
        Assert.Equal(0L, harness.Receiver.BlocksDecoded);
        Assert.Equal(1L, harness.Sender.DirectRetransmits);
        Assert.True(harness.Eof);
        Assert.False(harness.Sender.IsAborted);
        Assert.False(harness.Receiver.ProtocolViolation);
        Assert.Equal(0L, harness.Receiver.MalformedDrops);
    }

    [Fact]
    public void Five_percent_independent_loss_recovers_exact_bytes_with_adaptive_fec()
    {
        QuicFecOptions options = CreateOptions(maxBlockK: 8, maxParityR: 96, harq: true, direct: true);
        FecCapabilities negotiated = CreateNegotiated(maxBlockK: 8, maxParityR: 96);
        var harness = new LoopbackHarness(options, negotiated, 256, 60, seed: 1234, lossProbability: 0.05, initialLossProbability: 0.05);
        byte[] payload = new byte[30 * 8 * 256];
        new Random(8).NextBytes(payload);
        harness.Sender.Write(payload, harness.Now);
        harness.Sender.CompleteWrite(harness.Now);
        Assert.True(harness.RunUntil(() => harness.Eof && harness.Sender.UnackedBlockCount == 0, 30000));
        Assert.Equal(payload, harness.Received);
        Assert.True(harness.Dropped > 0);
        Assert.True(harness.Sender.RepairSymbolsSent > 0);
        Assert.True(harness.Eof);
        Assert.False(harness.Sender.IsAborted);
        Assert.False(harness.Receiver.ProtocolViolation);
        Assert.Equal(0L, harness.Receiver.MalformedDrops);
        Assert.True(harness.Sender.LossEstimate > 0);
    }

    [Fact]
    public void Receiver_ignores_duplicates_and_out_of_window_and_constructor_requires_enabled()
    {
        QuicFecOptions options = CreateOptions(maxBlockK: 8, maxParityR: 96);
        FecCapabilities negotiated = CreateNegotiated(maxBlockK: 8, maxParityR: 96);
        int delivered = 0;
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 60, data => { delivered += data.Length; return true; }, null, _ => { }, new FecReceiveCredit(options.ConnectionWindowBytes));
        byte[] payload = new byte[8];
        var header = new FecDatagramHeader(1, FecDatagramType.Data, FecDatagramMode.Tcp, 8, 7, 0, 0, 8, 8, 0);
        byte[] datagram = new byte[header.TotalLength];
        FecDatagramCodec.Encode(header, payload, datagram);
        receiver.OnDatagram(datagram, 0);
        receiver.OnDatagram(datagram, 5);
        Assert.Equal(1L, receiver.DuplicateDrops);
        var far = new FecDatagramHeader(1, FecDatagramType.Data, FecDatagramMode.Tcp, 8, 7, 1000, 0, 8, 8, 0);
        byte[] farDatagram = new byte[far.TotalLength];
        FecDatagramCodec.Encode(far, payload, farDatagram);
        receiver.OnDatagram(farDatagram, 10);
        Assert.Equal(1L, receiver.OutOfWindowDrops);
        receiver.OnDatagram([0x01, 0x02, 0x03], 15);
        Assert.Equal(1L, receiver.MalformedDrops);
        receiver.OnControlFrame(new FecAbortFrame(0x2001), 20);
        Assert.True(receiver.PeerAborted);
        Assert.Equal(0, delivered);

        var disabled = new QuicFecOptions();
        Assert.Throws<InvalidOperationException>(() => new CodedDatagramReceiver(7, disabled, negotiated, 60, _ => true, null, _ => { }, new FecReceiveCredit(disabled.ConnectionWindowBytes)));
        Assert.Throws<InvalidOperationException>(() => new CodedDatagramSender(7, disabled, negotiated, 64, 60, _ => { }, _ => { }));
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 60, _ => { }, _ => { });
        sender.CompleteWrite(0);
        Assert.True(sender.IsCompleted);
    }

    [Fact]
    public void Send_credit_is_bounded_by_flow_window_and_replenished_by_peer_report()
    {
        QuicFecOptions options = CreateOptions(maxBlockK: 8, maxParityR: 0, harq: false, direct: false);
        options.FlowWindowBytes = 1024 * 1024;
        options.ConnectionWindowBytes = 2 * 1024 * 1024;
        FecCapabilities negotiated = CreateNegotiated(maxBlockK: 8, maxParityR: 0);
        int datagrams = 0;
        var sender = new CodedDatagramSender(7, options, negotiated, 1000, 60, _ => datagrams++, _ => { });
        byte[] payload = new byte[3 * 1024 * 1024];

        int first = sender.WriteUpTo(payload, 0);
        Assert.Equal(1024 * 1024, first);
        Assert.Equal(first, sender.InFlightBytes);
        Assert.Equal(0, sender.AvailableSendCredit);
        Assert.Equal(0, sender.WriteUpTo(payload.AsSpan(first), 5));
        Assert.Throws<InvalidOperationException>(() => sender.Write(payload.AsSpan(first, 10), 10));
        Assert.True(datagrams > 0);

        const long deliveredFirst = 8000;
        sender.OnControlFrame(new FecReportFrame(deliveredFirst, 1, 60, []), 100);
        Assert.Equal(1024 * 1024 - deliveredFirst, sender.InFlightBytes);
        Assert.Equal(deliveredFirst, sender.AvailableSendCredit);
        Assert.Equal(deliveredFirst, sender.WriteUpTo(payload.AsSpan(first), 100));
        Assert.Equal(1024 * 1024, sender.InFlightBytes);
        Assert.Equal(0, sender.AvailableSendCredit);

        sender.OnControlFrame(new FecReportFrame(ulong.MaxValue, 2, 60, []), 110);
        Assert.Equal(0, sender.InFlightBytes);
        Assert.Equal(1024 * 1024, sender.AvailableSendCredit);
    }
}
