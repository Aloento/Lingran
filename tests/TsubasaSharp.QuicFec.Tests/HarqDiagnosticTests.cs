using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec.Tests;

public sealed class HarqDiagnosticTests
{
    private sealed class RttSim
    {
        private readonly List<(long Due, byte[] Datagram)> _datagrams = new();
        private readonly List<(long Due, FecControlFrame Frame)> _controls = new();
        private readonly Random _random;
        private readonly MemoryStream _received = new();
        private readonly int _oneWayMs;
        private readonly double _lossProbability;
        private readonly Dictionary<uint, int> _maxParityPerBlock = new();

        public RttSim(QuicFecOptions options, FecCapabilities negotiated, int symbolBytes, int srtMs, int seed, double lossProbability, double initialLossProbability)
        {
            _random = new Random(seed);
            _lossProbability = lossProbability;
            _oneWayMs = srtMs / 2;
            Options = options;
            Negotiated = negotiated;
            SrtMs = srtMs;
            SymbolBytes = symbolBytes;
            Receiver = new CodedDatagramReceiver(7, options, negotiated, srtMs,
                data => { _received.Write(data); return true; },
                () => Eof = true,
                SendControl,
                new FecReceiveCredit(options.ConnectionWindowBytes));
            Sender = new CodedDatagramSender(7, options, negotiated, symbolBytes, srtMs,
                SendDatagram, SendControl, initialLossProbability);
        }

        public QuicFecOptions Options { get; }
        public FecCapabilities Negotiated { get; }
        public int SrtMs { get; }
        public int SymbolBytes { get; }
        public CodedDatagramSender Sender { get; }
        public CodedDatagramReceiver Receiver { get; }
        public long Now { get; private set; }
        public bool Eof { get; private set; }
        public long DatagramsSent { get; private set; }
        public long DatagramsDropped { get; private set; }
        public long WireBytes { get; private set; }
        public long ControlFramesSent { get; private set; }
        public long InitialParityPlanned { get; private set; }
        public long ReportFramesSent { get; private set; }
        public long ReportEntriesSent { get; private set; }
        public int MaxParityObserved { get; private set; }
        public byte[] Received => _received.ToArray();

        private void SendDatagram(ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            WireBytes += copy.Length;
            DatagramsSent++;
            if (_lossProbability > 0 && _random.NextDouble() < _lossProbability)
            {
                DatagramsDropped++;
                return;
            }
            if (FecDatagramCodec.TryDecode(copy, out FecDatagramHeader header, out _))
            {
                int parity = header.Type == FecDatagramType.Repair ? header.ParitySeq + 1 : 0;
                if (!_maxParityPerBlock.TryGetValue(header.BlockId, out int old) || parity > old)
                    _maxParityPerBlock[header.BlockId] = parity;
                if (parity > MaxParityObserved) MaxParityObserved = parity;
            }
            _datagrams.Add((Now + _oneWayMs, copy));
        }

        private void SendControl(FecControlFrame frame)
        {
            ControlFramesSent++;
            if (frame is FecBlockFrame block) InitialParityPlanned += block.ParityPlanned;
            if (frame is FecReportFrame report) { ReportFramesSent++; ReportEntriesSent += report.Entries.Length; }
            else if (frame is FecReportV2Frame reportV2) { ReportFramesSent++; ReportEntriesSent += reportV2.Entries.Length; }
            _controls.Add((Now + _oneWayMs, frame));
        }

        private void DeliverControl(FecControlFrame frame)
        {
            if (frame is FecReportFrame or FecReportV2Frame) Sender.OnControlFrame(frame, Now);
            else if (frame is FecAbortFrame)
            {
                Sender.OnControlFrame(frame, Now);
                Receiver.OnControlFrame(frame, Now);
            }
            else Receiver.OnControlFrame(frame, Now);
        }

        public void Advance(int stepMs)
        {
            Now += stepMs;
            bool delivered;
            do
            {
                delivered = false;
                for (int i = 0; i < _datagrams.Count; i++)
                {
                    if (_datagrams[i].Due > Now) continue;
                    byte[] datagram = _datagrams[i].Datagram;
                    _datagrams.RemoveAt(i);
                    Receiver.OnDatagram(datagram, Now);
                    delivered = true;
                    break;
                }
                if (delivered) continue;
                for (int i = 0; i < _controls.Count; i++)
                {
                    if (_controls[i].Due > Now) continue;
                    FecControlFrame frame = _controls[i].Frame;
                    _controls.RemoveAt(i);
                    DeliverControl(frame);
                    delivered = true;
                    break;
                }
            } while (delivered);
            Sender.Tick(Now);
            Receiver.Tick(Now);
        }
    }

    private static (RttSim Sim, byte[] Payload, long ElapsedMs) RunRtt120Loss5(int blocks, int intervalMs)
    {
        var options = new QuicFecOptions
        {
            Enabled = true, TcpFec = true, UdpFec = false,
            MaxBlockK = 64, MaxParityR = 96, MaxSymbolBytes = 1400,
            BlockFlushMs = 10, TargetResidual = 0.002, MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20, HarqEnabled = true, DirectRetransmitEnabled = true,
            FlowWindowBytes = 32 * 1024 * 1024, ConnectionWindowBytes = 64 * 1024 * 1024,
            MaxBlocksAhead = 512,
        };
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 64, 96, 1400);
        var sim = new RttSim(options, negotiated, 1400, 120, seed: 20261230, lossProbability: 0.05, initialLossProbability: 0.0);
        int blockBytes = 64 * 1400;
        byte[] payload = new byte[blocks * blockBytes];
        new Random(99).NextBytes(payload);
        int chunk = blockBytes / intervalMs;
        for (int b = 0; b < blocks; b++)
        {
            for (int t = 0; t < intervalMs; t++)
            {
                sim.Sender.Write(payload.AsSpan(b * blockBytes + t * chunk, chunk), sim.Now);
                sim.Advance(1);
            }
        }
        sim.Sender.CompleteWrite(sim.Now);
        while (sim.Now < 6000 && !(sim.Eof && sim.Sender.UnackedBlockCount == 0)) sim.Advance(1);
        return (sim, payload, sim.Now);
    }

    // Deterministic virtual-RTT regression for the P6 FEC/BBR failure mode. Before the fix the
    // same 120-block, 120 ms RTT, 5% loss run emitted 11,226 repair symbols for 7,680 DATA
    // symbols (2.50x coded/payload wire with 20-byte headers), max 96 parity rows/block
    // (8,640 initial + 2,586 HARQ) and took 18,906 datagrams. The fixed path stays within the
    // configured parity budget and uses settled feedback only.
    [Fact]
    public void Rtt120_loss5_harq_stays_bounded_and_delivers_exact_bytes()
    {
        var (sim, payload, elapsed) = RunRtt120Loss5(blocks: 120, intervalMs: 10);
        long initial = sim.InitialParityPlanned;
        long appBytes = payload.Length;
        double wireOverApp = (double)sim.WireBytes / appBytes;
        string diag = $"elapsedMs={elapsed} deliveredBytes={sim.Received.Length} eof={sim.Eof} aborted={sim.Sender.IsAborted} unacked={sim.Sender.UnackedBlockCount} dataSymbols={sim.Sender.DataSymbolsSent} repairSymbols={sim.Sender.RepairSymbolsSent} initialPlanned={initial} initialSent={sim.Sender.InitialRepairSymbolsSent} harqExtra={sim.Sender.HarqRepairSymbolsSent} harqRounds={sim.Sender.HarqRounds} directRetransmits={sim.Sender.DirectRetransmits} directRounds={sim.Sender.DirectRetransmitRounds} reports={sim.ReportFramesSent} reportEntries={sim.ReportEntriesSent} controlFrames={sim.ControlFramesSent} maxParityObserved={sim.MaxParityObserved} maxParitySender={sim.Sender.MaxParitySentPerBlock} blocksDecoded={sim.Receiver.BlocksDecoded} datagramsSent={sim.DatagramsSent} datagramsDropped={sim.DatagramsDropped} wireBytes={sim.WireBytes} wireOverApp={wireOverApp:F4}";
        Assert.Equal(payload, sim.Received);
        Assert.True(sim.Eof, diag);
        Assert.False(sim.Sender.IsAborted, diag);
        Assert.Equal(0, sim.Sender.UnackedBlockCount);
        Assert.Equal(0L, sim.Sender.RetransmitExhaustionAborts);
        Assert.Equal(initial, sim.Sender.InitialRepairSymbolsSent);
        Assert.InRange(sim.Sender.MaxParitySentPerBlock, 1, 80);
        Assert.Equal(sim.Sender.MaxParitySentPerBlock, sim.MaxParityObserved);
        Assert.True(sim.Sender.HarqRepairSymbolsSent <= sim.Sender.DataSymbolsSent / 20, diag);
        Assert.True(sim.Sender.RepairSymbolsSent * 4 <= sim.Sender.DataSymbolsSent, diag);
        Assert.True(wireOverApp <= 1.30, diag);
        Assert.Equal(0L, sim.Receiver.MalformedDrops);
        Assert.False(sim.Receiver.ProtocolViolation);
    }
}

