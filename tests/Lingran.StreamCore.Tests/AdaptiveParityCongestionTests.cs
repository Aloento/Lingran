using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class AdaptiveParityCongestionTests
{
    private sealed class StubController : IRateController
    {
        public bool CongestionSignaled { get; set; }
        public double PacingRateBps => 8_000_000_000.0;
        public double SrttMs => 120.0;
        public bool IsHighRateRegime => false;
        public RateControlState State => RateControlState.Startup;
        public void OnBandwidthSample(long nowUs, double bitsPerSecond) { }
        public void OnDeliveryCounters(long nowUs, uint receivedPackets) { }
        public void OnSentCounters(long nowUs, long sentPackets) { }
        public void OnRttSample(long nowUs, long rttUs) { }
        public void AddLossSample(long nowUs, long sentPackets, long lostPackets, bool highRate) { }
        public void OnRound(long nowUs) { }
        public void OnApplicationLimited(long nowUs, bool applicationLimited) { }
    }

    [Fact]
    public void CongestionSignaled_SuppressesAdaptiveParityExpansion_WithoutBlockingZeroLossDecay()
    {
        ProtocolConfig MakeConfig(bool suppress) => TestSupport.DirectConfig(
            symbolBytes: 100, symbolCount: 64, baseRows: 8, extraRows: 2, tailFlushMs: 1,
            adaptiveParity: true, adaptiveInitialLossEstimate: 0.05, adaptiveBlockFailureTarget: 0.02,
            adaptiveMidLossMaxBaseRows: 20, adaptiveParitySuppressCongestionExpansion: suppress,
            adaptiveMinDeltaPackets: 1, adaptiveLossEwmaAlpha: 0.50);
        ProtocolConfig cfg = MakeConfig(suppress: true);
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var sendRing = new ByteRingBuffer(cfg.MaxSendBufferBytes);
        var recvRing = new ByteRingBuffer(cfg.MaxReceiveBufferBytes);
        var controller = new StubController { CongestionSignaled = true };
        var sender = new StreamSender(cfg, sendRing, controller, new StreamCoreSessionContext(id, StreamCoreRole.Initiator));
        var receiver = new StreamReceiver(cfg, recvRing, new StreamCoreSessionContext(id, StreamCoreRole.Responder));
        byte[] payload = TestSupport.MakePattern(41, 10 * 100);
        sendRing.Write(payload);
        double initialEwma = sender.AdaptiveLossEwma;
        int initialRows = sender.CurrentBaseParityRows;
        Assert.True(initialRows > 0);
        TestSupport.PumpOnce(sender, receiver, cfg, 0,
            drop: _ => false);
        TestSupport.PumpOnce(sender, receiver, cfg, 5_000, drop: LossyBlockZero);
        TestSupport.PumpOnce(sender, receiver, cfg, 10_000);
        Assert.Equal(initialEwma, sender.AdaptiveLossEwma, 12);
        Assert.Equal(initialRows, sender.CurrentBaseParityRows);

        ProtocolConfig unguardedCfg = MakeConfig(suppress: false);
        var sendRing2 = new ByteRingBuffer(unguardedCfg.MaxSendBufferBytes);
        var recvRing2 = new ByteRingBuffer(unguardedCfg.MaxReceiveBufferBytes);
        var controller2 = new StubController { CongestionSignaled = true };
        var sender2 = new StreamSender(unguardedCfg, sendRing2, controller2, new StreamCoreSessionContext(id, StreamCoreRole.Initiator));
        var receiver2 = new StreamReceiver(unguardedCfg, recvRing2, new StreamCoreSessionContext(id, StreamCoreRole.Responder));
        sendRing2.Write(payload);
        TestSupport.PumpOnce(sender2, receiver2, unguardedCfg, 0,
            drop: _ => false);
        TestSupport.PumpOnce(sender2, receiver2, unguardedCfg, 5_000, drop: LossyBlockZero);
        TestSupport.PumpOnce(sender2, receiver2, unguardedCfg, 10_000);
        Assert.True(sender2.AdaptiveLossEwma > initialEwma);
        Assert.True(sender2.CurrentBaseParityRows > initialRows);
    }

    private static bool LossyBlockZero(OutgoingPacket packet)
        => packet.Kind == StreamCorePacketKind.Data && packet.BlockId == 0 && packet.SymbolIndex < 4;
}
