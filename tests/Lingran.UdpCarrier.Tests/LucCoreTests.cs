using System.Collections.Generic;
using System.Linq;

namespace Lingran.UdpCarrier.Tests;

public sealed class LucCoreTests
{
    private static readonly byte[] PskA = System.Text.Encoding.ASCII.GetBytes("luc1-unit-test-secret-token-AAAA");
    private static readonly byte[] PskB = System.Text.Encoding.ASCII.GetBytes("luc1-unit-test-secret-token-BBBB");

    internal static LucCarrierOptions MakeOptions(bool client, byte[]? psk = null, Func<LucFlowOpenRequest, LucFlowOpenStatus>? authorizer = null, bool useAead = true, uint rekeyThreshold = 0x20000000U, long rekeyRetransmitUs = 20_000, long idleTimeoutUs = 120_000_000, long pingIntervalUs = 500_000)
    {
        return new LucCarrierOptions
        {
            Psk = psk ?? PskA,
            UseAead = useAead,
            RekeyThresholdPackets = rekeyThreshold,
            RekeyRetransmitUs = rekeyRetransmitUs,
            IdleTimeoutUs = idleTimeoutUs,
            PingIntervalUs = pingIntervalUs,
            ClientSessionId = client ? 0x12345678U : 0U,
            FixedClientNonce = client ? 0x0102030405060708UL : null,
            FixedServerNonce = client ? null : 0x1112131415161718UL,
            Authorizer = client ? null : (authorizer ?? (static _ => LucFlowOpenStatus.Ok)),
            HandshakeRetransmitUs = 100_000,
            ControlRetransmitUs = 50_000,
            FeedbackMinIntervalUs = 20_000,
            InitialRateMbps = 100,
            MinCwndBytes = 256 * 1024,
        };
    }

    /// <summary>In-process virtual wire used to exercise handshake/auth/admission paths without a network.</summary>
    internal sealed class TestWire
    {
        private readonly List<(byte[] Packet, long DueUs, int Target)> _events = new();
        private readonly long _delayUs;
        public readonly LucSession Client;
        public readonly LucSession Server;
        public long NowUs { get; private set; } = 1_000_000;
        public long ClientBytesSent, ServerBytesSent;
        public bool TamperNextClientData, DuplicateNextClientData;
        public double MaxServerPerClientBytesBeforeEstablished;
        public Func<byte[], bool>? DropClientPacket, DropServerPacket;
        public readonly List<byte[]> CapturedClientData = new();
        public readonly List<byte[]> CapturedServerData = new();

        public TestWire(Func<bool, LucCarrierOptions> build, long delayUs = 10_000)
        {
            _delayUs = delayUs;
            Client = new LucSession(true, build(true), SendFromClient, NowUs);
            Server = new LucSession(false, build(false), SendFromServer, NowUs);
            Client.Start(NowUs);
        }

        private void SendFromClient(ReadOnlySpan<byte> packet, long nowUs)
        {
            byte[] copy = packet.ToArray();
            ClientBytesSent += copy.Length;
            int type = copy[0] & 0x0F;
            if (type == (int)LucFrameType.Data)
            {
                if (TamperNextClientData) { TamperNextClientData = false; copy[copy.Length - 1] ^= 0x5A; }
                if (DuplicateNextClientData) { DuplicateNextClientData = false; _events.Add(((byte[])copy.Clone(), nowUs + _delayUs + 1, 1)); }
                CapturedClientData.Add((byte[])copy.Clone());
            }
            if (DropClientPacket?.Invoke(copy) == true) return;
            _events.Add((copy, nowUs + _delayUs, 1));
        }

        private void SendFromServer(ReadOnlySpan<byte> packet, long nowUs)
        {
            byte[] copy = packet.ToArray();
            ServerBytesSent += copy.Length;
            int type = copy[0] & 0x0F;
            if (type == (int)LucFrameType.Data || type == (int)LucFrameType.Fin) CapturedServerData.Add((byte[])copy.Clone());
            if (DropServerPacket?.Invoke(copy) == true) return;
            _events.Add((copy, nowUs + _delayUs, 0));
        }

        public void Pump(long durationUs, int maxSteps = 2_000_000)
        {
            long end = NowUs + durationUs;
            int guard = 0;
            while (guard++ < maxSteps)
            {
                long next = end;
                foreach ((byte[] _, long due, int _) in _events) if (due < next) next = due;
                long dc = Client.NextDueUs(NowUs);
                if (dc >= 0) next = Math.Min(next, Math.Max(NowUs, dc));
                long ds = Server.NextDueUs(NowUs);
                if (ds >= 0) next = Math.Min(next, Math.Max(NowUs, ds));
                if (next > NowUs) NowUs = Math.Min(next, end);
                for (int i = 0; i < _events.Count;)
                {
                    if (_events[i].DueUs <= NowUs)
                    {
                        (byte[] pkt, long _, int target) = _events[i];
                        _events.RemoveAt(i);
                        if (target == 1) Server.OnPacket(pkt, NowUs); else Client.OnPacket(pkt, NowUs);
                    }
                    else i++;
                }
                Client.Tick(NowUs);
                Server.Tick(NowUs);
                if (!Server.IsEstablished && ClientBytesSent > 0)
                {
                    double ratio = (double)ServerBytesSent / ClientBytesSent;
                    if (ratio > MaxServerPerClientBytesBeforeEstablished) MaxServerPerClientBytesBeforeEstablished = ratio;
                }
                if (NowUs >= end && !_events.Any(e => e.DueUs <= end)) break;
            }
        }

        public uint OpenFlow(LucFlowKind kind = LucFlowKind.Datagram)
        {
            uint flowId = 0;
            for (int i = 0; i < 200 && flowId == 0; i++)
            {
                Pump(20_000);
                if (Client.IsEstablished && Client.TryOpenFlow(kind, out uint opened, NowUs)) flowId = opened;
            }
            for (int i = 0; i < 200 && flowId != 0 && !Client.IsFlowOpen(flowId); i++) Pump(20_000);
            return flowId;
        }
    }

    [Fact]
    public void Fec_EncodeDecode_RecoversUpToParitySymbols()
    {
        const int blockK = 16, r = 4, symbolBytes = 64;
        byte[] data = new byte[blockK * symbolBytes];
        for (int i = 0; i < data.Length; i++) data[i] = (byte)(i * 37 + 11);
        byte[] original = (byte[])data.Clone();
        byte[] parity = new byte[r * symbolBytes];
        LucFec.Encode(blockK, r, symbolBytes, data, parity);
        int[] erased = { 0, 3, 7, 15 };
        ulong mask = (1UL << blockK) - 1;
        foreach (int index in erased) { mask &= ~(1UL << index); Array.Clear(data, index * symbolBytes, symbolBytes); }
        byte[] workspace = new byte[blockK * symbolBytes * 2];
        int[] rows = { 0, 1, 2, 3 };
        bool ok = LucFec.TryDecode(blockK, symbolBytes, data, mask, parity, rows, r, workspace, out int recovered);
        Assert.True(ok);
        Assert.Equal(r, recovered);
        Assert.Equal(original, data);
    }

    [Fact]
    public void Fec_Policy_ZeroLossSendsNoParity_AndLossAddsBoundedParity()
    {
        Assert.Equal(0, LucFec.ChooseParity(64, 0.0, 0.002, 32, 0.5));
        int r = LucFec.ChooseParity(64, 0.05, 0.002, 32, 0.5);
        Assert.InRange(r, 5, 20);
        Assert.True(LucFec.BlockFailureProbability(64, r, 0.05) < 0.01);
        Assert.Equal(32, LucFec.ChooseParity(64, 0.60, 0.002, 32, 0.5));
    }

    [Fact]
    public void Crypto_HandshakeTags_DependOnPsk()
    {
        byte[] a = LucHandshakeCrypto.HelloTag(PskA, 0x12345678U, 0x0102030405060708UL, 1102, 64);
        byte[] a2 = LucHandshakeCrypto.HelloTag(PskA, 0x12345678U, 0x0102030405060708UL, 1102, 64);
        byte[] b = LucHandshakeCrypto.HelloTag(PskB, 0x12345678U, 0x0102030405060708UL, 1102, 64);
        Assert.Equal(a, a2);
        Assert.NotEqual(a, b);
        Assert.False(LucHandshakeCrypto.TagEquals(a, b));
    }

    [Fact]
    public void Handshake_ValidPsk_EstablishesAndOpensFlow()
    {
        var wire = new TestWire(c => MakeOptions(c));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        Assert.True(wire.Client.IsEstablished);
        Assert.True(wire.Server.IsEstablished);
        Assert.True(wire.Client.IsFlowOpen(flowId));
        Assert.True(wire.Server.IsFlowOpen(flowId));
        Assert.True(wire.Client.Stats.HandshakeCompleted);
        Assert.True(wire.Server.Stats.HandshakeCompleted);
    }

    [Fact]
    public void Handshake_WrongPsk_DoesNotEstablish()
    {
        var wire = new TestWire(c => MakeOptions(c, psk: c ? PskA : PskB));
        wire.Pump(1_000_000);
        Assert.False(wire.Client.IsEstablished);
        Assert.False(wire.Server.IsEstablished);
        Assert.False(wire.Client.Stats.HandshakeCompleted);
        Assert.True(wire.Server.Stats.AuthFailures > 0 || wire.Server.Stats.PacketsDroppedAuth > 0 || wire.Client.Stats.AuthFailures > 0);
    }

    [Fact]
    public void Authorizer_Deny_RejectsFlowOpen()
    {
        var wire = new TestWire(c => MakeOptions(c, authorizer: static _ => LucFlowOpenStatus.Denied));
        uint flowId = 0;
        for (int i = 0; i < 200 && flowId == 0; i++)
        {
            wire.Pump(20_000);
            if (wire.Client.IsEstablished) wire.Client.TryOpenFlow(LucFlowKind.Datagram, out flowId, wire.NowUs);
        }
        Assert.NotEqual(0U, flowId);
        LucFlowOpenStatus? failed = null;
        wire.Client.FlowOpenFailed = (_, status) => failed = status;
        for (int i = 0; i < 100 && failed == null; i++) wire.Pump(20_000);
        Assert.Equal(LucFlowOpenStatus.Denied, failed);
        Assert.False(wire.Client.IsFlowOpen(flowId));
        Assert.True(wire.Server.Stats.FlowsRejected >= 1);
    }

    [Fact]
    public void Handshake_PreConfirmServerBytes_StayWithinAntiAmplificationFactor()
    {
        var wire = new TestWire(c => MakeOptions(c));
        wire.Pump(25_000);
        Assert.False(wire.Server.IsEstablished);
        Assert.True(wire.ServerBytesSent > 0);
        Assert.True(wire.MaxServerPerClientBytesBeforeEstablished <= LucProtocol.AntiAmplificationFactor);
        wire.Pump(100_000);
        Assert.True(wire.Client.IsEstablished);
        Assert.True(wire.Server.IsEstablished);
    }

    [Fact]
    public void Aead_TamperedDatagram_IsRejectedAndLaterTrafficStillDelivered()
    {
        var wire = new TestWire(c => MakeOptions(c));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        var received = new List<byte[]>();
        wire.Server.UnitReceived = (_, payload) => received.Add(payload.ToArray());
        byte[] payload = new byte[1000];
        Array.Fill(payload, (byte)7);
        wire.TamperNextClientData = true;
        Assert.True(wire.Client.TrySendDatagram(flowId, payload, wire.NowUs));
        wire.Pump(400_000);
        Assert.True(wire.Server.Stats.PacketsDroppedAuth >= 1);
        Assert.Empty(received);
        Array.Fill(payload, (byte)9);
        Assert.True(wire.Client.TrySendDatagram(flowId, payload, wire.NowUs));
        wire.Pump(400_000);
        Assert.Single(received);
        Assert.Equal(payload, received[0]);
    }

    [Fact]
    public void Aead_ReplayedDatagram_IsRejectedByReplayWindow()
    {
        var wire = new TestWire(c => MakeOptions(c));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        int received = 0;
        wire.Server.UnitReceived = (_, payload) => { if (payload.Length == 1000) received++; };
        byte[] payload = new byte[1000];
        Array.Fill(payload, (byte)3);
        wire.DuplicateNextClientData = true;
        Assert.True(wire.Client.TrySendDatagram(flowId, payload, wire.NowUs));
        wire.Pump(600_000);
        Assert.True(wire.Server.Stats.PacketsDroppedReplay >= 1);
        Assert.Equal(1, received);
    }

    [Fact]
    public void NullProtector_HandshakeAndDatagramWork_ForExplicitTestMode()
    {
        var wire = new TestWire(c => MakeOptions(c, useAead: false));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        int received = 0;
        wire.Server.UnitReceived = (_, payload) => received++;
        byte[] payload = new byte[1100];
        Assert.True(wire.Client.TrySendDatagram(flowId, payload, wire.NowUs));
        wire.Pump(400_000);
        Assert.Equal(1, received);
    }
}
