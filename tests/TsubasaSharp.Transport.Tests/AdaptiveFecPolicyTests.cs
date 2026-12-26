using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class AdaptiveFecPolicyTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static InboundFecStats Stats(double loss, int lossSymbols, ulong expected, ulong arrived, ulong rebuilt, double peerK, ulong symbolsArrived)
        => new(loss, lossSymbols, expected, arrived, rebuilt, peerK, symbolsArrived);

    [Fact]
    public void WilsonUpper_And_RepairsFor_SizeForTheTail()
    {
        double p = AdaptiveFecController.WilsonUpper(0.10, 384, 1.645);
        Assert.InRange(p, 0.12, 0.14);
        var controller = new AdaptiveFecController(new AdaptiveFecOptions(), 16, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        int r = controller.RepairsFor(p, 16);
        Assert.InRange(r, 7, 10);
        Assert.True(AdaptiveFecController.ResidualLoss(p, 16, r) <= 1e-3);
        Assert.True(AdaptiveFecController.ResidualLoss(p, 16, r - 1) > 1e-3);
        Assert.Equal(1, controller.RepairsFor(0, 16));
        // A thin sample is raised to the top of its interval: ten symbols would otherwise ask for too little.
        double thin = AdaptiveFecController.WilsonUpper(0.10, 10, 1.645);
        Assert.True(thin > 0.3);
        Assert.True(controller.RepairsFor(thin, 16) > r);
    }

    [Fact]
    public void Controller_SizesFromAFullSample_NotFromAThinOne()
    {
        var controller = new AdaptiveFecController(new AdaptiveFecOptions(), 16, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        Assert.Null(controller.Tick(T0, Stats(0.10, 20, 20, 18, 0, 16, 20)));
        Assert.Null(controller.Tick(T0.AddMilliseconds(100), Stats(0.10, 30, 30, 27, 0, 16, 30)));
        FecDeclarationUpdate? update = controller.Tick(T0.AddMilliseconds(400), Stats(0.10, 400, 400, 360, 0, 16, 400));
        Assert.NotNull(update);
        Assert.InRange(update!.Value.Redundancy, 7, 10);
        Assert.Equal((byte)FieldCodec.FecFlagHarq, update.Value.Flags);
        Assert.InRange(update.Value.LossPpm, 95_000, 105_000);
        // The same decision is not declared twice while no new symbols arrive.
        Assert.Null(controller.Tick(T0.AddMilliseconds(2500), Stats(0.10, 400, 400, 360, 0, 16, 400)));
    }

    [Fact]
    public void Controller_EarnsRestOnACleanPath_AndGivesItUpAtTheNextLoss()
    {
        var controller = new AdaptiveFecController(new AdaptiveFecOptions(), 16, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        ulong s = 384;
        FecDeclarationUpdate? first = controller.Tick(T0, Stats(0, (int)s, s, s, 0, 16, s));
        Assert.NotNull(first);
        Assert.Equal(1, first!.Value.Redundancy);
        // A full clean sample is still sized by its upper bound, which asks for the least redundancy.
        Assert.Equal((byte)FieldCodec.FecFlagHarq, first.Value.Flags);
        FecDeclarationUpdate? rest = first;
        for (int i = 1; i <= 12 && (rest == null || (rest.Value.Flags & FieldCodec.FecFlagRest) == 0); i++)
        {
            s += 1000;
            rest = controller.Tick(T0.AddSeconds(i * 2), Stats(0, (int)s, s, s, 0, 16, s));
        }
        Assert.NotNull(rest);
        Assert.Equal((byte)(FieldCodec.FecFlagHarq | FieldCodec.FecFlagRest), rest!.Value.Flags);
        Assert.Equal(1, rest.Value.Redundancy);
        Assert.Equal(AdaptiveFecController.CalmRestLevel, controller.Level);

        // One missing source ends the calm; the declaration is sized from the loss sample again.
        s += 400;
        FecDeclarationUpdate? afterLoss = controller.Tick(T0.AddSeconds(30), Stats(0.10, 400, s + 16, s, 0, 16, s + 16));
        Assert.NotNull(afterLoss);
        Assert.Equal(0, afterLoss!.Value.Flags & (FieldCodec.FecFlagRest | FieldCodec.FecFlagWide | FieldCodec.FecFlagKeep));
        Assert.InRange(afterLoss.Value.Redundancy, 7, 10);
    }

    [Fact]
    public void Controller_StartsCalmOver_WhenCountersRestart()
    {
        var controller = new AdaptiveFecController(new AdaptiveFecOptions(), 16, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        controller.Tick(T0, Stats(0, 384, 384, 384, 0, 16, 384));
        ulong s = 38384;
        for (int i = 1; i <= 30; i++) controller.Tick(T0.AddSeconds(i * 2), Stats(0, 1000 + i, s, s, 0, 16, s));
        Assert.Equal(AdaptiveFecController.CalmRestLevel, controller.Level);
        // Another session's counters begin at zero: the calm is given up without throwing.
        FecDeclarationUpdate? after = controller.Tick(T0.AddSeconds(70), Stats(0.10, 400, 400, 360, 0, 16, 400));
        Assert.NotNull(after);
        Assert.InRange(after!.Value.Redundancy, 7, 10);
    }

    [Fact]
    public void Receiver_ReportsInboundLoss_AndRebuiltCountersAfterSolving()
    {
        var sender = new FecSender(8, 2, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        byte[][] payloads = Enumerable.Range(0, 8).Select(i => new byte[] { (byte)i, 0x45, 1, 2, 3 }).ToArray();
        var repairs = new List<FecRepairItem>();
        for (int i = 0; i < 8; i++) repairs.AddRange(sender.AddSource(payloads[i], T0, out _, out _));
        Assert.Equal(2, repairs.Count);
        var receiver = new FecReceiver(harqEnabled: true);
        var delivered = new List<byte[]>();
        for (int i = 0; i < 8; i++)
        {
            if (i == 3) continue;
            receiver.HandleSource(0, i, payloads[i], T0, delivered.Add);
        }
        foreach (FecRepairItem item in repairs) receiver.HandleRepair(item.Generation, item.K, item.E, item.Seed, item.Coded, T0, delivered.Add);
        Assert.Equal(1, receiver.Recovered);
        Assert.Contains(delivered, p => p.SequenceEqual(payloads[3]));
        Assert.Equal(0UL, receiver.InboundStats.ExpectedSymbols); // held until the rebuild grace has passed
        receiver.Tick(T0.AddMilliseconds(300), TimeSpan.FromMilliseconds(60));
        InboundFecStats stats = receiver.InboundStats;
        Assert.Equal(8UL, stats.ExpectedSymbols);
        Assert.Equal(7UL, stats.ArrivedSymbols);
        Assert.Equal(1UL, stats.RebuiltSymbols);
        Assert.Equal(8, stats.LossSymbols);
        Assert.InRange(stats.Loss, 0.10, 0.14);
        Assert.InRange(stats.PeerGeneration, 7.5, 8.5);
        Assert.Equal(8UL, stats.SymbolsArrived); // 7 sources and the one repair that arrived before the solve
    }

    [Fact]
    public void Sender_HarqAnswersSpendOnlyEarnedTokens()
    {
        var sender = new FecSender(4, 2, TimeSpan.FromMilliseconds(25), harqEnabled: true, harqBurst: 4, harqShare: 0.5);
        byte[] payload = new byte[16];
        for (int g = 0; g < 2; g++)
            for (int i = 0; i < 4; i++) sender.AddSource(payload, T0, out _, out _);
        List<FecRepairItem> first = sender.AnswerNack(new[] { new NackEntry(1, 0, 0) }, T0);
        Assert.Equal(4, first.Count);
        Assert.Empty(sender.AnswerNack(new[] { new NackEntry(0, 0, 0) }, T0)); // budget spent
        for (int g = 2; g < 4; g++)
            for (int i = 0; i < 4; i++) sender.AddSource(payload, T0, out _, out _);
        List<FecRepairItem> again = sender.AnswerNack(new[] { new NackEntry(0, 2, 0) }, T0);
        Assert.Equal(2, again.Count);
        // A repeated copy of a request already answered costs nothing.
        Assert.Empty(sender.AnswerNack(new[] { new NackEntry(0, 2, 0) }, T0));
    }

    [Fact]
    public void Sender_RestingPathSendsPlainUntilTrafficIsBusy_ThenWidens()
    {
        var sender = new FecSender(16, 1, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        sender.ApplyPeerFecDeclaration(1, true, keep: false, rest: true, wide: false);
        Assert.True(sender.PeerResting);
        Assert.True(sender.PeerWide);
        DateTime t = T0;
        sender.AddSource(new byte[10], t, out _, out _, out bool plain);
        Assert.True(plain);
        Assert.Equal(0, sender.Pending);
        bool widened = false;
        for (int i = 0; i < 200; i++)
        {
            t = t.AddMilliseconds(1);
            sender.AddSource(new byte[10], t, out _, out _, out _);
            if (sender.Pending > 16) { widened = true; break; }
        }
        Assert.True(widened);
        int pending = sender.Pending;
        List<FecRepairItem> flushed = sender.Tick(t.AddMilliseconds(30));
        Assert.Single(flushed);
        Assert.Equal((ushort)pending, flushed[0].K);
        Assert.Equal(0, flushed[0].Ordinal);
    }

    [Fact]
    public void FecDeclaration_CarriesVersionLossAndFlags()
    {
        byte[] value = FieldCodec.BuildFecValue(7, 105_000, (byte)(FieldCodec.FecFlagHarq | FieldCodec.FecFlagWide), version: 3);
        Assert.True(FieldCodec.TryGetVersioned(value, out ushort version, out _));
        Assert.Equal((ushort)3, version);
        Assert.True(FieldCodec.TryParseFec(value, out int redundancy, out int lossPpm, out byte flags));
        Assert.Equal(7, redundancy);
        Assert.InRange(lossPpm, 104_900, 105_100);
        Assert.Equal((byte)(FieldCodec.FecFlagHarq | FieldCodec.FecFlagWide), flags);
        Assert.Equal((ushort)0, FieldCodec.LossPpmToQ16(0));
        Assert.Equal((ushort)0xFFFF, FieldCodec.LossPpmToQ16(1_000_000));
    }
}
