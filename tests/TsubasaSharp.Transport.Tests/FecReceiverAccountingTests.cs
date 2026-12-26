using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class FecReceiverAccountingTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static (FecSender Sender, FecRepairItem[] Repairs, byte[][] Payloads) FullGeneration()
    {
        var sender = new FecSender(4, 2, TimeSpan.FromMilliseconds(25), harqEnabled: true);
        byte[][] payloads = Enumerable.Range(0, 4).Select(i => new byte[] { (byte)i, (byte)(i + 10), (byte)(i + 20) }).ToArray();
        var repairs = new List<FecRepairItem>();
        for (int i = 0; i < payloads.Length; i++)
            repairs.AddRange(sender.AddSource(payloads[i], T0, out _, out _));
        Assert.Equal(2, repairs.Count);
        return (sender, repairs.ToArray(), payloads);
    }

    [Fact]
    public void Receiver_KeepsAGraceWindow_WhenManyNewerGenerationsPushTheCap()
    {
        (_, FecRepairItem[] repairs, byte[][] payloads) = FullGeneration();
        var receiver = new FecReceiver(harqEnabled: true);
        var delivered = new List<byte[]>();
        receiver.HandleSource(0, 0, payloads[0], T0, delivered.Add);
        receiver.HandleSource(0, 2, payloads[2], T0, delivered.Add);
        receiver.HandleSource(0, 3, payloads[3], T0, delivered.Add);
        receiver.HandleRepair(0, repairs[0].K, repairs[0].E, repairs[0].Seed, repairs[0].Coded, T0, delivered.Add);
        Assert.Equal(1, receiver.Recovered);
        Assert.Equal(0UL, receiver.InboundStats.ExpectedSymbols); // still inside the grace window

        // More than the 128 live generations the receiver keeps, all within the grace window.
        for (uint id = 1; id <= 160; id++)
        {
            DateTime at = T0.AddMilliseconds(1 + id / 16);
            for (int index = 0; index < 4; index++)
                receiver.HandleSource(id, index, new byte[] { (byte)id, (byte)index }, at, _ => { });
        }

        receiver.HandleSource(0, 1, payloads[1], T0.AddMilliseconds(20), delivered.Add);
        InboundFecStats stats = receiver.InboundStats;
        Assert.Equal(4UL, stats.ExpectedSymbols);
        Assert.Equal(4UL, stats.ArrivedSymbols);
        Assert.Equal(0, receiver.Loss);
    }

    [Fact]
    public void Receiver_CountsARealLoss_WhenALateSourceNeverArrives()
    {
        (_, FecRepairItem[] repairs, byte[][] payloads) = FullGeneration();
        var receiver = new FecReceiver(harqEnabled: true);
        var delivered = new List<byte[]>();
        receiver.HandleSource(0, 0, payloads[0], T0, delivered.Add);
        receiver.HandleSource(0, 2, payloads[2], T0, delivered.Add);
        receiver.HandleSource(0, 3, payloads[3], T0, delivered.Add);
        receiver.HandleRepair(0, repairs[0].K, repairs[0].E, repairs[0].Seed, repairs[0].Coded, T0, delivered.Add);
        Assert.Equal(1, receiver.Recovered);
        Assert.Equal(0UL, receiver.InboundStats.ExpectedSymbols);

        receiver.Tick(T0.AddMilliseconds(250), TimeSpan.FromMilliseconds(60));
        InboundFecStats stats = receiver.InboundStats;
        Assert.Equal(4UL, stats.ExpectedSymbols);
        Assert.Equal(3UL, stats.ArrivedSymbols);
        Assert.True(receiver.Loss > 0.2);
    }

    [Fact]
    public void Receiver_DoesNotBuildADecoder_WhenEverySourceIsAlreadyHere()
    {
        (_, FecRepairItem[] repairs, byte[][] payloads) = FullGeneration();
        var receiver = new FecReceiver(harqEnabled: true);
        var delivered = new List<byte[]>();
        for (int i = 0; i < payloads.Length; i++) receiver.HandleSource(0, i, payloads[i], T0, delivered.Add);
        Assert.Equal(4, delivered.Count);
        Assert.Equal(0, receiver.Recovered);
        receiver.HandleRepair(0, repairs[0].K, repairs[0].E, repairs[0].Seed, repairs[0].Coded, T0, delivered.Add);
        receiver.HandleRepair(0, repairs[1].K, repairs[1].E, repairs[1].Seed, repairs[1].Coded, T0, delivered.Add);
        Assert.Equal(0, receiver.Recovered);
        Assert.Equal(0, receiver.DecoderCreations);
        Assert.Equal(4, delivered.Count);
        InboundFecStats stats = receiver.InboundStats;
        Assert.Equal(4UL, stats.ExpectedSymbols);
        Assert.Equal(4UL, stats.ArrivedSymbols);
        Assert.Equal(0, receiver.Loss);
    }
}