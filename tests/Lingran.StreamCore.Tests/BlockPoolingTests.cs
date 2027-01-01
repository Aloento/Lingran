using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

/// <summary>Regression coverage for bounded OwnFecBlock reuse in the sender and receiver.</summary>
public sealed class BlockPoolingTests
{
    [Fact]
    public void Lossless_many_blocks_reuse_pooled_blocks_with_bounded_retention()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, flowWindowBytes: 1 << 20);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] payload = TestSupport.MakePattern(91, 400_000);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        TestSupport.PumpUntil(sender, receiver, cfg, () => sender.IsFullyDelivered && receiver.OutputCompleted, maxIterations: 40000);
        Assert.Equal(payload, Drain(recvRing));
        Assert.True(receiver.DeliveredBlocks >= 480, $"delivered={receiver.DeliveredBlocks}");
        // 500 blocks were sealed/delivered; pooling must keep fresh allocations far below one per block.
        Assert.InRange(sender.BlocksAllocated, 1, 100);
        Assert.InRange(receiver.BlocksAllocated, 1, 100);
        Assert.InRange(sender.PooledBlocks, 0, 32);
        Assert.InRange(receiver.PooledBlocks, 0, 8);
    }

    [Fact]
    public void Lossy_many_blocks_with_fec_recovery_reuse_blocks_without_stale_symbols()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, flowWindowBytes: 1 << 20);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] payload = TestSupport.MakePattern(92, 400_000);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        int packetNo = 0;
        for (int i = 0; i < 60000 && !(sender.IsFullyDelivered && receiver.OutputCompleted); i++)
            TestSupport.PumpOnce(sender, receiver, cfg, (long)i * 3000, drop: p => { packetNo++; return p.Kind == StreamCorePacketKind.Data && packetNo % 17 == 0; });
        Assert.True(sender.IsFullyDelivered && receiver.OutputCompleted);
        Assert.True(receiver.BlocksRecoveredWithFec > 0);
        Assert.Equal(payload, Drain(recvRing));
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets);
        Assert.True(sender.BlocksAllocated < 150, $"sender allocated {sender.BlocksAllocated} blocks");
        Assert.True(receiver.BlocksAllocated < 150, $"receiver allocated {receiver.BlocksAllocated} blocks");
    }

    private static byte[] Drain(ByteRingBuffer ring)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        while (true)
        {
            int n = ring.Read(buf);
            if (n == 0) break;
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    [Fact]
    public void Reused_receiver_block_with_stale_symbols_recovers_missing_symbol_exactly()
    {
        // Block 0 fills the receiver pool with non-zero symbols. Block 1 is partial and loses its first data
        // symbol so FEC must recover it from parity; stale bytes from block 0 must not leak into the result.
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 4, baseRows: 2, extraRows: 1, flowWindowBytes: 1 << 20);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] payload = TestSupport.MakePattern(501, 4 * 100 + 150);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        int dataPackets = 0;
        TestSupport.PumpUntil(sender, receiver, cfg, () => sender.IsFullyDelivered && receiver.OutputCompleted,
            maxIterations: 4000,
            drop: p =>
            {
                if (p.Kind != StreamCorePacketKind.Data) return false;
                dataPackets++;
                return p.BlockId == 1 && p.SymbolIndex == 0;
            });
        Assert.Equal(1, receiver.BlocksAllocated);
        Assert.True(receiver.BlocksRecoveredWithFec >= 1);
        Assert.Equal(payload, Drain(recvRing));
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets);
    }
}
