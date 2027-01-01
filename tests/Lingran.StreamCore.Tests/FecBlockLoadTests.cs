using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

/// <summary>Regression coverage for the zero-fill-free block seal path (<see cref="OwnFecBlock.LoadPending"/>).</summary>
public sealed class FecBlockLoadTests
{
    [Fact]
    public void LoadPending_into_reused_partial_block_matches_fresh_block_and_zeroes_padding_and_unused_symbols()
    {
        const int k = 16, r = 6, symbolBytes = 100; // Stride = 128
        var reused = new OwnFecBlock(k, r, symbolBytes);
        Array.Fill(reused.Data, (byte)0xA5);
        Array.Fill(reused.Parity, (byte)0x5A);
        byte[] pending = TestSupport.MakePattern(11, 5 * symbolBytes + 37);
        reused.LoadPending(pending, 6);
        var fresh = new OwnFecBlock(k, r, symbolBytes);
        fresh.LoadPending(pending, 6);
        Assert.Equal(fresh.Data, reused.Data);
        for (int i = 0; i < 6; i++)
        {
            int length = i < 5 ? symbolBytes : 37;
            int offset = i * reused.Stride;
            Assert.Equal(pending.AsSpan(i * symbolBytes, length).ToArray(), reused.Data.AsSpan(offset, length).ToArray());
            Assert.All(reused.Data.AsSpan(offset + length, reused.Stride - length).ToArray(), b => Assert.Equal(0, b));
        }
        Assert.All(reused.Data.AsSpan(6 * reused.Stride, (k - 6) * reused.Stride).ToArray(), b => Assert.Equal(0, b));
        reused.EncodeBatch();
        fresh.EncodeBatch();
        Assert.Equal(fresh.Parity, reused.Parity);
    }

    [Fact]
    public void LoadPending_full_block_reuse_reencodes_identically_to_fresh_block()
    {
        const int k = 8, r = 4, symbolBytes = 1400; // Stride = 1408: 8 bytes of tail padding per symbol
        var reused = new OwnFecBlock(k, r, symbolBytes);
        reused.LoadPending(TestSupport.MakePattern(1, k * symbolBytes), k);
        reused.EncodeBatch();
        byte[] second = TestSupport.MakePattern(2, k * symbolBytes);
        reused.LoadPending(second, k);
        reused.EncodeBatch();
        var fresh = new OwnFecBlock(k, r, symbolBytes);
        fresh.LoadPending(second, k);
        fresh.EncodeBatch();
        Assert.Equal(fresh.Data, reused.Data);
        Assert.Equal(fresh.Parity, reused.Parity);
        for (int i = 0; i < k; i++)
            Assert.All(reused.Data.AsSpan(i * reused.Stride + symbolBytes, reused.Stride - symbolBytes).ToArray(), b => Assert.Equal(0, b));
    }

    [Fact]
    public void LoadPending_rejects_out_of_range_arguments_and_accepts_single_bytes()
    {
        var block = new OwnFecBlock(4, 2, 64);
        Assert.Throws<ArgumentOutOfRangeException>(() => block.LoadPending(new byte[64], 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => block.LoadPending(ReadOnlySpan<byte>.Empty, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => block.LoadPending(new byte[5 * 64], 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => block.LoadPending(new byte[64], 5));
        block.LoadPending([0x7F], 1);
        Assert.Equal(0x7F, block.Data[0]);
        Assert.All(block.Data.AsSpan(1, 4 * block.Stride - 1).ToArray(), b => Assert.Equal(0, b));
    }
}
