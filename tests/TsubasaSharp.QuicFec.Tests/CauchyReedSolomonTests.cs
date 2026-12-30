namespace TsubasaSharp.QuicFec.Tests;

public sealed class CauchyReedSolomonTests
{
    private static byte[] EncodeReference(int k, int r, int symbolBytes, ReadOnlySpan<byte> data)
    {
        byte[] parity = new byte[r * symbolBytes];
        for (int row = 0; row < r; row++)
        {
            for (int i = 0; i < k; i++)
            {
                byte coefficient = CauchyReedSolomon.GetCoefficient(k, row, i);
                for (int b = 0; b < symbolBytes; b++)
                    parity[row * symbolBytes + b] ^= GaloisField256.Multiply(coefficient, data[i * symbolBytes + b]);
            }
        }
        return parity;
    }

    [Fact]
    public void Cauchy_coefficients_are_nonzero_and_distinct_per_row()
    {
        foreach (int k in new[] { 1, 8, 17, 64 })
        {
            for (int row = 0; row < 96; row++)
            {
                var seen = new HashSet<byte>();
                for (int i = 0; i < k; i++)
                {
                    byte coefficient = CauchyReedSolomon.GetCoefficient(k, row, i);
                    Assert.NotEqual(0, coefficient);
                    Assert.True(seen.Add(coefficient));
                }
            }
        }
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.GetCoefficient(0, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.GetCoefficient(65, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.GetCoefficient(64, 96, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.GetCoefficient(64, 0, 64));
    }

    [Fact]
    public void Shape_validation_rejects_out_of_range_inputs()
    {
        CauchyReedSolomon.ValidateShape(64, 96, 1400);
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.ValidateShape(0, 0, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.ValidateShape(65, 0, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.ValidateShape(64, 97, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.ValidateShape(64, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => CauchyReedSolomon.ValidateShape(64, 0, 1401));
        Assert.Throws<ArgumentException>(() => CauchyReedSolomon.Encode(4, 1, 64, new byte[255], new byte[64]));
        Assert.Throws<ArgumentException>(() => CauchyReedSolomon.Encode(4, 1, 64, new byte[256], new byte[63]));
    }

    [Theory]
    [InlineData(1, 0, 1)]
    [InlineData(1, 1, 64)]
    [InlineData(4, 2, 31)]
    [InlineData(17, 5, 33)]
    [InlineData(64, 1, 32)]
    [InlineData(64, 10, 1200)]
    [InlineData(64, 70, 137)]
    [InlineData(64, 96, 1400)]
    public void Encode_matches_independent_reference_and_repair_rows_append_consistently(int k, int r, int symbolBytes)
    {
        var random = new Random(k * 1000 + r * 10 + symbolBytes);
        byte[] data = new byte[k * symbolBytes];
        random.NextBytes(data);
        byte[] parity = new byte[Math.Max(1, r) * symbolBytes];
        CauchyReedSolomon.Encode(k, r, symbolBytes, data, parity);
        byte[] expected = EncodeReference(k, r, symbolBytes, data);
        Assert.Equal(expected, parity[..(r * symbolBytes)]);
        if (r == 0) Assert.All(parity, value => Assert.Equal(0, value));
        if (r >= 2)
        {
            byte[] firstTwo = new byte[2 * symbolBytes];
            CauchyReedSolomon.Encode(k, 2, symbolBytes, data, firstTwo);
            Assert.Equal(firstTwo, parity[..(2 * symbolBytes)]);
        }
    }

    private static void AssertDecodeSucceeds(int k, int r, int symbolBytes, int seed, int missingDataCount, int parityLostCount)
    {
        var random = new Random(seed);
        byte[] original = new byte[k * symbolBytes];
        random.NextBytes(original);
        byte[] parity = new byte[Math.Max(1, r) * symbolBytes];
        CauchyReedSolomon.Encode(k, r, symbolBytes, original, parity);

        byte[] receivedData = (byte[])original.Clone();
        ulong mask = 0;
        for (int i = 0; i < k; i++) mask |= 1UL << i;
        int[] dataIndices = Enumerable.Range(0, k).OrderBy(_ => random.Next()).ToArray();
        for (int i = 0; i < missingDataCount; i++)
        {
            int index = dataIndices[i];
            mask &= ~(1UL << index);
            random.NextBytes(receivedData.AsSpan(index * symbolBytes, symbolBytes));
        }

        int[] parityRowsAll = Enumerable.Range(0, r).OrderBy(_ => random.Next()).ToArray();
        int parityReceived = r - parityLostCount;
        int[] rows = parityRowsAll.Take(parityReceived).ToArray();
        byte[] receivedParity = new byte[Math.Max(1, parityReceived) * symbolBytes];
        for (int t = 0; t < parityReceived; t++)
            parity[(rows[t] * symbolBytes)..((rows[t] + 1) * symbolBytes)].CopyTo(receivedParity.AsSpan(t * symbolBytes, symbolBytes));
        byte[] workspace = new byte[Math.Max(1, missingDataCount) * symbolBytes];

        bool decoded = CauchyReedSolomon.TryDecode(k, symbolBytes, receivedData, mask, receivedParity, rows, parityReceived, workspace, out int recovered);
        Assert.True(decoded);
        Assert.Equal(missingDataCount, recovered);
        Assert.Equal(original, receivedData);
    }

    [Fact]
    public void Single_data_erasure_recovers_for_every_symbol_position()
    {
        const int k = 64;
        const int r = 10;
        const int symbolBytes = 137;
        var random = new Random(7);
        byte[] original = new byte[k * symbolBytes];
        random.NextBytes(original);
        byte[] parity = new byte[r * symbolBytes];
        CauchyReedSolomon.Encode(k, r, symbolBytes, original, parity);
        int[] rows = Enumerable.Range(0, r).ToArray();
        for (int missing = 0; missing < k; missing++)
        {
            byte[] received = (byte[])original.Clone();
            ulong mask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
            mask &= ~(1UL << missing);
            received.AsSpan(missing * symbolBytes, symbolBytes).Clear();
            Assert.True(CauchyReedSolomon.TryDecode(k, symbolBytes, received, mask, parity, rows, r, new byte[symbolBytes], out int recovered));
            Assert.Equal(1, recovered);
            Assert.Equal(original, received);
        }
    }

    [Fact]
    public void Random_erasure_patterns_up_to_the_repair_budget_recover()
    {
        int seed = 1000;
        foreach (var (k, r, symbolBytes) in new[] { (64, 10, 1200), (64, 96, 1400), (17, 5, 33), (4, 2, 31), (1, 1, 64) })
        {
            for (int trial = 0; trial < 12; trial++)
            {
                int missingData = trial % (Math.Min(k, r) + 1);
                int maxParityLost = r - missingData;
                int parityLost = maxParityLost == 0 ? 0 : (trial * 7) % (maxParityLost + 1);
                AssertDecodeSucceeds(k, r, symbolBytes, seed++, missingData, parityLost);
            }
            AssertDecodeSucceeds(k, r, symbolBytes, seed++, Math.Min(k, r), 0);
        }
    }

    [Fact]
    public void All_data_symbols_missing_recovers_from_sixty_four_parity_rows()
    {
        const int k = 64;
        const int r = 96;
        const int symbolBytes = 1400;
        var random = new Random(42);
        byte[] original = new byte[k * symbolBytes];
        random.NextBytes(original);
        byte[] parity = new byte[r * symbolBytes];
        CauchyReedSolomon.Encode(k, r, symbolBytes, original, parity);
        byte[] received = new byte[k * symbolBytes];
        int[] rows = Enumerable.Range(0, 64).Select(i => i * 3 % 96).OrderBy(_ => random.Next()).ToArray();
        if (rows.Distinct().Count() != 64) rows = Enumerable.Range(0, 64).ToArray();
        byte[] selected = new byte[64 * symbolBytes];
        for (int t = 0; t < 64; t++) parity[(rows[t] * symbolBytes)..((rows[t] + 1) * symbolBytes)].CopyTo(selected.AsSpan(t * symbolBytes, symbolBytes));
        Assert.True(CauchyReedSolomon.TryDecode(k, symbolBytes, received, 0UL, selected, rows, 64, new byte[64 * symbolBytes], out int recovered));
        Assert.Equal(64, recovered);
        Assert.Equal(original, received);
    }

    [Fact]
    public void Insufficient_duplicate_or_missing_workspace_fails_without_mutating_data()
    {
        const int k = 8;
        const int r = 4;
        const int symbolBytes = 64;
        var random = new Random(9);
        byte[] original = new byte[k * symbolBytes];
        random.NextBytes(original);
        byte[] parity = new byte[r * symbolBytes];
        CauchyReedSolomon.Encode(k, r, symbolBytes, original, parity);
        byte[] received = (byte[])original.Clone();
        received.AsSpan(0, 2 * symbolBytes).Clear();
        ulong mask = 0;
        for (int i = 2; i < k; i++) mask |= 1UL << i;
        int[] rows = [0, 1, 2, 3];
        byte[] workspace = new byte[2 * symbolBytes];

        byte[] snapshot = (byte[])received.Clone();
        Assert.False(CauchyReedSolomon.TryDecode(k, symbolBytes, received, mask, parity, rows, 1, workspace, out int recovered1));
        Assert.Equal(0, recovered1);
        Assert.Equal(snapshot, received);
        Assert.False(CauchyReedSolomon.TryDecode(k, symbolBytes, received, mask, parity, [0, 0], 2, workspace, out int recovered2));
        Assert.Equal(0, recovered2);
        Assert.Equal(snapshot, received);
        Assert.False(CauchyReedSolomon.TryDecode(k, symbolBytes, received, mask, parity, rows, 2, new byte[symbolBytes], out int recovered3));
        Assert.Equal(0, recovered3);
        Assert.Equal(snapshot, received);
        Assert.False(CauchyReedSolomon.TryDecode(k, symbolBytes, received, 1UL << k, [], [], 0, workspace, out int recovered4));
        Assert.Equal(0, recovered4);
    }

    [Fact]
    public void Encode_and_decode_do_not_allocate_per_symbol_on_the_calling_thread()
    {
        const int k = 64;
        const int r = 10;
        const int symbolBytes = 1200;
        byte[] data = new byte[k * symbolBytes];
        byte[] parity = new byte[r * symbolBytes];
        byte[] workspace = new byte[symbolBytes];
        byte[] block = new byte[k * symbolBytes];
        new Random(1).NextBytes(block);
        int[] rows = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        new Random(1).NextBytes(data);
        for (int warmup = 0; warmup < 4; warmup++)
        {
            CauchyReedSolomon.Encode(k, r, symbolBytes, data, parity);
            block.AsSpan(0, symbolBytes).Clear();
            CauchyReedSolomon.TryDecode(k, symbolBytes, block, 0xFFFF_FFFF_FFFF_FFFEUL, parity, rows, r, workspace, out _);
        }
        int successes = 0;
        int recoveredTotal = 0;
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 8; i++)
        {
            CauchyReedSolomon.Encode(k, r, symbolBytes, data, parity);
            block.AsSpan(0, symbolBytes).Clear();
            if (CauchyReedSolomon.TryDecode(k, symbolBytes, block, 0xFFFF_FFFF_FFFF_FFFEUL, parity, rows, r, workspace, out int recovered))
            {
                successes++;
                recoveredTotal += recovered;
            }
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(8, successes);
        Assert.Equal(8, recoveredTotal);
        Assert.Equal(0, allocated);
    }
}
