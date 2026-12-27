using TsubasaSharp.TS1.Coding;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public class CodingTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);
    private static byte[] Pattern(int len, int seed)
    {
        byte[] bytes = new byte[len];
        for (int i = 0; i < len; i++) bytes[i] = (byte)(seed + i * 7);
        return bytes;
    }

    [Fact]
    public void Gf256_MatchesPublishedVectors()
    {
        Assert.Equal((byte)49, Gf256.Mul(87, 131));
        Assert.Equal((byte)29, Gf256.Mul(2, 128));
        Assert.Equal((byte)97, Gf256.Inv(87));
        Assert.Equal((byte)51, Gf256.Pow(3, 5));
        Assert.Equal((byte)16, Gf256.Pow(4, 2));
        Assert.Equal((byte)1, Gf256.Pow(0, 0));
        Assert.Equal((byte)0, Gf256.Pow(0, 3));
        Assert.Throws<DivideByZeroException>(() => Gf256.Inv(0));
    }

    [Fact]
    public void Gf256_FieldAxioms_HoldExhaustively()
    {
        for (int a = 0; a < 256; a++)
        {
            Assert.Equal((byte)0, Gf256.Mul((byte)a, 0));
            Assert.Equal((byte)a, Gf256.Mul((byte)a, 1));
            if (a != 0)
            {
                Assert.Equal((byte)1, Gf256.Mul((byte)a, Gf256.Inv((byte)a)));
                Assert.Equal((byte)1, Gf256.Pow((byte)a, 255));
                Assert.Equal(Gf256.Inv((byte)a), Gf256.Pow((byte)a, 254));
            }

            for (int b = 0; b < 256; b++)
            {
                Assert.Equal(Gf256.Mul((byte)a, (byte)b), Gf256.Mul((byte)b, (byte)a));
                Assert.Equal((byte)(a ^ b), Gf256.Add((byte)a, (byte)b));
            }
        }

        for (int a = 0; a < 256; a += 7)
        {
            for (int b = 0; b < 256; b += 11)
            {
                for (int c = 0; c < 256; c += 13)
                {
                    byte left = Gf256.Mul((byte)a, Gf256.Add((byte)b, (byte)c));
                    byte right = Gf256.Add(Gf256.Mul((byte)a, (byte)b), Gf256.Mul((byte)a, (byte)c));
                    Assert.Equal(left, right);
                }
            }
        }
    }

    [Fact]
    public void VandermondeRow_ZeroIsAllOnes()
    {
        Assert.All(GfRepairEncoder.VandermondeRow(5, 0), b => Assert.Equal((byte)1, b));
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, GfRepairEncoder.VandermondeRow(4, 1));
        Assert.Equal(Gf256.Pow(3, 5), GfRepairEncoder.VandermondeCoefficient(2, 5));
    }

    private static readonly string[] SourceHex =
    [
        "030a11181f262d343b424950575e656c737a8188",
        "10171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7",
        "1d242b323940474e",
        "2a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81",
    ];

    private static readonly ushort[] Lens = [20, 34, 8, 50];
    private static readonly string[] RepairPayloadHex =
    [
        "24081c304c18046011646f7a4db09b86695ca7b22a1e6e7a6a66262a3a2e1eeafae6181f262d343b424950575e656c737a81",
        "ac8cb0f809a9dd153e65382b7aa68be83cd71a39c7957e740220363c2a580ec3d5b7607c98b4d0ec15395d416589add1f53e",
    ];

    [Fact]
    public void Encoder_MatchesRecoveryVector()
    {
        byte[][] sources = [.. SourceHex.Select(Hex)];
        byte[] p0 = GfRepairEncoder.Encode(sources, [1, 1, 1, 1], 50);
        byte[] p1 = GfRepairEncoder.Encode(sources, [1, 2, 3, 4], 50);
        byte[] expected1 = Hex(RepairPayloadHex[1]);
        Assert.Equal(Hex(RepairPayloadHex[0]), p0);
        Assert.Equal(expected1, p1);
        // baseline Vandermonde row j=1 gives the same coefficients [1,2,3,4].
        Assert.Equal([1, 2, 3, 4], GfRepairEncoder.VandermondeRow(4, 1));
        Assert.Equal(expected1, GfRepairEncoder.Encode(sources, GfRepairEncoder.VandermondeRow(4, 1), 50));
    }

    [Fact]
    public void Decoder_SolvesRecoveryVector()
    {
        var decoder = new RepairBlockDecoder(4, 0, 256);
        Assert.Equal(RepairIngestStatus.Added, decoder.AddSource(0, Hex(SourceHex[0])));
        Assert.Equal(RepairIngestStatus.Added, decoder.AddSource(2, Hex(SourceHex[2])));
        byte[] p0 = Hex(RepairPayloadHex[0]);
        byte[] p1 = Hex(RepairPayloadHex[1]);
        Assert.Equal(RepairIngestStatus.Added, decoder.AddRepair([1, 1, 1, 1], Lens, 50, p0));
        Assert.Equal(RepairIngestStatus.Added, decoder.AddRepair([1, 2, 3, 4], Lens, 50, p1));
        Assert.True(decoder.IsSolved);
        Assert.Equal(RepairIngestStatus.DroppedExcess, decoder.AddRepair([1, 2, 3, 4], Lens, 50, p1));
        DecodedSourceUnit[] decoded = decoder.DrainDecoded();
        Assert.Equal(2, decoded.Length);
        Assert.Equal(1, decoded[0].Index);
        Assert.Equal(Hex(SourceHex[1]), decoded[0].Data);
        Assert.Equal(3, decoded[1].Index);
        Assert.Equal(Hex(SourceHex[3]), decoded[1].Data);
        Assert.Empty(decoder.DrainDecoded());
    }

    [Fact]
    public void Decoder_SolvesFromFourRepairsAndFromOtherMix()
    {
        byte[][] sources = [.. SourceHex.Select(Hex)];
        var d = new RepairBlockDecoder(4, 0, 256);
        for (int j = 0; j < 4; j++)
        {
            byte[] coeff = GfRepairEncoder.VandermondeRow(4, j);
            byte[] payload = GfRepairEncoder.Encode(sources, coeff, 50);
            RepairIngestStatus status = d.AddRepair(coeff, Lens, 50, payload);
            Assert.Equal(j < 3 ? RepairIngestStatus.Added : RepairIngestStatus.Added, status);
        }

        Assert.True(d.IsSolved);
        DecodedSourceUnit[] decoded = d.DrainDecoded();
        Assert.Equal(4, decoded.Length);
        for (int i = 0; i < 4; i++) Assert.Equal(sources[i], d.Sources[i]);

        // mix: source 1, repairs j=0, j=2, j=3 solve 0, 2, 3
        var m = new RepairBlockDecoder(4, 0, 256);
        m.AddSource(1, sources[1]);
        foreach (int j in new[] { 0, 2, 3 })
        {
            byte[] coeff = GfRepairEncoder.VandermondeRow(4, j);
            Assert.Equal(RepairIngestStatus.Added, m.AddRepair(coeff, Lens, 50, GfRepairEncoder.Encode(sources, coeff, 50)));
        }

        Assert.True(m.IsSolved);
        Assert.Equal(3, m.DrainDecoded().Length);
        for (int i = 0; i < 4; i++) Assert.Equal(sources[i], m.Sources[i]);
    }

    [Fact]
    public void Decoder_HandlesDifferentPadLengthsAndK2()
    {
        byte[] s0 = Pattern(5, 1);
        byte[] s1 = Pattern(9, 42);
        byte[][] sources = [s0, s1];
        ushort[] lens = [5, 9];
        var d = new RepairBlockDecoder(2, 0, 64);
        // first row padded to 12, second to 9
        byte[] r0 = GfRepairEncoder.Encode(sources, [1, 1], 12);
        byte[] r1 = GfRepairEncoder.Encode(sources, [1, 2], 9);
        Assert.Equal(RepairIngestStatus.Added, d.AddRepair([1, 1], lens, 12, r0));
        Assert.Equal(RepairIngestStatus.Added, d.AddRepair([1, 2], lens, 9, r1));
        Assert.True(d.IsSolved);
        Assert.Equal(s0, d.Sources[0]);
        Assert.Equal(s1, d.Sources[1]);
    }

    [Fact]
    public void Decoder_RejectsInconsistentInputs()
    {
        byte[] s0 = Pattern(5, 1);
        byte[] s1 = Pattern(9, 42);
        byte[][] sources = [s0, s1];
        ushort[] lens = [5, 9];
        byte[] r0 = GfRepairEncoder.Encode(sources, [1, 1], 12);
        byte[] r1 = GfRepairEncoder.Encode(sources, [1, 2], 12);

        static Ts1ErrorCode Code(Action action) => Assert.Throws<Ts1ProtocolException>(action).Code;

        var d1 = new RepairBlockDecoder(2, 0, 64);
        d1.AddSource(0, s0);
        Assert.Equal(Ts1ErrorCode.DataConflict, Code(() => d1.AddSource(0, Pattern(5, 2))));
        Assert.Equal(RepairIngestStatus.Duplicate, d1.AddSource(0, s0));
        Assert.Equal(RepairIngestStatus.Added, d1.AddRepair([1, 1], lens, 12, r0));
        Assert.Equal(RepairIngestStatus.Duplicate, d1.AddSource(1, s1)); // block already solved by the repair
        Assert.Equal(Ts1ErrorCode.DataConflict, Code(() => d1.AddSource(1, Pattern(9, 43))));
    }

    [Fact]
    public void Decoder_ConflictsAndDependencies()
    {
        static Ts1ErrorCode Code(Action action) => Assert.Throws<Ts1ProtocolException>(action).Code;
        byte[] s0 = Pattern(6, 1);
        byte[] s1 = Pattern(4, 100);
        byte[][] sources = [s0, s1];
        ushort[] lens = [6, 4];
        byte[] r0 = GfRepairEncoder.Encode(sources, [1, 1], 6);
        byte[] r1 = GfRepairEncoder.Encode(sources, [1, 2], 6);

        // lens mismatch against a directly received source
        var a = new RepairBlockDecoder(2, 0, 64);
        a.AddSource(0, s0);
        Assert.Equal(Ts1ErrorCode.DataConflict, Code(() => a.AddRepair([1, 1], [5, 4], 6, r0)));

        // padLen smaller than a lens entry
        var b = new RepairBlockDecoder(2, 0, 64);
        Assert.Equal(Ts1ErrorCode.FrameError, Code(() => b.AddRepair([1, 1], [6, 4], 5, new byte[5])));

        // dependent duplicate is ignored
        var c = new RepairBlockDecoder(2, 0, 64);
        Assert.Equal(RepairIngestStatus.Added, c.AddRepair([1, 1], lens, 6, r0));
        Assert.Equal(RepairIngestStatus.Duplicate, c.AddRepair([1, 1], lens, 6, r0));

        // same coefficients, different payload: inconsistent dependent equation
        byte[] wrong = (byte[])r1.Clone();
        wrong[0] ^= 0xFF;
        var e = new RepairBlockDecoder(2, 0, 64);
        e.AddRepair([1, 1], lens, 6, r0);
        e.AddRepair([1, 2], lens, 6, r1);
        Assert.True(e.IsSolved); // sanity: both independent rows solved
        var f = new RepairBlockDecoder(2, 0, 64);
        f.AddSource(0, s0);
        f.AddSource(1, s1);
        Assert.Equal(RepairIngestStatus.DroppedExcess, f.AddRepair([1, 1], lens, 6, r0));

        var g = new RepairBlockDecoder(2, 0, 64);
        g.AddSource(0, s0);
        Assert.Equal(RepairIngestStatus.Added, g.AddRepair([1, 2], lens, 6, r1));
        // g now solved; conflicting direct source for unit 1 detected as duplicate conflict
        Assert.Equal(Ts1ErrorCode.DataConflict, Code(() => g.AddSource(1, Pattern(4, 200))));

        // inconsistent dependent equation with coefficient [1,2] added twice differently
        var h = new RepairBlockDecoder(2, 0, 64);
        h.AddRepair([1, 1], lens, 6, r0);
        Assert.Equal(Ts1ErrorCode.DataConflict, Code(() => h.AddRepair([1, 1], lens, 6, wrong)));

        // decoded value conflicts with a directly received source: wrong source 0 then two repairs
        var k = new RepairBlockDecoder(2, 0, 64);
        k.AddSource(0, Pattern(6, 77));
        Assert.Equal(RepairIngestStatus.Added, k.AddRepair([1, 1], lens, 6, r0));
        Assert.Equal(Ts1ErrorCode.DataConflict, Code(() => k.AddRepair([1, 2], lens, 6, r1)));
    }

    [Fact]
    public void Decoder_ValidatesClaimedKAgainstFinalTail()
    {
        static Ts1ErrorCode Code(Action action) => Assert.Throws<Ts1ProtocolException>(action).Code;
        ushort[] lens4 = [5, 5, 5, 5];
        byte[] payload = new byte[5];
        // A mismatched k after FINISH is dropped and reported (never throws, never poisons the block).
        var a = new RepairBlockDecoder(4, 0, 64);
        Assert.False(a.ConfirmFinal(8));
        Assert.Equal(RepairIngestStatus.DroppedMismatchedK, a.AddRepair([1, 0, 0], [5, 5, 5], 5, payload));
        Assert.Equal(Ts1ErrorCode.FrameError, Code(() => a.AddRepair([1, 0, 0, 0, 0], [5, 5, 5, 5, 5], 5, payload)));

        // Tail block k=2 accepted once final says so; a mismatched k is merely dropped.
        var b = new RepairBlockDecoder(4, 8, 64);
        Assert.False(b.ConfirmFinal(10));
        Assert.Equal(RepairIngestStatus.Added, b.AddRepair([1, 0], [5, 5], 5, payload));
        Assert.Equal(RepairIngestStatus.DroppedMismatchedK, b.AddRepair([1, 0, 0], [5, 5, 5], 5, new byte[5]));

        // before final a non-capacity k is tentatively accepted, then final decides
        var c = new RepairBlockDecoder(4, 8, 64);
        Assert.Equal(RepairIngestStatus.Added, c.AddRepair([1, 0], [5, 5], 5, payload));
        Assert.Equal(RepairIngestStatus.DroppedMismatchedK, c.AddRepair([1, 0, 0], [5, 5, 5], 5, new byte[5]));
        Assert.True(c.ConfirmFinal(12));
        Assert.Equal(4, c.BlockLength);
        // an out-of-tail source is rejected
        var d = new RepairBlockDecoder(4, 8, 64);
        d.ConfirmFinal(9);
        Assert.Equal(Ts1ErrorCode.FinalSizeError, Code(() => d.AddSource(1, new byte[5])));
    }

    [Fact]
    public void Decoder_RandomizedRecovery()
    {
        var rng = new Random(1234567);
        for (int trial = 0; trial < 120; trial++)
        {
            int k = rng.Next(1, 10);
            int capacity = k;
            int pad = rng.Next(8, 24);
            byte[] sourceData = new byte[k];
            for (int i = 0; i < k; i++) sourceData[i] = (byte)rng.Next(1, pad + 1);
            int maxLen = sourceData.Max();
            ushort[] lens = sourceData.Select(static b => (ushort)b).ToArray();
            byte[][] sources = new byte[k][];
            for (int i = 0; i < k; i++)
            {
                sources[i] = new byte[sourceData[i]];
                rng.NextBytes(sources[i]);
            }

            // J systematic sources are delivered directly; remaining unknowns need at least k-J repairs.
            var all = Enumerable.Range(0, k).OrderBy(_ => rng.Next()).ToArray();
            int directCount = rng.Next(0, k + 1);
            bool[] direct = new bool[k];
            for (int i = 0; i < directCount; i++) direct[all[i]] = true;
            var decoder = new RepairBlockDecoder(capacity, 0, 64);
            for (int i = 0; i < k; i++) if (direct[i]) decoder.AddSource(i, sources[i]);
            // generate repair rows with random non-zero linear mixtures (not necessarily Vandermonde)
            int extra = k - directCount + rng.Next(0, 3);
            for (int j = 0; j < extra; j++)
            {
                byte[] coeff = new byte[k];
                bool any = false;
                while (!any)
                {
                    for (int i = 0; i < k; i++) { coeff[i] = (byte)rng.Next(0, 4); any |= coeff[i] != 0; }
                }
                // skip coeff vectors that are multiples (dependents) only when there are enough others; ingest handles them
                byte[] payload = GfRepairEncoder.Encode(sources, coeff, pad);
                try
                {
                    RepairIngestStatus s = decoder.AddRepair(coeff, lens, pad, payload);
                    Assert.True(s is RepairIngestStatus.Added or RepairIngestStatus.Duplicate or RepairIngestStatus.DroppedExcess);
                }
                catch (Ts1ProtocolException ex)
                {
                    // random small-field mixtures may genuinely disagree only if encoder bug; a dependent row with zero RHS must not throw
                    Assert.Fail($"trial {trial}: unexpected {ex.Code} for consistent repair");
                }
            }

            // top up with Vandermonde rows until solved
            int j2 = 0;
            while (!decoder.IsSolved && j2 < 300)
            {
                byte[] coeff = GfRepairEncoder.VandermondeRow(k, j2++);
                byte[] payload = GfRepairEncoder.Encode(sources, coeff, pad);
                decoder.AddRepair(coeff, lens, pad, payload);
            }

            Assert.True(decoder.IsSolved);
            for (int i = 0; i < k; i++) Assert.Equal(sources[i], decoder.Sources[i]);
            decoder.DrainDecoded();
        }
    }
}
