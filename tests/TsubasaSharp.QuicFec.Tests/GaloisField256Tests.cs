namespace TsubasaSharp.QuicFec.Tests;

public sealed class GaloisField256Tests
{
    private static byte ReferenceMultiply(byte a, byte b)
    {
        int result = 0;
        int x = a;
        for (int i = 0; i < 8; i++)
        {
            if ((b & (1 << i)) != 0) result ^= x;
            bool high = (x & 0x80) != 0;
            x = (x << 1) & 0xFF;
            if (high) x ^= 0x1D;
        }
        return (byte)result;
    }

    [Fact]
    public void Field_constants_and_generator_cycle_match_the_profile()
    {
        Assert.Equal(0x11D, GaloisField256.Polynomial);
        Assert.Equal((byte)2, GaloisField256.Generator);
        Assert.Equal((byte)1, GaloisField256.Pow(2, 255));
        Assert.Equal((byte)2, GaloisField256.Pow(2, 1));
        Assert.True(GaloisField256.Multiply(2, 0x80) == 0x1D);
        Assert.NotEqual("", GaloisField256.AccelerationName);
    }

    [Fact]
    public void Multiplication_table_matches_polynomial_arithmetic_for_all_pairs()
    {
        for (int a = 0; a < 256; a++)
        {
            for (int b = 0; b < 256; b++)
            {
                byte expected = ReferenceMultiply((byte)a, (byte)b);
                Assert.Equal(expected, GaloisField256.Multiply((byte)a, (byte)b));
            }
        }
    }

    [Fact]
    public void Inverses_and_axioms_hold_for_every_field_element()
    {
        Assert.Throws<DivideByZeroException>(() => GaloisField256.Inverse(0));
        for (int a = 1; a < 256; a++)
        {
            byte inverse = GaloisField256.Inverse((byte)a);
            Assert.Equal((byte)1, GaloisField256.Multiply((byte)a, inverse));
            for (int b = 1; b < 256; b += 37)
            {
                Assert.Equal(GaloisField256.Multiply((byte)b, (byte)a), GaloisField256.Multiply((byte)a, (byte)b));
                Assert.Equal(ReferenceMultiply((byte)a, (byte)b), GaloisField256.Multiply((byte)a, (byte)b));
            }
        }
        Assert.Equal((byte)1, GaloisField256.Pow(7, 255));
        Assert.Equal(GaloisField256.Pow(7, 10), GaloisField256.Pow(7, 4 + 6));
    }

    [Fact]
    public void Multiply_add_and_in_place_match_scalar_reference_across_lengths()
    {
        var random = new Random(12345);
        foreach (int length in new[] { 0, 1, 7, 15, 16, 31, 32, 33, 63, 64, 65, 137, 1400 })
        {
            byte[] source = new byte[length];
            byte[] destination = new byte[length];
            random.NextBytes(source);
            random.NextBytes(destination);
            byte coeff = (byte)random.Next(1, 256);
            byte[] target = (byte[])destination.Clone();
            byte[] scalarTarget = (byte[])destination.Clone();
            GaloisField256.MultiplyAdd(coeff, source, target);
            for (int i = 0; i < length; i++) scalarTarget[i] ^= ReferenceMultiply(coeff, source[i]);
            Assert.Equal(scalarTarget, target);

            byte[] inPlace = (byte[])source.Clone();
            byte[] scalarInPlace = (byte[])source.Clone();
            GaloisField256.MultiplyInPlace(coeff, inPlace);
            for (int i = 0; i < length; i++) scalarInPlace[i] = ReferenceMultiply(coeff, scalarInPlace[i]);
            Assert.Equal(scalarInPlace, inPlace);
        }
    }
}
