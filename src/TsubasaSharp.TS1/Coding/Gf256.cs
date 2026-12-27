namespace TsubasaSharp.TS1.Coding;

/// <summary>Arithmetic in GF(2^8) with the irreducible polynomial 0x11D (spec §7.4).</summary>
public static class Gf256
{
    public const int FieldPolynomial = 0x11D;

    private static readonly byte[] ExpTable = new byte[512];
    private static readonly byte[] LogTable = new byte[256];

    static Gf256()
    {
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            ExpTable[i] = (byte)x;
            LogTable[x] = (byte)i;
            x <<= 1;
            if ((x & 0x100) != 0)
            {
                x ^= FieldPolynomial;
            }
        }

        for (int i = 255; i < ExpTable.Length; i++)
        {
            ExpTable[i] = ExpTable[i - 255];
        }
    }

    /// <summary>Addition in the field is bytewise XOR.</summary>
    public static byte Add(byte a, byte b) => (byte)(a ^ b);

    public static byte Mul(byte a, byte b)
    {
        if (a == 0 || b == 0)
        {
            return 0;
        }

        return ExpTable[LogTable[a] + LogTable[b]];
    }

    /// <summary>Returns a^exponent; 0^0 is defined as 1 so baseline row j=0 is all ones.</summary>
    public static byte Pow(byte a, int exponent)
    {
        if (exponent < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(exponent));
        }

        if (a == 0)
        {
            return exponent == 0 ? (byte)1 : (byte)0;
        }

        return ExpTable[LogTable[a] * (long)exponent % 255];
    }

    /// <summary>Multiplicative inverse (a^254); zero has no inverse.</summary>
    public static byte Inv(byte a)
    {
        if (a == 0)
        {
            throw new DivideByZeroException("Zero has no multiplicative inverse in GF(256).");
        }

        return ExpTable[255 - LogTable[a]];
    }

    public static byte Div(byte a, byte b) => Mul(a, Inv(b));
}
