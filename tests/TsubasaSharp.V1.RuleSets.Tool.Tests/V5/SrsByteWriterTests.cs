using System.Text;
using TsubasaSharp.V1.RuleSets.Tool.V5;
using Xunit;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

public sealed class SrsByteWriterTests
{
    [Theory]
    [InlineData(0UL, "00")]
    [InlineData(1UL, "01")]
    [InlineData(127UL, "7f")]
    [InlineData(128UL, "8001")]
    [InlineData(300UL, "ac02")]
    [InlineData(16383UL, "ff7f")]
    [InlineData(16384UL, "808001")]
    [InlineData(ulong.MaxValue, "ffffffffffffffffff01")]
    public void WriteVarUInt_UsesShortestUnsignedLeb128(ulong value, string expectedHex)
    {
        var writer = new SrsByteWriter();
        writer.WriteVarUInt(value);
        Assert.Equal(expectedHex, Convert.ToHexStringLower(writer.ToArray()));
    }

    [Fact]
    public void PrimitiveWriters_PreserveByteOrderAndStrictText()
    {
        var writer = new SrsByteWriter();
        writer.WriteByte(0xff);
        writer.WriteUInt64BigEndian(0x0102030405060708UL);
        writer.WriteAscii("SRS");
        writer.WriteUtf8("规则");

        var expected = "ff0102030405060708" + Convert.ToHexStringLower(Encoding.ASCII.GetBytes("SRS")) +
                       Convert.ToHexStringLower(Encoding.UTF8.GetBytes("规则"));
        Assert.Equal(expected, Convert.ToHexStringLower(writer.ToArray()));
    }

    [Fact]
    public void WriteAscii_RejectsNonAsciiInsteadOfReplacingCharacters()
    {
        var writer = new SrsByteWriter();
        Assert.Throws<ArgumentException>(() => writer.WriteAscii("例"));
        Assert.Empty(writer.ToArray());
    }

    [Fact]
    public void WriteUtf8_RejectsAnUnpairedSurrogateInsteadOfWritingReplacementBytes()
    {
        var writer = new SrsByteWriter();
        Assert.Throws<EncoderFallbackException>(() => writer.WriteUtf8("a\ud800b"));
        Assert.Empty(writer.ToArray());
    }
}
