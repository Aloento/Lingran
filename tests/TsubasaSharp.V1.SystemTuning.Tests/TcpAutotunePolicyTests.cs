namespace TsubasaSharp.V1.SystemTuning.Tests;

public sealed class TcpAutotunePolicyTests
{
    [Fact]
    public void Plan_raises_only_maximum_to_32MiB_and_keeps_a_larger_existing_maximum()
    {
        Assert.True(TcpAutotuneVector.TryParse("4096 16384 4194304", out TcpAutotuneVector wmem));
        Assert.True(TcpAutotuneVector.TryParse("4096 131072 6291456", out TcpAutotuneVector rmem));
        TcpAutotuneTarget plan = TcpAutotunePolicy.Plan(wmem, rmem);

        Assert.Equal(new TcpAutotuneVector(4096, 16384, 33554432), plan.Wmem);
        Assert.Equal(new TcpAutotuneVector(4096, 131072, 33554432), plan.Rmem);
        Assert.Equal(32 * 1024 * 1024, TcpAutotunePolicy.TargetMaximumBytes);

        var high = new TcpAutotuneVector(65536, 131072, 67108864);
        Assert.Equal(high, TcpAutotunePolicy.RaiseMaximum(high));
        Assert.Equal("65536 131072 67108864", TcpAutotunePolicy.RaiseMaximum(high).ToCanonicalString());
        Assert.Equal(33554432, TcpAutotunePolicy.RaiseMaximum(wmem).Maximum);
    }

    [Fact]
    public void Parser_accepts_whitespace_and_canonicalizes_without_overflowing()
    {
        Assert.True(TcpAutotuneVector.TryParse("  4096\t16384\n4194304\r\n", out TcpAutotuneVector parsed));
        Assert.Equal("4096 16384 4194304", parsed.ToCanonicalString());
        Assert.Equal(4096, parsed.Minimum);
        Assert.Equal(16384, parsed.Middle);
        Assert.Equal(4194304, parsed.Maximum);

        Assert.Throws<ArgumentOutOfRangeException>(() => new TcpAutotuneVector(0, 1, 1));
        Assert.Throws<ArgumentException>(() => new TcpAutotuneVector(2, 1, 3));
        Assert.Throws<ArgumentException>(() => new TcpAutotuneVector(1, 3, 2));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("4096 16384")]
    [InlineData("0 16384 4194304")]
    [InlineData("4096 0 4194304")]
    [InlineData("4096 16384 0")]
    [InlineData("-4096 16384 4194304")]
    [InlineData("4096 8192 4096")]
    [InlineData("4096 16384 4194304 1")]
    [InlineData("4096 16384 99999999999")]
    [InlineData("4096 16384 4194304 junk")]
    [InlineData("4096,16384,4194304")]
    public void Parser_rejects_non_positive_decreasing_extra_or_oversized_values(string? text)
    {
        Assert.False(TcpAutotuneVector.TryParse(text, out _));
    }
}
