namespace TsubasaSharp.V1.Dns.Tests;

public sealed class DnsNameTests
{
    [Fact]
    public void Parse_PreservesCase_ButEqualityHashAndSuffixAreCaseInsensitive()
    {
        DnsName name = DnsName.Parse("WWW.Example.TEST");
        DnsName lower = DnsName.Parse("www.example.test.");
        Assert.Equal("WWW.Example.TEST", name.ToString());
        Assert.Equal("www.example.test", name.ToCanonicalString());
        Assert.Equal("www.example.test", lower.ToString());
        Assert.Equal(name, lower);
        Assert.Equal(name.GetHashCode(), lower.GetHashCode());
        Assert.True(name.IsSubdomainOf(DnsName.Parse("example.test")));
        Assert.True(name.IsSubdomainOf(DnsName.Parse("TEST")));
        Assert.True(name.IsSubdomainOf(DnsName.Root));
        Assert.False(name.IsSubdomainOf(DnsName.Parse("ample.test")));
        Assert.True(name.IsSubdomainOf(DnsName.Parse("www.example.test")));
        Assert.Equal("Example.TEST", name.Parent.ToString());
    }

    [Fact]
    public void Labels_MustNotSplitAcrossSuffixBoundaries()
    {
        DnsName a = DnsName.Parse("notexample.test");
        Assert.False(a.IsSubdomainOf(DnsName.Parse("example.test")));
        Assert.Equal(DnsName.Parse("TEST"), DnsName.Parse("test"));
        Assert.NotEqual(DnsName.Parse("a.example.test"), DnsName.Parse("b.example.test"));
    }

    [Fact]
    public void Parse_HandlesRootAndEscapedLabels()
    {
        Assert.True(DnsName.Parse(".").IsRoot);
        Assert.Equal(".", DnsName.Root.ToString());
        Assert.Equal("a", DnsName.Parse("a.").ToString());
        DnsName escaped = DnsName.Parse(@"a\.b.c\\d.\065.\x");
        Assert.Equal(4, escaped.LabelCount);
        Assert.Equal(@"a\.b.c\\d.A.x", escaped.ToString());
        Assert.Equal(@"a\.b.c\\d.a.x", escaped.ToCanonicalString());
        Assert.True(DnsName.TryParse(@"a\.b.c\\d.\065.\x", out DnsName? again));
        Assert.Equal(escaped, again);
        DnsName space = DnsName.Parse(@"a\032b.example");
        Assert.Equal(@"a\032b.example", space.ToString());
        Assert.Equal(2, space.LabelCount);
    }

    [Theory]
    [InlineData("")]
    [InlineData("..")]
    [InlineData("a..b")]
    [InlineData(".a")]
    [InlineData("exa mple.com")]
    [InlineData("a\\")]
    [InlineData("a\\999.com")]
    [InlineData("ünicode.example")]
    [InlineData("a..")]
    public void TryParse_RejectsInvalidOrOverlongNames(string input)
    {
        Assert.False(DnsName.TryParse(input, out _));
        Assert.Throws<FormatException>(() => DnsName.Parse(input));
    }

    [Fact]
    public void Parse_EnforcesLabelAndTotalLengthLimits()
    {
        Assert.True(DnsName.TryParse(new string('a', 63) + ".example", out _));
        Assert.False(DnsName.TryParse(new string('a', 64) + ".example", out _));
        string longName = string.Join('.', Enumerable.Repeat(new string('a', 63), 4));
        Assert.False(DnsName.TryParse(longName, out _));
        string maxLegal = string.Join('.', Enumerable.Repeat(new string('a', 63), 3)) + "." + new string('b', 61);
        Assert.True(DnsName.TryParse(maxLegal, out DnsName? longest));
        Assert.Equal(255, DnsWireCodec.EncodeName(longest!).Length);
    }
}
