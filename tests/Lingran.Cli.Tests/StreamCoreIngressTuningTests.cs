namespace Lingran.Cli.Tests;

public sealed class StreamCoreIngressTuningTests
{
    [Theory]
    [InlineData(null, 256, 1, 1024, 256)]
    [InlineData("", 256, 1, 1024, 256)]
    [InlineData("64", 256, 1, 1024, 64)]
    [InlineData("1", 256, 1, 1024, 1)]
    [InlineData("1024", 256, 1, 1024, 1024)]
    [InlineData("0", 256, 1, 1024, 256)]
    [InlineData("1025", 256, 1, 1024, 256)]
    [InlineData("-1", 256, 1, 1024, 256)]
    [InlineData("64.0", 256, 1, 1024, 256)]
    [InlineData(" 64", 256, 1, 1024, 256)]
    [InlineData("abc", 256, 1, 1024, 256)]
    [InlineData("16384", 128, 4, 16384, 16384)]
    [InlineData("3", 128, 4, 16384, 128)]
    public void Ingress_kib_override_is_validated_and_falls_back_to_default(string? value, int defaultValue, int min, int max, int expected)
    {
        Assert.Equal(expected, CliCommandLine.ResolveStreamCoreIngressKib(value, defaultValue, min, max));
    }

    [Fact]
    public void Ingress_defaults_match_the_unmodified_product_path()
    {
        Assert.Equal(256, CliCommandLine.ResolveStreamCoreIngressKib(null, 256, 1, 1024));
        Assert.Equal(128, CliCommandLine.ResolveStreamCoreIngressKib(null, 128, 4, 16384));
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("0", false)]
    [InlineData("true", false)]
    [InlineData("1", true)]
    public void Receive_ramp_opt_in_requires_exact_one(string? value, bool expected)
    {
        Assert.Equal(expected, CliCommandLine.StreamCoreIngressReceiveRampEnabled(value));
    }
}
