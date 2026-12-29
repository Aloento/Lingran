namespace TsubasaSharp.HttpLane.Tests;

public sealed class ReceiveBufferPolicyTests
{
    [Theory]
    [InlineData(64, 64 * 1024)]
    [InlineData(16384, 64 * 1024)]
    [InlineData(65532, 65537)]
    [InlineData(65535, 65540)]
    public void ReceiveScratch_HoldsAtLeastOneFullHeaderInclusiveFrame_AndGrowsOnlyForExtremeMps(int mps, int expected)
    {
        var codec = new Ts1FrameCodec(mps);
        int fullFrameBytes = Ts1FrameCodec.HeaderSize + codec.MaxPacketSize;
        Assert.Equal(expected, codec.GetReceiveBufferSize());
        Assert.True(codec.GetReceiveBufferSize() >= fullFrameBytes);
    }
}
