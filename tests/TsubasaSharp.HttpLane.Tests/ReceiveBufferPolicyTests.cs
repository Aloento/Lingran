namespace TsubasaSharp.HttpLane.Tests;

public sealed class ReceiveBufferPolicyTests
{
    [Theory]
    [InlineData(64)]
    [InlineData(16384)]
    [InlineData(65535)]
    public void ReceiveScratch_IsAtLeastOneMaxFrame_AndBoundedTo64KiB(int mps)
    {
        var codec = new Ts1FrameCodec(mps);
        Assert.Equal(64 * 1024, codec.GetReceiveBufferSize());
        Assert.InRange(codec.GetReceiveBufferSize(), codec.MaxFrameLength, 64 * 1024);
    }
}
