using System.Text;
using Xunit;
namespace TsubasaSharp.Transport.Tests;
public sealed class LongHeaderProbeTests
{
    [Fact] public void PacketLayerLongPhaseOneRoundTripsForCapCarrySessions()
    {
        byte[] k = new byte[32]; for (int i = 0; i < 32; i++) k[i] = (byte)(i + 7);
        var sender = new PacketLayer(42, true, false);
        var receiver = new PacketLayer(42, false, false);
        sender.SetInitialKeys(k, k); receiver.SetInitialKeys(k, k);
        sender.SetUpgradedKeys(k, k); receiver.SetUpgradedKeys(k, k);
        byte[] wire = sender.Seal(1, Encoding.ASCII.GetBytes("hello"), 0);
        Assert.Equal(12 + 5 + 16, wire.Length);
        Assert.Equal((byte)0x80, wire[4]);
        OpenResult opened = receiver.TryOpen(wire, out int phase, out ulong counter, out byte[]? plaintext, out byte path);
        Assert.Equal(OpenResult.Ok, opened);
        Assert.Equal(1, phase);
        Assert.Equal(1UL << 63, counter);
        Assert.Equal((byte)0, path);
        Assert.Equal("hello", Encoding.ASCII.GetString(plaintext!));
    }
}
