using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class PacketLayerSealIntoTests
{
    private static byte[] Key()
    {
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; i++) key[i] = (byte)(i * 5 + 3);
        return key;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SealInto_MatchesSeal_AndConsumesTheSamePacketNumber(bool shortHeaders)
    {
        byte[] key = Key();
        byte[] plaintext = new byte[1200];
        for (int i = 0; i < plaintext.Length; i++) plaintext[i] = (byte)(i * 7);
        var sealedWith = new PacketLayer(77, client: true, shortHeaders);
        var inline = new PacketLayer(77, client: true, shortHeaders);
        var receiver = new PacketLayer(77, client: false, shortHeaders);
        foreach (PacketLayer layer in new[] { sealedWith, inline, receiver })
        {
            layer.SetInitialKeys(key, key);
            layer.SetUpgradedKeys(key, key);
        }

        foreach (int path in new[] { 0, 1 })
        {
            for (int packet = 0; packet < 3; packet++)
            {
                byte[] expected = sealedWith.Seal(1, plaintext, path);
                byte[] scratch = new byte[expected.Length + 16];
                int length = inline.SealInto(1, plaintext, scratch, path);
                Assert.Equal(expected.Length, length);
                Assert.Equal(expected, scratch.AsSpan(0, length).ToArray());
                OpenResult opened = receiver.TryOpen(scratch.AsSpan(0, length), out int phase, out _, out byte[]? openedPlaintext, out byte openedPath);
                Assert.Equal(OpenResult.Ok, opened);
                Assert.Equal(1, phase);
                Assert.Equal((byte)path, openedPath);
                Assert.Equal(plaintext, openedPlaintext);
            }
        }
    }

    [Fact]
    public void SealInto_RejectsAShortBuffer_WithoutConsumingThePacketNumber()
    {
        byte[] key = Key();
        byte[] plaintext = new byte[64];
        var reference = new PacketLayer(78, client: true, shortHeaders: true);
        var inline = new PacketLayer(78, client: true, shortHeaders: true);
        foreach (PacketLayer layer in new[] { reference, inline })
        {
            layer.SetInitialKeys(key, key);
            layer.SetUpgradedKeys(key, key);
        }
        byte[] expected = reference.Seal(1, plaintext, 0);
        Assert.Throws<ArgumentException>(() => inline.SealInto(1, plaintext, new byte[expected.Length - 1], 0));
        Assert.Equal(expected, inline.Seal(1, plaintext, 0));
    }
}
