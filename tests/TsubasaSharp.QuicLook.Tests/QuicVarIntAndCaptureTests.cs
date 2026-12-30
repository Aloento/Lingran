using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class QuicVarIntAndCaptureTests
{
    [Theory]
    [InlineData(0UL)]
    [InlineData(1UL)]
    [InlineData(63UL)]
    [InlineData(64UL)]
    [InlineData(16383UL)]
    [InlineData(16384UL)]
    [InlineData(1073741823UL)]
    [InlineData(1073741824UL)]
    [InlineData(4611686018427387903UL)]
    public void VarInt_RoundTripsAllWidths(ulong value)
    {
        byte[] encoded = QuicVarInt.Encode(value);
        Assert.Equal(QuicVarInt.GetLength(value), encoded.Length);
        (ulong decoded, int next) = QuicVarInt.Read(encoded, 0);
        Assert.Equal(value, decoded);
        Assert.Equal(encoded.Length, next);
        byte[] padded = [0xaa, 0xbb, .. encoded, 0xcc];
        (ulong decodedPadded, int nextPadded) = QuicVarInt.Read(padded, 2);
        Assert.Equal(value, decodedPadded);
        Assert.Equal(2 + encoded.Length, nextPadded);
    }

    [Fact]
    public void VarInt_RejectsOutOfRangeAndTruncated()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicVarInt.GetLength(4611686018427387904UL));
        Assert.Throws<InvalidDataException>(() => QuicVarInt.Read([], 0));
        Assert.Throws<InvalidDataException>(() => QuicVarInt.Read([0x40], 0));
        Assert.Throws<InvalidDataException>(() => QuicVarInt.Read([0x00], 1));
    }

    [Fact]
    public void CaptureDatagram_JsonRoundTripsWithContractNames()
    {
        byte[] bytes = [0xde, 0xad, 0xbe, 0xef];
        CaptureDatagram line = CaptureDatagram.FromBytes(12.5, "c2s", bytes);
        string json = CaptureFile.Serialize([line]);
        Assert.Contains("\"t\":12.5", json);
        Assert.Contains("\"dir\":\"c2s\"", json);
        Assert.Contains("\"len\":4", json);
        Assert.Contains("\"hex\":\"deadbeef\"", json);
        string path = Path.Combine(Path.GetTempPath(), "tsubasa-capture-" + Guid.NewGuid().ToString("n") + ".jsonl");
        try
        {
            CaptureFile.Save(path, [line]);
            IReadOnlyList<CaptureDatagram> loaded = CaptureFile.Load(path);
            Assert.Single(loaded);
            Assert.Equal(bytes, loaded[0].ToBytes());
        }
        finally
        {
            File.Delete(path);
        }
    }
}