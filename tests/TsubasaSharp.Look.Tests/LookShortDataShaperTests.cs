using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class LookShortDataShaperTests
{
    private static readonly byte[] Psk = Encoding.ASCII.GetBytes("look-short-independent-test-psk!");

    public static TheoryData<int> InnerSizes => new() { 24, 25, 40, 128, 1200, 8000 };

    [Theory]
    [MemberData(nameof(InnerSizes))]
    public void ShortPair_RoundTrips_BothDirections(int size)
    {
        byte[] inner = Pattern(size);
        var client = new QuicLookDataShaper(Psk, client: true, shortHeaders: true);
        var server = new QuicLookDataShaper(Psk, client: false, shortHeaders: true);
        Assert.True(client.ShortHeaders);
        Assert.Equal(8, client.HeaderMaskLength);
        Assert.Equal(24, client.MinimumInnerLength);
        Assert.Equal(9, client.Overhead);
        Assert.Equal(1, server.Overhead);

        byte[] fromClient = client.Wrap(inner);
        Assert.Equal(9 + size, fromClient.Length);
        Assert.True(server.TryPeekSessionId(fromClient, out uint sid));
        Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(inner), sid);
        Assert.True(server.TryUnwrap(fromClient, out byte[] serverRead));
        Assert.Equal(inner, serverRead);

        byte[] fromServer = server.Wrap(inner);
        Assert.Equal(1 + size, fromServer.Length);
        Assert.True(client.TryUnwrap(fromServer, out byte[] clientRead));
        Assert.Equal(inner, clientRead);
        Assert.True(client.TryPeekSessionId(fromServer, out uint clientSid));
        Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(inner), clientSid);
    }

    [Fact]
    public void ClientShortWire_MatchesIndependentHkdfAesAndCidDerivation()
    {
        byte[] inner = Pattern(75);
        const uint session = 0x11223344;
        BinaryPrimitives.WriteUInt32BigEndian(inner, session);
        inner[4] = 0x85; // path 5 with the phase bit set: both must be ignored for the CID
        var client = new QuicLookDataShaper(Psk, client: true, shortHeaders: true);
        byte[] wire = client.Wrap(inner);

        byte[] hpKey = HKDF.Expand(HashAlgorithmName.SHA256, Psk, 16, Encoding.ASCII.GetBytes("tsubasa quic data hp v1"));
        byte[] cidKey = HKDF.Expand(HashAlgorithmName.SHA256, Psk, 16, Encoding.ASCII.GetBytes("tsubasa quic data cid v1"));
        using Aes aes = Aes.Create();
        aes.Key = hpKey;
        byte[] mask = new byte[16];
        aes.EncryptEcb(inner.AsSpan(8, 16), mask, PaddingMode.None);
        Assert.Equal((byte)(0x40 | (mask[8] & 0x1f)), wire[0]);
        Assert.Equal(0, wire[0] & 0x20); // spin bit is always clear
        Assert.Equal((byte)0x40, (byte)(wire[0] & 0xc0));

        aes.Key = cidKey;
        byte[] cidBlock = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(cidBlock, session);
        cidBlock[4] = 5;
        byte[] cid = new byte[16];
        aes.EncryptEcb(cidBlock, cid, PaddingMode.None);
        Assert.Equal(cid.AsSpan(0, 8).ToArray(), wire.AsSpan(1, 8).ToArray());

        for (int i = 0; i < 8; i++)
            Assert.Equal((byte)(inner[i] ^ mask[i]), wire[9 + i]);
        Assert.Equal(inner.AsSpan(8).ToArray(), wire.AsSpan(17).ToArray());
    }

    [Fact]
    public void ShortMinimum_Is24_WhileNormalStays28()
    {
        var shortClient = new QuicLookDataShaper(Psk, client: true, shortHeaders: true);
        var normalClient = new QuicLookDataShaper(Psk, client: true);
        Assert.Throws<ArgumentException>(() => shortClient.Wrap(new byte[23]));
        Assert.Equal(9 + 24, shortClient.Wrap(new byte[24]).Length);
        Assert.Equal(9 + 28, normalClient.Wrap(new byte[28]).Length);
        Assert.Throws<ArgumentException>(() => normalClient.Wrap(new byte[27]));

        var shortServer = new QuicLookDataShaper(Psk, client: false, shortHeaders: true);
        byte[] shortWire = shortClient.Wrap(new byte[24]);
        Assert.False(shortServer.TryUnwrap(new byte[32], out _));
        Assert.True(shortServer.TryUnwrap(shortWire, out _));
        Assert.False(shortServer.TryUnwrap(shortWire[..^1], out _));
    }

    [Fact]
    public void ShortServerUnwrap_RejectsTamperedSampleThroughConnectionIdCheck()
    {
        byte[] inner = Pattern(64);
        var client = new QuicLookDataShaper(Psk, client: true, shortHeaders: true);
        var server = new QuicLookDataShaper(Psk, client: false, shortHeaders: true);
        byte[] wire = client.Wrap(inner);
        byte[] tampered = wire.ToArray();
        tampered[9 + 8] ^= 0x80; // first sample byte changes the mask and decoded header
        Assert.False(server.TryPeekSessionId(tampered, out _));
        Assert.False(server.TryUnwrap(tampered, out _));

        byte[] cidTampered = wire.ToArray();
        cidTampered[1] ^= 1;
        Assert.False(server.TryUnwrap(cidTampered, out _));
    }

    [Fact]
    public void LongShaper_FirstByteUsesMaskNotRandom()
    {
        byte[] inner = Pattern(48);
        var shaper = new QuicLookDataShaper(Psk, client: false);
        byte[] wire = shaper.Wrap(inner);
        byte[] hpKey = QuicLookDataShaper.DeriveHeaderProtectionKey(Psk);
        using Aes aes = Aes.Create();
        aes.Key = hpKey;
        byte[] mask = new byte[16];
        aes.EncryptEcb(inner.AsSpan(12, 16), mask, PaddingMode.None);
        Assert.Equal((byte)(0x40 | (mask[12] & 0x1f)), wire[0]);
        Assert.Equal(0, wire[0] & 0x20); // spin bit is always clear
    }

    [Fact]
    public void FlowConnectionId_IdentifiesReturnedPath_AndRoundTrips()
    {
        byte[] inner = Pattern(48);
        const uint session = 0x55667788;
        BinaryPrimitives.WriteUInt32BigEndian(inner, session);
        inner[4] = 0x82;
        byte[] helloX25519 = Enumerable.Range(0, 32).Select(i => (byte)(i * 5 + 9)).ToArray();
        var client = new QuicLookDataShaper(Psk, client: true).WithFlow(helloX25519);
        var server = new QuicLookDataShaper(Psk, client: false);
        Assert.True(client.UsesFlowConnectionId);
        Assert.False(server.UsesFlowConnectionId);
        Assert.Equal(QuicLookDataShaper.DeriveFlowId(Psk, helloX25519), client.Wrap(inner).AsSpan(1, 4).ToArray());
        byte[] wire = client.Wrap(inner);
        Assert.Equal(QuicLookDataShaper.DeriveFlowId(Psk, helloX25519), wire.AsSpan(1, 4).ToArray());
        Assert.Equal(QuicLookDataShaper.DeriveFlowConnectionId(Psk, helloX25519, session, 2), wire.AsSpan(1, 8).ToArray());
        Assert.True(server.TryUnwrap(wire, out byte[] read));
        Assert.Equal(inner, read);
        Assert.True(server.TryPeekSessionId(wire, out uint sid, out byte path));
        Assert.Equal(session, sid);
        Assert.Equal(2, path);
        wire[3] ^= 1;
        Assert.False(server.TryUnwrap(wire, out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EarlyData_UsesDedicatedEnvelope_AndIsReadOnlyByServer(bool shortHeaders)
    {
        byte[] inner = Pattern(shortHeaders ? 32 : 48);
        BinaryPrimitives.WriteUInt32BigEndian(inner, 0x01020304);
        inner[4] = 5;
        byte[] helloDcid = Enumerable.Range(0, 8).Select(i => (byte)(0xa0 + i)).ToArray();
        var client = new QuicLookDataShaper(Psk, client: true, shortHeaders: shortHeaders);
        var server = new QuicLookDataShaper(Psk, client: false, shortHeaders: shortHeaders);
        byte[] wire = client.WrapEarly(helloDcid, inner);
        Assert.Equal(17 + inner.Length, wire.Length);
        Assert.True(QuicLookDataShaper.IsEarly(wire));
        Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(wire.AsSpan(1)));
        Assert.Equal(helloDcid, wire.AsSpan(6, 8).ToArray());
        Assert.Equal((ushort)(0x4000 | inner.Length), BinaryPrimitives.ReadUInt16BigEndian(wire.AsSpan(15)));
        Assert.Equal((byte)0xd0, (byte)(wire[0] & 0xf0));
        Assert.True(server.TryUnwrap(wire, out byte[] received));
        Assert.Equal(inner, received);
        Assert.False(client.TryUnwrap(wire, out _));
        Assert.True(server.TryPeekSessionId(wire, out uint sid, out byte path));
        Assert.Equal(0x01020304u, sid);
        Assert.Equal(5, path);
        byte[] wrongLength = wire.ToArray();
        wrongLength[16] ^= 1;
        Assert.False(QuicLookDataShaper.IsEarly(wrongLength));
        Assert.False(server.TryUnwrap(wrongLength, out _));
        byte[] wrongInner = wire.ToArray();
        wrongInner[0] ^= 0x20;
        Assert.False(server.TryUnwrap(wrongInner, out _));
    }

    [Fact]
    public void EarlyData_RequiresClientShaperAndEightByteDestination()
    {
        var client = new QuicLookDataShaper(Psk, client: true);
        var server = new QuicLookDataShaper(Psk, client: false);
        byte[] inner = Pattern(48);
        Assert.Throws<InvalidOperationException>(() => server.WrapEarly(new byte[8], inner));
        Assert.Throws<ArgumentException>(() => client.WrapEarly(new byte[7], inner));
        Assert.Throws<ArgumentException>(() => client.WrapEarly(new byte[8], new byte[27]));
    }
    private static byte[] Pattern(int length)
    {
        var result = new byte[length];
        for (int i = 0; i < length; i++) result[i] = (byte)(i * 53 + 7);
        return result;
    }
}
