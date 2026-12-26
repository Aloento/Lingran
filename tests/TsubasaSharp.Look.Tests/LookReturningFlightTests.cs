using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class LookReturningFlightTests
{
    [Fact]
    public void DefaultShape_BecomesServerHelloOnlyAndShortReply()
    {
        LookFirstFlightShape original = QuicLookServerShapes.Default;
        LookFirstFlightShape returning = LookReturningFlight.Apply(original, new SequenceRandom(0x44, 2));
        Assert.Equal(2, returning.DatagramCount);
        Assert.Equal(1250, returning.Datagrams[0].Size);
        LookPacketShape first = Assert.Single(returning.Datagrams[0].Packets);
        Assert.Equal(QuicPacketClass.Initial, first.Class);
        Assert.True(first.Acknowledges);
        Assert.True(first.Crypto[0].IsWholeServerHelloSentinel);
        Assert.Equal(2, returning.Datagrams[1].Packets.Count);
        Assert.Equal(LookReturningFlight.ReplyHandshakeSize, returning.Datagrams[1].Packets[0].Size);
        Assert.Equal(QuicPacketClass.Handshake, returning.Datagrams[1].Packets[0].Class);
        Assert.Equal(QuicPacketClass.ShortHeader, returning.Datagrams[1].Packets[1].Class);
        Assert.InRange(returning.Datagrams[1].Packets[1].Size, LookReturningFlight.MinimumOtherSize, LookReturningFlight.MaximumOtherSize);
        Assert.Equal(returning.Datagrams[1].Packets[0].Size + returning.Datagrams[1].Packets[1].Size, returning.Datagrams[1].Size);
        Assert.True(LookShapeValidator.Validate(returning).IsValid);
        // The input remains the original two-1250 plan.
        Assert.Equal(2, original.DatagramCount);
        Assert.Equal(1250, original.Datagrams[1].Size);
        Assert.Equal(QuicPacketClass.Handshake, original.Datagrams[1].Packets[0].Class);
    }

    [Fact]
    public void CompleteServerHelloPiece_GrowsByTicketAndDropsCertificateDatagram()
    {
        var original = new LookFirstFlightShape([
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Initial, 1250, acknowledges: true, new CryptoRange(0, 1178)),
            ]),
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Handshake, 1250),
            ], 2.5),
        ]);
        LookFirstFlightShape returning = LookReturningFlight.Apply(original, new SequenceRandom(0x55, 3));
        Assert.Equal(2, returning.DatagramCount);
        Assert.Equal(1256, returning.Datagrams[0].Size);
        LookPacketShape initial = Assert.Single(returning.Datagrams[0].Packets);
        Assert.Equal(1256, initial.Size);
        Assert.Equal(new CryptoRange(0, 1184), Assert.Single(initial.Crypto));
        Assert.Equal(LookReturningFlight.ReplyHandshakeSize, returning.Datagrams[1].Packets[0].Size);
        Assert.Equal(QuicPacketClass.ShortHeader, returning.Datagrams[1].Packets[1].Class);
        Assert.True(LookShapeValidator.ValidateSample(returning).IsValid);
    }

    [Fact]
    public void FreedCertificateRoom_CarriesReplyInSameDatagramAfterFieldReset()
    {
        var original = new LookFirstFlightShape([
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Initial, 1250, acknowledges: true, new CryptoRange(0, 600)),
            ]),
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Initial, 800, crypto: new CryptoRange(600, 578)),
                LookPacketShape.Of(QuicPacketClass.Handshake, 450),
            ]),
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.ShortHeader, 1250),
            ]),
        ]);
        LookFirstFlightShape returning = LookReturningFlight.Apply(original, new SequenceRandom(0x66, 4));
        Assert.Equal(2, returning.DatagramCount);
        Assert.Single(returning.Datagrams[0].Packets);
        LookDatagramShape second = returning.Datagrams[1];
        Assert.Equal(3, second.Packets.Count);
        Assert.Equal(806, second.Packets[0].Size);
        Assert.Equal(new CryptoRange(600, 584), second.Packets[0].Crypto[0]);
        Assert.Equal(QuicPacketClass.Handshake, second.Packets[1].Class);
        Assert.Equal(235, second.Packets[1].Size);
        Assert.Equal(QuicPacketClass.ShortHeader, second.Packets[2].Class);
        Assert.Equal(209, second.Packets[2].Size);
        Assert.Equal(1250, second.Size);
        Assert.True(LookShapeValidator.ValidateSample(returning).IsValid);
        Assert.Equal(3, original.DatagramCount);
        Assert.Equal(450, original.Datagrams[1].Packets[1].Size);
    }

    [Fact]
    public void ShapeWithoutInitialCrypto_CannotPlanReturningReply()
    {
        var noHello = new LookFirstFlightShape([
            new LookDatagramShape(1250, [LookPacketShape.Of(QuicPacketClass.Handshake, 1250)]),
        ]);
        Assert.Throws<ArgumentException>(() => LookReturningFlight.Apply(noHello));
    }
}
