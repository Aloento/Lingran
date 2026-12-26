namespace TsubasaSharp.Look;

/// <summary>
/// Adapts an observed first-flight shape to a returning browser's ticket hello.
/// This is the same plan a site's certificate flight becomes: packets before and
/// including the last Initial CRYPTO piece are kept, a complete final ServerHello
/// piece grows by the six-byte ticket extension, and the reply replaces the
/// certificate in a 235-byte Handshake packet with a short-header packet behind it.
/// </summary>
public static class LookReturningFlight
{
    public const int ReplyHandshakeSize = 235;
    public const int TicketExtensionBytes = 6;
    public const int MinimumShortHeaderSample = 16;
    public const int InitialTagBytes = 16;
    public const int MinimumOtherSize = 60;
    public const int MaximumOtherSize = 379;

    /// <summary>
    /// Returns the returning-browser plan for <paramref name="firstFlight"/>. The
    /// input records are not modified. A shape with no Initial CRYPTO cannot
    /// carry a ServerHello and is rejected.
    /// </summary>
    public static LookFirstFlightShape Apply(LookFirstFlightShape firstFlight, ILookRandom? random = null)
    {
        ArgumentNullException.ThrowIfNull(firstFlight);
        ArgumentNullException.ThrowIfNull(firstFlight.Datagrams);
        random ??= SystemLookRandom.Shared;
        int end = -1;
        for (int di = 0; di < firstFlight.Datagrams.Count; di++)
        {
            LookDatagramShape datagram = firstFlight.Datagrams[di];
            ArgumentNullException.ThrowIfNull(datagram);
            ArgumentNullException.ThrowIfNull(datagram.Packets);
            foreach (LookPacketShape packet in datagram.Packets)
            {
                ArgumentNullException.ThrowIfNull(packet);
                if (packet.Class == QuicPacketClass.Initial && packet.Crypto.Count > 0)
                    end = di;
            }
        }
        if (end < 0) throw new ArgumentException("A first flight with no Initial CRYPTO cannot form a returning reply.", nameof(firstFlight));

        var datagrams = new List<LookDatagramShape>(end + 2);
        int replyDatagram = -1;
        for (int di = 0; di <= end; di++)
        {
            LookDatagramShape datagram = firstFlight.Datagrams[di];
            int room = 0;
            var retained = new List<LookPacketShape>(datagram.Packets.Count + 2);
            foreach (LookPacketShape packet in datagram.Packets)
            {
                if (packet.Class != QuicPacketClass.Initial)
                {
                    room += packet.Size;
                    continue;
                }
                LookPacketShape initial = packet;
                if (packet.Crypto.Count > 0)
                {
                    CryptoRange last = packet.Crypto[^1];
                    if ((long)last.Offset + last.Length == LookServerHelloBuilder.BaseLength)
                    {
                        var crypto = new CryptoRange[packet.Crypto.Count];
                        for (int ri = 0; ri < crypto.Length; ri++) crypto[ri] = packet.Crypto[ri];
                        crypto[^1] = new CryptoRange(last.Offset, checked(last.Length + TicketExtensionBytes));
                        initial = new LookPacketShape(packet.Class, checked(packet.Size + TicketExtensionBytes), packet.Acknowledges, crypto);
                        room -= TicketExtensionBytes;
                    }
                }
                retained.Add(initial);
            }
            if (di == end && room > ReplyHandshakeSize + InitialTagBytes + MinimumShortHeaderSample)
            {
                replyDatagram = datagrams.Count;
                retained.Add(LookPacketShape.Of(QuicPacketClass.Handshake, ReplyHandshakeSize));
                retained.Add(LookPacketShape.Of(QuicPacketClass.ShortHeader, room - ReplyHandshakeSize));
            }
            if (retained.Count == 0) continue;
            int size = 0;
            foreach (LookPacketShape packet in retained) size = checked(size + packet.Size);
            datagrams.Add(new LookDatagramShape(size, retained, datagram.AfterMs));
        }
        if (replyDatagram < 0)
        {
            int other = MinimumOtherSize + random.NextInt(MaximumOtherSize - MinimumOtherSize);
            datagrams.Add(new LookDatagramShape(ReplyHandshakeSize + other, [
                LookPacketShape.Of(QuicPacketClass.Handshake, ReplyHandshakeSize),
                LookPacketShape.Of(QuicPacketClass.ShortHeader, other),
            ]));
        }
        return new LookFirstFlightShape(datagrams);
    }
}
