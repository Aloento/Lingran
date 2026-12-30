using System.Buffers.Binary;
using System.Net;
using Xunit.Abstractions;

namespace TsubasaSharp.L3.Tests;

public sealed class FuzzTests
{
    private readonly ITestOutputHelper _output;

    public FuzzTests(ITestOutputHelper output)
    {
        _output = output;
    }

    private struct Rng
    {
        private ulong _state;

        public Rng(ulong seed)
        {
            _state = seed;
        }

        public ulong NextU64()
        {
            _state += 0x9E3779B97F4A7C15UL;
            ulong z = _state;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }

        public int NextInt(int minInclusive, int maxExclusive)
        {
            if (minInclusive >= maxExclusive)
            {
                throw new ArgumentOutOfRangeException(nameof(maxExclusive));
            }

            return minInclusive + (int)(NextU64() % (ulong)(maxExclusive - minInclusive));
        }

        public bool NextBool() => (NextU64() & 1) != 0;

        public void Fill(Span<byte> destination)
        {
            int i = 0;
            while (i < destination.Length)
            {
                ulong value = NextU64();
                for (int b = 0; b < 8 && i < destination.Length; b++, i++)
                {
                    destination[i] = (byte)value;
                    value >>= 8;
                }
            }
        }
    }

    [Fact]
    public void Control_codec_fuzz_120k_inputs()
    {
        const int Count = 120_000;
        Rng rng = new(0xC0DE_0001UL);
        L3ControlMessage[] valid =
        [
            new L3Hello(3, 1500),
            new L3Hello(1, 1280),
            new L3Offer(1, 60, 3, 1500, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("fd00:10::2")),
            new L3Offer(9, 300, 1, 1280, IPAddress.Parse("100.64.10.9"), IPAddress.IPv6Any),
            new L3Confirm(1),
            new L3Confirmed(1),
            new L3Renew(1),
            new L3Renewed(1, 60),
            new L3Bye(1, 0),
            new L3Error(L3ErrorCodes.MtuRejected),
            new L3Error(L3CloseCodes.TunnelUnavailable),
        ];
        byte[][] validFrames = [.. valid.Select(L3ControlCodec.Encode)];
        int accepted = 0;
        for (int i = 0; i < Count; i++)
        {
            byte[] frame;
            int mode = rng.NextInt(0, 100);
            if (mode < 25)
            {
                frame = new byte[rng.NextInt(0, 80)];
                rng.Fill(frame);
            }
            else
            {
                frame = (byte[])validFrames[rng.NextInt(0, validFrames.Length)].Clone();
                if (mode >= 35)
                {
                    int mutations = rng.NextInt(1, 4);
                    for (int m = 0; m < mutations && frame.Length > 0; m++)
                    {
                        int index = rng.NextInt(0, frame.Length);
                        frame[index] ^= (byte)rng.NextInt(1, 256);
                    }
                }

                int shape = mode % 4;
                if (shape == 0)
                {
                    frame = frame.AsSpan(0, rng.NextInt(0, frame.Length + 1)).ToArray();
                }
                else if (shape == 1)
                {
                    frame = [.. frame, (byte)rng.NextInt(0, 3)];
                }
            }

            bool decoded = L3ControlCodec.TryDecode(frame, out L3ControlMessage? message, out L3ProtocolError error);
            if (decoded)
            {
                accepted++;
                Assert.NotNull(message);
                byte[] canonical = L3ControlCodec.Encode(message!);
                Assert.True(L3ControlCodec.TryDecode(canonical, out L3ControlMessage? roundTripped, out L3ProtocolError roundTripError));
                Assert.Equal(L3ProtocolError.None, roundTripError);
                Assert.Equal(message, roundTripped);
            }
            else
            {
                Assert.Null(message);
                Assert.NotEqual(L3ProtocolError.None, error);
                Assert.NotEqual(L3ProtocolError.NeedMoreData, error);
            }

            bool streamDecoded = L3ControlCodec.TryDecodeFromStream(frame, out L3ControlMessage? streamMessage, out int consumed, out L3ProtocolError streamError);
            if (streamDecoded)
            {
                Assert.True(consumed > 0 && consumed <= frame.Length);
                Assert.NotNull(streamMessage);
                Assert.True(L3ControlCodec.TryDecode(frame.AsSpan(0, consumed), out L3ControlMessage? sliced, out L3ProtocolError slicedError));
                Assert.Equal(L3ProtocolError.None, slicedError);
                Assert.Equal(streamMessage, sliced);
                if (decoded)
                {
                    Assert.Equal(message, streamMessage);
                }
            }
            else
            {
                Assert.Equal(0, consumed);
                Assert.NotEqual(L3ProtocolError.None, streamError);
            }
        }

        _output.WriteLine("control fuzz inputs=" + Count + " accepted=" + accepted + " seed=0xC0DE0001");
        Assert.Equal(Count, 120_000);
    }

    [Fact]
    public void Datagram_and_reassembler_fuzz_140k_inputs()
    {
        const int Count = 140_000;
        Rng rng = new(0xDA7A_0002UL);
        byte[][] validFragments = TestPackets.Fragments(TestPackets.Ipv4(1500), 1, 512);
        const int Budget = 4096;
        const int MaxSlots = 8;
        const int MaxTombstones = 8;
        L3Reassembler reassembler = new(new L3ReassemblyOptions
        {
            MaxSlots = MaxSlots,
            MemoryBudgetBytes = Budget,
            MaxTombstones = MaxTombstones,
            ValidateInnerPacket = false,
        });
        int completed = 0;
        int accepted = 0;
        for (int i = 0; i < Count; i++)
        {
            TimeSpan now = TimeSpan.FromTicks((long)i * TimeSpan.TicksPerMillisecond);
            byte[] datagram;
            int mode = rng.NextInt(0, 100);
            if (mode < 25)
            {
                datagram = new byte[rng.NextInt(0, 700)];
                rng.Fill(datagram);
            }
            else if (mode < 70)
            {
                datagram = (byte[])validFragments[rng.NextInt(0, validFragments.Length)].Clone();
                if (rng.NextInt(0, 100) < 35)
                {
                    datagram[rng.NextInt(0, datagram.Length)] ^= (byte)rng.NextInt(1, 256);
                }

                if (rng.NextInt(0, 100) < 20)
                {
                    datagram = datagram.AsSpan(0, rng.NextInt(0, datagram.Length + 1)).ToArray();
                }
            }
            else
            {
                int payloadLength = rng.NextInt(0, 600);
                datagram = new byte[16 + payloadLength];
                datagram[0] = (byte)(rng.NextInt(0, 4) == 0 ? rng.NextInt(0, 4) : 1);
                datagram[1] = (byte)(rng.NextInt(0, 5) == 0 ? rng.NextInt(0, 4) : 1);
                datagram[2] = (byte)(rng.NextInt(0, 5) == 0 ? rng.NextInt(0, 256) : rng.NextInt(0, 2));
                datagram[3] = (byte)(rng.NextInt(0, 8) == 0 ? rng.NextInt(1, 4) : 0);
                ulong id = (ulong)rng.NextInt(1, 7);
                BinaryPrimitives.WriteUInt64BigEndian(datagram.AsSpan(4, 8), id);
                ushort offset = (ushort)(rng.NextInt(0, 2) == 0 ? 496 * rng.NextInt(0, 4) : rng.NextInt(0, 1501));
                BinaryPrimitives.WriteUInt16BigEndian(datagram.AsSpan(12, 2), offset);
                ushort total = (ushort)rng.NextInt(1, 1601);
                BinaryPrimitives.WriteUInt16BigEndian(datagram.AsSpan(14, 2), total);
                rng.Fill(datagram.AsSpan(16));
            }

            L3ReassemblyStatus status = reassembler.Add(datagram, now, out byte[]? packet);
            if (status == L3ReassemblyStatus.Completed)
            {
                completed++;
                Assert.NotNull(packet);
            }
            else
            {
                Assert.Null(packet);
            }

            if (status == L3ReassemblyStatus.Accepted)
            {
                accepted++;
            }

            Assert.InRange(reassembler.ActiveSlots, 0, MaxSlots);
            Assert.InRange(reassembler.TombstoneCount, 0, MaxTombstones);
            Assert.InRange(reassembler.ChargedBytes, 0, Budget);
            if (i % 97 == 0)
            {
                reassembler.Expire(now);
                Assert.InRange(reassembler.ActiveSlots, 0, MaxSlots);
                Assert.InRange(reassembler.ChargedBytes, 0, Budget);
            }
        }

        _output.WriteLine("datagram/reassembler fuzz inputs=" + Count + " completed=" + completed + " accepted=" + accepted + " seed=0xDA7A0002");
        Assert.Equal(Count, 140_000);
    }

    [Fact]
    public void Ip_validation_fuzz_100k_inputs()
    {
        const int Count = 100_000;
        Rng rng = new(0x1B00_0003UL);
        byte[][] seeds =
        [
            TestPackets.Ipv4(1500),
            TestPackets.Ipv4(100),
            TestPackets.Ipv6(1500),
            TestPackets.Ipv6(56),
        ];
        int validCount = 0;
        for (int i = 0; i < Count; i++)
        {
            byte[] packet;
            int mode = rng.NextInt(0, 100);
            if (mode < 15)
            {
                packet = new byte[rng.NextInt(0, 1601)];
                rng.Fill(packet);
            }
            else
            {
                packet = (byte[])seeds[rng.NextInt(0, seeds.Length)].Clone();
                if (mode < 60)
                {
                    int mutations = rng.NextInt(1, 4);
                    for (int m = 0; m < mutations && packet.Length > 0; m++)
                    {
                        packet[rng.NextInt(0, packet.Length)] ^= (byte)rng.NextInt(1, 256);
                    }
                }
                else if (mode < 80)
                {
                    packet = packet.AsSpan(0, rng.NextInt(0, packet.Length + 1)).ToArray();
                }
                else
                {
                    byte[] extended = new byte[packet.Length + rng.NextInt(1, 33)];
                    packet.CopyTo(extended, 0);
                    rng.Fill(extended.AsSpan(packet.Length));
                    packet = extended;
                }
            }

            int mtu = rng.NextInt(0, 100) < 90 ? rng.NextInt(1280, 1501) : rng.NextInt(0, 1601);
            byte families = rng.NextInt(0, 100) < 90 ? (byte)rng.NextInt(1, 4) : (byte)rng.NextInt(0, 256);
            bool requireUnicast = rng.NextBool();
            IPAddress? requiredSource = rng.NextInt(0, 10) == 0 ? IPAddress.Parse("100.64.10.2") : null;
            IPAddress? requiredDestination = rng.NextInt(0, 10) == 0 ? IPAddress.Parse("8.8.8.8") : null;
            L3IpValidationContext context = new(mtu, families, requiredSource, requiredDestination, requireUnicast);
            bool valid = L3IpPacket.TryValidate(packet, context, out L3IpPacketInfo info, out L3IpPacketError error);
            if (valid)
            {
                validCount++;
                Assert.Equal(L3IpPacketError.None, error);
                Assert.True(packet.Length >= 20 && packet.Length <= context.Mtu);
                Assert.True(info.Version is 4 or 6);
                Assert.Equal(packet.Length, info.TotalLength);
                Assert.Equal(info.Destination.AddressFamily, info.Source.AddressFamily);
                Assert.Equal((byte)(info.Version == 4 ? L3AddressFamilies.IPv4 : L3AddressFamilies.IPv6), (byte)(context.EnabledFamilies & (info.Version == 4 ? L3AddressFamilies.IPv4 : L3AddressFamilies.IPv6)));
            }
            else
            {
                Assert.Equal(default, info);
                Assert.NotEqual(L3IpPacketError.None, error);
            }
        }

        _output.WriteLine("ip validation fuzz inputs=" + Count + " valid=" + validCount + " seed=0x1B000003");
        Assert.Equal(Count, 100_000);
    }
}
