using System.Buffers.Binary;
using System.Net;

namespace TsubasaSharp.L3.Tests;

public sealed class ReassemblerTests
{
    private static readonly TimeSpan Tick = TimeSpan.FromMilliseconds(1);

    private static byte[] Raw(ulong id, ushort offset, ushort total, bool more, int payloadLength, byte? flags = null, byte? reserved = null)
    {
        byte[] bytes = new byte[16 + payloadLength];
        bytes[0] = 1;
        bytes[1] = 1;
        bytes[2] = flags ?? (more ? (byte)1 : (byte)0);
        bytes[3] = reserved ?? 0;
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(4, 8), id);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(12, 2), offset);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(14, 2), total);
        return bytes;
    }

    private static byte[] Frame(byte[] packet, ulong id, int index, int cap = 512, int mtu = 1500) => TestPackets.Fragments(packet, id, cap, mtu)[index];

    [Fact]
    public void Reassembles_reordered_ipv4_packet_and_frees_state()
    {
        byte[] packet = TestPackets.Ipv4(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 1, 512);
        L3Reassembler reassembler = new();
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[3], Tick * 0, out byte[]? completed));
        Assert.Null(completed);
        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(2012, reassembler.ChargedBytes);
        Assert.Equal(1, reassembler.Counters.BufferedFragments);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[1], Tick * 10, out completed));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 20, out completed));
        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(L3ReassemblyStatus.Completed, reassembler.Add(fragments[2], Tick * 30, out completed));
        Assert.NotNull(completed);
        Assert.Equal(packet, completed);
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.ChargedBytes);
        Assert.Equal(1, reassembler.Counters.Delivered);
        Assert.Equal(3, reassembler.Counters.BufferedFragments);
        Assert.Equal(0, reassembler.Counters.DuplicateFragments);
        Assert.Equal(0, reassembler.Counters.DroppedMalformed);
        Assert.Equal(0, reassembler.Expire(Tick * 5000));
    }

    [Fact]
    public void Reassembles_reordered_ipv6_packet()
    {
        byte[] packet = TestPackets.Ipv6(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 9, 512);
        L3Reassembler reassembler = new();
        int[] order = [2, 0, 3, 1];
        byte[]? completed = null;
        for (int i = 0; i < order.Length; i++)
        {
            L3ReassemblyStatus status = reassembler.Add(fragments[order[i]], Tick * i, out completed);
            Assert.Equal(i == order.Length - 1 ? L3ReassemblyStatus.Completed : L3ReassemblyStatus.Accepted, status);
        }

        Assert.Equal(packet, completed);
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.ChargedBytes);
        Assert.Equal(1, reassembler.Counters.Delivered);
    }

    [Fact]
    public void Non_fragmented_packets_deliver_directly_without_slots()
    {
        L3Reassembler reassembler = new();
        byte[] v4 = TestPackets.Ipv4(100);
        byte[] v6 = TestPackets.Ipv6(100);
        byte[] v4Datagram = Frame(v4, 1, 0, cap: 1500);
        byte[] v6Datagram = Frame(v6, 2, 0, cap: 1500);
        Assert.Equal(L3ReassemblyStatus.Completed, reassembler.Add(v4Datagram, Tick * 0, out byte[]? completed));
        Assert.Equal(v4, completed);
        Assert.Equal(L3ReassemblyStatus.Completed, reassembler.Add(v6Datagram, Tick * 1, out completed));
        Assert.Equal(v6, completed);
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.ChargedBytes);
        Assert.Equal(2, reassembler.Counters.Delivered);
        Assert.Equal(0, reassembler.Counters.BufferedFragments);
    }

    [Fact]
    public void Exact_duplicate_fragment_is_idempotent()
    {
        byte[] packet = TestPackets.Ipv4(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 3, 512);
        L3Reassembler reassembler = new();
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 0, out _));
        Assert.Equal(L3ReassemblyStatus.Duplicate, reassembler.Add(fragments[0], Tick * 1, out _));
        Assert.Equal(1, reassembler.Counters.DuplicateFragments);
        Assert.Equal(1, reassembler.Counters.BufferedFragments);
        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[1], Tick * 2, out _));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[2], Tick * 3, out _));
        Assert.Equal(L3ReassemblyStatus.Completed, reassembler.Add(fragments[3], Tick * 4, out byte[]? completed));
        Assert.Equal(packet, completed);
        Assert.Equal(3, reassembler.Counters.BufferedFragments);
        Assert.Equal(1, reassembler.Counters.DuplicateFragments);
        Assert.Equal(1, reassembler.Counters.Delivered);
    }

    [Fact]
    public void Same_bounds_with_different_payload_is_a_conflict_not_a_duplicate()
    {
        byte[] packet = TestPackets.Ipv4(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 1, 512);
        L3Reassembler reassembler = new();
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 0, out _));
        byte[] tampered = (byte[])fragments[0].Clone();
        tampered[L3Protocol.DatagramHeaderLength + 16] ^= 0xFF;
        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(tampered, Tick * 1, out byte[]? completed));
        Assert.Null(completed);
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(1, reassembler.TombstoneCount);
        Assert.Equal(1, reassembler.Counters.DroppedConflict);
        Assert.Equal(0, reassembler.Counters.DuplicateFragments);
        Assert.Equal(1, reassembler.Counters.BufferedFragments);
        Assert.Equal(L3ReassemblyStatus.Tombstoned, reassembler.Add(fragments[1], Tick * 2, out _));
        Assert.Equal(1, reassembler.Counters.DroppedTombstoned);
    }

    [Fact]
    public void Invalid_inner_packet_is_dropped_before_delivery()
    {
        L3Reassembler reassembler = new();
        byte[] garbageDirect = new byte[60];
        Assert.Equal(L3ReassemblyStatus.InvalidInnerPacket, reassembler.Add(Raw(1, 0, 60, false, 60), Tick * 0, out byte[]? completed));
        Assert.Null(completed);
        Assert.Equal(1, reassembler.Counters.DroppedInvalidInnerPacket);
        Assert.Equal(0, reassembler.Counters.Delivered);

        byte[] garbagePacket = new byte[1500];
        garbagePacket[0] = 0x45;
        byte[][] garbageFragments = TestPackets.Fragments(garbagePacket, 2, 512);
        byte[]? last = null;
        for (int i = 0; i < garbageFragments.Length; i++)
        {
            L3ReassemblyStatus status = reassembler.Add(garbageFragments[i], Tick * (i + 1), out byte[]? packet);
            Assert.Equal(i == garbageFragments.Length - 1 ? L3ReassemblyStatus.InvalidInnerPacket : L3ReassemblyStatus.Accepted, status);
            last = packet;
        }

        Assert.Null(last);
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.ChargedBytes);
        Assert.Equal(0, reassembler.Counters.Delivered);
        Assert.Equal(2, reassembler.Counters.DroppedInvalidInnerPacket);

        L3Reassembler disabledFamily = new(new L3ReassemblyOptions { EnabledFamilies = L3AddressFamilies.IPv4 });
        byte[] v6 = TestPackets.Ipv6(100);
        Assert.Equal(L3ReassemblyStatus.InvalidInnerPacket, disabledFamily.Add(Frame(v6, 3, 0, cap: 1500), Tick * 0, out _));
        Assert.Equal(1, disabledFamily.Counters.DroppedInvalidInnerPacket);

        L3Reassembler noInnerValidation = new(new L3ReassemblyOptions { ValidateInnerPacket = false });
        byte[] garbageDatagram = Raw(1, 0, 60, false, 60);
        Assert.Equal(L3ReassemblyStatus.Completed, noInnerValidation.Add(garbageDatagram, Tick * 0, out byte[]? raw));
        Assert.Equal(garbageDirect, raw);
    }

    [Fact]
    public void Too_large_packets_and_malformed_datagrams_are_dropped()
    {
        L3Reassembler reassembler = new(new L3ReassemblyOptions { Mtu = 1280 });
        byte[][] fragments = TestPackets.Fragments(TestPackets.Ipv4(1500), 1, 512);
        Assert.Equal(L3ReassemblyStatus.TooLarge, reassembler.Add(fragments[0], Tick * 0, out _));
        Assert.Equal(1, reassembler.Counters.DroppedTooLarge);
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.ChargedBytes);

        // total_length above the absolute 1500-byte protocol ceiling is a parser error, still reported as TooLarge.
        Assert.Equal(L3ReassemblyStatus.TooLarge, reassembler.Add(Raw(2, 0, 1501, false, 10), Tick * 1, out _));
        Assert.Equal(2, reassembler.Counters.DroppedTooLarge);

        Assert.Equal(L3ReassemblyStatus.Malformed, reassembler.Add(new byte[5], Tick * 2, out _));
        Assert.Equal(1, reassembler.Counters.DroppedMalformed);
        Assert.Equal(L3ReassemblyStatus.Malformed, reassembler.Add(Raw(3, 0, 1500, true, 496, flags: 0x02), Tick * 3, out _));
        Assert.Equal(2, reassembler.Counters.DroppedMalformed);
        Assert.Equal(0, reassembler.ActiveSlots);
    }

    [Fact]
    public void Malformed_fragment_for_an_active_packet_kills_the_slot_and_tombstones_it()
    {
        byte[] packet = TestPackets.Ipv4(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 5, 512);
        L3Reassembler reassembler = new();
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 0, out _));
        Assert.Equal(1, reassembler.ActiveSlots);

        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(Raw(5, 0, 1500, true, 496, flags: 0x02), Tick * 1, out _));
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(L3Reassembler.TombstoneChargeBytes, reassembler.ChargedBytes);
        Assert.Equal(1, reassembler.TombstoneCount);
        Assert.Equal(1, reassembler.Counters.DroppedConflict);

        Assert.Equal(L3ReassemblyStatus.Tombstoned, reassembler.Add(fragments[1], Tick * 2, out _));
        Assert.Equal(1, reassembler.Counters.DroppedTombstoned);
        Assert.Equal(0, reassembler.Counters.DroppedMalformed);
        Assert.Equal(0, reassembler.ActiveSlots);
    }

    [Fact]
    public void Enforces_slot_limit_and_releases_slots_on_delivery_and_timeout()
    {
        L3Reassembler reassembler = new(new L3ReassemblyOptions { MaxSlots = 2 });
        byte[] p1 = TestPackets.Ipv4(1500);
        byte[] p2 = TestPackets.Ipv4(1500);
        byte[] p3 = TestPackets.Ipv4(1500);
        byte[][] f1 = TestPackets.Fragments(p1, 10, 512);
        byte[][] f2 = TestPackets.Fragments(p2, 11, 512);
        byte[][] f3 = TestPackets.Fragments(p3, 12, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f1[0], Tick * 0, out _));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f2[0], Tick * 1, out _));
        Assert.Equal(L3ReassemblyStatus.SlotLimit, reassembler.Add(f3[0], Tick * 2, out _));
        Assert.Equal(2, reassembler.ActiveSlots);
        Assert.Equal(1, reassembler.Counters.DroppedSlotLimit);
        Assert.Equal(4024, reassembler.ChargedBytes);
        for (int i = 1; i < 4; i++)
        {
            Assert.Equal(i == 3 ? L3ReassemblyStatus.Completed : L3ReassemblyStatus.Accepted, reassembler.Add(f1[i], Tick * (2 + i), out byte[]? completed));
            if (i == 3)
            {
                Assert.Equal(p1, completed);
            }
        }

        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f3[0], Tick * 10, out _));
        Assert.Equal(2, reassembler.ActiveSlots);
        Assert.Equal(2, reassembler.Expire(Tick * 1500));
        Assert.Equal(0, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.ChargedBytes);
        Assert.Equal(2, reassembler.Counters.TimedOutSlots);
    }

    [Fact]
    public void Enforces_memory_budget_and_evicts_tombstones_to_admit_slots()
    {
        L3Reassembler reassembler = new(new L3ReassemblyOptions { MemoryBudgetBytes = 2048 });
        byte[] p1 = TestPackets.Ipv4(1500);
        byte[] p2 = TestPackets.Ipv4(1500);
        byte[][] f1 = TestPackets.Fragments(p1, 20, 512);
        byte[][] f2 = TestPackets.Fragments(p2, 21, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f1[0], Tick * 0, out _));
        Assert.Equal(2012, reassembler.ChargedBytes);
        Assert.Equal(L3ReassemblyStatus.MemoryLimit, reassembler.Add(f2[0], Tick * 1, out _));
        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(1, reassembler.Counters.DroppedMemoryLimit);
        Assert.Equal(2012, reassembler.ChargedBytes);
        Assert.Equal(1, reassembler.Expire(Tick * 1000));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f2[0], Tick * 1000, out _));
        Assert.Equal(1, reassembler.ActiveSlots);

        L3Reassembler tight = new(new L3ReassemblyOptions { MemoryBudgetBytes = 2012 });
        byte[] p3 = TestPackets.Ipv4(1500);
        byte[] p4 = TestPackets.Ipv4(1496);
        byte[][] f3 = TestPackets.Fragments(p3, 30, 512);
        byte[][] f4 = TestPackets.Fragments(p4, 30, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, tight.Add(f3[0], Tick * 0, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, tight.Add(f4[0], Tick * 1, out _));
        Assert.Equal(0, tight.ActiveSlots);
        Assert.Equal(1, tight.TombstoneCount);
        Assert.Equal(64, tight.ChargedBytes);
        byte[][] f5 = TestPackets.Fragments(TestPackets.Ipv4(1500), 31, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, tight.Add(f5[0], Tick * 2, out _));
        Assert.Equal(1, tight.ActiveSlots);
        Assert.Equal(0, tight.TombstoneCount);
        Assert.Equal(2012, tight.ChargedBytes);
    }

    [Fact]
    public void Rejects_conflicting_fragment_boundaries_and_respects_tombstone_lifetime()
    {
        byte[] packet = TestPackets.Ipv4(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 40, 512);
        L3Reassembler reassembler = new();
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 0, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(Raw(40, 100, 1500, true, 496), Tick * 0, out _));
        Assert.Equal(1, reassembler.Counters.DroppedConflict);
        Assert.Equal(L3ReassemblyStatus.Tombstoned, reassembler.Add(fragments[1], Tick * 500, out _));
        Assert.Equal(1, reassembler.Counters.DroppedTombstoned);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 1000, out _));
        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.TombstoneCount);
        Assert.Equal(1, reassembler.Expire(Tick * 2000));

        // Chunk length differs from the established template.
        byte[][] f41 = TestPackets.Fragments(packet, 41, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f41[0], Tick * 2000, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(Raw(41, 496, 1500, true, 500), Tick * 2001, out _));

        // Final fragment ends at total_length but is not the template final fragment.
        byte[][] f42 = TestPackets.Fragments(packet, 42, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f42[0], Tick * 3000, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(Raw(42, 992, 1500, false, 508), Tick * 3001, out _));

        // Second template fragment uses a different chunk length.
        byte[][] f43 = TestPackets.Fragments(packet, 43, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f43[0], Tick * 4000, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(Raw(43, 500, 1500, true, 500), Tick * 4001, out _));

        // total_length mismatch with an existing slot.
        byte[][] f44 = TestPackets.Fragments(packet, 44, 512);
        byte[][] shorter = TestPackets.Fragments(TestPackets.Ipv4(1496), 44, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(f44[0], Tick * 5000, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, reassembler.Add(shorter[0], Tick * 5001, out _));
        Assert.Equal(5, reassembler.Counters.DroppedConflict);
        Assert.Equal(0, reassembler.ActiveSlots);
    }

    [Fact]
    public void Tombstone_limit_evicts_oldest_and_zero_disables_tombstones()
    {
        byte[] p = TestPackets.Ipv4(1500);
        L3Reassembler limited = new(new L3ReassemblyOptions { MaxTombstones = 2 });
        foreach (ulong id in new ulong[] { 50, 51, 52 })
        {
            byte[][] fragments = TestPackets.Fragments(p, id, 512);
            byte[][] conflicting = TestPackets.Fragments(TestPackets.Ipv4(1496), id, 512);
            Assert.Equal(L3ReassemblyStatus.Accepted, limited.Add(fragments[0], Tick * 0, out _));
            Assert.Equal(L3ReassemblyStatus.Conflict, limited.Add(conflicting[0], Tick * 0, out _));
        }

        Assert.Equal(2, limited.TombstoneCount);
        Assert.Equal(L3ReassemblyStatus.Tombstoned, limited.Add(TestPackets.Fragments(p, 51, 512)[1], Tick * 10, out _));
        Assert.Equal(L3ReassemblyStatus.Accepted, limited.Add(TestPackets.Fragments(p, 50, 512)[1], Tick * 10, out _));
        Assert.Equal(2, limited.TombstoneCount);

        L3Reassembler none = new(new L3ReassemblyOptions { MaxTombstones = 0 });
        byte[][] z1 = TestPackets.Fragments(p, 60, 512);
        byte[][] z2 = TestPackets.Fragments(TestPackets.Ipv4(1496), 60, 512);
        Assert.Equal(L3ReassemblyStatus.Accepted, none.Add(z1[0], Tick * 0, out _));
        Assert.Equal(L3ReassemblyStatus.Conflict, none.Add(z2[0], Tick * 1, out _));
        Assert.Equal(0, none.TombstoneCount);
        Assert.Equal(L3ReassemblyStatus.Accepted, none.Add(z1[1], Tick * 2, out _));
    }

    [Fact]
    public void Expired_slots_cannot_complete_after_timeout_even_without_timer_tick()
    {
        byte[] packet = TestPackets.Ipv4(1500);
        byte[][] fragments = TestPackets.Fragments(packet, 70, 512);
        L3Reassembler reassembler = new();
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[0], Tick * 0, out _));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[1], Tick * 900, out _));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[2], Tick * 1000, out _));
        Assert.Equal(L3ReassemblyStatus.Accepted, reassembler.Add(fragments[3], Tick * 1001, out byte[]? packetOut));
        Assert.Null(packetOut);
        Assert.Equal(1, reassembler.Counters.TimedOutSlots);
        Assert.Equal(1, reassembler.ActiveSlots);
        Assert.Equal(0, reassembler.Counters.Delivered);
    }

    [Fact]
    public void Rejects_invalid_options_and_negative_time()
    {
        L3ReassemblyOptions[] invalid =
        [
            new() { Mtu = 1279 },
            new() { Mtu = 1501 },
            new() { MaxSlots = 0 },
            new() { MaxSlots = 9 },
            new() { MemoryBudgetBytes = 575 },
            new() { MemoryBudgetBytes = 32769 },
            new() { Timeout = TimeSpan.FromMilliseconds(99) },
            new() { Timeout = TimeSpan.FromMilliseconds(2001) },
            new() { MaxTombstones = -1 },
            new() { MaxTombstones = 9 },
            new() { EnabledFamilies = 0 },
            new() { EnabledFamilies = 0x04 },
        ];

        foreach (L3ReassemblyOptions options in invalid)
        {
            Assert.ThrowsAny<ArgumentException>(() => new L3Reassembler(options));
        }
        _ = new L3Reassembler(new L3ReassemblyOptions { MemoryBudgetBytes = 32768 });

        L3Reassembler reassembler = new();
        Assert.Throws<ArgumentOutOfRangeException>(() => reassembler.Add([], Tick * -1, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => reassembler.Expire(Tick * -1));
    }
}
