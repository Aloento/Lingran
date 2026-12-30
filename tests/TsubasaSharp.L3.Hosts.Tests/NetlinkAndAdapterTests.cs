using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class NetlinkAndAdapterTests
{
    private static byte[] Attr(ushort type, params byte[][] parts)
    {
        int payload = parts.Sum(static p => p.Length);
        int length = 4 + payload;
        byte[] result = new byte[(length + 3) & ~3];
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(0, 2), (ushort)length);
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(2, 2), type);
        int offset = 4;
        foreach (byte[] part in parts) { part.CopyTo(result.AsSpan(offset)); offset += part.Length; }
        return result;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        byte[] result = new byte[parts.Sum(static p => p.Length)];
        int offset = 0;
        foreach (byte[] part in parts) { part.CopyTo(result.AsSpan(offset)); offset += part.Length; }
        return result;
    }

    private static byte[] IpAttr(bool v6, byte[] src, byte[] dst) => Attr(1, Attr((ushort)(v6 ? 3 : 1), src), Attr((ushort)(v6 ? 4 : 2), dst));

    private static byte[] ProtoAttr() => Attr(2, [0, 17, 0, 0, 0x00, 0x35, 0x00, 0x35]);

    private static byte[] TupleAttr(ushort tupleType, bool v6, byte[] src, byte[] dst) => Attr(tupleType, ProtoAttr(), IpAttr(v6, src, dst));

    private static byte[] Entry(bool v6, byte[] src, byte[] dst, bool includeReply = true, bool includeZone = true, bool includeMaster = false, uint seq = 1, byte[]? masterSrc = null, byte[]? masterDst = null)
    {
        byte[] orig = TupleAttr(1, v6, src, dst);
        byte[] reply = TupleAttr(2, v6, dst, src);
        byte[] attrs = includeReply ? Concat(orig, reply) : orig;
        if (includeMaster)
        {
            // Top-level CTA_TUPLE_MASTER=14 whose body is a tuple attribute list (CTA_TUPLE_IP=1 ...).
            attrs = Concat(attrs, Attr(14, ProtoAttr(), IpAttr(v6, masterSrc!, masterDst!)));
        }
        if (includeZone) attrs = Concat(attrs, Attr(18, [0, 0]));
        attrs = Concat(attrs, Attr(3, [0, 0, 0, 0]), Attr(7, [0, 0, 0, 60]), Attr(20, [0, 0, 0, 0, 0, 0, 0, 0]));
        return NetlinkMessage(0x0100, seq, (byte)(v6 ? 10 : 2), (byte)0, attrs, payloadOffset: 20);
    }

    private static byte[] NetlinkMessage(ushort type, uint seq, byte family, byte version, byte[] body, int payloadOffset)
    {
        int total = payloadOffset + body.Length;
        byte[] message = new byte[total];
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(0, 4), (uint)total);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(4, 2), type);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(8, 4), seq);
        message[16] = family;
        message[17] = version;
        body.CopyTo(message.AsSpan(payloadOffset));
        return message;
    }

    private static byte[] Done(uint seq) => NetlinkMessage(3, seq, 0, 0, new byte[4], 16);
    private static byte[] Ack(uint seq, int error) => NetlinkMessage(2, seq, 0, 0, BitConverter.GetBytes(error), 16);
    private static byte[] DumpPacket(uint seq, params byte[][] entries) => Concat([.. entries, Done(seq)]);

    [Fact]
    public void Parses_ipv4_conntrack_entry_and_builds_delete_payload()
    {
        byte[] src = [100, 64, 10, 2];
        byte[] dst = [8, 8, 8, 8];
        byte[] entry = Entry(false, src, dst);
        Assert.True(L3NetlinkConntrackCleaner.TryParseConntrackEntry(entry, out IPAddress? parsed, out byte[]? payload));
        Assert.Equal(IPAddress.Parse("100.64.10.2"), parsed);
        Assert.NotNull(payload);
        Assert.Equal(2, payload![0]);
        Assert.Equal(0, payload[1]);
        // nfgen(4) + orig + reply + zone, excluding status/timeout/timestamp attributes.
        int expectedOrig = TupleAttr(1, false, src, dst).Length;
        int expectedReply = TupleAttr(2, false, dst, src).Length;
        Assert.Equal(4 + expectedOrig + expectedReply + 8, payload.Length);
        ushort zoneType = (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(payload.AsSpan(4 + expectedOrig + expectedReply + 2, 2)) & 0x3fff);
        Assert.Equal(18, zoneType);
    }

    [Fact]
    public void Parses_ipv6_conntrack_entry()
    {
        byte[] src = IPAddress.Parse("fd00:10::2").GetAddressBytes();
        byte[] dst = IPAddress.Parse("2606:4700:4700::1111").GetAddressBytes();
        byte[] entry = Entry(true, src, dst);
        Assert.True(L3NetlinkConntrackCleaner.TryParseConntrackEntry(entry, out IPAddress? parsed, out byte[]? payload));
        Assert.Equal(IPAddress.Parse("fd00:10::2"), parsed);
        Assert.Equal(10, payload![0]);
    }

    [Fact]
    public void Malformed_conntrack_entries_fail_closed()
    {
        byte[] good = Entry(false, [100, 64, 10, 2], [8, 8, 8, 8]);
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(Entry(false, [100, 64, 10, 2], [8, 8, 8, 8], includeReply: false), out _, out _));
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(Entry(false, [100, 64, 10, 2], [8, 8, 8, 8], includeZone: false, includeMaster: true, masterSrc: [1, 2, 3], masterDst: [4, 5, 6, 7]), out _, out _));
        // Malformed reply tuple (no CTA_TUPLE_IP) must fail closed.
        byte[] malformedReply = NetlinkMessage(0x0100, 1, 2, 0, Concat(TupleAttr(1, false, [100, 64, 10, 2], [8, 8, 8, 8]), Attr(2, ProtoAttr())), 20);
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(malformedReply, out _, out _));
        byte[] badFamily = good.ToArray(); badFamily[16] = 7;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badFamily, out _, out _));
        byte[] badVersion = good.ToArray(); badVersion[17] = 1;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badVersion, out _, out _));
        // Old GET type 0x0101 and DELETE-free wrong types are not dump entries.
        byte[] badType = good.ToArray(); badType[4] = 0x01;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badType, out _, out _));
        badType[5] = 0x02;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badType, out _, out _));
        byte[] badLength = good.ToArray(); badLength[0] ^= 0x10;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badLength, out _, out _));
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(good[..(good.Length - 1)], out _, out _));
        byte[] badAttr = good.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(badAttr.AsSpan(20, 2), 4096);
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badAttr, out _, out _));
        // Duplicate CTA_TUPLE_ORIG is malformed.
        byte[] orig = TupleAttr(1, false, [100, 64, 10, 2], [8, 8, 8, 8]);
        byte[] dup = Entry(false, [100, 64, 10, 2], [8, 8, 8, 8]);
        byte[] duplicated = NetlinkMessage(0x0100, 1, 2, 0, Concat(orig, orig, TupleAttr(2, false, [8, 8, 8, 8], [100, 64, 10, 2])), 20);
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(duplicated, out _, out _));
        // IPv6 entry with a 4-byte source address.
        byte[] attrs = Concat(TupleAttr(1, true, [1, 2, 3, 4], [1, 2, 3, 4]), TupleAttr(2, true, [1, 2, 3, 4], [1, 2, 3, 4]));
        byte[] msg = NetlinkMessage(0x0100, 1, 10, 0, attrs, 20);
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(msg, out _, out _));
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(good.AsSpan(0, 19), out _, out _));
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry([], out _, out _));
    }

    private static L3ConntrackEntry Parsed(bool v6, byte[] src, byte[] dst, bool master = false, byte[]? masterSrc = null, byte[]? masterDst = null)
    {
        Assert.True(L3NetlinkConntrackCleaner.TryParseConntrackEntry(Entry(v6, src, dst, includeMaster: master, masterSrc: masterSrc, masterDst: masterDst), out L3ConntrackEntry? entry));
        return entry!;
    }

    [Fact]
    public void Related_entries_are_selected_through_master_chain_and_deleted_before_masters()
    {
        IPAddress poolAddress = IPAddress.Parse("100.64.10.2");
        var master = Parsed(false, [100, 64, 10, 2], [8, 8, 8, 8]);
        var directRelated = Parsed(false, [8, 8, 8, 8], [100, 64, 10, 2], master: true, masterSrc: [100, 64, 10, 2], masterDst: [8, 8, 8, 8]);
        var nestedRelated = Parsed(false, [9, 9, 9, 9], [100, 64, 10, 2], master: true, masterSrc: [8, 8, 8, 8], masterDst: [100, 64, 10, 2]);
        // Grandchild whose CTA_TUPLE_MASTER matches nestedRelated.OriginalTuple.
        var grandChild = new L3ConntrackEntry(IPAddress.Parse("1.1.1.1"), null, [9, 9], nestedRelated.OriginalTuple, [2, 0, 0, 0, 1, 2, 3, 4]);
        var unrelated = new L3ConntrackEntry(IPAddress.Parse("4.4.4.4"), null, [9, 9], null, [2, 0, 0, 0, 5, 6, 7, 8]);
        Assert.True(L3NetlinkConntrackCleaner.TrySelectEntries([master, directRelated, nestedRelated, grandChild, unrelated], a => a.Equals(poolAddress), out List<(L3ConntrackEntry Entry, int Depth)> selected));
        Assert.Equal(4, selected.Count);
        Assert.Equal(3, selected.Single(x => ReferenceEquals(x.Entry, grandChild)).Depth);
        Assert.Equal(1, selected.Single(x => ReferenceEquals(x.Entry, directRelated)).Depth);
        Assert.Equal(2, selected.Single(x => ReferenceEquals(x.Entry, nestedRelated)).Depth);
        Assert.Equal(0, selected.Single(x => ReferenceEquals(x.Entry, master)).Depth);
        Assert.DoesNotContain(selected, x => ReferenceEquals(x.Entry, unrelated));
        // Depth descending is the deletion order used by Run.
        Assert.Equal(grandChild, selected.OrderByDescending(x => x.Depth).First().Entry);
    }

    [Fact]
    public void Master_chain_cycles_and_over_deep_chains_fail_closed()
    {
        var a = new L3ConntrackEntry(IPAddress.Parse("8.8.8.8"), null, [1, 1, 1, 1], [2, 2, 2, 2], [2, 0, 0, 0]);
        var b = new L3ConntrackEntry(IPAddress.Parse("9.9.9.9"), null, [2, 2, 2, 2], [1, 1, 1, 1], [2, 0, 0, 0]);
        Assert.False(L3NetlinkConntrackCleaner.TrySelectEntries([a, b], x => x.Equals(IPAddress.Parse("100.64.10.2")), out _));
        var chain = new List<L3ConntrackEntry>();
        for (int i = 0; i < 20; i++)
        {
            byte[] own = [(byte)i, 0, 0, 1];
            byte[] next = [(byte)(i + 1), 0, 0, 1];
            IPAddress src = i == 19 ? IPAddress.Parse("100.64.10.2") : IPAddress.Parse("8.8.8." + (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture));
            chain.Add(new L3ConntrackEntry(src, null, own, i == 19 ? null : next, [2, 0, 0, 0]));
        }
        // Last entry matches directly, 18 links back exceeds MaxRelatedDepth=16.
        chain.Reverse();
        // Build a chain where only entry 0 matches and each later entry points to the previous tuple.
        var deep = new List<L3ConntrackEntry>();
        deep.Add(new L3ConntrackEntry(IPAddress.Parse("100.64.10.2"), null, [0, 0, 0, 1], null, [2, 0, 0, 0]));
        for (int i = 1; i < 18; i++) deep.Add(new L3ConntrackEntry(IPAddress.Parse("8.8.8." + (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)), null, [(byte)i, 0, 0, 1], [(byte)(i - 1), 0, 0, 1], [2, 0, 0, 0]));
        Assert.False(L3NetlinkConntrackCleaner.TrySelectEntries(deep, x => x.Equals(IPAddress.Parse("100.64.10.2")), out _));
    }

    private sealed class ScriptedTransport : IL3NetlinkTransport
    {
        public readonly List<byte[]> Sent = [];
        public readonly Queue<byte[]> Replies = new();
        public Func<int, byte[], int>? OnSend;
        public int ReceiveCount;
        public int Family;
        public ScriptedTransport(int family) => Family = family;
        public bool Send(ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            Sent.Add(copy);
            int count = Replies.Count;
            if (OnSend is not null && OnSend(count, copy) == 0) return false;
            return Replies.Count > 0;
        }
        public int Receive(byte[] buffer)
        {
            ReceiveCount++;
            if (Replies.Count == 0) return -1;
            byte[] next = Replies.Dequeue();
            int length = Math.Min(buffer.Length, next.Length);
            next.AsSpan(0, length).CopyTo(buffer);
            return length;
        }
        public void Dispose() { }
    }

    private static (L3NetlinkConntrackCleaner Cleaner, ScriptedTransport V4, ScriptedTransport V6, List<byte[]> Deleted) ScriptedCleaner(bool firstDumpHasEntries = true, int ackError = 0, bool skipAck = false, bool residual = false)
    {
        var deleted = new List<byte[]>();
        var v4 = new ScriptedTransport(4);
        int dumpIndex = 0;
        v4.OnSend = (_, request) =>
        {
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(4, 2));
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(6, 2));
            uint seq = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(8, 4));
            int code = type & 0xff;
            if (code == 1 && (flags & 0x300) != 0)
            {
                dumpIndex++;
                byte[] entry = Entry(false, [100, 64, 10, 2], [8, 8, 8, 8], seq: seq);
                if ((dumpIndex == 1 && firstDumpHasEntries) || residual) v4.Replies.Enqueue(DumpPacket(seq, entry));
                else v4.Replies.Enqueue(DumpPacket(seq));
                return 1;
            }
            if (code == 2)
            {
                deleted.Add(request);
                if (!skipAck) v4.Replies.Enqueue(Ack(seq, ackError));
                return 1;
            }
            return -1;
        };
        var v6 = new ScriptedTransport(6);
        v6.OnSend = (_, request) =>
        {
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(request.AsSpan(4, 2));
            uint seq = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(8, 4));
            int code = type & 0xff;
            if (code == 1) { v6.Replies.Enqueue(DumpPacket(seq)); return 1; }
            if (code == 2) { deleted.Add(request); v6.Replies.Enqueue(Ack(seq, 0)); return 1; }
            return -1;
        };
        var cleaner = new L3NetlinkConntrackCleaner(family => family == AddressFamily.InterNetwork ? v4 : v6);
        return (cleaner, v4, v6, deleted);
    }

    [Fact]
    public async Task Run_dumps_deletes_with_ack_and_rechecks_residual_entries()
    {
        (L3NetlinkConntrackCleaner cleaner, ScriptedTransport v4, ScriptedTransport v6, List<byte[]> deleted) = ScriptedCleaner();
        Assert.True(await cleaner.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.Equal(2, v4.Sent.Count(s => (BinaryPrimitives.ReadUInt16LittleEndian(s.AsSpan(4, 2)) & 0xff) == 1));
        Assert.Single(deleted);
        byte[] delete = deleted[0];
        Assert.Equal(2, BinaryPrimitives.ReadUInt16LittleEndian(delete.AsSpan(4, 2)) & 0xff);
        Assert.Equal(0x05, BinaryPrimitives.ReadUInt16LittleEndian(delete.AsSpan(6, 2)));
        Assert.Equal(2, delete[16]);
        Assert.Equal(0, delete[17]);
        // delete carries nfgen + orig + reply + zone (no status/timeout/timestamp); length is self-consistent and > header+nfgen.
        Assert.Equal(delete.Length, (int)BinaryPrimitives.ReadUInt32LittleEndian(delete.AsSpan(0, 4)));
        Assert.True(delete.Length > 20);
        // ClearPool for an IPv6 prefix uses an IPv6 netlink dump even with no entries.
        Assert.True(await cleaner.ClearPoolAsync(new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64)));
        Assert.Equal(10, v6.Sent[0][16]);
    }

    [Fact]
    public async Task Run_fails_closed_on_missing_or_failed_ack_residual_or_bad_dump()
    {
        (L3NetlinkConntrackCleaner noAck, _, _, _) = ScriptedCleaner(skipAck: true);
        Assert.False(await noAck.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        (L3NetlinkConntrackCleaner badAck, _, _, _) = ScriptedCleaner(ackError: -1);
        Assert.False(await badAck.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        (L3NetlinkConntrackCleaner enoent, _, _, _) = ScriptedCleaner(ackError: -2);
        Assert.True(await enoent.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        (L3NetlinkConntrackCleaner residual, _, _, _) = ScriptedCleaner(residual: true);
        Assert.False(await residual.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        (L3NetlinkConntrackCleaner empty, ScriptedTransport v4, _, _) = ScriptedCleaner(firstDumpHasEntries: false);
        Assert.True(await empty.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.Equal(2, v4.Sent.Count); // initial dump + postcondition re-dump even when nothing matched
        var nullFactory = new L3NetlinkConntrackCleaner(_ => null);
        Assert.False(await nullFactory.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.Equal(-1, await nullFactory.CountAddressAsync(IPAddress.Parse("100.64.10.2")));
        (L3NetlinkConntrackCleaner diagnostic, ScriptedTransport diagnosticV4, _, _) = ScriptedCleaner(firstDumpHasEntries: false);
        Assert.Equal(0, await diagnostic.CountAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.Single(diagnosticV4.Sent);
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        Assert.False(await empty.ClearAddressAsync(IPAddress.Parse("100.64.10.2"), cancellation.Token));
    }

    [Fact]
    public async Task Run_rejects_wrong_sequence_and_done_errors()
    {
        L3NetlinkConntrackCleaner Make(Func<uint, byte[]?> reply) 
        {
            var t = new ScriptedTransport(4);
            t.OnSend = (_, request) =>
            {
                uint seq = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(8, 4));
                byte[]? r = reply(seq);
                if (r is not null) t.Replies.Enqueue(r);
                return 1;
            };
            return new L3NetlinkConntrackCleaner(_ => t);
        }
        Assert.False(await Make(seq => DumpPacket(seq + 1)).ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        byte[] entry = Entry(false, [100, 64, 10, 2], [8, 8, 8, 8]);
        Assert.False(await Make(seq => Concat(entry, Done(seq + 2))).ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.False(await Make(seq => NetlinkMessage(2, seq, 0, 0, BitConverter.GetBytes(-1), 16)).ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.False(await Make(seq => NetlinkMessage(3, seq, 0, 0, BitConverter.GetBytes(-1), 16)).ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.False(await Make(seq => NetlinkMessage(4, seq, 0, 0, new byte[4], 16)).ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
    }

    [Fact]
    public async Task Platform_tun_adapter_enforces_packet_and_ownership_rules()
    {
        var raw = new FakePlatformTun { ReadResult = 42 };
        var adapter = new L3PlatformTunDevice(raw, "tsl3s0", 1280, ownsInner: false);
        Assert.Equal("tsl3s0", adapter.Name);
        Assert.Equal(1280, adapter.Mtu);
        Assert.Equal(42, await adapter.ReadPacketAsync(new byte[1280], CancellationToken.None));
        await adapter.WritePacketAsync(new byte[1280], CancellationToken.None);
        Assert.Equal(1280, raw.Written.Length);
        await Assert.ThrowsAsync<ArgumentException>(async () => await adapter.WritePacketAsync(new byte[0], CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(async () => await adapter.WritePacketAsync(new byte[1281], CancellationToken.None));
        await adapter.DisposeAsync();
        Assert.False(raw.Disposed);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await adapter.ReadPacketAsync(new byte[1280], CancellationToken.None));
        raw.ReadResult = 0;
        var zero = new L3PlatformTunDevice(raw, "tun", 1500);
        await Assert.ThrowsAsync<IOException>(async () => await zero.ReadPacketAsync(new byte[1500], CancellationToken.None));
        raw.ReadResult = -1;
        await Assert.ThrowsAsync<IOException>(async () => await zero.ReadPacketAsync(new byte[1500], CancellationToken.None));
        await zero.DisposeAsync();
        Assert.True(raw.Disposed);
        Assert.Equal(1, raw.DisposeCount);
    }

    [Fact]
    public void Platform_tun_adapter_validates_constructor_and_interface_name()
    {
        var raw = new FakePlatformTun();
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PlatformTunDevice(raw, "t", 1279));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3PlatformTunDevice(raw, "t", 1501));
        Assert.Throws<ArgumentException>(() => new L3PlatformTunDevice(raw, " ", 1500));
        Assert.Throws<ArgumentNullException>(() => new L3PlatformTunDevice(null!, "t", 1500));
    }

    [Fact]
    public void Netlink_cleaner_refuses_non_linux_without_throwing_in_constructor_only_matches_platform()
    {
        if (OperatingSystem.IsLinux()) return;
        Assert.Throws<PlatformNotSupportedException>(() => new L3NetlinkConntrackCleaner());
    }
}
