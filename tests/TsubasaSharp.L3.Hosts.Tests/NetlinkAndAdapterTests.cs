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

    private static byte[] TupleAttr(ushort tupleType, bool v6, byte[] src, byte[] dst)
    {
        // CTA_TUPLE_IP -> { CTA_IP_V4_SRC/DST | CTA_IP_V6_SRC/DST }; plus an unrelated proto attr before it.
        byte[] ip = Attr(1, Attr((ushort)(v6 ? 3 : 1), src), Attr((ushort)(v6 ? 4 : 2), dst));
        byte[] proto = Attr(2, [0, 17, 0, 0, 0x00, 0x35, 0x00, 0x35]);
        return Attr(tupleType, proto, ip);
    }

    private static byte[] Entry(bool v6, byte[] src, byte[] dst, bool includeReply = true, bool includeZone = true)
    {
        byte[] orig = TupleAttr(1, v6, src, dst);
        byte[] reply = TupleAttr(2, v6, dst, src);
        byte[] attrs = includeReply ? Concat(orig, reply) : orig;
        if (includeZone) attrs = Concat(attrs, Attr(20, [0, 0, 0, 0]));
        attrs = Concat(attrs, Attr(3, [0, 0, 0, 0]), Attr(7, [0, 0, 0, 60]));
        int total = 20 + attrs.Length;
        byte[] message = new byte[total];
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(0, 4), (uint)total);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(4, 2), 0x0101);
        message[16] = (byte)(v6 ? 10 : 2);
        message[17] = 0;
        attrs.CopyTo(message.AsSpan(20));
        return message;
    }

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
        // nfgen(4) + orig + reply + zone, excluding status/timeout attributes.
        int expectedOrig = TupleAttr(1, false, src, dst).Length;
        int expectedReply = TupleAttr(2, false, dst, src).Length;
        Assert.Equal(4 + expectedOrig + expectedReply + 8, payload.Length);
        Assert.Equal(20, BinaryPrimitives.ReadUInt16LittleEndian(payload.AsSpan(4 + expectedOrig + expectedReply + 2, 2)) & 0x3fff);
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
        // Missing reply tuple.
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(Entry(false, [100, 64, 10, 2], [8, 8, 8, 8], includeReply: false), out _, out _));
        // Wrong family/version/type.
        byte[] badFamily = good.ToArray(); badFamily[16] = 7;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badFamily, out _, out _));
        byte[] badVersion = good.ToArray(); badVersion[17] = 1;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badVersion, out _, out _));
        byte[] badType = good.ToArray(); badType[4] = 0x02;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badType, out _, out _));
        byte[] badLength = good.ToArray(); badLength[0] ^= 0x10;
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badLength, out _, out _));
        // Truncated first attribute.
        byte[] truncated = good[..(good.Length - 1)];
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(truncated, out _, out _));
        // Attribute length that exceeds the message.
        byte[] badAttr = good.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(badAttr.AsSpan(20, 2), 4096);
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(badAttr, out _, out _));
        // IPv6 entry with a 4-byte source address.
        byte[] badIpLength = TupleAttr(1, true, [1, 2, 3, 4], [1, 2, 3, 4]);
        byte[] attrs = Concat(badIpLength, TupleAttr(2, true, [1, 2, 3, 4], [1, 2, 3, 4]));
        byte[] msg = new byte[20 + attrs.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(0, 4), (uint)msg.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(4, 2), 0x0101);
        msg[16] = 10; msg[17] = 0; attrs.CopyTo(msg.AsSpan(20));
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(msg, out _, out _));
        Assert.False(L3NetlinkConntrackCleaner.TryParseConntrackEntry(good.AsSpan(0, 19), out _, out _));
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