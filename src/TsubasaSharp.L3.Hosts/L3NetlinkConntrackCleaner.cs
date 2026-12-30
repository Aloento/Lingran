using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TsubasaSharp.L3.Hosts;

/// <summary>One netlink datagram transport used by the ctnetlink cleaner. Tests inject a scripted implementation.</summary>
internal interface IL3NetlinkTransport : IDisposable
{
    bool Send(ReadOnlySpan<byte> datagram);
    /// <summary>Returns the datagram length, or a non-positive value on timeout/error/EOF.</summary>
    int Receive(byte[] buffer);
}

/// <summary>One parsed conntrack dump entry; original tuple bytes are compared verbatim to resolve related entries.</summary>
internal sealed record L3ConntrackEntry(
    IPAddress OriginalSource,
    IPAddress? MasterSource,
    byte[] OriginalTuple,
    byte[]? MasterTuple,
    byte[] DeletePayload);

/// <summary>
/// Minimal ctnetlink (NETLINK_NETFILTER) client: dumps conntrack entries, resolves CTA_TUPLE_MASTER related
/// entries, deletes every selected entry by exact tuple with per-request ACK handling, then re-dumps and proves
/// no selected entry remains. No shell commands and no external conntrack binary. Any protocol/kernel/
/// permission/parse failure returns false so the caller quarantines the lease/pool.
/// Constants follow Linux UAPI nfnetlink_conntrack.h (CTA_TUPLE_MASTER=14, CTA_ZONE=18).
/// </summary>
public sealed class L3NetlinkConntrackCleaner : IL3ConntrackCleaner
{
    private const int NetlinkNetfilter = 12;
    private const int AfNetlink = 16;
    private const int SockRaw = 3;
    private const int SockCloexec = 0x80000;
    private const int NlmFRequest = 0x01;
    private const int NlmFAck = 0x04;
    private const int NlmFDump = 0x300;
    private const int NlmsgNoop = 1;
    private const int NlmsgError = 2;
    private const int NlmsgDone = 3;
    private const int NlmsgOverrun = 4;
    private const int CtnlMsgNew = 0;
    private const int CtnlMsgGet = 1;
    private const int CtnlMsgDelete = 2;
    private const int CtaTupleOrig = 1;
    private const int CtaTupleReply = 2;
    private const int CtaTupleMaster = 14;
    private const int CtaZone = 18;
    private const int CtaTupleIp = 1;
    private const int CtaTupleProto = 2;
    private const int CtaIpV4Src = 1;
    private const int CtaIpV4Dst = 2;
    private const int CtaIpV6Src = 3;
    private const int CtaIpV6Dst = 4;
    private const int MaxTuples = 65_536;
    private const int MaxDumpEntries = 262_144;
    private const int MaxRelatedDepth = 16;
    private const int SolSocket = 1;
    private const int SoRcvtimeo = 20;
    private const int SoSndtimeo = 21;
    private const int SoRcvbuf = 8;

    private readonly Func<AddressFamily, IL3NetlinkTransport?> _transportFactory;

    public L3NetlinkConntrackCleaner() : this(DefaultTransportFactory)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("ctnetlink cleanup is Linux-only.");
    }

    internal L3NetlinkConntrackCleaner(Func<AddressFamily, IL3NetlinkTransport?> transportFactory)
    {
        ArgumentNullException.ThrowIfNull(transportFactory);
        _transportFactory = transportFactory;
    }

    private static IL3NetlinkTransport? DefaultTransportFactory(AddressFamily family)
    {
        if (!OperatingSystem.IsLinux()) return null;
        return new NetlinkSocketTransport(family);
    }

    public ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        if (cancellationToken.IsCancellationRequested) return ValueTask.FromResult(false);
        return new ValueTask<bool>(Task.Run(() => Run(prefix.Network.AddressFamily, prefix.Contains, cancellationToken), cancellationToken));
    }

    public ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (cancellationToken.IsCancellationRequested) return ValueTask.FromResult(false);
        IPAddress expected = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return new ValueTask<bool>(Task.Run(() => Run(expected.AddressFamily, candidate => candidate.Equals(expected), cancellationToken), cancellationToken));
    }

    /// <summary>Diagnostic count of entries selected by the same rules as ClearAddressAsync; -1 on netlink/parse failure.</summary>
    internal ValueTask<int> CountAddressAsync(IPAddress address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (cancellationToken.IsCancellationRequested) return ValueTask.FromResult(-1);
        IPAddress expected = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return new ValueTask<int>(Task.Run(() => CountRun(expected.AddressFamily, candidate => candidate.Equals(expected), cancellationToken), cancellationToken));
    }

    private int CountRun(AddressFamily addressFamily, Func<IPAddress, bool> matches, CancellationToken cancellationToken)
    {
        if (!BitConverter.IsLittleEndian || cancellationToken.IsCancellationRequested) return -1;
        int family = addressFamily == AddressFamily.InterNetwork ? 2 : addressFamily == AddressFamily.InterNetworkV6 ? 10 : 0;
        if (family == 0) return -1;
        try
        {
            using IL3NetlinkTransport? transport = _transportFactory(addressFamily);
            if (transport is null) return -1;
            uint seq = 1;
            if (!TryDump(transport, ref seq, family, cancellationToken, out List<L3ConntrackEntry> entries)) return -1;
            if (!TrySelectEntries(entries, matches, out List<(L3ConntrackEntry Entry, int Depth)> selected)) return -1;
            return selected.Count;
        }
        catch (Exception)
        {
            return -1;
        }
    }

    private bool Run(AddressFamily addressFamily, Func<IPAddress, bool> matches, CancellationToken cancellationToken)
    {
        if (!BitConverter.IsLittleEndian || cancellationToken.IsCancellationRequested)
            return false;
        int family = addressFamily == AddressFamily.InterNetwork ? 2 : addressFamily == AddressFamily.InterNetworkV6 ? 10 : 0;
        if (family == 0) return false;
        try
        {
            using IL3NetlinkTransport? transport = _transportFactory(addressFamily);
            if (transport is null) return false;
            uint seq = 1;
            if (!TryDump(transport, ref seq, family, cancellationToken, out List<L3ConntrackEntry> entries)) return false;
            if (!TrySelectEntries(entries, matches, out List<(L3ConntrackEntry Entry, int Depth)> selected)) return false;
            if (selected.Count > MaxTuples) return false;
            // Related entries are deleted before their masters; deleting a master can itself drop related entries.
            foreach ((L3ConntrackEntry entry, int _) in selected.OrderByDescending(static item => item.Depth))
            {
                if (cancellationToken.IsCancellationRequested) return false;
                seq++;
                if (seq == 0) return false;
                byte[] deleteRequest = BuildRequest(seq, family, CtnlMsgDelete, NlmFRequest | NlmFAck, entry.DeletePayload);
                if (!transport.Send(deleteRequest)) return false;
                if (!TryReadDeleteAck(transport, seq, cancellationToken)) return false;
            }
            // Re-dump after all ACKs: cleanup succeeds only when the kernel no longer reports any selected entry.
            seq++;
            if (seq == 0) return false;
            if (!TryDump(transport, ref seq, family, cancellationToken, out List<L3ConntrackEntry> after)) return false;
            if (!TrySelectEntries(after, matches, out List<(L3ConntrackEntry Entry, int Depth)> residual)) return false;
            return residual.Count == 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool TryDump(IL3NetlinkTransport transport, ref uint seq, int family, CancellationToken cancellationToken, out List<L3ConntrackEntry> entries)
    {
        entries = [];
        byte[] request = BuildRequest(seq, family, CtnlMsgGet, NlmFRequest | NlmFDump, []);
        if (!transport.Send(request)) return false;
        byte[] buffer = new byte[64 * 1024];
        bool done = false;
        while (!done)
        {
            if (cancellationToken.IsCancellationRequested) return false;
            int received = transport.Receive(buffer);
            if (received <= 0) return false;
            int offset = 0;
            while (offset + 16 <= received)
            {
                uint length = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset, 4));
                if (length < 16 || offset + (long)length > received) return false;
                int messageLength = (int)length;
                ushort type = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 4, 2));
                uint messageSeq = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 8, 4));
                if (messageSeq != seq) return false;
                if (type == NlmsgNoop)
                {
                    offset += Align4(messageLength);
                    continue;
                }
                if (type == NlmsgDone)
                {
                    if (messageLength < 20) return false;
                    int doneError = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset + 16, 4));
                    if (doneError != 0) return false;
                    done = true;
                    break;
                }
                if (type == NlmsgError)
                {
                    if (messageLength < 20) return false;
                    int error = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset + 16, 4));
                    return false;
                }
                if (type == NlmsgOverrun) return false;
                if ((type >> 8) == 1 && (type & 0xff) == CtnlMsgNew)
                {
                    if (entries.Count >= MaxDumpEntries) return false;
                    ReadOnlySpan<byte> message = buffer.AsSpan(offset, messageLength);
                    if (!TryParseConntrackEntry(message, out L3ConntrackEntry? entry) || entry is null) return false;
                    entries.Add(entry);
                }
                else
                {
                    return false;
                }
                offset += Align4(messageLength);
            }
            if (!done && offset != 0 && offset < received) return false;
        }
        return true;
    }

    private static bool TryReadDeleteAck(IL3NetlinkTransport transport, uint seq, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[64 * 1024];
        while (true)
        {
            if (cancellationToken.IsCancellationRequested) return false;
            int received = transport.Receive(buffer);
            if (received <= 0) return false;
            int offset = 0;
            bool matched = false;
            while (offset + 16 <= received)
            {
                uint length = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset, 4));
                if (length < 16 || offset + (long)length > received) return false;
                int messageLength = (int)length;
                ushort type = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 4, 2));
                uint messageSeq = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 8, 4));
                if (type == NlmsgError)
                {
                    if (messageLength < 20 || messageSeq != seq) return false;
                    int error = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset + 16, 4));
                    // ENOENT means the entry is already gone (raced expiry); the postcondition holds.
                    if (error != 0 && error != -2) return false;
                    matched = true;
                }
                else if (type == NlmsgNoop)
                {
                }
                else
                {
                    return false;
                }
                offset += Align4(messageLength);
            }
            if (!matched && offset != 0 && offset < received) return false;
            if (matched) return true;
        }
    }

    private static int Align4(int value) => (value + 3) & ~3;

    private static byte[] BuildRequest(uint seq, int family, int ctMessage, int flags, byte[] payload)
    {
        // payload = nfgenmsg(4) + attributes. Callers pass [] for the dump request.
        int payloadLength = payload.Length == 0 ? 4 : payload.Length;
        int total = 16 + payloadLength;
        byte[] message = new byte[Align4(total)];
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(0, 4), (uint)total);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(4, 2), (ushort)((1 << 8) | ctMessage));
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(6, 2), (ushort)flags);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(8, 4), seq);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(12, 4), 0);
        if (payload.Length == 0)
        {
            message[16] = (byte)family;
            message[17] = 0; // NFNETLINK_V0
            message[18] = 0;
            message[19] = 0;
        }
        else
        {
            payload.CopyTo(message.AsSpan(16));
            message[16] = (byte)family;
            message[17] = 0;
        }
        return message;
    }

    /// <summary>Parses one kernel CT_NEW dump entry. Any malformed nested attribute fails closed.</summary>
    internal static bool TryParseConntrackEntry(ReadOnlySpan<byte> message, out IPAddress? originalSource, out byte[]? deletePayload)
    {
        if (!TryParseConntrackEntry(message, out L3ConntrackEntry? entry) || entry is null)
        {
            originalSource = null;
            deletePayload = null;
            return false;
        }
        originalSource = entry.OriginalSource;
        deletePayload = entry.DeletePayload;
        return true;
    }

    internal static bool TryParseConntrackEntry(ReadOnlySpan<byte> message, out L3ConntrackEntry? entry)
    {
        entry = null;
        if (message.Length < 20) return false;
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(message[..4]);
        ushort type = BinaryPrimitives.ReadUInt16LittleEndian(message.Slice(4, 2));
        if (length != (uint)message.Length || (type >> 8) != 1 || (type & 0xff) != CtnlMsgNew) return false;
        int family = message[16];
        if (family is not (2 or 10) || message[17] != 0) return false;
        ReadOnlySpan<byte> attributes = message[20..];
        byte[]? origRaw = null;
        byte[]? replyRaw = null;
        byte[]? masterRaw = null;
        byte[]? origBody = null;
        byte[]? masterBody = null;
        byte[]? zoneRaw = null;
        IPAddress? source = null;
        IPAddress? masterSource = null;
        int offset = 0;
        while (offset < attributes.Length)
        {
            if (offset + 4 > attributes.Length) return false;
            int attrLength = BinaryPrimitives.ReadUInt16LittleEndian(attributes.Slice(offset, 2));
            int attrType = BinaryPrimitives.ReadUInt16LittleEndian(attributes.Slice(offset + 2, 2)) & 0x3fff;
            if (attrLength < 4 || offset + attrLength > attributes.Length) return false;
            int aligned = Align4(attrLength);
            if (offset + aligned > attributes.Length) return false;
            ReadOnlySpan<byte> raw = attributes.Slice(offset, aligned);
            ReadOnlySpan<byte> body = attributes.Slice(offset + 4, attrLength - 4);
            switch (attrType)
            {
                case CtaTupleOrig:
                    if (origRaw is not null) return false;
                    origRaw = raw.ToArray();
                    if (!TryParseTuple(body, family, out source, out byte[]? origBytes)) return false;
                    origBody = origBytes;
                    break;
                case CtaTupleReply:
                    if (replyRaw is not null) return false;
                    replyRaw = raw.ToArray();
                    if (!TryParseTuple(body, family, out _, out _)) return false;
                    break;
                case CtaTupleMaster:
                    if (masterRaw is not null) return false;
                    masterRaw = raw.ToArray();
                    if (!TryParseTuple(body, family, out masterSource, out byte[]? masterBytes)) return false;
                    masterBody = masterBytes;
                    break;
                case CtaZone:
                    if (zoneRaw is not null || body.Length < 2) return false;
                    zoneRaw = raw.ToArray();
                    break;
                default:
                    break;
            }
            offset += aligned;
        }
        if (origRaw is null || replyRaw is null || source is null || origBody is null) return false;
        var payload = new List<byte>(message[16..20].ToArray());
        payload.AddRange(origRaw);
        payload.AddRange(replyRaw);
        if (zoneRaw is not null) payload.AddRange(zoneRaw);
        // OriginalTuple/MasterTuple compare tuple attribute bodies (CTA_TUPLE_IP + CTA_TUPLE_PROTO), not the outer CTA_TUPLE_* nesting header.
        entry = new L3ConntrackEntry(source, masterSource, origBody, masterBody, payload.ToArray());
        return true;
    }

    private static bool TryParseTuple(ReadOnlySpan<byte> tuple, int family, out IPAddress? source, out byte[]? copy)
    {
        source = null;
        copy = null;
        int offset = 0;
        while (offset < tuple.Length)
        {
            if (offset + 4 > tuple.Length) return false;
            int attrLength = BinaryPrimitives.ReadUInt16LittleEndian(tuple.Slice(offset, 2));
            int attrType = BinaryPrimitives.ReadUInt16LittleEndian(tuple.Slice(offset + 2, 2)) & 0x3fff;
            if (attrLength < 4 || offset + attrLength > tuple.Length) return false;
            int aligned = Align4(attrLength);
            if (offset + aligned > tuple.Length) return false;
            if (attrType == CtaTupleIp)
            {
                if (!TryParseTupleIp(tuple.Slice(offset + 4, attrLength - 4), family, out IPAddress? parsed)) return false;
                source = parsed;
            }
            offset += aligned;
        }
        if (source is null) return false;
        copy = tuple.ToArray();
        return true;
    }

    private static bool TryParseTupleIp(ReadOnlySpan<byte> ip, int family, out IPAddress? source)
    {
        source = null;
        int wantedSrc = family == 2 ? CtaIpV4Src : CtaIpV6Src;
        int wantedDst = family == 2 ? CtaIpV4Dst : CtaIpV6Dst;
        int byteLength = family == 2 ? 4 : 16;
        bool hasSrc = false;
        bool hasDst = false;
        int offset = 0;
        while (offset < ip.Length)
        {
            if (offset + 4 > ip.Length) return false;
            int attrLength = BinaryPrimitives.ReadUInt16LittleEndian(ip.Slice(offset, 2));
            int attrType = BinaryPrimitives.ReadUInt16LittleEndian(ip.Slice(offset + 2, 2)) & 0x3fff;
            if (attrLength < 4 || offset + attrLength > ip.Length) return false;
            int aligned = Align4(attrLength);
            if (offset + aligned > ip.Length) return false;
            if (attrType is CtaIpV4Src or CtaIpV4Dst or CtaIpV6Src or CtaIpV6Dst)
            {
                if (attrLength - 4 != byteLength) return false;
                bool isSrc = attrType == CtaIpV4Src || attrType == CtaIpV6Src;
                if (isSrc) { if (hasSrc) return false; source = new IPAddress(ip.Slice(offset + 4, byteLength)); hasSrc = true; }
                else { if (hasDst) return false; hasDst = true; }
                // The family of the attribute must match the nfgenmsg family.
                bool attrV6 = attrType == CtaIpV6Src || attrType == CtaIpV6Dst;
                if (attrV6 != (family == 10)) return false;
            }
            offset += aligned;
        }
        return hasSrc && hasDst && source is not null;
    }

    /// <summary>
    /// Selects entries whose original source matches, or whose CTA_TUPLE_MASTER chain resolves to such an entry.
    /// Returns false on a cyclic/over-deep master chain (fail closed). Depth is used to delete related entries first.
    /// </summary>
    internal static bool TrySelectEntries(IReadOnlyList<L3ConntrackEntry> entries, Func<IPAddress, bool> matches, out List<(L3ConntrackEntry Entry, int Depth)> selected)
    {
        selected = [];
        var byTuple = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        for (int i = 0; i < entries.Count; i++)
        {
            if (entries[i].OriginalTuple.Length == 0) return false;
            string key = Convert.ToHexString(entries[i].OriginalTuple);
            if (!byTuple.TryGetValue(key, out List<int>? list)) byTuple[key] = list = [];
            list.Add(i);
        }
        var memo = new int?[entries.Count];
        var visiting = new bool[entries.Count];
        bool? Find(int index)
        {
            if (memo[index] is { } cached) return cached >= 0;
            if (visiting[index]) return null; // cycle: fail closed
            visiting[index] = true;
            L3ConntrackEntry current = entries[index];
            int depth = -1;
            if (matches(current.OriginalSource))
            {
                depth = 0;
            }
            else if (current.MasterSource is not null && matches(current.MasterSource))
            {
                depth = 1;
            }
            else if (current.MasterTuple is not null)
            {
                string key = Convert.ToHexString(current.MasterTuple);
                if (byTuple.TryGetValue(key, out List<int>? masters))
                {
                    foreach (int master in masters)
                    {
                        if (ReferenceEquals(entries[master], current)) continue;
                        if (master == index) continue;
                        bool? found = Find(master);
                        if (found is null) { visiting[index] = false; return null; }
                        if (found == true) { depth = (memo[master] ?? 0) + 1; break; }
                    }
                }
            }
            visiting[index] = false;
            if (depth > MaxRelatedDepth) return null;
            memo[index] = depth;
            return depth >= 0;
        }
        for (int i = 0; i < entries.Count; i++)
        {
            bool? found = Find(i);
            if (found is null) return false;
            if (found == true)
            {
                if (selected.Count >= MaxTuples) return false;
                selected.Add((entries[i], memo[i] ?? 0));
            }
        }
        return true;
    }

    private sealed class NetlinkSocketTransport : IL3NetlinkTransport
    {
        private int _fd;

        public NetlinkSocketTransport(AddressFamily family)
        {
            if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("ctnetlink cleanup is Linux-only.");
            if (family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) throw new ArgumentException("Unsupported address family.", nameof(family));
            _fd = socket(AfNetlink, SockRaw | SockCloexec, NetlinkNetfilter);
            if (_fd < 0) throw new IOException("socket(NETLINK_NETFILTER) failed.");
            var addr = new SockAddrNl { Family = AfNetlink };
            if (bind(_fd, ref addr, Marshal.SizeOf<SockAddrNl>()) != 0)
            {
                _ = close(_fd); _fd = -1;
                throw new IOException("bind(NETLINK_NETFILTER) failed.");
            }
            var tv = new TimeVal { Seconds = 2, Microseconds = 0 };
            _ = setsockopt(_fd, SolSocket, SoRcvtimeo, ref tv, Marshal.SizeOf<TimeVal>());
            _ = setsockopt(_fd, SolSocket, SoSndtimeo, ref tv, Marshal.SizeOf<TimeVal>());
            int rcvbuf = 4 * 1024 * 1024;
            _ = setsockopt(_fd, SolSocket, SoRcvbuf, ref rcvbuf, sizeof(int));
        }

        public bool Send(ReadOnlySpan<byte> datagram)
        {
            if (_fd < 0) return false;
            byte[] copy = datagram.ToArray();
            return send(_fd, copy, (nuint)copy.Length, 0) == copy.Length;
        }

        public int Receive(byte[] buffer) => _fd < 0 ? -1 : recv(_fd, buffer, (nuint)buffer.Length, 0);

        public void Dispose()
        {
            int fd = Interlocked.Exchange(ref _fd, -1);
            if (fd >= 0) _ = close(fd);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SockAddrNl { public ushort Family; public ushort Pad; public uint Pid; public uint Groups; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TimeVal { public nint Seconds; public nint Microseconds; }

        [DllImport("libc", SetLastError = true)] private static extern int socket(int domain, int type, int protocol);
        [DllImport("libc", SetLastError = true)] private static extern int bind(int fd, ref SockAddrNl address, int length);
        [DllImport("libc", SetLastError = true)] private static extern int send(int fd, byte[] buffer, nuint length, int flags);
        [DllImport("libc", SetLastError = true)] private static extern int recv(int fd, byte[] buffer, nuint length, int flags);
        [DllImport("libc", SetLastError = true)] private static extern int setsockopt(int fd, int level, int option, ref TimeVal value, int length);
        [DllImport("libc", SetLastError = true)] private static extern int setsockopt(int fd, int level, int option, ref int value, int length);
        [DllImport("libc", SetLastError = true)] private static extern int close(int fd);
    }
}
