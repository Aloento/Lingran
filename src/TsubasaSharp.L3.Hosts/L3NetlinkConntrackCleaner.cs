using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Minimal ctnetlink (NETLINK_NETFILTER) client: dumps conntrack entries, selects entries by original source
/// address, then issues NFT_MSG_DELCT per exact tuple. No shell commands and no external conntrack binary.
/// Any protocol/kernel/permission/parse failure returns false so the caller quarantines the lease/pool.
/// Zones are not supported by v1 gateways (no zone is configured); entries in non-zero zones are not matched.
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
    private const int NlmsgError = 2;
    private const int NlmsgDone = 3;
    private const int NlmsgOverrun = 4;
    private const int CtnlMsgGet = 1;
    private const int CtnlMsgDelete = 2;
    private const int CtaTupleOrig = 1;
    private const int CtaTupleReply = 2;
    private const int CtaTupleIp = 1;
    private const int CtaIpV4Src = 1;
    private const int CtaIpV6Src = 3;
    private const int CtaZone = 20;
    private const int MaxTuples = 65_536;
    private const int SolSocket = 1;
    private const int SoRcvtimeo = 20;
    private const int SoSndtimeo = 21;
    private const int SoRcvbuf = 8;

    public L3NetlinkConntrackCleaner()
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("ctnetlink cleanup is Linux-only.");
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

    public ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        return new ValueTask<bool>(Task.Run(() => Run(prefix.Network.AddressFamily, prefix.Contains, cancellationToken), cancellationToken));
    }

    public ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress expected = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return new ValueTask<bool>(Task.Run(() => Run(expected.AddressFamily, candidate => candidate.Equals(expected), cancellationToken), cancellationToken));
    }

    private static bool Run(AddressFamily addressFamily, Func<IPAddress, bool> matches, CancellationToken cancellationToken)
    {
        if (!BitConverter.IsLittleEndian || cancellationToken.IsCancellationRequested) return false;
        int family = addressFamily == AddressFamily.InterNetwork ? 2 : addressFamily == AddressFamily.InterNetworkV6 ? 10 : 0;
        if (family == 0) return false;
        int fd = socket(AfNetlink, SockRaw | SockCloexec, NetlinkNetfilter);
        if (fd < 0) return false;
        try
        {
            var addr = new SockAddrNl { Family = AfNetlink };
            if (bind(fd, ref addr, Marshal.SizeOf<SockAddrNl>()) != 0) return false;
            var tv = new TimeVal { Seconds = 2, Microseconds = 0 };
            _ = setsockopt(fd, SolSocket, SoRcvtimeo, ref tv, Marshal.SizeOf<TimeVal>());
            _ = setsockopt(fd, SolSocket, SoSndtimeo, ref tv, Marshal.SizeOf<TimeVal>());
            int rcvbuf = 4 * 1024 * 1024;
            _ = setsockopt(fd, SolSocket, SoRcvbuf, ref rcvbuf, sizeof(int));

            uint seq = 1;
            byte[] dumpRequest = BuildRequest(seq, family, CtnlMsgGet, NlmFRequest | NlmFDump, []);
            if (send(fd, dumpRequest, (nuint)dumpRequest.Length, 0) != dumpRequest.Length) return false;

            var payloads = new List<byte[]>();
            byte[] buffer = new byte[64 * 1024];
            bool done = false;
            while (!done)
            {
                if (cancellationToken.IsCancellationRequested) return false;
                int received = recv(fd, buffer, (nuint)buffer.Length, 0);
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
                    if (type == NlmsgDone) { done = true; break; }
                    if (type == NlmsgError)
                    {
                        if (messageLength < 20) return false;
                        int error = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset + 16, 4));
                        return error == 0 && done;
                    }
                    if (type == NlmsgOverrun) return false;
                    if ((type >> 8) == 1 && (type & 0xff) == CtnlMsgGet)
                    {
                        ReadOnlySpan<byte> message = buffer.AsSpan(offset, messageLength);
                        if (!TryParseConntrackEntry(message, out IPAddress? source, out byte[]? deletePayload)) return false;
                        if (source is not null && source.AddressFamily == addressFamily && matches(source))
                        {
                            if (payloads.Count >= MaxTuples) return false;
                            payloads.Add(deletePayload!);
                        }
                    }
                    offset += Align4(messageLength);
                }
            }

            foreach (byte[] payload in payloads)
            {
                if (cancellationToken.IsCancellationRequested) return false;
                seq++;
                byte[] deleteRequest = BuildRequest(seq, family, CtnlMsgDelete, NlmFRequest | NlmFAck, payload);
                if (send(fd, deleteRequest, (nuint)deleteRequest.Length, 0) != deleteRequest.Length) return false;
                bool acked = false;
                while (!acked)
                {
                    if (cancellationToken.IsCancellationRequested) return false;
                    int received = recv(fd, buffer, (nuint)buffer.Length, 0);
                    if (received <= 0) return false;
                    int offset = 0;
                    while (offset + 16 <= received)
                    {
                        uint length = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset, 4));
                        if (length < 16 || offset + (long)length > received) return false;
                        int messageLength = (int)length;
                        ushort type = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 4, 2));
                        uint messageSeq = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 8, 4));
                        if (type == NlmsgError && messageSeq == seq)
                        {
                            if (messageLength < 20) return false;
                            int error = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset + 16, 4));
                            // ENOENT means the entry is already gone (raced expiry): the postcondition holds.
                            if (error != 0 && error != -2) return false;
                            acked = true;
                            break;
                        }
                        offset += Align4(messageLength);
                    }
                }
            }
            return true;
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            _ = close(fd);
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

    /// <summary>
    /// Parses one conntrack dump message. Returns the delete payload (nfgenmsg + CTA_TUPLE_ORIG + CTA_TUPLE_REPLY
    /// + optional CTA_ZONE) on success. Any malformed nested attribute fails the whole cleanup.
    /// </summary>
    internal static bool TryParseConntrackEntry(ReadOnlySpan<byte> message, out IPAddress? originalSource, out byte[]? deletePayload)
    {
        originalSource = null;
        deletePayload = null;
        if (message.Length < 20) return false;
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(message[..4]);
        ushort type = BinaryPrimitives.ReadUInt16LittleEndian(message.Slice(4, 2));
        if (length != (uint)message.Length || (type >> 8) != 1 || (type & 0xff) != CtnlMsgGet) return false;
        int family = message[16];
        if (family is not (2 or 10) || message[17] != 0) return false;
        ReadOnlySpan<byte> attributes = message[20..];
        byte[]? orig = null;
        byte[]? reply = null;
        byte[]? zone = null;
        IPAddress? source = null;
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
            if (attrType == CtaTupleOrig)
            {
                orig = raw.ToArray();
                if (!TryParseTupleSource(attributes.Slice(offset + 4, attrLength - 4), family, out source)) return false;
            }
            else if (attrType == CtaTupleReply)
            {
                reply = raw.ToArray();
            }
            else if (attrType == CtaZone)
            {
                zone = raw.ToArray();
            }
            offset += aligned;
        }
        if (orig is null || reply is null || source is null) return false;
        var payload = new List<byte>(message[16..20].ToArray());
        payload.AddRange(orig);
        payload.AddRange(reply);
        if (zone is not null) payload.AddRange(zone);
        originalSource = source;
        deletePayload = payload.ToArray();
        return true;
    }

    private static bool TryParseTupleSource(ReadOnlySpan<byte> tuple, int family, out IPAddress? source)
    {
        source = null;
        int offset = 0;
        while (offset < tuple.Length)
        {
            if (offset + 4 > tuple.Length) return false;
            int attrLength = BinaryPrimitives.ReadUInt16LittleEndian(tuple.Slice(offset, 2));
            int attrType = BinaryPrimitives.ReadUInt16LittleEndian(tuple.Slice(offset + 2, 2)) & 0x3fff;
            if (attrLength < 4 || offset + attrLength > tuple.Length) return false;
            if (attrType == CtaTupleIp && TryParseIpSource(tuple.Slice(offset + 4, attrLength - 4), family, out source)) return true;
            int aligned = Align4(attrLength);
            if (offset + aligned > tuple.Length) return false;
            offset += aligned;
        }
        return false;
    }

    private static bool TryParseIpSource(ReadOnlySpan<byte> ip, int family, out IPAddress? source)
    {
        source = null;
        int wanted = family == 2 ? CtaIpV4Src : CtaIpV6Src;
        int byteLength = family == 2 ? 4 : 16;
        int offset = 0;
        while (offset < ip.Length)
        {
            if (offset + 4 > ip.Length) return false;
            int attrLength = BinaryPrimitives.ReadUInt16LittleEndian(ip.Slice(offset, 2));
            int attrType = BinaryPrimitives.ReadUInt16LittleEndian(ip.Slice(offset + 2, 2)) & 0x3fff;
            if (attrLength < 4 || offset + attrLength > ip.Length) return false;
            int aligned = Align4(attrLength);
            if (offset + aligned > ip.Length) return false;
            if (attrType == wanted)
            {
                if (attrLength - 4 != byteLength) return false;
                source = new IPAddress(ip.Slice(offset + 4, byteLength));
                return true;
            }
            offset += aligned;
        }
        return false;
    }
}
