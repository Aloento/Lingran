// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 end-to-end peer packet helpers and test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Raw peer responder on the server WAN Wintun. It answers the traffic that the WinDivert gateway translates and
/// emits nothing on its own: ICMP echo replies, UDP echo on port 9001, ICMP port-unreachable for UDP port 9002, and
/// a small stateful TCP echo service on port 9000 (SYN-ACK, echo each in-order payload, FIN-ACK). Denied ports are
/// recorded as leaks if they ever reach the WAN TUN. The optional Linux-client profile speaks the Linux E2E target
/// helper protocol instead (TCP greeting/echo on 8080, UDP echo text on 5353, ICMP port-unreachable on UDP port 9).
/// Nothing leaves the runner's WAN Wintun.
/// </summary>
internal sealed class WindowsL3EndToEndRawPeer : IAsyncDisposable
{
    private readonly ITunDevice _wan;
    private readonly IPAddress _wanV4;
    private readonly IPAddress _wanV6;
    private readonly IPAddress _peerV4;
    private readonly IPAddress _peerV6;
    private readonly IPAddress _deniedV4;
    private readonly IPAddress _deniedV6;
    private readonly bool _linuxClientProfile;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly ConcurrentQueue<string> _events = new();
    private readonly ConcurrentDictionary<(bool Ipv6, ushort ExternalPort, ushort PeerPort), TcpConnection> _tcp = new();
    private int _unexpectedWan;

    public WindowsL3EndToEndRawPeer(ITunDevice wan, IPAddress wanV4, IPAddress wanV6, IPAddress peerV4, IPAddress peerV6, IPAddress deniedV4, IPAddress deniedV6, bool linuxClientProfile = false)
    {
        _wan = wan;
        _wanV4 = wanV4;
        _wanV6 = wanV6;
        _peerV4 = peerV4;
        _peerV6 = peerV6;
        _deniedV4 = deniedV4;
        _deniedV6 = deniedV6;
        _linuxClientProfile = linuxClientProfile;
        _loop = Task.Run(LoopAsync);
    }

    private ushort TcpServicePort => _linuxClientProfile ? (ushort)8080 : (ushort)9000;
    private ushort UdpEchoPort => _linuxClientProfile ? (ushort)5353 : (ushort)9001;
    private ushort UdpClosedPort => _linuxClientProfile ? (ushort)9 : (ushort)9002;

    public int UnexpectedWanCount => Volatile.Read(ref _unexpectedWan);
    public string[] EventsSnapshot() => _events.ToArray();
    public bool HasEvent(string text) => _events.Any(e => e.Contains(text, StringComparison.Ordinal));

    private async Task LoopAsync()
    {
        byte[] buffer = new byte[16384];
        try
        {
            while (true)
            {
                int read = await _wan.ReadPacketAsync(buffer, _cts.Token);
                Handle(buffer.AsSpan(0, read).ToArray());
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception exception)
        {
            _events.Enqueue("PEER_LOOP_FAULT " + exception.GetType().Name + ": " + exception.Message);
        }
    }

    private void Handle(byte[] packet)
    {
        if (!L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _) || info is null) return;
        bool ipv6 = info.Ipv6;
        IPAddress wan = ipv6 ? _wanV6 : _wanV4;
        IPAddress peer = ipv6 ? _peerV6 : _peerV4;
        if (!info.Source.Equals(wan)) return;
        if (!info.Destination.Equals(peer))
        {
            if (info.Destination.Equals(ipv6 ? _deniedV6 : _deniedV4))
            {
                Interlocked.Increment(ref _unexpectedWan);
                _events.Enqueue($"UNEXPECTED_WAN_DENIED_TARGET ipv6={ipv6} dst={info.Destination} proto={info.Protocol}");
            }
            return;
        }
        int l4 = info.L4Offset;
        int end = Math.Min(packet.Length, (int)info.TotalLength);
        if (end < l4 + 4) return;
        switch (info.Protocol)
        {
            case 1 when !ipv6 && end >= l4 + 8 && packet[l4] == 8:
                Send(BuildIcmpv4EchoReply(packet.AsSpan(l4, end - l4).ToArray()));
                _events.Enqueue("ICMP4_ECHO_REPLY_SENT");
                break;
            case 58 when ipv6 && end >= l4 + 8 && packet[l4] == 128:
                Send(BuildIcmpv6EchoReply(packet.AsSpan(l4, end - l4).ToArray()));
                _events.Enqueue("ICMP6_ECHO_REPLY_SENT");
                break;
            case 17:
                HandleUdp(ipv6, packet, info, l4, end);
                break;
            case 6:
                HandleTcp(ipv6, packet, l4, end);
                break;
        }
    }

    private void Send(byte[] packet) => _wan.WritePacketAsync(packet).AsTask().GetAwaiter().GetResult();

    private void HandleUdp(bool ipv6, byte[] packet, L3WinDivertPacketInfo info, int l4, int end)
    {
        ushort sport = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(l4, 2));
        ushort dport = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(l4 + 2, 2));
        int payloadLength = Math.Max(0, end - l4 - 8);
        byte[] payload = packet.AsSpan(l4 + 8, Math.Min(payloadLength, Math.Max(0, packet.Length - l4 - 8))).ToArray();
        if (dport == UdpEchoPort)
        {
            IPAddress peerAddress = ipv6 ? _peerV6 : _peerV4;
            IPAddress wanAddress = ipv6 ? _wanV6 : _wanV4;
            byte[] reply = _linuxClientProfile
                ? [.. Encoding.ASCII.GetBytes("udp peer=" + wanAddress + " data="), .. payload]
                : [.. "peer-echo:"u8, .. payload];
            Send(BuildUdpPacket(ipv6, peerAddress, wanAddress, UdpEchoPort, sport, reply));
            _events.Enqueue($"UDP{(ipv6 ? 6 : 4)}_ECHO_SENT ext_port={sport} payload_len={payload.Length}");
            return;
        }
        if (dport == UdpClosedPort)
        {
            byte[] quote = TruncateIpQuote(packet, info);
            Send(ipv6 ? BuildIcmpv6ErrorPacket(quote) : BuildIcmpv4ErrorPacket(packet, info, quote));
            _events.Enqueue($"ICMP{(ipv6 ? 6 : 4)}_UNREACHABLE_SENT ext_port={sport} quoted_len={quote.Length}");
            return;
        }
        Interlocked.Increment(ref _unexpectedWan);
        _events.Enqueue($"UNEXPECTED_WAN_UDP ipv6={ipv6} dport={dport} ext_port={sport}");
    }

    private void HandleTcp(bool ipv6, byte[] packet, int l4, int end)
    {
        ushort sport = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(l4, 2));
        ushort dport = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(l4 + 2, 2));
        if (dport != TcpServicePort)
        {
            Interlocked.Increment(ref _unexpectedWan);
            _events.Enqueue($"UNEXPECTED_WAN_TCP ipv6={ipv6} dport={dport} ext_port={sport}");
            return;
        }
        if (end < l4 + 20) return;
        uint seq = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(l4 + 4, 4));
        byte flags = packet[l4 + 13];
        int dataOffset = (packet[l4 + 12] >> 4) * 4;
        if (dataOffset < 20 || l4 + dataOffset > end) return;
        int payloadLength = end - l4 - dataOffset;
        byte[] payload = packet.AsSpan(l4 + dataOffset, payloadLength).ToArray();
        IPAddress peer = ipv6 ? _peerV6 : _peerV4;
        IPAddress wan = ipv6 ? _wanV6 : _wanV4;
        string family = ipv6 ? "6" : "4";
        var key = (ipv6, sport, dport);
        if ((flags & 0x02) != 0 && (flags & 0x10) == 0)
        {
            var state = new TcpConnection { ClientNext = seq + 1, ServerNext = 5000 };
            _tcp[key] = state;
            Send(BuildTcpPacket(ipv6, peer, wan, TcpServicePort, sport, state.ServerNext, state.ClientNext, 0x12, []));
            _events.Enqueue($"TCP{family}_SYN_ACK_SENT ext_port={sport}");
            if (_linuxClientProfile)
            {
                byte[] greeting = Encoding.ASCII.GetBytes($"hello local={peer} peer={wan}\n");
                Send(BuildTcpPacket(ipv6, peer, wan, TcpServicePort, sport, state.ServerNext, state.ClientNext, 0x18, greeting));
                state.ServerNext += (uint)greeting.Length;
                _events.Enqueue($"TCP{family}_GREETING_SENT ext_port={sport} bytes={greeting.Length}");
            }
            return;
        }
        if (!_tcp.TryGetValue(key, out TcpConnection? connection)) return;
        if ((flags & 0x04) != 0)
        {
            _tcp.TryRemove(key, out _);
            _events.Enqueue($"TCP{family}_RST_RECEIVED ext_port={sport}");
            return;
        }
        if (payloadLength > 0 && seq == connection.ClientNext)
        {
            connection.ClientNext += (uint)payloadLength;
            Send(BuildTcpPacket(ipv6, peer, wan, TcpServicePort, sport, connection.ServerNext, connection.ClientNext, 0x18, payload));
            connection.ServerNext += (uint)payloadLength;
            _events.Enqueue($"TCP{family}_ECHO_SENT ext_port={sport} bytes={payloadLength}");
        }
        if ((flags & 0x01) != 0)
        {
            uint finSeq = seq + (uint)payloadLength;
            if (finSeq == connection.ClientNext)
            {
                connection.ClientNext += 1;
                Send(BuildTcpPacket(ipv6, peer, wan, TcpServicePort, sport, connection.ServerNext, connection.ClientNext, 0x11, []));
                connection.ServerNext += 1;
                connection.Closed = true;
                _events.Enqueue($"TCP{family}_FIN_ACK_SENT ext_port={sport}");
            }
            else if (connection.Closed && seq < connection.ClientNext)
            {
                Send(BuildTcpPacket(ipv6, peer, wan, TcpServicePort, sport, connection.ServerNext - 1, connection.ClientNext, 0x11, []));
            }
        }
        if (flags == 0x10 && connection.Closed && seq >= connection.ClientNext)
        {
            _tcp.TryRemove(key, out _);
            _events.Enqueue($"TCP{family}_FIN_ACK_ACKED ext_port={sport}");
        }
    }

    private byte[] TruncateIpQuote(byte[] packet, L3WinDivertPacketInfo info)
    {
        int headerLength = info.Ipv6 ? 40 : info.L4Offset;
        byte[] quote = packet.AsSpan(0, Math.Min(packet.Length, headerLength + 8)).ToArray();
        if (!info.Ipv6)
        {
            BinaryPrimitives.WriteUInt16BigEndian(quote.AsSpan(2, 2), (ushort)quote.Length);
            WriteIpv4HeaderChecksum(quote);
        }
        else if (quote.Length >= 8)
        {
            BinaryPrimitives.WriteUInt16BigEndian(quote.AsSpan(4, 2), (ushort)(quote.Length - 40));
        }
        return quote;
    }

    private sealed class TcpConnection
    {
        public uint ClientNext;
        public uint ServerNext;
        public bool Closed;
    }

    private byte[] BuildIcmpv4EchoReply(byte[] requestIcmp)
    {
        byte[] icmp = (byte[])requestIcmp.Clone();
        icmp[0] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), InternetChecksum(icmp));
        return BuildIpv4Packet(_peerV4, _wanV4, 1, icmp);
    }

    private byte[] BuildIcmpv6EchoReply(byte[] requestIcmp)
    {
        byte[] icmp = (byte[])requestIcmp.Clone();
        icmp[0] = 129;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), TransportChecksum(_peerV6, _wanV6, 58, icmp));
        return BuildIpv6Packet(_peerV6, _wanV6, 58, icmp);
    }

    private byte[] BuildIcmpv4ErrorPacket(byte[] originalPacket, L3WinDivertPacketInfo originalInfo, byte[] originalQuote)
    {
        _ = originalPacket; _ = originalInfo;
        byte[] icmp = new byte[8 + originalQuote.Length];
        icmp[0] = 3; icmp[1] = 3;
        originalQuote.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), InternetChecksum(icmp));
        return BuildIpv4Packet(_peerV4, _wanV4, 1, icmp);
    }

    private byte[] BuildIcmpv6ErrorPacket(byte[] originalQuote)
    {
        byte[] icmp = new byte[8 + originalQuote.Length];
        icmp[0] = 1; icmp[1] = 4;
        originalQuote.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), TransportChecksum(_peerV6, _wanV6, 58, icmp));
        return BuildIpv6Packet(_peerV6, _wanV6, 58, icmp);
    }

    private static byte[] BuildUdpPacket(bool ipv6, IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload)
    {
        byte[] udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
        payload.CopyTo(udp, 8);
        ushort checksum = TransportChecksum(source, destination, 17, udp);
        if (!ipv6 && checksum == 0) checksum = 0xFFFF;
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6, 2), checksum);
        return ipv6 ? BuildIpv6Packet(source, destination, 17, udp) : BuildIpv4Packet(source, destination, 17, udp);
    }

    private static byte[] BuildTcpPacket(bool ipv6, IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, uint sequence, uint acknowledgment, byte flags, byte[] payload)
    {
        byte[] tcp = new byte[20 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4, 4), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(8, 4), acknowledgment);
        tcp[12] = 0x50;
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14, 2), 65535);
        payload.CopyTo(tcp, 20);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16, 2), TransportChecksum(source, destination, 6, tcp));
        return ipv6 ? BuildIpv6Packet(source, destination, 6, tcp) : BuildIpv4Packet(source, destination, 6, tcp);
    }

    private static byte[] BuildIpv4Packet(IPAddress source, IPAddress destination, byte protocol, byte[] payload)
    {
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)Random.Shared.Next(1, 65535));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
        packet[8] = 64;
        packet[9] = protocol;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        payload.CopyTo(packet, 20);
        WriteIpv4HeaderChecksum(packet);
        return packet;
    }

    private static byte[] BuildIpv6Packet(IPAddress source, IPAddress destination, byte nextHeader, byte[] payload)
    {
        byte[] packet = new byte[40 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
        packet[6] = nextHeader;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet, 40);
        return packet;
    }

    private static void WriteIpv4HeaderChecksum(byte[] packet)
    {
        int headerLength = (packet[0] & 0x0F) * 4;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), InternetChecksum(packet.AsSpan(0, headerLength)));
    }

    private static ushort SumBytes(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int i = 0;
        while (i + 1 < data.Length) { sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2)); i += 2; }
        if (i < data.Length) sum += (uint)(data[i] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)sum;
    }

    private static ushort InternetChecksum(ReadOnlySpan<byte> data) => (ushort)~SumBytes(data);

    private static ushort TransportChecksum(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> transport)
    {
        byte[] pseudo = new byte[source.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 40 : 12];
        source.GetAddressBytes().CopyTo(pseudo, 0);
        destination.GetAddressBytes().CopyTo(pseudo, source.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 16 : 4);
        if (source.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)transport.Length);
            pseudo[39] = protocol;
        }
        else
        {
            pseudo[9] = protocol;
            BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10, 2), (ushort)transport.Length);
        }
        uint sum = SumBytes(pseudo);
        int i = 0;
        while (i + 1 < transport.Length) { sum += BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(i, 2)); i += 2; }
        if (i < transport.Length) sum += (uint)(transport[i] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { await _loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
        _cts.Dispose();
    }
}

/// <summary>Synthetic test-only root and serverAuth leaf for the in-process MsQuic L3 server; never a production anchor.</summary>
internal sealed class WindowsL3EndToEndPki : IDisposable
{
    private readonly RSA _rootKey;
    private readonly RSA _leafKey;

    private WindowsL3EndToEndPki(RSA rootKey, X509Certificate2 root, RSA leafKey, X509Certificate2 leaf)
    {
        _rootKey = rootKey;
        _leafKey = leafKey;
        Root = root;
        Leaf = leaf;
    }

    public X509Certificate2 Root { get; }
    public X509Certificate2 Leaf { get; }

    public static WindowsL3EndToEndPki Create(string commonName, params string[] subjectAlternativeNames)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        RSA rootKey = RSA.Create(2048);
        RSA leafKey = RSA.Create(2048);
        try
        {
            var rootRequest = new CertificateRequest("CN=tsubasa-l3-win-e2e-synthetic-root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
            try
            {
                var leafRequest = new CertificateRequest("CN=" + commonName, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
                leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                var alternativeNames = new SubjectAlternativeNameBuilder();
                foreach (string name in subjectAlternativeNames)
                {
                    if (IPAddress.TryParse(name, out IPAddress? address)) alternativeNames.AddIpAddress(address);
                    else alternativeNames.AddDnsName(name);
                }
                leafRequest.CertificateExtensions.Add(alternativeNames.Build());
                byte[] serial = new byte[12];
                RandomNumberGenerator.Fill(serial);
                serial[0] &= 0x7F;
                if (serial.All(static value => value == 0)) serial[^1] = 1;
                using X509Certificate2 publicLeaf = leafRequest.Create(root, now.AddHours(-1).UtcDateTime, now.AddDays(15).UtcDateTime, serial);
                X509Certificate2 leaf = publicLeaf.CopyWithPrivateKey(leafKey);
                return new WindowsL3EndToEndPki(rootKey, root, leafKey, leaf);
            }
            catch
            {
                root.Dispose();
                throw;
            }
        }
        catch
        {
            rootKey.Dispose();
            leafKey.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
        _leafKey.Dispose();
        _rootKey.Dispose();
    }
}
