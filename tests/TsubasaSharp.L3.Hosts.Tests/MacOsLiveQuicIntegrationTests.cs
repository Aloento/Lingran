using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using TsubasaSharp.Auth;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed partial class MacOsGatewayDualStackIntegrationTests
{
    private const string LiveHostname = "l3-live.test";

    private sealed class LiveQuicHarness : IAsyncDisposable
    {
        public MacOsUtunDevice Egress = null!;
        public string EgressName = string.Empty;
        public L3MacOsGatewayBackend Backend = null!;
        public L3GatewayHost? Host;
        public bool Route4Added;
        public bool Route6Added;
        public bool Disposed;
        public readonly List<string> CleanupErrors = [];
        private CancellationTokenSource _stopCts = new();

        public static async Task<LiveQuicHarness> StartAsync(LiveCertificate certificate, BearerTokenService tokens)
        {
            var h = new LiveQuicHarness();
            try
            {
                h.Egress = MacOsUtunDevice.Open();
                h.EgressName = h.Egress.InterfaceName;
                Assert.Matches("^utun[0-9]+$", h.EgressName);
                await RunOkAsync("configure live egress MTU", "/sbin/ifconfig", h.EgressName, "mtu", "1280", "up");
                await RunOkAsync("configure live egress IPv4", "/sbin/ifconfig", h.EgressName, "inet", EgressV4 + "/32", EgressV4.ToString(), "up");
                await RunOkAsync("configure live egress IPv6", "/sbin/ifconfig", h.EgressName, "inet6", EgressV6 + "/128", "up");
                await WaitForEgressIpv6PreferredAsync(h.EgressName);
                await RunOkAsync("add live target IPv4 host route", "/sbin/route", "-n", "add", "-net", TargetV4 + "/32", "-interface", h.EgressName);
                h.Route4Added = true;
                await RunOkAsync("add live target IPv6 host route", "/sbin/route", "-n", "add", "-inet6", TargetV6 + "/128", "-interface", h.EgressName);
                h.Route6Added = true;
                await AssertRouteViaAsync(TargetV4.ToString(), false, h.EgressName);
                await AssertRouteViaAsync(TargetV6.ToString(), true, h.EgressName);
                string stateDirectory = Path.Combine(Path.GetTempPath(), "tsl3mac-live-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(stateDirectory);
                L3PolicyTable policy = AllowAllDualStack();
                L3LeaseOptions leaseOptions = DualLeaseOptions();
                var options = new L3MacOsGatewayOptions
                {
                    StateDirectory = stateDirectory,
                    EgressInterface = h.EgressName,
                    TunName = "auto",
                    PfAnchorName = Anchor,
                    LeaseOptions = leaseOptions,
                    Policy = policy,
                    PfConfPath = "/etc/pf.conf",
                };
                h.Backend = new L3MacOsGatewayBackend(options);
                var serverOptions = new L3QuicServerOptions
                {
                    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    ServerCertificate = certificate.Leaf,
                    Authenticator = tokens,
                    Policy = policy,
                    LeaseOptions = leaseOptions,
                    HandshakeTimeout = TimeSpan.FromSeconds(15),
                    AuthenticationTimeout = TimeSpan.FromSeconds(15),
                    OfferToConfirmTimeout = TimeSpan.FromSeconds(15),
                    IdleTimeout = TimeSpan.FromSeconds(60),
                };
                h.Host = await L3GatewayHost.StartAsync(h.Backend, serverOptions);
                return h;
            }
            catch
            {
                await h.DisposeAsync();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Disposed) return;
            Disposed = true;
            try
            {
                if (Host is not null)
                {
                    try { await Host.DisposeAsync(); }
                    catch (Exception ex) { CleanupErrors.Add("gateway host dispose: " + ex.Message); }
                    Host = null;
                }
            }
            finally
            {
                if (Route4Added)
                {
                    L3CommandResult deleted = await RunAsync("/sbin/route", "-n", "delete", "-net", TargetV4 + "/32", "-interface", EgressName);
                    if (!deleted.Succeeded) CleanupErrors.Add("delete live IPv4 target route: " + deleted.StandardError + deleted.StandardOutput);
                    Route4Added = false;
                }
                if (Route6Added)
                {
                    L3CommandResult deleted = await RunAsync("/sbin/route", "-n", "delete", "-inet6", TargetV6 + "/128", "-interface", EgressName);
                    if (!deleted.Succeeded) CleanupErrors.Add("delete live IPv6 target route: " + deleted.StandardError + deleted.StandardOutput);
                    Route6Added = false;
                }
                if (Egress is not null)
                {
                    try { await Egress.DisposeAsync(); }
                    catch (Exception ex) { CleanupErrors.Add("live egress dispose: " + ex.Message); }
                }
                _stopCts.Dispose();
                foreach (string error in CleanupErrors) Console.WriteLine("LIVE HARNESS CLEANUP ERROR: " + error);
            }
        }
    }

    /// <summary>Synthetic per-test CA/leaf for the live QUIC-L3/1 gate; never a production trust root.</summary>
    private sealed class LiveCertificate : IDisposable
    {
        public required X509Certificate2 Root { get; init; }
        public required X509Certificate2 Leaf { get; init; }

        public static LiveCertificate Create(string hostname)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootRequest = new CertificateRequest("CN=l3-live Synthetic Root", rootKey, HashAlgorithmName.SHA256);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
            using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(2));
            X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));

            using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafRequest = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(hostname);
            leafRequest.CertificateExtensions.Add(san.Build());
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
            byte[] serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7F;
            using X509Certificate2 leafPublic = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(1), serial);
            using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
            byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
            X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
            CryptographicOperations.ZeroMemory(pfx);
            return new LiveCertificate { Root = root, Leaf = leaf };
        }

        public void Dispose()
        {
            Leaf.Dispose();
            Root.Dispose();
        }
    }

    /// <summary>
    /// Raw-packet client TUN adapter over a real kernel utun. The real utun is opened and read back to prove the
    /// client device exists distinct from the gateway TUN/egress, with MTU 1500. Client-origin raw packets are
    /// injected into the adapter and session writes are observed here instead of writing replies into the host
    /// network stack: routing those replies would enter the same XNU FIB and loop into the gateway's pool route.
    /// This slice therefore proves the real server gateway/NAT/PF/QUIC path with raw client TUN packets, not the
    /// L3TunHost routed-OS-socket client platform (covered separately; cannot coexist with the gateway in one FIB).
    /// </summary>
    private sealed class RawClientTun : IL3TunDevice, IAsyncDisposable
    {
        private const int ClientMtu = 1500;
        private readonly MacOsUtunDevice _real;
        private readonly Channel<byte[]> _injected = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(128)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        private readonly Channel<byte[]> _observed = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = false, SingleWriter = false });
        private int _disposed;

        private RawClientTun(MacOsUtunDevice real, string name)
        {
            _real = real;
            Name = name;
        }

        public string Name { get; }
        public int Mtu => ClientMtu;

        public static async Task<RawClientTun> OpenAsync()
        {
            MacOsUtunDevice real = MacOsUtunDevice.Open();
            string name = real.InterfaceName;
            try
            {
                await RunOkAsync("configure raw client utun", "/sbin/ifconfig", name, "mtu", ClientMtu.ToString(System.Globalization.CultureInfo.InvariantCulture), "up");
                L3CommandResult readback = await RunAsync("/sbin/ifconfig", name);
                Assert.True(readback.Succeeded && readback.StandardOutput.Contains("mtu 1500", StringComparison.Ordinal), "client utun readback failed: " + readback.StandardOutput + readback.StandardError);
                return new RawClientTun(real, name);
            }
            catch
            {
                await real.DisposeAsync();
                throw;
            }
        }

        public bool EnqueueInbound(ReadOnlySpan<byte> packet) => _injected.Writer.TryWrite(packet.ToArray());

        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            byte[] packet;
            try { packet = await _injected.Reader.ReadAsync(cancellationToken).ConfigureAwait(false); }
            catch (ChannelClosedException) { return 0; }
            if (packet.Length > buffer.Length) throw new InvalidOperationException("Injected client packet exceeds the raw client TUN MTU.");
            packet.CopyTo(buffer);
            return packet.Length;
        }

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (packet.Length is < 1 or > ClientMtu) throw new ArgumentException("Raw client TUN write must be one packet within MTU.", nameof(packet));
            _observed.Writer.TryWrite(packet.ToArray());
            return ValueTask.CompletedTask;
        }

        public async Task<byte[]?> ReadObservedAsync(Func<byte[], bool> predicate, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout);
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    byte[] packet = await _observed.Reader.ReadAsync(cts.Token).ConfigureAwait(false);
                    if (predicate(packet)) return packet;
                }
            }
            catch (OperationCanceledException)
            {
            }
            return null;
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _injected.Writer.TryComplete();
            _observed.Writer.TryComplete();
            await _real.DisposeAsync();
        }
    }

    private static async Task AssertRouteNotViaAsync(string destination, bool ipv6, string oldInterface)
    {
        L3CommandResult result = await RunAsync("/sbin/route", ipv6 ? ["-n", "get", "-inet6", destination] : ["-n", "get", destination]);
        if (result.Succeeded && L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info))
            Assert.NotEqual(oldInterface, info.Interface);
    }

    private static async Task WaitForLiveConditionAsync(Func<bool> condition, string what, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (condition()) return;
            await Task.Delay(20);
        }
        if (!condition()) throw new Xunit.Sdk.XunitException("Timed out waiting for " + what + ".");
    }

    private static async Task WaitForPfLeaseGoneAsync(L3LeaseSnapshot lease, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        string last = string.Empty;
        while (sw.Elapsed < timeout)
        {
            last = await PfStatesAsync();
            if (!last.Contains(lease.Ipv4Address.ToString(), StringComparison.Ordinal)
                && !last.Contains(lease.Ipv6Address.ToString(), StringComparison.Ordinal)) return;
            await Task.Delay(50);
        }
        throw new Xunit.Sdk.XunitException("PF states for the closed lease were not removed:\n" + last);
    }

    private static async Task<byte[]> RequireEgressAsync(LiveQuicHarness h, Func<byte[], bool> predicate, string what, TimeSpan timeout)
    {
        byte[]? packet = await ReadMatchingMacTunAsync(h.Egress, predicate, timeout);
        Assert.True(packet is not null, "Live gateway egress did not deliver " + what + ". Server: " + h.Host!.Server.Statistics + "\nPF states:\n" + await PfStatesAsync());
        return packet!;
    }

    private static async Task<byte[]> RequireClientAsync(RawClientTun tun, Func<byte[], bool> predicate, string what, TimeSpan timeout, L3QuicClientSession client)
    {
        byte[]? packet = await tun.ReadObservedAsync(predicate, timeout);
        Assert.True(packet is not null, "Raw client TUN did not receive " + what + ". Client: " + client.Statistics);
        return packet!;
    }

    private static ushort LiveChecksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static byte[] Ipv4IcmpEchoReply(IPAddress src, IPAddress dst, ushort id, ushort sequence)
    {
        byte[] icmp = new byte[8 + 16];
        icmp[0] = 0;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4), id);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), sequence);
        for (int i = 8; i < icmp.Length; i++) icmp[i] = (byte)(i * 7 + 3);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), LiveChecksum(icmp));
        return DualStackPackets.Ipv4(src, dst, 1, 64, icmp);
    }

    private static async Task RunLiveTrafficChecksAsync(LiveQuicHarness h, RawClientTun clientTun, L3QuicClientSession client, L3LeaseSnapshot lease)
    {
        IPAddress leaseV4 = lease.Ipv4Address;
        IPAddress leaseV6 = lease.Ipv6Address;
        const ushort UdpDestPort = 33434;
        TimeSpan timeout = TimeSpan.FromSeconds(5);

        // 1. IPv6 ICMP echo round-trip through the real gateway NAT66 return path and live QUIC.
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv6IcmpEcho(leaseV6, TargetV6, 0x2222, 7, 64)));
        byte[] wireEchoV6 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 58 && info.Destination.Equals(TargetV6) && info.Source.Equals(EgressV6)
            && info.Payload.Length >= 8 && info.Payload[0] == 128 && info.Payload[1] == 0
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6, 2)) == 7, "IPv6 ICMP echo request", timeout);
        Assert.True(DualStackPackets.TryParseIpv6(wireEchoV6, out DualStackPackets.Ipv6Info wireEchoV6Info));
        ushort v6EchoId = BinaryPrimitives.ReadUInt16BigEndian(wireEchoV6Info.Payload.AsSpan(4, 2));
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv6IcmpEchoReply(TargetV6, wireEchoV6Info.Source, v6EchoId, 7, 64));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 58 && info.Source.Equals(TargetV6) && info.Destination.Equals(leaseV6)
            && info.Payload.Length >= 8 && info.Payload[0] == 129 && info.Payload[1] == 0
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6, 2)) == 7, "IPv6 ICMP echo reply", timeout, client);

        // 2. IPv4 ICMP echo round-trip (NAT44 may remap the echo identifier; correlate by sequence).
        Assert.True(clientTun.EnqueueInbound(RawPackets.Ipv4IcmpEcho(leaseV4, TargetV4, 0x4321, 3, 64)));
        byte[] wireEchoV4 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 1 && info.Destination.Equals(TargetV4) && info.Source.Equals(EgressV4)
            && info.Payload.Length >= 8 && info.Payload[0] == 8 && info.Payload[1] == 0
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6, 2)) == 3, "IPv4 ICMP echo request", timeout);
        Assert.True(DualStackPackets.TryParseIpv4(wireEchoV4, out DualStackPackets.Ipv4Info wireEchoV4Info));
        ushort v4EchoId = BinaryPrimitives.ReadUInt16BigEndian(wireEchoV4Info.Payload.AsSpan(4, 2));
        await h.Egress.WritePacketAsync(Ipv4IcmpEchoReply(TargetV4, wireEchoV4Info.Source, v4EchoId, 3));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 1 && info.Source.Equals(TargetV4) && info.Destination.Equals(leaseV4)
            && info.Payload.Length >= 8 && info.Payload[0] == 0 && info.Payload[1] == 0
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6, 2)) == 3, "IPv4 ICMP echo reply", timeout, client);

        // 3. IPv4 UDP NAT44 request/reply.
        byte[] udpV4Payload = Encoding.ASCII.GetBytes("live-quic-udp4");
        Assert.True(clientTun.EnqueueInbound(RawPackets.Ipv4Udp(leaseV4, TargetV4, 40500, UdpDestPort, udpV4Payload, 64)));
        byte[] wireUdpV4 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 17 && info.Source.Equals(EgressV4) && info.Destination.Equals(TargetV4)
            && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == UdpDestPort
            && info.Payload.AsSpan(8).SequenceEqual(udpV4Payload), "IPv4 UDP request", timeout);
        Assert.True(DualStackPackets.TryParseIpv4(wireUdpV4, out DualStackPackets.Ipv4Info wireUdpV4Info));
        DualStackPackets.UdpInfo wireUdpV4Header = DualStackPackets.ParseUdp(wireUdpV4Info.Payload);
        await h.Egress.WritePacketAsync(RawPackets.Ipv4Udp(TargetV4, wireUdpV4Info.Source, UdpDestPort, wireUdpV4Header.SourcePort, Encoding.ASCII.GetBytes("live-reply-udp4"), 64));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 17 && info.Source.Equals(TargetV4) && info.Destination.Equals(leaseV4)
            && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(0)) == UdpDestPort
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 40500
            && info.Payload.AsSpan(8).SequenceEqual(Encoding.ASCII.GetBytes("live-reply-udp4")), "IPv4 UDP reply", timeout, client);

        // 4. IPv6 UDP NAT66 request/reply.
        byte[] udpV6Payload = Encoding.ASCII.GetBytes("live-quic-udp6");
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv6Udp(leaseV6, TargetV6, 40501, UdpDestPort, udpV6Payload, 64)));
        byte[] wireUdpV6 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 17 && info.Source.Equals(EgressV6) && info.Destination.Equals(TargetV6)
            && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == UdpDestPort
            && info.Payload.AsSpan(8).SequenceEqual(udpV6Payload), "IPv6 UDP request", timeout);
        Assert.True(DualStackPackets.TryParseIpv6(wireUdpV6, out DualStackPackets.Ipv6Info wireUdpV6Info));
        DualStackPackets.UdpInfo wireUdpV6Header = DualStackPackets.ParseUdp(wireUdpV6Info.Payload);
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv6Udp(TargetV6, wireUdpV6Info.Source, UdpDestPort, wireUdpV6Header.SourcePort, Encoding.ASCII.GetBytes("live-reply-udp6"), 64));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 17 && info.Source.Equals(TargetV6) && info.Destination.Equals(leaseV6)
            && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(0)) == UdpDestPort
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 40501
            && info.Payload.AsSpan(8).SequenceEqual(Encoding.ASCII.GetBytes("live-reply-udp6")), "IPv6 UDP reply", timeout, client);

        // 5. IPv4 TCP SYN/SYN-ACK with PF MSS clamp 1240, then data in both directions.
        uint v4ClientSeq = 0x11223344;
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv4Tcp(leaseV4, TargetV4, 40700, 443, v4ClientSeq, 0, 0x02, 64240, 64, mss: 1460)));
        byte[] wireSynV4 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 6 && info.Source.Equals(EgressV4) && info.Destination.Equals(TargetV4)
            && info.Payload.Length >= 24 && (info.Payload[13] & 0x02) != 0 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 443,
            "IPv4 TCP SYN", timeout);
        Assert.True(DualStackPackets.TryParseIpv4(wireSynV4, out DualStackPackets.Ipv4Info wireSynV4Info));
        DualStackPackets.TcpInfo wireSynV4Tcp = DualStackPackets.ParseTcp(wireSynV4Info.Payload);
        Assert.Equal((ushort)1240, wireSynV4Tcp.Mss);
        Assert.NotEqual(leaseV4, wireSynV4Info.Source);
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv4Tcp(TargetV4, wireSynV4Info.Source, 443, wireSynV4Tcp.SourcePort, 0x5566, v4ClientSeq + 1, 0x12, 64240, 64, mss: 1440));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 6 && info.Source.Equals(TargetV4) && info.Destination.Equals(leaseV4)
            && info.Payload.Length >= 20 && (info.Payload[13] & 0x12) == 0x12 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(0)) == 443
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 40700, "IPv4 TCP SYN-ACK", timeout, client);
        byte[] tcpV4Data = Encoding.ASCII.GetBytes("live-quic-tcp4");
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv4TcpData(leaseV4, TargetV4, 40700, 443, v4ClientSeq + 1, 0x5567, 0x18, 64240, 64, tcpV4Data)));
        byte[] wireDataV4 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 6 && info.Source.Equals(EgressV4) && info.Destination.Equals(TargetV4)
            && info.Payload.Length >= 20 + tcpV4Data.Length && info.Payload.AsSpan(20).SequenceEqual(tcpV4Data)
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 443, "IPv4 TCP data", timeout);
        Assert.True(DualStackPackets.TryParseIpv4(wireDataV4, out DualStackPackets.Ipv4Info wireDataV4Info));
        DualStackPackets.TcpInfo wireDataV4Tcp = DualStackPackets.ParseTcp(wireDataV4Info.Payload);
        byte[] tcpV4Reply = Encoding.ASCII.GetBytes("live-reply-tcp4");
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv4TcpData(TargetV4, wireDataV4Info.Source, 443, wireDataV4Tcp.SourcePort, 0x5567, wireDataV4Tcp.Sequence + (uint)tcpV4Data.Length, 0x18, 64240, 64, tcpV4Reply));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 6 && info.Source.Equals(TargetV4) && info.Destination.Equals(leaseV4)
            && info.Payload.Length >= 20 + tcpV4Reply.Length && info.Payload.AsSpan(20).SequenceEqual(tcpV4Reply)
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(0)) == 443 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 40700,
            "IPv4 TCP data reply", timeout, client);

        // 6. IPv6 TCP SYN/SYN-ACK with PF MSS clamp 1220.
        uint v6ClientSeq = 0x66778899;
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv6Tcp(leaseV6, TargetV6, 40701, 443, v6ClientSeq, 0, 0x02, 64240, 64, mss: 1460)));
        byte[] wireSynV6 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 6 && info.Source.Equals(EgressV6) && info.Destination.Equals(TargetV6)
            && info.Payload.Length >= 24 && (info.Payload[13] & 0x02) != 0 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 443,
            "IPv6 TCP SYN", timeout);
        Assert.True(DualStackPackets.TryParseIpv6(wireSynV6, out DualStackPackets.Ipv6Info wireSynV6Info));
        DualStackPackets.TcpInfo wireSynV6Tcp = DualStackPackets.ParseTcp(wireSynV6Info.Payload);
        Assert.Equal((ushort)1220, wireSynV6Tcp.Mss);
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv6Tcp(TargetV6, wireSynV6Info.Source, 443, wireSynV6Tcp.SourcePort, 0x7788, v6ClientSeq + 1, 0x12, 64240, 64, mss: 1440));
        await RequireClientAsync(clientTun, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 6 && info.Source.Equals(TargetV6) && info.Destination.Equals(leaseV6)
            && info.Payload.Length >= 20 && (info.Payload[13] & 0x12) == 0x12 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(0)) == 443
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 40701, "IPv6 TCP SYN-ACK", timeout, client);

        // 7. Upstream IPv4 ICMP error translated by PF and returned over QUIC.
        Assert.True(clientTun.EnqueueInbound(RawPackets.Ipv4Udp(leaseV4, TargetV4, 40502, 33435, Encoding.ASCII.GetBytes("live-unreach4"), 64)));
        byte[] wireUnreachV4 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)
            && info.Protocol == 17 && info.Source.Equals(EgressV4) && info.Destination.Equals(TargetV4)
            && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 33435,
            "IPv4 UDP probe for upstream error", timeout);
        Assert.True(DualStackPackets.TryParseIpv4(wireUnreachV4, out DualStackPackets.Ipv4Info wireUnreachV4Info));
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv4IcmpError(TargetV4, wireUnreachV4Info.Source, 3, 3, 0, wireUnreachV4));
        await RequireClientAsync(clientTun, packet =>
        {
            if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) || info.Protocol != 1 || !info.Source.Equals(TargetV4) || !info.Destination.Equals(leaseV4)) return false;
            if (info.Payload.Length < 8 + 28 || info.Payload[0] != 3 || info.Payload[1] != 3) return false;
            return DualStackPackets.TryParseIpv4(info.Payload[8..], out DualStackPackets.Ipv4Info inner)
                && inner.Protocol == 17 && inner.Source.Equals(leaseV4) && inner.Destination.Equals(TargetV4)
                && inner.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33435;
        }, "translated IPv4 ICMP unreachable", timeout, client);

        // 8. Upstream IPv6 ICMPv6 error translated by PF and returned over QUIC.
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv6Udp(leaseV6, TargetV6, 40503, 33436, Encoding.ASCII.GetBytes("live-unreach6"), 64)));
        byte[] wireUnreachV6 = await RequireEgressAsync(h, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)
            && info.NextHeader == 17 && info.Source.Equals(EgressV6) && info.Destination.Equals(TargetV6)
            && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 33436,
            "IPv6 UDP probe for upstream error", timeout);
        Assert.True(DualStackPackets.TryParseIpv6(wireUnreachV6, out DualStackPackets.Ipv6Info wireUnreachV6Info));
        await h.Egress.WritePacketAsync(DualStackPackets.Ipv6IcmpError(TargetV6, wireUnreachV6Info.Source, 1, 4, 0, wireUnreachV6));
        await RequireClientAsync(clientTun, packet =>
        {
            if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 58 || !info.Source.Equals(TargetV6) || !info.Destination.Equals(leaseV6)) return false;
            if (info.Payload.Length < 8 + 48 || info.Payload[0] != 1 || info.Payload[1] != 4) return false;
            return DualStackPackets.TryParseIpv6(info.Payload[8..], out DualStackPackets.Ipv6Info inner)
                && inner.NextHeader == 17 && inner.Source.Equals(leaseV6) && inner.Destination.Equals(TargetV6)
                && inner.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33436;
        }, "translated IPv6 ICMPv6 unreachable", timeout, client);

        // 9. IPv4 DF oversize: accepted scoped PMTU fallback generates Fragmentation Needed client-side of the kernel,
        //    and the live QUIC return path must deliver it to the client TUN without leaking an oversized egress frame.
        byte[] largePayload = new byte[1400];
        for (int i = 0; i < largePayload.Length; i++) largePayload[i] = (byte)(i * 11 + 5);
        byte[] oversizedV4 = RawPackets.Ipv4Udp(leaseV4, TargetV4, 40901, UdpDestPort, largePayload, 64);
        Assert.True(clientTun.EnqueueInbound(oversizedV4));
        await RequireClientAsync(clientTun, packet =>
        {
            if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) || info.Protocol != 1 || !info.Source.Equals(GatewayV4) || !info.Destination.Equals(leaseV4)) return false;
            if (info.Payload.Length < 8 + 28 || info.Payload[0] != 3 || info.Payload[1] != 4) return false;
            if (BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6, 2)) != 1280) return false;
            return info.Payload.AsSpan(8, 28).SequenceEqual(oversizedV4.AsSpan(0, 28));
        }, "scoped IPv4 Fragmentation Needed", timeout, client);
        Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet =>
            DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Protocol == 17 && info.Destination.Equals(TargetV4)
            && info.Payload.Length >= 8 + largePayload.Length - 8 && info.Payload.AsSpan(8).SequenceEqual(largePayload), TimeSpan.FromMilliseconds(350)));

        // 10. Kernel-generated IPv6 Packet Too Big (egress MTU 1280) must traverse QUIC back to the client.
        byte[] largeV6Payload = new byte[1350];
        for (int i = 0; i < largeV6Payload.Length; i++) largeV6Payload[i] = (byte)(i * 13 + 7);
        Assert.True(clientTun.EnqueueInbound(DualStackPackets.Ipv6Udp(leaseV6, TargetV6, 40902, UdpDestPort, largeV6Payload, 64)));
        await RequireClientAsync(clientTun, packet =>
        {
            if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 58 || !info.Source.Equals(GatewayV6) || !info.Destination.Equals(leaseV6)) return false;
            if (info.Payload.Length < 8 + 48 || info.Payload[0] != 2 || info.Payload[1] != 0) return false;
            if (BinaryPrimitives.ReadUInt32BigEndian(info.Payload.AsSpan(4, 4)) != 1280) return false;
            return DualStackPackets.TryParseIpv6(info.Payload[8..], out DualStackPackets.Ipv6Info inner)
                && inner.NextHeader == 17 && inner.Source.Equals(leaseV6) && inner.Destination.Equals(TargetV6);
        }, "kernel-generated IPv6 Packet Too Big", timeout, client);
        Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet =>
            DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) && info.NextHeader == 17 && info.Destination.Equals(TargetV6)
            && info.Payload.Length >= 8 + largeV6Payload.Length - 8 && info.Payload.AsSpan(8).SequenceEqual(largeV6Payload), TimeSpan.FromMilliseconds(350)));

        // 11. Kernel-generated IPv4 Time Exceeded for TTL 1 must traverse QUIC back to the client.
        Assert.True(clientTun.EnqueueInbound(RawPackets.Ipv4Udp(leaseV4, TargetV4, 40903, UdpDestPort, Encoding.ASCII.GetBytes("live-ttl1"), 1)));
        await RequireClientAsync(clientTun, packet =>
        {
            if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) || info.Protocol != 1 || !info.Source.Equals(GatewayV4) || !info.Destination.Equals(leaseV4)) return false;
            if (info.Payload.Length < 8 + 28 || info.Payload[0] != 11 || info.Payload[1] != 0) return false;
            return DualStackPackets.TryParseIpv4(info.Payload[8..], out DualStackPackets.Ipv4Info inner)
                && inner.Protocol == 17 && inner.Source.Equals(leaseV4) && inner.Destination.Equals(TargetV4);
        }, "kernel-generated IPv4 Time Exceeded", timeout, client);
    }

    [Fact]
    public async Task Real_macos_live_quic_gateway_dual_stack_and_pmtu_fallback()
    {
        if (!RealGateEnabled) return;
        Assert.True(OperatingSystem.IsMacOS(), "Live QUIC gateway gate requires macOS.");
        Assert.True(Environment.IsPrivilegedProcess, "Live QUIC gateway gate requires root (sudo).");
        Assert.True(OperatingSystem.IsMacOSVersionAtLeast(14), "Live QUIC gateway gate requires macOS 14+.");

        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string default4Before = await ReadDefaultSignatureAsync(false);
        string default6Before = await ReadDefaultSignatureAsync(true);

        using LiveCertificate cert = LiveCertificate.Create(LiveHostname);
        var tokenStore = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(tokenStore);
        using IssuedBearerToken issued = await tokens.IssueAsync("l3-macos-live-e2e", TimeSpan.FromMinutes(15));
        string tokenSecret = issued.RevealSecret();

        LiveQuicHarness? h = null;
        RawClientTun? clientTun = null;
        L3QuicClientSession? client = null;
        try
        {
            h = await LiveQuicHarness.StartAsync(cert, tokens);
            Assert.Equal(L3GatewayBackendState.Running, h.Backend.State);
            clientTun = await RawClientTun.OpenAsync();
            Assert.NotEqual(clientTun.Name, h.Backend.TunDevice.Name);
            Assert.NotEqual(clientTun.Name, h.EgressName);
            client = new L3QuicClientSession(new L3QuicClientOptions
            {
                RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, h.Host!.Server.LocalEndPoint.Port),
                ServerName = LiveHostname,
                TrustRoots = [cert.Root],
                BearerToken = tokenSecret,
                OfferedFamilies = L3AddressFamilies.All,
                RequestedMtu = 1500,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                AuthenticationTimeout = TimeSpan.FromSeconds(15),
                ControlTimeout = TimeSpan.FromSeconds(15),
                IdleTimeout = TimeSpan.FromSeconds(60),
            }, clientTun);
            using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            L3LeaseSnapshot lease = await client.StartAsync(startCts.Token);
            Assert.Equal(L3QuicClientState.Active, client.State);
            Assert.Equal(L3AddressFamilies.All, lease.FamilyMask);
            Assert.Equal((ushort)1500, lease.Mtu);
            Assert.True(DualLeaseOptions().Ipv4Pool!.Contains(lease.Ipv4Address));
            Assert.True(DualLeaseOptions().Ipv6Pool!.Contains(lease.Ipv6Address));
            Assert.NotEqual(GatewayV4, lease.Ipv4Address);
            Assert.NotEqual(GatewayV6, lease.Ipv6Address);
            await WaitForLiveConditionAsync(() => { L3QuicServerStatistics s = h!.Host!.Server.Statistics; return s.ActiveConnections == 1 && s.ActiveLeases == 1 && s.AcceptedConnections >= 1; }, "live QUIC session admission", TimeSpan.FromSeconds(5));

            await RunLiveTrafficChecksAsync(h, clientTun, client, lease);

            L3QuicServerStatistics afterTraffic = h.Host.Server.Statistics;
            Assert.True(afterTraffic.PacketsFromClients > 0 && afterTraffic.PacketsToTun > 0 && afterTraffic.PacketsFromTun > 0 && afterTraffic.PacketsToClients > 0,
                "live gateway traffic counters did not advance: " + afterTraffic);
            Assert.Equal(0, afterTraffic.AuthenticationFailures);
            Assert.Equal(0, afterTraffic.RejectedConnections);
            Assert.Equal(0, afterTraffic.InvalidPacketsDropped);
            Assert.Equal(0, afterTraffic.ReturnInvalidDropped);
            Assert.Equal(0, afterTraffic.TunWriteFailures);
            Assert.Equal(0, afterTraffic.PolicyDenied);
            // Opening/closing IPv6-assigned utuns makes the kernel emit a few link-local multicast ND/MLD reports on the TUN.
            // They target ff02::/16 rather than any lease, so the live QUIC server correctly counts them as unknown-lease drops.
            Assert.True(afterTraffic.UnknownLeaseDropped < 16, "unexpected unknown-lease drop volume: " + afterTraffic);
            Console.WriteLine("LIVE_MACOS_QUIC_GATEWAY_COUNTERS server=" + afterTraffic);

            await WaitForLiveConditionAsync(() => { L3QuicClientStatistics s = client!.Statistics; return s.PacketsFromTun >= 12 && s.PacketsSent >= 12 && s.PacketsReceived >= 12 && s.PacketsToTun >= 12 && s.InvalidPacketsDropped == 0 && s.TunWriteFailed == 0 && s.TunReadFailed == 0; }, "client traffic counters", TimeSpan.FromSeconds(5));
            L3QuicClientStatistics clientStats = client.Statistics;
            Assert.Equal(0, clientStats.InvalidPacketsDropped);
            Assert.Equal(0, clientStats.ReassemblyDropped);
            Assert.Equal(0, clientStats.DatagramTooLarge);
            Assert.Equal(0, clientStats.QueueDropped);
            Assert.Equal(0, clientStats.TunReadFailed);
            Assert.Equal(0, clientStats.TunWriteFailed);
            Assert.Equal(0, clientStats.RateLimited);
            await client.CloseAsync(CancellationToken.None);
            await client.DisposeAsync();
            client = null;
            await WaitForLiveConditionAsync(() => { L3QuicServerStatistics s = h!.Host!.Server.Statistics; return s.ActiveLeases == 0 && s.ActiveConnections == 0 && s.CompletedSessions >= 1; }, "live QUIC session cleanup", TimeSpan.FromSeconds(8));
            await WaitForPfLeaseGoneAsync(lease, TimeSpan.FromSeconds(5));

            await clientTun.DisposeAsync();
            clientTun = null;
            L3MacOsGatewayBackend backend = h.Backend;
            await h.DisposeAsync();
            Assert.Empty(h.CleanupErrors);
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
            Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
            Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
            Assert.Equal(default4Before, await ReadDefaultSignatureAsync(false));
            Assert.Equal(default6Before, await ReadDefaultSignatureAsync(true));
            await AssertPoolRouteAbsentAsync(Lease2V4.ToString(), false, DualLeaseOptions().Ipv4Pool!);
            await AssertPoolRouteAbsentAsync(Lease2V6.ToString(), true, DualLeaseOptions().Ipv6Pool!);
            await AssertRouteNotViaAsync(TargetV4.ToString(), false, h.EgressName);
            await AssertRouteNotViaAsync(TargetV6.ToString(), true, h.EgressName);
            Console.WriteLine("LIVE_MACOS_QUIC_GATEWAY_OK server=" + afterTraffic);
        }
        finally
        {
            if (client is not null)
            {
                try { await client.DisposeAsync(); } catch (Exception) { }
            }
            if (clientTun is not null)
            {
                try { await clientTun.DisposeAsync(); } catch (Exception) { }
            }
            if (h is not null)
            {
                try { await h.DisposeAsync(); } catch (Exception) { }
            }
        }
    }
}
