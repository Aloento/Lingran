using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Lingran.Auth;
using Lingran.L3.Quic;
using Lingran.SplitTun.Routing;

namespace Lingran.L3.Hosts.Tests;

/// <summary>
/// Real end-to-end Linux gate. Must be launched by scripts/v1/l3-linux-e2e-test.sh: the gateway role runs in the
/// gateway network namespace with the real Linux gateway backend, L3QuicServer and L3GatewayHost; the client role
/// runs in the client namespace with the real L3TunHost, TUN device factory and Linux client route platform; a
/// separate target namespace runs scripts/v1/l3-linux-e2e-target.py. No TUN/platform/server factory is injected.
/// Both facts return immediately unless LINGRAN_L3_E2E_TEST=1 on Linux.
/// </summary>
public sealed class L3LinuxEndToEndIntegrationTests
{
    private const string GateVariable = "LINGRAN_L3_E2E_TEST";
    private const string RoleVariable = "LINGRAN_L3_E2E_ROLE";
    private const string StateDirVariable = "LINGRAN_L3_E2E_STATE_DIR";
    private const string IpVariable = "LINGRAN_L3_E2E_IP";
    private const string NftVariable = "LINGRAN_L3_E2E_NFT";
    private const string FamiliesVariable = "LINGRAN_L3_E2E_FAMILIES";
    private const string ScenarioVariable = "LINGRAN_L3_E2E_SCENARIO";
    private const string StandardScenario = "standard";
    private const string PmtuScenario = "pmtu";
    private const string TargetProbeRoleName = "target-probe";

    private const string Hostname = "l3-e2e.test";
    private const string ReadyFileName = "ready.json";
    private const string Phase1DoneFileName = "phase1-done";
    private const string GatewayStoppedFileName = "gateway-stopped";
    private const string ClientDoneFileName = "client-done";
    private const string ClientFailureFileName = "client-failure.txt";
    private const string GatewayFailureFileName = "gateway-failure.txt";
    private const string TargetLogFileName = "target.jsonl";
    private const string TargetReadyFileName = "target-ready.json";
    private const string TargetProbeReadyFileName = "target-probe-ready";
    private const string TargetProbeLogFileName = "target-probe.jsonl";
    private const string TargetProbeOutputFileName = "target-probe-test.log";

    private const string GatewayInterfaceName = "tsl3e2s0";
    private const string GatewayNftTableName = "tsl3e2e";
    private const string GatewayEgressInterface = "e2e-egress";
    private const int GatewayRouteTable = 4260;
    private const int GatewayRulePriority = 4260;

    private const string ClientInterfaceName = "tsl3e2c0";
    private const int ClientCaptureTable = 51830;
    private const int ClientBypassBasePriority = 16200;
    private const int ClientDispatchPriority = 17200;

    private const string UnderlayRelayV4 = "198.51.100.1";
    private const string GatewayEgressV4 = "203.0.113.1";
    private const string GatewayEgressV6 = "fd00:300::1";
    private const string AllowedV4 = "8.8.8.8";
    private const string AllowedV6 = "2606:4700:4700::1111";
    private const string DeniedV4 = "1.1.1.1";
    private const string DeniedV6 = "2606:4700:4700::1112";
    private const int TcpPort = 8080;
    private const int UdpEchoPort = 5353;
    private const int UdpClosedPort = 9;
    private const int UdpPolicyDeniedPort = 5354;
    private const int TcpPolicyDeniedPort = 8081;
    // Max UDP payloads whose request packets fit the 1280-byte lease MTU exactly: IPv4 20+8+1252 and
    // IPv6 40+8+1232. The unchanged target helper prefixes every echo with "udp peer=<gateway egress> data="
    // (26 bytes for 203.0.113.1 and fd00:300::1), so each downstream reply is a 1306-byte IP packet: larger
    // than the lease MTU, so the gateway QUIC server must drop it and synthesize the PMTU signal.
    private const int PmtuUdpPayloadV4 = 1252;
    private const int PmtuUdpPayloadV6 = 1232;
    private const int PmtuProbePort = 5355;
    private const int PmtuProbeReplyIpLength = 1306;
    private const int PmtuProbeSmallReplyPayloadBytes = 32;
    private const int PmtuProbeSmallReplyIpLengthV4 = 60; // 20 IPv4 + 8 UDP + 32 payload
    private const int PmtuProbeSmallReplyIpLengthV6 = 80; // 40 IPv6 + 8 UDP + 32 payload
    private const int PmtuProbeTargetMtu = 1280;

    private static readonly JsonSerializerOptions ReadyJson = new(JsonSerializerDefaults.Web);

    private sealed record E2eReady(int Port, string ServerName, string TrustRootPemPath, string BearerToken);

    private sealed record TargetEvent(string Kind, int Family, string Local, string Peer, int? Bytes);

    private sealed record TargetReady(int Pid);

    private sealed record TargetIcmpCounters(int Ipv4DestUnreachable, int Ipv6PacketTooBig);

    internal sealed record PmtuProbeEvent(int Family, int Attempt, string Result, int Bytes, int? Mtu);

    internal enum E2eScenario
    {
        Standard,
        Pmtu,
    }

    internal static E2eScenario ParseScenario(string? value)
    {
        if (string.IsNullOrEmpty(value) || string.Equals(value, StandardScenario, StringComparison.OrdinalIgnoreCase)) return E2eScenario.Standard;
        if (string.Equals(value, PmtuScenario, StringComparison.OrdinalIgnoreCase)) return E2eScenario.Pmtu;
        throw new InvalidOperationException(ScenarioVariable + " must be '" + StandardScenario + "' or '" + PmtuScenario + "'.");
    }

    internal static E2eScenario CurrentScenario() => ParseScenario(Environment.GetEnvironmentVariable(ScenarioVariable));

    internal static ushort RequestedClientMtu(E2eScenario scenario) =>
        scenario == E2eScenario.Pmtu ? (ushort)L3Protocol.MinMtu : (ushort)L3Protocol.DefaultMtu;

    [Fact]
    public void Scenario_selection_and_pmtu_payload_bounds_are_explicit()
    {
        Assert.Equal(E2eScenario.Standard, ParseScenario(null));
        Assert.Equal(E2eScenario.Standard, ParseScenario(""));
        Assert.Equal(E2eScenario.Standard, ParseScenario("standard"));
        Assert.Equal(E2eScenario.Pmtu, ParseScenario("pmtu"));
        Assert.Equal(E2eScenario.Pmtu, ParseScenario("PMTU"));
        Assert.Throws<InvalidOperationException>(() => ParseScenario("both"));
        Assert.Equal((ushort)1500, RequestedClientMtu(E2eScenario.Standard));
        Assert.Equal((ushort)1280, RequestedClientMtu(E2eScenario.Pmtu));
        Assert.Equal(1280, 20 + 8 + PmtuUdpPayloadV4);
        Assert.Equal(1280, 40 + 8 + PmtuUdpPayloadV6);
        Assert.True(20 + 8 + PmtuUdpPayloadV4 + 26 > 1280);
        Assert.True(40 + 8 + PmtuUdpPayloadV6 + 26 > 1280);

        L3PolicyTable all = CreatePolicy(L3AddressFamilies.All);
        Assert.Contains(all.Rules, rule => rule.Destination.Equals(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32))
            && rule.Protocols == L3TransportProtocols.Icmp);
        Assert.Contains(all.Rules, rule => rule.Destination.Equals(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128))
            && rule.Protocols == L3TransportProtocols.Icmpv6);
        Assert.Contains(all.Rules, rule => rule.Destination.Equals(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32))
            && rule.Protocols == L3TransportProtocols.Udp && rule.Ports == new L3PortRange(PmtuProbePort, PmtuProbePort));
        Assert.Contains(all.Rules, rule => rule.Destination.Equals(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128))
            && rule.Protocols == L3TransportProtocols.Udp && rule.Ports == new L3PortRange(PmtuProbePort, PmtuProbePort));
        L3PolicyTable ipv4Only = CreatePolicy(L3AddressFamilies.IPv4);
        Assert.DoesNotContain(ipv4Only.Rules, rule => rule.Destination.Network.AddressFamily == AddressFamily.InterNetworkV6);
    }

    [Fact]
    public void Pmtu_probe_event_contract_requires_emsgsize_route_mtu_and_small_recovery()
    {
        Assert.Equal(1278, PmtuProbeUdpPayloadBytes(4, PmtuProbeReplyIpLength));
        Assert.Equal(1258, PmtuProbeUdpPayloadBytes(6, PmtuProbeReplyIpLength));
        Assert.Throws<ArgumentOutOfRangeException>(() => PmtuProbeUdpPayloadBytes(5, PmtuProbeReplyIpLength));
        Assert.Throws<ArgumentOutOfRangeException>(() => PmtuProbeUdpPayloadBytes(4, 28));
        Assert.Throws<ArgumentOutOfRangeException>(() => PmtuProbeUdpPayloadBytes(6, 48));

        string[] lines =
        [
            JsonSerializer.Serialize(new PmtuProbeEvent(4, 1, "sent", PmtuProbeReplyIpLength, null), ReadyJson),
            JsonSerializer.Serialize(new PmtuProbeEvent(4, 2, "emsgsize", PmtuProbeReplyIpLength, PmtuProbeTargetMtu), ReadyJson),
            JsonSerializer.Serialize(new PmtuProbeEvent(4, 3, "small_sent", PmtuProbeSmallReplyIpLengthV4, null), ReadyJson),
            JsonSerializer.Serialize(new PmtuProbeEvent(6, 1, "sent", PmtuProbeReplyIpLength, null), ReadyJson),
            JsonSerializer.Serialize(new PmtuProbeEvent(6, 2, "emsgsize", PmtuProbeReplyIpLength, PmtuProbeTargetMtu), ReadyJson),
            JsonSerializer.Serialize(new PmtuProbeEvent(6, 3, "small_sent", PmtuProbeSmallReplyIpLengthV6, null), ReadyJson),
        ];
        List<PmtuProbeEvent> events = ParsePmtuProbeEvents(lines);
        Assert.Equal(6, events.Count);
        Assert.True(PmtuProbeEventsComplete(events, expectIpv6: true));
        Assert.False(PmtuProbeEventsComplete(events.Where(item => item.Family == 4), expectIpv6: true));
        Assert.True(PmtuProbeEventsComplete(events.Where(item => item.Family == 4), expectIpv6: false));
        Assert.False(PmtuProbeEventsComplete(events.Where(item => !(item.Family == 6 && item.Attempt == 2)), expectIpv6: true));
        Assert.False(PmtuProbeEventsComplete(events.Select(item => item.Family == 4 && item.Attempt == 2 ? item with { Mtu = 1500 } : item), expectIpv6: true));
        Assert.False(PmtuProbeEventsComplete(events.Select(item => item.Family == 6 && item.Attempt == 2 ? item with { Result = "sent" } : item), expectIpv6: true));
        Assert.False(PmtuProbeEventsComplete(events.Select(item => item.Family == 4 && item.Attempt == 3 ? item with { Bytes = PmtuProbeReplyIpLength } : item), expectIpv6: true));
    }

    [Fact]
    public void Proc_icmp_counter_parser_reads_v4_columns_and_v6_named_or_per_type_counters()
    {
        string[] snmp =
        [
            "Ip: Forwarding DefaultTTL InReceives",
            "Ip: 2 64 10",
            "Icmp: InMsgs InErrors InCsumErrors InDestUnreachs InTimeExcds",
            "Icmp: 10 0 0 2 0",
        ];
        Assert.Equal(2, ParseSnmpCounter(snmp, "Icmp", "InDestUnreachs"));
        Assert.Equal(10, ParseSnmpCounter(snmp, "Icmp", "InMsgs"));
        Assert.Throws<InvalidDataException>(() => ParseSnmpCounter(snmp, "Icmp", "Missing"));
        Assert.Throws<InvalidDataException>(() => ParseSnmpCounter(["Ip: Forwarding"], "Icmp", "InDestUnreachs"));
        string[] snmp6 = ["Ip6InReceives 5", "Icmp6InPktTooBigs 3", "Icmp6InType2 4"];
        Assert.Equal(3, ParseSnmp6Counter(snmp6, "Icmp6InPktTooBigs", "Icmp6InType2"));
        Assert.Equal(4, ParseSnmp6Counter(["Icmp6InType2 4"], "Icmp6InPktTooBigs", "Icmp6InType2"));
        Assert.Throws<InvalidDataException>(() => ParseSnmp6Counter(["Ip6InReceives 5"], "Icmp6InPktTooBigs", "Icmp6InType2"));
    }

    internal static int ParseSnmpCounter(IEnumerable<string> lines, string prefix, string name)
    {
        string[]? columns = null;
        foreach (string line in lines)
        {
            if (!line.StartsWith(prefix + ":", StringComparison.Ordinal)) continue;
            string[] fields = line[(prefix.Length + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length == 0) continue;
            if (columns is null)
            {
                columns = fields;
                continue;
            }
            int index = Array.IndexOf(columns, name);
            if (index < 0 || index >= fields.Length)
                throw new InvalidDataException("/proc/net/snmp " + prefix + " has no " + name + " column.");
            return int.Parse(fields[index], System.Globalization.CultureInfo.InvariantCulture);
        }
        throw new InvalidDataException("/proc/net/snmp has no " + prefix + " header and value rows.");
    }

    internal static int ParseSnmp6Counter(IEnumerable<string> lines, params string[] names)
    {
        var wanted = new HashSet<string>(names, StringComparer.Ordinal);
        foreach (string line in lines)
        {
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 2 || !wanted.Contains(fields[0])) continue;
            if (int.TryParse(fields[1], System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int value))
                return value;
        }
        throw new InvalidDataException("/proc/net/snmp6 has no numeric " + string.Join(" or ", names) + " counter.");
    }

    internal static int PmtuProbeUdpPayloadBytes(int family, int ipPacketLength)
    {
        int headerLength = family switch
        {
            4 => 20,
            6 => 40,
            _ => throw new ArgumentOutOfRangeException(nameof(family), family, "The PMTU probe only supports IPv4 and IPv6."),
        };
        if (ipPacketLength <= headerLength + 8)
            throw new ArgumentOutOfRangeException(nameof(ipPacketLength), ipPacketLength, "The IP packet length must leave room for a non-empty UDP payload.");
        return ipPacketLength - headerLength - 8;
    }

    internal static List<PmtuProbeEvent> ParsePmtuProbeEvents(IEnumerable<string> lines)
    {
        var events = new List<PmtuProbeEvent>();
        foreach (string line in lines)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            PmtuProbeEvent? item = JsonSerializer.Deserialize<PmtuProbeEvent>(line, ReadyJson);
            if (item is null || item.Result is null) throw new InvalidDataException("PMTU probe log contains an incomplete event: " + line);
            events.Add(item);
        }
        return events;
    }

    internal static bool PmtuProbeEventsComplete(IEnumerable<PmtuProbeEvent> events, bool expectIpv6)
    {
        var list = events.ToList();
        bool FamilyComplete(int family)
        {
            int smallIpLength = family == 4 ? PmtuProbeSmallReplyIpLengthV4 : PmtuProbeSmallReplyIpLengthV6;
            return list.Any(item => item.Family == family && item.Attempt == 1 && item.Result == "sent"
                    && item.Bytes == PmtuProbeReplyIpLength)
                && list.Any(item => item.Family == family && item.Attempt == 2 && item.Result == "emsgsize"
                    && item.Bytes == PmtuProbeReplyIpLength && item.Mtu == PmtuProbeTargetMtu)
                && list.Any(item => item.Family == family && item.Attempt == 3 && item.Result == "small_sent"
                    && item.Bytes == smallIpLength);
        }
        return FamilyComplete(4) && (!expectIpv6 || FamilyComplete(6));
    }

    [Fact]
    [Trait("Category", "LinuxRootIntegration")]
    [Trait("Category", "L3LinuxEndToEnd")]
    public async Task TargetProbeRole_observes_target_emsgsize_route_mtu_and_small_recovery()
    {
        if (!GateEnabled()) return;
        Assert.Equal(TargetProbeRoleName, Environment.GetEnvironmentVariable(RoleVariable));
        Assert.Equal(E2eScenario.Pmtu, CurrentScenario());
        Assert.Equal(L3AddressFamilies.All, ExpectedFamilies());
        string stateDir = GetStateDirectory();
        string logPath = Path.Combine(stateDir, TargetProbeLogFileName);
        File.WriteAllText(logPath, string.Empty);
        using Socket ipv4 = CreateTargetProbeSocket(4);
        using Socket ipv6 = CreateTargetProbeSocket(6);
        WriteAtomic(Path.Combine(stateDir, TargetProbeReadyFileName), "target-probe-ready");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await Task.WhenAll(
            RunTargetProbeFamilyAsync(4, ipv4, logPath, timeout.Token),
            RunTargetProbeFamilyAsync(6, ipv6, logPath, timeout.Token));
    }

    private static readonly object PmtuProbeLogLock = new();

    private static Socket CreateTargetProbeSocket(int family)
    {
        var socket = new Socket(
            family == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6,
            SocketType.Dgram,
            ProtocolType.Udp);
        try
        {
            IPAddress address = IPAddress.Parse(family == 4 ? AllowedV4 : AllowedV6);
            // Linux IP_PMTUDISC_DO=2 / IPV6_PMTUDISC_DO=2 make the kernel return EMSGSIZE on a send whose IP
            // packet exceeds the learned path MTU instead of silently fragmenting it.
            socket.SetRawSocketOption(family == 4 ? 0 : 41, family == 4 ? 10 : 23, BitConverter.GetBytes(2));
            socket.Bind(new IPEndPoint(address, PmtuProbePort));
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static int? TryGetTargetProbePathMtu(Socket socket, int family)
    {
        try
        {
            byte[] option = new byte[sizeof(int)];
            int length = socket.GetRawSocketOption(family == 4 ? 0 : 41, family == 4 ? 14 : 24, option);
            return length >= sizeof(int) ? BitConverter.ToInt32(option, 0) : null;
        }
        catch (SocketException)
        {
            return null;
        }
    }

    private static void AppendPmtuProbeEvent(string logPath, PmtuProbeEvent probeEvent)
    {
        string line = JsonSerializer.Serialize(probeEvent, ReadyJson) + "\n";
        lock (PmtuProbeLogLock)
            File.AppendAllText(logPath, line);
    }

    private static async Task RunTargetProbeFamilyAsync(int family, Socket socket, string logPath, CancellationToken cancellationToken)
    {
        var receiveBuffer = new byte[2048];
        EndPoint anyPeer = family == 4 ? new IPEndPoint(IPAddress.Any, 0) : new IPEndPoint(IPAddress.IPv6Any, 0);
        byte[] bigReply = new byte[PmtuProbeUdpPayloadBytes(family, PmtuProbeReplyIpLength)];
        int smallReplyIpLength = family == 4 ? PmtuProbeSmallReplyIpLengthV4 : PmtuProbeSmallReplyIpLengthV6;
        try
        {
            SocketReceiveFromResult firstRequest = await socket.ReceiveFromAsync(receiveBuffer, SocketFlags.None, anyPeer, cancellationToken).ConfigureAwait(false);
            EndPoint peer = firstRequest.RemoteEndPoint;
            try
            {
                using var firstSendTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                firstSendTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                int sent = await socket.SendToAsync(bigReply, SocketFlags.None, peer, firstSendTimeout.Token).ConfigureAwait(false);
                Assert.Equal(bigReply.Length, sent);
                AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 1, "sent", PmtuProbeReplyIpLength, null));
            }
            catch (SocketException exception)
            {
                AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 1, "send_error:" + exception.SocketErrorCode, PmtuProbeReplyIpLength, null));
                throw;
            }
            socket.Connect(peer);

            var secondRequest = new byte[2048];
            await socket.ReceiveAsync(secondRequest, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            int? pathMtu = TryGetTargetProbePathMtu(socket, family);
            try
            {
                using var secondSendTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                secondSendTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                int sent = await socket.SendAsync(bigReply, SocketFlags.None, secondSendTimeout.Token).ConfigureAwait(false);
                AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 2, "sent:" + sent.ToString(System.Globalization.CultureInfo.InvariantCulture), PmtuProbeReplyIpLength, pathMtu));
            }
            catch (SocketException exception) when (exception.SocketErrorCode == SocketError.MessageSize)
            {
                AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 2, "emsgsize", PmtuProbeReplyIpLength, pathMtu));
            }
            catch (SocketException exception)
            {
                AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 2, "send_error:" + exception.SocketErrorCode, PmtuProbeReplyIpLength, pathMtu));
                throw;
            }

            var thirdRequest = new byte[2048];
            await socket.ReceiveAsync(thirdRequest, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            byte[] smallReply = new byte[PmtuProbeSmallReplyPayloadBytes];
            byte[] prefix = Encoding.ASCII.GetBytes("pmtu-probe-ok-v" + family.ToString(System.Globalization.CultureInfo.InvariantCulture));
            prefix.CopyTo(smallReply, 0);
            using (var thirdSendTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                thirdSendTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                int sent = await socket.SendAsync(smallReply, SocketFlags.None, thirdSendTimeout.Token).ConfigureAwait(false);
                Assert.Equal(smallReply.Length, sent);
            }
            AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 3, "small_sent", smallReplyIpLength, null));
        }
        catch (OperationCanceledException)
        {
            AppendPmtuProbeEvent(logPath, new PmtuProbeEvent(family, 0, "timeout", 0, null));
            throw;
        }
    }

    [Fact]
    [Trait("Category", "LinuxRootIntegration")]
    [Trait("Category", "L3LinuxEndToEnd")]
    public async Task GatewayRole_real_gateway_quic_server_and_target_complete_cleanup()
    {
        if (!GateEnabled()) return;
        Assert.Equal("gateway", Environment.GetEnvironmentVariable(RoleVariable));
        E2eScenario scenario = CurrentScenario();
        string stateDir = GetStateDirectory();
        string ipPath = ResolveIpPath();
        string nftPath = ResolveNftPath();
        string readyPath = Path.Combine(stateDir, ReadyFileName);
        string phase1Path = Path.Combine(stateDir, Phase1DoneFileName);
        string gatewayStoppedPath = Path.Combine(stateDir, GatewayStoppedFileName);
        string clientDonePath = Path.Combine(stateDir, ClientDoneFileName);
        string clientFailurePath = Path.Combine(stateDir, ClientFailureFileName);
        string gatewayFailurePath = Path.Combine(stateDir, GatewayFailureFileName);

        using E2eCertificate certificate = E2eCertificate.Create(Hostname);
        string rootPemPath = Path.Combine(stateDir, "root.pem");
        WriteAtomic(rootPemPath, certificate.Root.ExportCertificatePem());
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        byte families = ExpectedFamilies();
        L3PolicyTable policy = CreatePolicy(families);
        L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault(families);
        L3LinuxGatewayOptions gatewayOptions = CreateGatewayOptions(stateDir, policy, leaseOptions, ipPath, nftPath);
        string tokenSecret;
        using (IssuedBearerToken issued = await tokens.IssueAsync("l3-e2e", TimeSpan.FromMinutes(15)))
        {
            tokenSecret = issued.RevealSecret();
        }

        var serverOptions = new L3QuicServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Any, 0),
            ServerCertificate = certificate.Leaf,
            Authenticator = tokens,
            Policy = policy,
            LeaseOptions = leaseOptions,
        };

        L3GatewayHost? gateway = null;
        Process? targetProbe = null;
        try
        {
            gateway = await L3GatewayHost.StartAsync(gatewayOptions, serverOptions);
            Assert.True(gateway.Server.LocalEndPoint.Port is > 0 and <= 65535, "gateway listener must report its bound UDP port");
            TargetIcmpCounters? baselineIcmp = scenario == E2eScenario.Pmtu ? ReadTargetIcmpCounters(stateDir) : null;
            if (scenario == E2eScenario.Pmtu)
            {
                Process startedProbe = StartTargetProbeProcess(stateDir, ipPath, nftPath);
                targetProbe = startedProbe;
                string probeReadyPath = Path.Combine(stateDir, TargetProbeReadyFileName);
                await WaitUntilAsync(() => File.Exists(probeReadyPath) || startedProbe.HasExited, "target PMTU probe readiness", 30_000);
                if (!File.Exists(probeReadyPath))
                {
                    string exitState = startedProbe.HasExited
                        ? startedProbe.ExitCode.ToString(System.Globalization.CultureInfo.InvariantCulture)
                        : "running";
                    string probeOutput = await ReadTextBoundedIfExistsAsync(Path.Combine(stateDir, TargetProbeOutputFileName));
                    Assert.Fail("Target PMTU probe exited before publishing readiness (exit=" + exitState + "):\n" + probeOutput);
                }
            }
            WriteAtomic(readyPath, JsonSerializer.Serialize(
                new E2eReady(gateway.Server.LocalEndPoint.Port, Hostname, rootPemPath, tokenSecret), ReadyJson));

            string phase1Result = await WaitForFirstFileAsync([phase1Path, clientFailurePath], "client traffic phase marker", 180_000);
            if (phase1Result == clientFailurePath)
            {
                string diagnostics = "\nGateway server statistics: " + gateway.Server.Statistics;
                if (scenario == E2eScenario.Pmtu)
                    diagnostics += "\nTarget PMTU probe output:\n" + await ReadTextBoundedIfExistsAsync(Path.Combine(stateDir, TargetProbeOutputFileName));
                try
                {
                    L3CommandResult nft = await RunAsync(nftPath, "list", "ruleset");
                    string nftText = nft.StandardOutput + nft.StandardError;
                    diagnostics += "\nGateway nft ruleset (tail): " + (nftText.Length <= 3000 ? nftText : nftText[^3000..]);
                }
                catch (Exception diagnosticError) { diagnostics += "\nnft_diag_error=" + diagnosticError.GetType().Name; }
                try
                {
                    L3CommandResult probe = await RunAsync("/bin/sh", "-c", "cat /proc/net/nf_conntrack 2>/dev/null | tail -n 25; echo __SNMP6__; grep -E '^(Icmp6|Udp6)' /proc/net/snmp6 2>/dev/null; echo __MODULES__; ls /lib/modules/$(uname -r)/kernel/net/netfilter 2>/dev/null | head -n 40");
                    string probeText = probe.StandardOutput + probe.StandardError;
                    diagnostics += "\nConntrack/SNMP6/modules: " + (probeText.Length <= 3000 ? probeText : probeText[^3000..]);
                }
                catch (Exception diagnosticError) { diagnostics += "\nnet_diag_error=" + diagnosticError.GetType().Name; }
                Assert.Fail("Client role failed during traffic:\n" + await ReadTextBoundedAsync(clientFailurePath) + diagnostics);
            }

            L3QuicServerStatistics stats = gateway.Server.Statistics;
            await WaitUntilAsync(() =>
            {
                stats = gateway.Server.Statistics;
                return stats.AcceptedConnections >= 1
                    && stats.ActiveConnections >= 1
                    && stats.ActiveLeases >= 1
                    && stats.PacketsFromClients > 0
                    && stats.PacketsToTun > 0
                    && stats.PacketsFromTun > 0
                    && stats.PacketsToClients > 0
                    && stats.PolicyDenied > 0;
            }, "gateway forwarding and policy statistics", 5000);
            Assert.Equal(0, stats.AuthenticationFailures);
            Assert.Equal(0, stats.RejectedConnections);
            if (scenario == E2eScenario.Pmtu)
            {
                await WaitUntilAsync(() =>
                {
                    stats = gateway.Server.Statistics;
                    return stats.OversizedPacketsDropped >= 2 && stats.PmtuSignalsGenerated >= 2;
                }, "synthesized IPv4/IPv6 downstream PMTU signals", 5000);
                Assert.Equal(0, stats.PmtuSignalsSkipped);
                Assert.Equal(0, stats.PmtuSignalsRateLimited);
                Assert.Equal(0, stats.PmtuSignalsQueueDropped);
                Assert.Equal(0, stats.TunWriteFailures);
                TargetIcmpCounters baseline = baselineIcmp ?? throw new InvalidOperationException("the pmtu scenario must capture target ICMP counters before ready");
                TargetIcmpCounters received = ReadTargetIcmpCounters(stateDir);
                Assert.True(received.Ipv4DestUnreachable > baseline.Ipv4DestUnreachable,
                    "the synthesized IPv4 Fragmentation Needed must be delivered to the target namespace (before=" + baseline.Ipv4DestUnreachable + ", after=" + received.Ipv4DestUnreachable + ")");
                Assert.True(received.Ipv6PacketTooBig > baseline.Ipv6PacketTooBig,
                    "the synthesized IPv6 Packet Too Big must be delivered to the target namespace (before=" + baseline.Ipv6PacketTooBig + ", after=" + received.Ipv6PacketTooBig + ")");
            }
            if (scenario == E2eScenario.Pmtu)
            {
                Process probe = targetProbe ?? throw new InvalidOperationException("the pmtu scenario must have started the target probe");
                bool exited = probe.WaitForExit(20_000);
                string probeOutput = await ReadTextBoundedIfExistsAsync(Path.Combine(stateDir, TargetProbeOutputFileName));
                Assert.True(exited, "Target PMTU probe did not exit after the client completed its measurements:\n" + probeOutput);
                int exitCode = probe.ExitCode;
                StopTargetProbeProcess(ref targetProbe);
                string probeLogPath = Path.Combine(stateDir, TargetProbeLogFileName);
                Assert.True(File.Exists(probeLogPath), "Target PMTU probe log is missing: " + probeLogPath + "\n" + probeOutput);
                List<PmtuProbeEvent> probeEvents = ParsePmtuProbeEvents(await File.ReadAllLinesAsync(probeLogPath));
                bool expectIpv6 = L3AddressFamilies.Contains(families, L3AddressFamilies.IPv6);
                Assert.True(PmtuProbeEventsComplete(probeEvents, expectIpv6),
                    "Target PMTU probe did not observe IPv4/IPv6 big-reply sent, EMSGSIZE with route MTU 1280, and small recovery; events="
                    + JsonSerializer.Serialize(probeEvents, ReadyJson) + "\nProbe output:\n" + probeOutput);
                Assert.Equal(0, exitCode);
            }

            L3GatewayHost stoppingGateway = gateway;
            await stoppingGateway.DisposeAsync();
            gateway = null;
            Assert.Equal(L3GatewayBackendState.RolledBack, stoppingGateway.Backend.State);
            await AssertGatewayCleanAsync(gatewayOptions, ipPath, nftPath, stateDir);
            WriteAtomic(gatewayStoppedPath, "gateway-stopped");

            string clientResult = await WaitForFirstFileAsync([clientDonePath, clientFailurePath], "client fault/blackhole/cleanup marker", 120_000);
            if (clientResult == clientFailurePath)
                Assert.Fail("Client role failed after gateway shutdown:\n" + await ReadTextBoundedAsync(clientFailurePath));
            await AssertTargetLogAsync(Path.Combine(stateDir, TargetLogFileName), L3AddressFamilies.Contains(families, L3AddressFamilies.IPv6), scenario);
        }
        catch (Exception exception)
        {
            TryWriteAtomic(gatewayFailurePath, exception.ToString());
            throw;
        }
        finally
        {
            StopTargetProbeProcess(ref targetProbe);
            if (gateway is not null)
            {
                try { await gateway.DisposeAsync(); } catch (Exception) { }
            }
        }
    }

    [Fact]
    [Trait("Category", "LinuxRootIntegration")]
    [Trait("Category", "L3LinuxEndToEnd")]
    public async Task ClientRole_real_client_tun_quic_gateway_traffic_and_blackhole()
    {
        if (!GateEnabled()) return;
        Assert.Equal("client", Environment.GetEnvironmentVariable(RoleVariable));
        await RunClientFlowAsync(resolveUnderlayFromDefaultRoute: false);
    }

    [Fact]
    [Trait("Category", "LinuxRootIntegration")]
    [Trait("Category", "L3LinuxEndToEnd")]
    public async Task WindowsGatewayClientRole_real_linux_client_tun_quic_to_windows_gateway_and_blackhole()
    {
        if (!GateEnabled()) return;
        Assert.Equal("windows-gateway-client", Environment.GetEnvironmentVariable(RoleVariable));
        await RunClientFlowAsync(resolveUnderlayFromDefaultRoute: true);
    }

    private async Task RunClientFlowAsync(bool resolveUnderlayFromDefaultRoute)
    {
        E2eScenario scenario = CurrentScenario();
        string stateDir = GetStateDirectory();
        string ipPath = ResolveIpPath();
        string readyPath = Path.Combine(stateDir, ReadyFileName);
        string phase1Path = Path.Combine(stateDir, Phase1DoneFileName);
        string gatewayStoppedPath = Path.Combine(stateDir, GatewayStoppedFileName);
        string clientDonePath = Path.Combine(stateDir, ClientDoneFileName);
        string clientFailurePath = Path.Combine(stateDir, ClientFailureFileName);
        string gatewayFailurePath = Path.Combine(stateDir, GatewayFailureFileName);

        L3TunHost? host = null;
        try
        {
            string readyResult = await WaitForFirstFileAsync([readyPath, gatewayFailurePath], "gateway ready file", 120_000);
            if (readyResult == gatewayFailurePath)
                Assert.Fail("Gateway role failed before publishing readiness:\n" + await ReadTextBoundedAsync(gatewayFailurePath));
            string readyText = await File.ReadAllTextAsync(readyPath);
            E2eReady ready = JsonSerializer.Deserialize<E2eReady>(readyText, ReadyJson)
                ?? throw new InvalidOperationException("The gateway readiness file did not contain a ready record.");
            Assert.True(ready.Port is > 0 and <= 65535, "gateway readiness must contain a bound UDP port");
            Assert.Equal(Hostname, ready.ServerName);
            string trustRootPath = Path.IsPathFullyQualified(ready.TrustRootPemPath)
                ? ready.TrustRootPemPath
                : Path.Combine(stateDir, ready.TrustRootPemPath);
            Assert.True(File.Exists(trustRootPath), "gateway trust root PEM must exist: " + trustRootPath);
            using X509Certificate2 trustRoot = X509Certificate2.CreateFromPem(await File.ReadAllTextAsync(trustRootPath));
            string clientStateDir = Path.Combine(stateDir, "client-state");
            Directory.CreateDirectory(clientStateDir);
            IPAddress underlay = resolveUnderlayFromDefaultRoute
                ? await ResolveUnderlayRelayV4Async(ipPath)
                : IPAddress.Parse(UnderlayRelayV4);
            var options = new L3TunHostOptions
            {
                RemoteEndPoint = new IPEndPoint(underlay, ready.Port),
                ServerName = ready.ServerName,
                TrustRoots = [trustRoot],
                BearerToken = ready.BearerToken,
                Capture = CaptureConfiguration.FullTunnel,
                StateDirectory = clientStateDir,
                InterfaceName = ClientInterfaceName,
                RequestedMtu = RequestedClientMtu(scenario),
                IpCommandPath = ipPath,
                CaptureTable = ClientCaptureTable,
                BypassRuleBasePriority = ClientBypassBasePriority,
                DispatchRulePriority = ClientDispatchPriority,
            };
            using var startTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            host = await L3TunHost.StartAsync(options, startTimeout.Token);
            Assert.Equal(L3TunHostState.Running, host.State);
            Assert.True(host.PlatformApplied, "client TUN platform transaction must be applied before the session is active");
            Assert.Equal(ClientInterfaceName, host.InterfaceName);
            L3LeaseSnapshot lease = host.Lease ?? throw new InvalidOperationException("the running client host has no accepted lease");
            Assert.Equal(L3AddressFamilies.All, lease.FamilyMask);
            Assert.Equal(RequestedClientMtu(scenario), lease.Mtu);
            Assert.True(InPool(lease.Ipv4Address), "the IPv4 lease must come from the gateway pool");
            Assert.True(InPool(lease.Ipv6Address), "the IPv6 lease must come from the gateway pool");
            Assert.NotEqual(IPAddress.Parse("100.64.10.1"), lease.Ipv4Address);
            Assert.NotEqual(IPAddress.Parse("fd00:10::1"), lease.Ipv6Address);
            await AssertClientPlatformAppliedAsync(ipPath, lease);

            await RunAllowedTrafficChecksAsync(lease, scenario);
            L3QuicClientStatistics stats = host.Statistics;
            bool expectL3DatagramFragments = scenario == E2eScenario.Standard;
            await WaitUntilAsync(() =>
            {
                stats = host.Statistics;
                return stats.PacketsFromTun > 0 && stats.PacketsValidated > 0 && stats.PacketsSent > 0
                    && (!expectL3DatagramFragments || stats.FragmentsSent > 0) && stats.PacketsReceived > 0 && stats.PacketsToTun > 0;
            }, "client QUIC-L3 traffic statistics", 5000);
            WriteAtomic(phase1Path, "phase1-done");

            string stoppedResult = await WaitForFirstFileAsync([gatewayStoppedPath, gatewayFailurePath], "gateway shutdown and rollback marker", 60_000);
            if (stoppedResult == gatewayFailurePath)
                Assert.Fail("Gateway role failed while stopping:\n" + await ReadTextBoundedAsync(gatewayFailurePath));
            await host.Completion.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal(L3TunHostState.Faulted, host.State);
            Assert.True(host.PlatformApplied, "unexpected session loss must keep the client TUN and capture routes in place");
            Assert.Equal("l3.session_closed", host.LastErrorCode);
            L3QuicTermination? termination = host.Termination;
            Assert.NotNull(termination);
            Assert.Equal(L3CloseCodes.ServerShutdown, termination!.CloseCode);
            await AssertClientBlackholedAsync(ipPath);

            L3TunHost stoppingHost = host;
            await stoppingHost.StopAsync();
            host = null;
            Assert.Equal(L3TunHostState.Stopped, stoppingHost.State);
            Assert.False(stoppingHost.PlatformApplied, "explicit stop must clear the applied client platform transaction");
            await AssertClientPlatformRemovedAsync(ipPath);
            WriteAtomic(clientDonePath, "client-done");
        }
        catch (Exception exception)
        {
            TryWriteAtomic(clientFailurePath, exception.ToString());
            TryWriteAtomic(phase1Path + ".failed", exception.Message);
            throw;
        }
        finally
        {
            if (host is not null)
            {
                try { await host.DisposeAsync(); } catch (Exception) { }
            }
        }
    }

    private static bool GateEnabled()
    {
        if (!OperatingSystem.IsLinux()) return false;
        if (Environment.GetEnvironmentVariable(GateVariable) != "1") return false;
        Assert.True(Environment.IsPrivilegedProcess, GateVariable + "=1 requires root/CAP_NET_ADMIN and CAP_NET_RAW.");
        return true;
    }

    private static string GetStateDirectory()
    {
        string? directory = Environment.GetEnvironmentVariable(StateDirVariable);
        if (string.IsNullOrWhiteSpace(directory) || !Path.IsPathFullyQualified(directory))
            throw new InvalidOperationException(StateDirVariable + " must be an absolute directory; run scripts/v1/l3-linux-e2e-test.sh.");
        Directory.CreateDirectory(directory);
        return directory;
    }

    private static string ResolveIpPath()
    {
        string? configured = Environment.GetEnvironmentVariable(IpVariable);
        if (!string.IsNullOrWhiteSpace(configured)) return configured;
        return File.Exists("/usr/sbin/ip") ? "/usr/sbin/ip" : "/sbin/ip";
    }

    private static async Task<IPAddress> ResolveUnderlayRelayV4Async(string ipPath)
    {
        string? configured = Environment.GetEnvironmentVariable("LINGRAN_L3_E2E_UNDERLAY_RELAY_V4");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            Assert.True(IPAddress.TryParse(configured, out IPAddress? explicitAddress) && explicitAddress.AddressFamily == AddressFamily.InterNetwork,
                "LINGRAN_L3_E2E_UNDERLAY_RELAY_V4 must be an IPv4 address");
            return explicitAddress;
        }
        L3CommandResult result = await RunAsync(ipPath, "-4", "route", "show", "default").ConfigureAwait(false);
        Assert.True(result.Succeeded, "could not read the default IPv4 route for the underlay relay: " + result.StandardError);
        foreach (string line in result.StandardOutput.Split('\n'))
        {
            string[] tokens = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length >= 3 && string.Equals(tokens[0], "default", StringComparison.Ordinal) && string.Equals(tokens[1], "via", StringComparison.Ordinal) && IPAddress.TryParse(tokens[2], out IPAddress? gateway) && gateway.AddressFamily == AddressFamily.InterNetwork)
                return gateway;
        }
        throw new InvalidOperationException("Could not resolve the WSL default IPv4 gateway for the QUIC underlay relay: " + result.StandardOutput + result.StandardError);
    }

    private static string ResolveNftPath()
    {
        string? configured = Environment.GetEnvironmentVariable(NftVariable);
        if (!string.IsNullOrWhiteSpace(configured)) return configured;
        return File.Exists("/usr/sbin/nft") ? "/usr/sbin/nft" : "/sbin/nft";
    }

    private static byte ExpectedFamilies()
    {
        string? value = Environment.GetEnvironmentVariable(FamiliesVariable);
        if (string.IsNullOrEmpty(value) || string.Equals(value, "all", StringComparison.OrdinalIgnoreCase)) return L3AddressFamilies.All;
        if (string.Equals(value, "ipv4", StringComparison.OrdinalIgnoreCase)) return L3AddressFamilies.IPv4;
        throw new InvalidOperationException(FamiliesVariable + " must be 'all' or 'ipv4'.");
    }

    private static L3PolicyTable CreatePolicy(byte families)
    {
        var rules = new List<L3PolicyRule>
        {
            new(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Icmp),
            new(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Tcp, new L3PortRange(TcpPort, TcpPort)),
            new(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Udp, new L3PortRange(UdpEchoPort, UdpEchoPort)),
            new(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Udp, new L3PortRange(UdpClosedPort, UdpClosedPort)),
            new(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Udp, new L3PortRange(PmtuProbePort, PmtuProbePort)),
        };
        if (L3AddressFamilies.Contains(families, L3AddressFamilies.IPv6))
        {
            rules.Add(new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Icmpv6));
            rules.Add(new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Tcp, new L3PortRange(TcpPort, TcpPort)));
            rules.Add(new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Udp, new L3PortRange(UdpEchoPort, UdpEchoPort)));
            rules.Add(new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Udp, new L3PortRange(UdpClosedPort, UdpClosedPort)));
            rules.Add(new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Udp, new L3PortRange(PmtuProbePort, PmtuProbePort)));
        }
        return L3PolicyTable.Create(rules);
    }

    private static L3LinuxGatewayOptions CreateGatewayOptions(
        string stateDir, L3PolicyTable policy, L3LeaseOptions leaseOptions, string ipPath, string nftPath) => new()
    {
        StateDirectory = Path.Combine(stateDir, "gateway-state"),
        EgressInterface = GatewayEgressInterface,
        TunName = GatewayInterfaceName,
        NftTableName = GatewayNftTableName,
        RouteTable = GatewayRouteTable,
        RulePriority = GatewayRulePriority,
        LeaseOptions = leaseOptions,
        Policy = policy,
        IpCommandPath = ipPath,
        NftCommandPath = nftPath,
    };

    private static bool InPool(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length == 4) return bytes[0] == 100 && bytes[1] == 64 && bytes[2] == 10;
        return bytes.Length == 16 && bytes[0] == 0xfd && bytes[1] == 0x00 && bytes[2] == 0x00 && bytes[3] == 0x10;
    }

    private static async Task AssertClientPlatformAppliedAsync(string ipPath, L3LeaseSnapshot lease)
    {
        L3CommandResult link = await RunAsync(ipPath, "link", "show", "dev", ClientInterfaceName).ConfigureAwait(false);
        Assert.True(link.Succeeded, "client TUN link must exist: " + link.StandardError + link.StandardOutput);
        Assert.Contains("mtu " + lease.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture), link.StandardOutput);
        L3CommandResult addresses = await RunAsync(ipPath, "addr", "show", "dev", ClientInterfaceName).ConfigureAwait(false);
        Assert.True(addresses.Succeeded, "client TUN addresses must be readable: " + addresses.StandardError);
        Assert.Contains(lease.Ipv4Address.ToString(), addresses.StandardOutput);
        Assert.Contains(lease.Ipv6Address.ToString(), addresses.StandardOutput);
        foreach (string family in new[] { "-4", "-6" })
        {
            L3CommandResult routes = await RunAsync(ipPath, family, "route", "show", "table", ClientCaptureTable.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
            Assert.True(routes.Succeeded && !string.IsNullOrWhiteSpace(routes.StandardOutput),
                "client capture routes must be installed for " + family + ": " + routes.StandardError + routes.StandardOutput);
            L3CommandResult rules = await RunAsync(ipPath, family, "rule", "show").ConfigureAwait(false);
            Assert.True(rules.Succeeded, "client policy rules must be readable for " + family + ": " + rules.StandardError);
            Assert.Equal(1, L3LinuxGatewayBackend.CountPriorityRules(rules.StandardOutput, ClientDispatchPriority));
            Assert.True(L3LinuxGatewayBackend.ContainsPriority(rules.StandardOutput, ClientBypassBasePriority),
                "client bypass rule must be installed for " + family);
        }
    }

    private static async Task AssertClientBlackholedAsync(string ipPath)
    {
        L3CommandResult link = await RunAsync(ipPath, "link", "show", "dev", ClientInterfaceName).ConfigureAwait(false);
        Assert.True(link.Succeeded, "faulted client host must retain its TUN link");
        foreach (string family in new[] { "-4", "-6" })
        {
            L3CommandResult routes = await RunAsync(ipPath, family, "route", "show", "table", ClientCaptureTable.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
            Assert.True(routes.Succeeded && !string.IsNullOrWhiteSpace(routes.StandardOutput),
                "faulted client host must retain capture routes for " + family + ": " + routes.StandardError + routes.StandardOutput);
            L3CommandResult rules = await RunAsync(ipPath, family, "rule", "show").ConfigureAwait(false);
            Assert.True(rules.Succeeded, "client policy rules must stay readable for " + family);
            Assert.Equal(1, L3LinuxGatewayBackend.CountPriorityRules(rules.StandardOutput, ClientDispatchPriority));
        }
        bool connected = await TryConnectTcpAsync(IPAddress.Parse(AllowedV4), TcpPort, 2000).ConfigureAwait(false);
        Assert.False(connected, "TCP through a faulted client host must be blackholed until explicit stop");
        PingReply reply = await PingOnceAsync(IPAddress.Parse(AllowedV4), 56, 2000).ConfigureAwait(false);
        Assert.NotEqual(IPStatus.Success, reply.Status);
    }

    private static async Task AssertClientPlatformRemovedAsync(string ipPath)
    {
        L3CommandResult link = await RunAsync(ipPath, "link", "show", "dev", ClientInterfaceName).ConfigureAwait(false);
        Assert.False(link.Succeeded, "client TUN link must be removed after explicit stop");
        foreach (string family in new[] { "-4", "-6" })
        {
            L3CommandResult rules = await RunAsync(ipPath, family, "rule", "show").ConfigureAwait(false);
            Assert.True(rules.Succeeded, "client policy rules must be readable for " + family + ": " + rules.StandardError);
            for (int priority = ClientBypassBasePriority; priority <= ClientDispatchPriority; priority++)
            {
                Assert.False(L3LinuxGatewayBackend.ContainsPriority(rules.StandardOutput, priority),
                    "owned client IPv" + family + " rule priority " + priority.ToString(System.Globalization.CultureInfo.InvariantCulture) + " must be removed after stop");
            }
            await AssertRouteTableEmptyAsync(ipPath, family, ClientCaptureTable).ConfigureAwait(false);
        }
    }

    private static async Task RunAllowedTrafficChecksAsync(L3LeaseSnapshot lease, E2eScenario scenario)
    {
        IPAddress allowedV4 = IPAddress.Parse(AllowedV4);
        IPAddress allowedV6 = IPAddress.Parse(AllowedV6);
        string leaseV4 = lease.Ipv4Address.ToString();
        string leaseV6 = lease.Ipv6Address.ToString();

        await AssertPingSucceedsAsync(allowedV4, 56, 5000).ConfigureAwait(false);
        await AssertPingSucceedsAsync(allowedV6, 56, 5000).ConfigureAwait(false);
        if (scenario == E2eScenario.Pmtu)
        {
            // Exact maximum packets for the accepted 1280-byte lease MTU: IPv4 20+8+1252, IPv6 40+8+1232.
            await AssertPingSucceedsAsync(allowedV4, 1252, 8000).ConfigureAwait(false);
            await AssertPingSucceedsAsync(allowedV6, 1232, 8000).ConfigureAwait(false);
        }
        else
        {
            // These 1428/1448-byte IPv4/IPv6 packets cross the 1400-byte QUIC-L3 DATAGRAM chunk boundary and are
            // fragmented/reassembled by the L3 datagram layer. The standard scenario keeps the 1500-byte lease MTU.
            await AssertPingSucceedsAsync(allowedV4, 1400, 8000).ConfigureAwait(false);
            await AssertPingSucceedsAsync(allowedV6, 1400, 8000).ConfigureAwait(false);
        }

        await RunAllowedTcpAsync(allowedV4, allowedV4.ToString(), GatewayEgressV4, leaseV4).ConfigureAwait(false);
        await RunAllowedTcpAsync(allowedV6, allowedV6.ToString(), GatewayEgressV6, leaseV6).ConfigureAwait(false);
        await RunAllowedUdpAsync(AddressFamily.InterNetwork, allowedV4, GatewayEgressV4, leaseV4, "l3-e2e-udp-v4").ConfigureAwait(false);
        await RunAllowedUdpAsync(AddressFamily.InterNetworkV6, allowedV6, GatewayEgressV6, leaseV6, "l3-e2e-udp-v6").ConfigureAwait(false);

        await AssertUdpIcmpErrorAsync(AddressFamily.InterNetwork, allowedV4, UdpClosedPort).ConfigureAwait(false);
        await AssertUdpIcmpErrorAsync(AddressFamily.InterNetworkV6, allowedV6, UdpClosedPort).ConfigureAwait(false);

        Assert.False(await TryConnectTcpAsync(allowedV4, TcpPolicyDeniedPort, 2000).ConfigureAwait(false),
            "TCP to an allowed address on a policy-denied port must be dropped, not accepted or refused");
        await AssertUdpSilentAsync(AddressFamily.InterNetwork, allowedV4, UdpPolicyDeniedPort, 2000).ConfigureAwait(false);
        await AssertUdpSilentAsync(AddressFamily.InterNetworkV6, allowedV6, UdpPolicyDeniedPort, 2000).ConfigureAwait(false);

        await AssertPingDeniedAsync(IPAddress.Parse(DeniedV4), 2000).ConfigureAwait(false);
        await AssertPingDeniedAsync(IPAddress.Parse(DeniedV6), 2000).ConfigureAwait(false);
        Assert.False(await TryConnectTcpAsync(IPAddress.Parse(DeniedV4), TcpPort, 2000).ConfigureAwait(false),
            "TCP to the denied IPv4 destination must be dropped");
        Assert.False(await TryConnectTcpAsync(IPAddress.Parse(DeniedV6), TcpPort, 2000).ConfigureAwait(false),
            "TCP to the denied IPv6 destination must be dropped");
        await AssertUdpSilentAsync(AddressFamily.InterNetwork, IPAddress.Parse(DeniedV4), UdpEchoPort, 2000).ConfigureAwait(false);
        await AssertUdpSilentAsync(AddressFamily.InterNetworkV6, IPAddress.Parse(DeniedV6), UdpEchoPort, 2000).ConfigureAwait(false);
        if (scenario == E2eScenario.Pmtu)
        {
            // Run the target-side PMTU/EMSGSIZE probe before the unchanged Python helper starts sending
            // 1306-byte downstream replies: those replies lower the target namespace's route MTU to 1280 as
            // well, so the probe's first attempt must run while the target route MTU is still 1500.
            await RunTargetPmtuProbeAsync().ConfigureAwait(false);
            await RunOversizedDownstreamDropChecksAsync(lease).ConfigureAwait(false);
        }
    }

    private static async Task RunTargetPmtuProbeAsync()
    {
        foreach ((AddressFamily family, IPAddress target, string label) in new[]
        {
            (AddressFamily.InterNetwork, IPAddress.Parse(AllowedV4), "v4"),
            (AddressFamily.InterNetworkV6, IPAddress.Parse(AllowedV6), "v6"),
        })
        {
            using var socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            var endpoint = new IPEndPoint(target, PmtuProbePort);
            for (int attempt = 1; attempt <= 2; attempt++)
            {
                byte[] request = Encoding.ASCII.GetBytes("target-pmtu-probe-" + label + "-"
                    + attempt.ToString(System.Globalization.CultureInfo.InvariantCulture));
                using var sendTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await socket.SendToAsync(request, SocketFlags.None, endpoint, sendTimeout.Token).ConfigureAwait(false);
                if (socket.Poll(1_500_000, SelectMode.SelectRead))
                {
                    byte[] unexpected = new byte[2048];
                    EndPoint peerTemplate = family == AddressFamily.InterNetwork
                        ? new IPEndPoint(IPAddress.Any, 0)
                        : new IPEndPoint(IPAddress.IPv6Any, 0);
                    using var receiveTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    SocketReceiveFromResult received = await socket.ReceiveFromAsync(unexpected, SocketFlags.None, peerTemplate, receiveTimeout.Token).ConfigureAwait(false);
                    Assert.Fail("Expected target PMTU probe reply attempt " + attempt.ToString(System.Globalization.CultureInfo.InvariantCulture)
                        + " to " + target + " to be dropped, but received "
                        + received.ReceivedBytes.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes.");
                }
            }
            byte[] smallRequest = Encoding.ASCII.GetBytes("target-pmtu-probe-" + label + "-3");
            using var smallSendTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await socket.SendToAsync(smallRequest, SocketFlags.None, endpoint, smallSendTimeout.Token).ConfigureAwait(false);
            Assert.True(socket.Poll(5_000_000, SelectMode.SelectRead),
                "Target PMTU probe to " + target + " did not deliver a small recovery reply.");
            byte[] smallReply = new byte[2048];
            EndPoint smallPeerTemplate = family == AddressFamily.InterNetwork
                ? new IPEndPoint(IPAddress.Any, 0)
                : new IPEndPoint(IPAddress.IPv6Any, 0);
            using var smallReceiveTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            SocketReceiveFromResult smallReceived = await socket.ReceiveFromAsync(smallReply, SocketFlags.None, smallPeerTemplate, smallReceiveTimeout.Token).ConfigureAwait(false);
            Assert.Equal(PmtuProbeSmallReplyPayloadBytes, smallReceived.ReceivedBytes);
            byte[] expectedPrefix = Encoding.ASCII.GetBytes("pmtu-probe-ok-" + label);
            Assert.True(smallReply.AsSpan(0, expectedPrefix.Length).SequenceEqual(expectedPrefix),
                "Unexpected small PMTU probe recovery payload from " + target + ".");
        }
    }

    private static async Task RunOversizedDownstreamDropChecksAsync(L3LeaseSnapshot lease)
    {
        foreach ((AddressFamily family, IPAddress target, string expectedPeer, int payloadBytes) in new[]
        {
            (AddressFamily.InterNetwork, IPAddress.Parse(AllowedV4), GatewayEgressV4, PmtuUdpPayloadV4),
            (AddressFamily.InterNetworkV6, IPAddress.Parse(AllowedV6), GatewayEgressV6, PmtuUdpPayloadV6),
        })
        {
            using var udp = new UdpClient(family);
            const string prefix = "l3-e2e-pmtu-drop-";
            byte[] request = Encoding.ASCII.GetBytes(prefix + new string('x', payloadBytes - prefix.Length));
            Assert.Equal(payloadBytes, request.Length);
            await udp.SendAsync(request, request.Length, new IPEndPoint(target, UdpEchoPort)).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            try
            {
                // The target answers with a 1306-byte IP packet that exceeds the 1280-byte lease MTU. The gateway
                // QUIC server must drop that downstream packet and synthesize the PMTU signal toward the target;
                // the client therefore receives no echo reply on this probe socket.
                UdpReceiveResult result = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromMilliseconds(1500)).ConfigureAwait(false);
                Assert.Fail("Expected the oversized downstream UDP reply to " + target + " to be dropped, but received "
                    + result.Buffer.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes.");
            }
            catch (TimeoutException)
            {
            }
            // The same flow must still deliver ordinary replies after the oversized packet was dropped. This
            // also gives the target log a second UDP event with the same peer but a small byte count.
            await RunAllowedUdpAsync(family, target, expectedPeer, family == AddressFamily.InterNetwork ? lease.Ipv4Address.ToString() : lease.Ipv6Address.ToString(), "l3-e2e-after-pmtu-drop-" + (family == AddressFamily.InterNetwork ? "v4" : "v6")).ConfigureAwait(false);
        }
    }

    private static async Task AssertPingSucceedsAsync(IPAddress target, int payloadLength, int timeoutMs)
    {
        PingReply reply = await PingOnceAsync(target, payloadLength, timeoutMs).ConfigureAwait(false);
        Assert.True(reply.Status == IPStatus.Success,
            "ICMP echo to " + target + " with " + payloadLength.ToString(System.Globalization.CultureInfo.InvariantCulture) + " payload bytes failed: " + reply.Status);
        Assert.Equal(target, reply.Address);
    }

    private static async Task AssertPingDeniedAsync(IPAddress target, int timeoutMs)
    {
        PingReply reply = await PingOnceAsync(target, 56, timeoutMs).ConfigureAwait(false);
        Assert.NotEqual(IPStatus.Success, reply.Status);
    }

    private static async Task<PingReply> PingOnceAsync(IPAddress target, int payloadLength, int timeoutMs)
    {
        using var ping = new Ping();
        byte[] payload = new byte[payloadLength];
        Random.Shared.NextBytes(payload);
        return await ping.SendPingAsync(target, timeoutMs, payload).ConfigureAwait(false);
    }

    private static async Task RunAllowedTcpAsync(IPAddress target, string expectedLocal, string expectedPeer, string leaseAddress)
    {
        using TcpClient client = await ConnectTcpAsync(target, TcpPort, 5000).ConfigureAwait(false);
        NetworkStream stream = client.GetStream();
        string greeting = await ReadLineAsync(stream, 5000).ConfigureAwait(false);
        Assert.Contains("local=" + expectedLocal, greeting);
        Assert.Contains("peer=" + expectedPeer, greeting);
        Assert.DoesNotContain(leaseAddress, greeting);
        string payload = "l3-e2e-tcp-" + target.AddressFamily;
        await WriteLineAsync(stream, payload, 5000).ConfigureAwait(false);
        string echo = await ReadLineAsync(stream, 5000).ConfigureAwait(false);
        Assert.Equal(payload, echo);
    }

    private static async Task<TcpClient> ConnectTcpAsync(IPAddress target, int port, int timeoutMs)
    {
        var client = new TcpClient(target.AddressFamily);
        using var timeout = new CancellationTokenSource(timeoutMs);
        try
        {
            await client.ConnectAsync(target, port, timeout.Token).ConfigureAwait(false);
            return client;
        }
        catch (Exception exception)
        {
            client.Dispose();
            throw new Xunit.Sdk.XunitException("TCP connect to " + target + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + " failed: " + exception.GetType().Name + ": " + exception.Message);
        }
    }

    private static async Task<bool> TryConnectTcpAsync(IPAddress target, int port, int timeoutMs)
    {
        using var client = new TcpClient(target.AddressFamily);
        using var timeout = new CancellationTokenSource(timeoutMs);
        try
        {
            await client.ConnectAsync(target, port, timeout.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (SocketException) when (timeout.IsCancellationRequested)
        {
            return false;
        }
    }

    private static async Task WriteLineAsync(NetworkStream stream, string line, int timeoutMs)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(line + "\n");
        using var timeout = new CancellationTokenSource(timeoutMs);
        await stream.WriteAsync(bytes.AsMemory(), timeout.Token).ConfigureAwait(false);
    }

    private static async Task<string> ReadLineAsync(NetworkStream stream, int timeoutMs)
    {
        byte[] one = new byte[1];
        var bytes = new List<byte>(64);
        using var timeout = new CancellationTokenSource(timeoutMs);
        while (bytes.Count < 512)
        {
            int read;
            try
            {
                read = await stream.ReadAsync(one.AsMemory(0, 1), timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw new TimeoutException("Timed out waiting for a newline-terminated TCP response from the target.");
            }
            if (read == 0) throw new IOException("The target closed the TCP stream before completing a line.");
            if (one[0] == (byte)'\n') return Encoding.UTF8.GetString(bytes.ToArray()).TrimEnd('\r');
            bytes.Add(one[0]);
        }
        throw new InvalidDataException("The target TCP response exceeded 512 bytes without a newline.");
    }

    private static async Task RunAllowedUdpAsync(
        AddressFamily family, IPAddress target, string expectedPeer, string leaseAddress, string payloadText)
    {
        using var udp = new UdpClient(family);
        udp.Connect(target, UdpEchoPort);
        byte[] payload = Encoding.UTF8.GetBytes(payloadText);
        await udp.SendAsync(payload, payload.Length).ConfigureAwait(false);
        UdpReceiveResult result = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        string text = Encoding.UTF8.GetString(result.Buffer);
        Assert.Equal("udp peer=" + expectedPeer + " data=" + payloadText, text);
        Assert.DoesNotContain(leaseAddress, text);
    }

    private static async Task AssertUdpIcmpErrorAsync(AddressFamily family, IPAddress target, int port)
    {
        using var udp = new UdpClient(family);
        udp.Connect(target, port);
        byte[] payload = Encoding.UTF8.GetBytes("l3-e2e-icmp-error-probe");
        await udp.SendAsync(payload, payload.Length).ConfigureAwait(false);
        try
        {
            UdpReceiveResult result = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            Assert.Fail("Expected an ICMP port-unreachable error for " + target + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + ", but received " + result.Buffer.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " UDP bytes.");
        }
        catch (SocketException exception)
        {
            Assert.True(exception.SocketErrorCode == SocketError.ConnectionRefused,
                "Expected ConnectionRefused from ICMP error for " + target + ", got " + exception.SocketErrorCode + ": " + exception.Message);
        }
    }

    private static async Task AssertUdpSilentAsync(AddressFamily family, IPAddress target, int port, int timeoutMs)
    {
        using var udp = new UdpClient(family);
        udp.Connect(target, port);
        byte[] payload = Encoding.UTF8.GetBytes("l3-e2e-policy-probe");
        await udp.SendAsync(payload, payload.Length).ConfigureAwait(false);
        try
        {
            UdpReceiveResult result = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
            Assert.Fail("Expected UDP " + target + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + " to be dropped, but received " + result.Buffer.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes.");
        }
        catch (TimeoutException)
        {
        }
        catch (SocketException exception)
        {
            Assert.Fail("Expected UDP " + target + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + " to be dropped silently, but got " + exception.SocketErrorCode + ": " + exception.Message);
        }
    }

    private static async Task AssertGatewayCleanAsync(L3LinuxGatewayOptions options, string ipPath, string nftPath, string stateDir)
    {
        Assert.False(File.Exists(Path.Combine(stateDir, "gateway-state", options.JournalFileName)), "gateway journal must be removed after clean rollback");
        L3CommandResult table = await RunAsync(nftPath, "list", "table", "inet", options.NftTableName).ConfigureAwait(false);
        Assert.False(table.Succeeded, "owned nft table must be absent: " + table.StandardError + table.StandardOutput);
        L3CommandResult link = await RunAsync(ipPath, "link", "show", "dev", options.TunName).ConfigureAwait(false);
        Assert.False(link.Succeeded, "owned gateway TUN must be absent after rollback");
        foreach (string family in new[] { "-4", "-6" })
        {
            L3CommandResult rules = await RunAsync(ipPath, family, "rule", "show").ConfigureAwait(false);
            Assert.True(rules.Succeeded, "gateway rules must be readable for " + family + ": " + rules.StandardError);
            Assert.False(L3LinuxGatewayBackend.ContainsPriority(rules.StandardOutput, options.RulePriority),
                "owned gateway rule priority must be absent for " + family);
            await AssertRouteTableEmptyAsync(ipPath, family, options.RouteTable).ConfigureAwait(false);
        }
        Assert.Equal("0", (await File.ReadAllTextAsync("/proc/sys/net/ipv4/ip_forward").ConfigureAwait(false)).Trim());
        Assert.Equal("0", (await File.ReadAllTextAsync("/proc/sys/net/ipv6/conf/all/forwarding").ConfigureAwait(false)).Trim());
    }

    private static async Task AssertRouteTableEmptyAsync(string ipPath, string family, int table)
    {
        L3CommandResult routes = await RunAsync(ipPath, family, "route", "show", "table", table.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
        if (!routes.Succeeded)
        {
            string combined = routes.StandardError + "\n" + routes.StandardOutput;
            Assert.True(combined.Contains("FIB table does not exist", StringComparison.OrdinalIgnoreCase),
                "route table " + table.ToString(System.Globalization.CultureInfo.InvariantCulture) + " could not be read: " + combined);
            return;
        }
        Assert.True(string.IsNullOrWhiteSpace(routes.StandardOutput),
            "route table " + table.ToString(System.Globalization.CultureInfo.InvariantCulture) + " must be empty: " + routes.StandardOutput);
    }

    private static TargetIcmpCounters ReadTargetIcmpCounters(string stateDir)
    {
        string readyPath = Path.Combine(stateDir, TargetReadyFileName);
        if (!File.Exists(readyPath)) throw new InvalidOperationException("target helper readiness file is missing: " + readyPath);
        TargetReady ready = JsonSerializer.Deserialize<TargetReady>(File.ReadAllText(readyPath), ReadyJson)
            ?? throw new InvalidDataException("target helper readiness file has no JSON object: " + readyPath);
        if (ready.Pid <= 0) throw new InvalidDataException("target helper readiness file has an invalid pid: " + ready.Pid);
        // /proc/<pid>/net exposes the network namespace of the target helper process, so the gateway role can
        // observe the target kernel's ICMP receive counters without injecting any test seam into the target.
        string procNet = "/proc/" + ready.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/net";
        return new TargetIcmpCounters(
            ParseSnmpCounter(File.ReadLines(Path.Combine(procNet, "snmp")), "Icmp", "InDestUnreachs"),
            ParseSnmp6Counter(File.ReadLines(Path.Combine(procNet, "snmp6")), "Icmp6InPktTooBigs", "Icmp6InType2"));
    }

    private static async Task AssertTargetLogAsync(string logPath, bool expectIpv6, E2eScenario scenario)
    {
        await WaitUntilAsync(() =>
        {
            if (!File.Exists(logPath)) return false;
            string text = File.ReadAllText(logPath);
            bool baseEvents = text.Contains("\"kind\":\"tcp\"", StringComparison.Ordinal) && text.Contains("\"kind\":\"udp\"", StringComparison.Ordinal);
            if (!baseEvents) return false;
            if (scenario != E2eScenario.Pmtu) return true;
            return text.Contains("\"bytes\":" + PmtuUdpPayloadV4.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal)
                && text.Contains("\"bytes\":" + PmtuUdpPayloadV6.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
        }, "target helper traffic log", 5000).ConfigureAwait(false);
        var events = new List<TargetEvent>();
        foreach (string line in await File.ReadAllLinesAsync(logPath).ConfigureAwait(false))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            using JsonDocument document = JsonDocument.Parse(line);
            JsonElement root = document.RootElement;
            events.Add(new TargetEvent(
                root.GetProperty("kind").GetString() ?? string.Empty,
                root.GetProperty("family").GetInt32(),
                root.GetProperty("local").GetString() ?? string.Empty,
                root.GetProperty("peer").GetString() ?? string.Empty,
                root.TryGetProperty("bytes", out JsonElement bytes) && bytes.ValueKind == JsonValueKind.Number ? bytes.GetInt32() : null));
        }
        Assert.Contains(events, item => item.Kind == "tcp" && item.Family == 4 && item.Local == AllowedV4 && item.Peer == GatewayEgressV4);
        Assert.Contains(events, item => item.Kind == "udp" && item.Family == 4 && item.Local == AllowedV4 && item.Peer == GatewayEgressV4);
        if (expectIpv6)
        {
            Assert.Contains(events, item => item.Kind == "tcp" && item.Family == 6 && item.Local == AllowedV6 && item.Peer == GatewayEgressV6);
            Assert.Contains(events, item => item.Kind == "udp" && item.Family == 6 && item.Local == AllowedV6 && item.Peer == GatewayEgressV6);
        }
        Assert.DoesNotContain(events, item => item.Kind.StartsWith("denied", StringComparison.Ordinal));
        Assert.DoesNotContain(events, item => item.Peer.StartsWith("100.64.10.", StringComparison.Ordinal) || item.Peer.StartsWith("fd00:10:", StringComparison.Ordinal));
        if (scenario == E2eScenario.Pmtu)
        {
            // The unchanged target helper received both maximum-size UDP requests that fit the 1280-byte lease
            // MTU and logged NAT-translated peers. Its replies grew to 1306 bytes; the gateway-side statistics
            // assertion above proves the QUIC server dropped them and generated the synthesized PMTU signals.
            Assert.Contains(events, item => item.Kind == "udp" && item.Family == 4 && item.Local == AllowedV4
                && item.Peer == GatewayEgressV4 && item.Bytes == PmtuUdpPayloadV4);
            Assert.Contains(events, item => item.Kind == "udp" && item.Family == 6 && item.Local == AllowedV6
                && item.Peer == GatewayEgressV6 && item.Bytes == PmtuUdpPayloadV6);
        }
    }

    private static async Task<L3CommandResult> RunAsync(string executable, params string[] arguments)
    {
        return await new L3ProcessCommandRunner().RunAsync(executable, arguments, CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string description, int timeoutMs = 5000)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.ElapsedMilliseconds < timeoutMs)
        {
            if (condition()) return;
            await Task.Delay(50).ConfigureAwait(false);
        }
        throw new TimeoutException("Timed out waiting for " + description + ".");
    }

    private static async Task<string> WaitForFirstFileAsync(string[] paths, string description, int timeoutMs)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.ElapsedMilliseconds < timeoutMs)
        {
            foreach (string path in paths)
            {
                if (File.Exists(path)) return path;
            }
            await Task.Delay(100).ConfigureAwait(false);
        }
        throw new TimeoutException("Timed out waiting for " + description + " (" + string.Join(", ", paths) + ").");
    }

    private static void WriteAtomic(string path, string content)
    {
        string temporary = path + ".tmp." + Guid.NewGuid().ToString("N");
        File.WriteAllText(temporary, content);
        File.Move(temporary, path, overwrite: true);
    }

    private static void TryWriteAtomic(string path, string content)
    {
        try { WriteAtomic(path, content); } catch (Exception) { }
    }

    private static Process StartTargetProbeProcess(string stateDir, string ipPath, string nftPath)
    {
        string dotnet = ResolveDotnetPath();
        string projectPath = FindL3HostsTestsProjectPath();
        string outputPath = Path.Combine(stateDir, TargetProbeOutputFileName);
        File.WriteAllText(outputPath, string.Empty);
        var startInfo = new ProcessStartInfo
        {
            FileName = ipPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in new[]
        {
            "netns", "exec", "tsl3e2etarget", "env", "-u", "LD_PRELOAD",
            "LINGRAN_L3_E2E_TEST=1",
            "LINGRAN_L3_E2E_ROLE=" + TargetProbeRoleName,
            "LINGRAN_L3_E2E_STATE_DIR=" + stateDir,
            "LINGRAN_L3_E2E_IP=" + ipPath,
            "LINGRAN_L3_E2E_NFT=" + nftPath,
            "LINGRAN_L3_E2E_SCENARIO=" + PmtuScenario,
            dotnet, "test", projectPath, "-c", "Release", "--no-build", "--no-restore",
            "--filter", "FullyQualifiedName~TargetProbeRole",
            "--logger", "console;verbosity=normal",
        })
        {
            startInfo.ArgumentList.Add(argument);
        }
        string? msquic = Environment.GetEnvironmentVariable("LINGRAN_L3_E2E_MSQUIC_DLL");
        if (!string.IsNullOrWhiteSpace(msquic))
            startInfo.ArgumentList.Add("-p:MsQuicNativeDll=" + msquic);
        var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start()) throw new InvalidOperationException("Could not start the target PMTU probe process.");
        }
        catch
        {
            process.Dispose();
            throw;
        }
        _ = Task.Run(() => PumpProbeOutputAsync(process, outputPath));
        return process;
    }

    private static string ResolveDotnetPath()
    {
        string? configured = Environment.GetEnvironmentVariable("DOTNET");
        if (!string.IsNullOrWhiteSpace(configured)) return configured;
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath)
            && string.Equals(Path.GetFileNameWithoutExtension(processPath), "dotnet", StringComparison.OrdinalIgnoreCase))
            return processPath;
        return "dotnet";
    }

    private static string FindL3HostsTestsProjectPath()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "tests", "Lingran.L3.Hosts.Tests", "Lingran.L3.Hosts.Tests.csproj");
            if (File.Exists(candidate)) return candidate;
            directory = directory.Parent;
        }
        throw new InvalidOperationException("Could not locate the Lingran.L3.Hosts.Tests project above " + AppContext.BaseDirectory);
    }

    private static async Task PumpProbeOutputAsync(Process process, string outputPath)
    {
        var outputGate = new object();
        async Task PumpAsync(StreamReader reader)
        {
            try
            {
                while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
                {
                    lock (outputGate)
                        File.AppendAllText(outputPath, line + Environment.NewLine);
                }
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }
        await Task.WhenAll(PumpAsync(process.StandardOutput), PumpAsync(process.StandardError)).ConfigureAwait(false);
    }

    private static void StopTargetProbeProcess(ref Process? process)
    {
        Process? current = process;
        process = null;
        if (current is null) return;
        try
        {
            if (!current.HasExited)
            {
                current.Kill(entireProcessTree: true);
                current.WaitForExit(10_000);
            }
        }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
        finally
        {
            current.Dispose();
        }
    }

    private static async Task<string> ReadTextBoundedIfExistsAsync(string path)
    {
        if (!File.Exists(path)) return "(missing: " + path + ")";
        try
        {
            return await ReadTextBoundedAsync(path).ConfigureAwait(false);
        }
        catch (IOException exception)
        {
            return "(unreadable: " + exception.Message + ")";
        }
    }

    private static async Task<string> ReadTextBoundedAsync(string path)
    {
        string text = await File.ReadAllTextAsync(path).ConfigureAwait(false);
        return text.Length <= 4000 ? text : text[..4000] + "\n...[truncated]";
    }

    /// <summary>Synthetic test CA/leaf generated per gateway role; not a production trust anchor.</summary>
    private sealed class E2eCertificate : IDisposable
    {
        public required X509Certificate2 Root { get; init; }
        public required X509Certificate2 Leaf { get; init; }

        public static E2eCertificate Create(string hostname)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootRequest = new CertificateRequest("CN=l3-e2e Synthetic Root", rootKey, HashAlgorithmName.SHA256);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
            using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(14));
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
            using X509Certificate2 leafPublic = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(2), serial);
            using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
            byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
            X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
            CryptographicOperations.ZeroMemory(pfx);
            return new E2eCertificate { Root = root, Leaf = leaf };
        }

        public void Dispose()
        {
            Leaf.Dispose();
            Root.Dispose();
        }
    }
}
