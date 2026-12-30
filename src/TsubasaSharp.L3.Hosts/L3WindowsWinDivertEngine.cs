using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;

namespace TsubasaSharp.L3.Hosts;

internal sealed record L3WinDivertEngineOptions(
    string WinDivertDllDirectory,
    IReadOnlyList<L3IpPrefix> PoolPrefixes,
    IReadOnlyList<IPAddress> MandatoryDenyDestinations,
    IPAddress? ExternalV4,
    IPAddress? ExternalV6,
    uint EgressInterfaceIndex,
    uint TunInterfaceIndex,
    L3PolicyTable Policy,
    TimeSpan? UdpIdle = null,
    TimeSpan? TcpIdle = null,
    TimeSpan? IcmpIdle = null,
    ushort ExternalPortRangeStart = 49152,
    ushort ExternalPortRangeEnd = 65535,
    uint EgressMtu = 1500);

/// <summary>
/// Windows WinDivert data-plane engine (Model R). Outbound: captures pool-sourced packets at NETWORK_FORWARD,
/// enforces mandatory destination denies and the destination/protocol/port allowlist, performs stateful NAT44/NAT66 for
/// ICMPv4/v6 echo identifiers, TCP and UDP port mappings, and translated ICMP errors/PTB, then reinjects at the forward
/// layer. Return: captures inbound packets addressed to the external NAT address(es) at NETWORK before local delivery;
/// only established mappings are de-translated and forward-injected toward the TUN. Unmatched inbound traffic is
/// re-injected unchanged so host services remain reachable. Fragments, ESP/AH/Routing headers and unsupported
/// protocols are dropped fail-closed for NAT (inbound ones still reach the host unchanged). Must run elevated.
/// </summary>
internal sealed class L3WindowsWinDivertEngine : IDisposable
{
    private sealed class IcmpMapping
    {
        public required IPAddress Lease { get; init; }
        public required bool Ipv6 { get; init; }
        public required ushort OriginalId { get; init; }
        public required IPAddress Destination { get; init; }
        public required ushort ExternalId { get; init; }
        public long LastSeenTicks;
    }

    private sealed class FlowMapping
    {
        public required IPAddress Lease { get; init; }
        public required bool Ipv6 { get; init; }
        public required byte Protocol { get; init; }
        public required ushort OriginalPort { get; init; }
        public required IPAddress Destination { get; init; }
        public required ushort DestinationPort { get; init; }
        public required ushort ExternalPort { get; init; }
        public long LastSeenTicks;
    }

    private sealed class PendingPmtu
    {
        public required IPAddress Lease { get; init; }
        public required bool Ipv6 { get; init; }
        public required IPAddress Destination { get; init; }
        public required byte Protocol { get; init; }
        public required int DeclaredLength { get; init; }
        public required string L4PrefixHex { get; init; }
        public long CreatedTicks;
    }

    private readonly L3WinDivertEngineOptions _options;
    private readonly L3WinDivert _forward;
    private readonly L3WinDivert _inbound;
    private readonly Thread _forwardThread;
    private readonly Thread _inboundThread;
    private readonly object _gate = new();
    private readonly Dictionary<(IPAddress Lease, bool Ipv6, ushort OriginalId, IPAddress Destination), IcmpMapping> _byLease = new();
    private readonly Dictionary<(bool Ipv6, ushort ExternalId), IcmpMapping> _byExternal = new();
    private readonly Dictionary<(IPAddress Lease, bool Ipv6, byte Protocol, ushort OriginalPort, IPAddress Destination, ushort DestinationPort), FlowMapping> _flowsByLease = new();
    private readonly Dictionary<(bool Ipv6, byte Protocol, ushort ExternalPort), FlowMapping> _flowsByExternal = new();
    private readonly Dictionary<string, PendingPmtu> _pendingPmtu = new(StringComparer.Ordinal);
    private const int MaxPendingPmtu = 512;
    private static readonly TimeSpan PmtuPendingTtl = TimeSpan.FromSeconds(5);
    private readonly ConcurrentQueue<string> _events = new();
    private readonly Timer _sweepTimer;
    private readonly TimeSpan _icmpIdle;
    private readonly TimeSpan _udpIdle;
    private readonly TimeSpan _tcpIdle;
    private readonly int _portStart;
    private readonly int _portEnd;
    private readonly byte[] _forwardBuffer = new byte[65535];
    private readonly byte[] _inboundBuffer = new byte[65535];
    private int _nextExternalId = 0x8000;
    private int _nextExternalPort;
    private volatile bool _stopping;
    private string? _fault;
    private long _capturedForward;
    private long _sentForward;
    private long _droppedForward;
    private long _capturedInbound;
    private long _returnedToTun;
    private long _rejectedInbound;
    private long _reinjectedHost;
    private long _expired;
    private long _portExhausted;
    private long _droppedFragments;
    private long _droppedUnsupportedExt;
    private long _droppedMtu;
    private long _forwardedTcp;
    private long _forwardedUdp;
    private long _returnedIcmpErrors;
    private long _kernelPmtuRequested;
    private long _kernelPmtuDelivered;
    private long _kernelPmtuRejected;

    public event Action<string>? Faulted;

    public L3WindowsWinDivertEngine(L3WinDivertEngineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Policy);
        if (options.EgressInterfaceIndex == 0 || options.TunInterfaceIndex == 0) throw new ArgumentException("Interface indexes must be non-zero.");
        if (options.ExternalV4 is null && !options.PoolPrefixes.Any(p => p.Network.AddressFamily == AddressFamily.InterNetwork))
            throw new ArgumentException("IPv4 pool configured without an external IPv4 address.");
        if (options.ExternalV4 is not null && options.ExternalV4.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("ExternalV4 must be IPv4.");
        if (options.ExternalV6 is not null && options.ExternalV6.AddressFamily != AddressFamily.InterNetworkV6) throw new ArgumentException("ExternalV6 must be IPv6.");
        _icmpIdle = options.IcmpIdle ?? TimeSpan.FromSeconds(60);
        _udpIdle = options.UdpIdle ?? TimeSpan.FromSeconds(60);
        _tcpIdle = options.TcpIdle ?? TimeSpan.FromSeconds(300);
        if (_icmpIdle <= TimeSpan.Zero || _udpIdle <= TimeSpan.Zero || _tcpIdle <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "Engine idle timeouts must be positive.");
        if (options.ExternalPortRangeStart < 1024 || options.ExternalPortRangeEnd > 65535 || options.ExternalPortRangeStart > options.ExternalPortRangeEnd)
            throw new ArgumentOutOfRangeException(nameof(options), "External port range must satisfy 1024 <= start <= end <= 65535.");
        if (options.EgressMtu < 576) throw new ArgumentOutOfRangeException(nameof(options), "Egress MTU must be at least 576 bytes.");
        _options = options;
        _portStart = options.ExternalPortRangeStart;
        _portEnd = options.ExternalPortRangeEnd;
        _nextExternalPort = _portStart;
        string forwardFilter = BuildForwardFilter(options);
        string inboundFilter = BuildInboundFilter(options);
        _forward = new L3WinDivert(options.WinDivertDllDirectory);
        try
        {
            _forward.Open(forwardFilter, L3WinDivert.LayerNetworkForward, 0, 0);
        }
        catch
        {
            _forward.Dispose();
            throw;
        }
        _inbound = new L3WinDivert(options.WinDivertDllDirectory);
        try
        {
            _inbound.Open(inboundFilter, L3WinDivert.LayerNetwork, 0, 0);
        }
        catch
        {
            _inbound.Dispose();
            _forward.Dispose();
            throw;
        }
        double shortestIdleMs = Math.Min(_icmpIdle.TotalMilliseconds, Math.Min(_udpIdle.TotalMilliseconds, _tcpIdle.TotalMilliseconds));
        double sweepMs = Math.Clamp(shortestIdleMs / 4, 100, 1000);
        Record($"ENGINE_OPEN forward_filter='{forwardFilter}' inbound_filter='{inboundFilter}' icmp_idle={_icmpIdle.TotalSeconds}s udp_idle={_udpIdle.TotalSeconds}s tcp_idle={_tcpIdle.TotalSeconds}s port_range={_portStart}-{_portEnd} sweep_ms={sweepMs}");
        _forwardThread = new Thread(ForwardLoop) { IsBackground = true, Name = "tsl3-windivert-forward" };
        _inboundThread = new Thread(InboundLoop) { IsBackground = true, Name = "tsl3-windivert-inbound" };
        _forwardThread.Start();
        _inboundThread.Start();
        _sweepTimer = new Timer(_ => Sweep(), null, TimeSpan.FromMilliseconds(sweepMs), TimeSpan.FromMilliseconds(sweepMs));
    }

    public bool Healthy => Volatile.Read(ref _fault) is null && !_stopping;
    public string? LastFault => Volatile.Read(ref _fault);
    public long CapturedForward => Interlocked.Read(ref _capturedForward);
    public long SentForward => Interlocked.Read(ref _sentForward);
    public long DroppedForward => Interlocked.Read(ref _droppedForward);
    public long CapturedInbound => Interlocked.Read(ref _capturedInbound);
    public long ReturnedToTun => Interlocked.Read(ref _returnedToTun);
    public long RejectedInbound => Interlocked.Read(ref _rejectedInbound);
    public long ReinjectedHost => Interlocked.Read(ref _reinjectedHost);
    public long ExpiredMappings => Interlocked.Read(ref _expired);
    public long PortExhausted => Interlocked.Read(ref _portExhausted);
    public long DroppedFragments => Interlocked.Read(ref _droppedFragments);
    public long DroppedUnsupportedExtensions => Interlocked.Read(ref _droppedUnsupportedExt);
    public long DroppedMtu => Interlocked.Read(ref _droppedMtu);
    public long ForwardedTcp => Interlocked.Read(ref _forwardedTcp);
    public long ForwardedUdp => Interlocked.Read(ref _forwardedUdp);
    public long ReturnedIcmpErrors => Interlocked.Read(ref _returnedIcmpErrors);
    public long KernelPmtuRequested => Interlocked.Read(ref _kernelPmtuRequested);
    public long KernelPmtuDelivered => Interlocked.Read(ref _kernelPmtuDelivered);
    public long KernelPmtuRejected => Interlocked.Read(ref _kernelPmtuRejected);

    public int ActiveMappings
    {
        get { lock (_gate) return _byLease.Count + _flowsByLease.Count; }
    }

    public int ActiveFlows
    {
        get { lock (_gate) return _flowsByLease.Count; }
    }

    public int ActiveIcmpMappings
    {
        get { lock (_gate) return _byLease.Count; }
    }

    public string[] EventsSnapshot() => _events.ToArray();

    internal static string BuildForwardFilter(L3WinDivertEngineOptions options)
    {
        var sourceTerms = new List<string>();
        var pmtuTerms = new List<string>();
        foreach (L3IpPrefix pool in options.PoolPrefixes)
        {
            if (pool.PrefixLength <= 0) continue;
            IPAddress last = LastAddress(pool);
            if (pool.Network.AddressFamily == AddressFamily.InterNetwork)
            {
                sourceTerms.Add($"(ip and ip.SrcAddr >= {pool.Network} and ip.SrcAddr <= {last})");
                pmtuTerms.Add($"(ip and icmp.Type == 3 and icmp.Code == 4 and ip.DstAddr >= {pool.Network} and ip.DstAddr <= {last})");
            }
            else if (pool.Network.AddressFamily == AddressFamily.InterNetworkV6)
            {
                sourceTerms.Add($"(ipv6 and ipv6.SrcAddr >= {pool.Network} and ipv6.SrcAddr <= {last})");
                pmtuTerms.Add($"(ipv6 and icmpv6.Type == 2 and ipv6.DstAddr >= {pool.Network} and ipv6.DstAddr <= {last})");
            }
        }
        if (sourceTerms.Count == 0) return "false";
        // Two disjoint capture groups: client traffic forwarded toward the egress interface, and kernel-generated PMTU
        // errors (ICMPv6 PTB / ICMPv4 Fragmentation Needed) headed for the TUN. The latter is generated by Windows
        // itself after this engine re-injects an oversized original packet so the kernel, not user-mode code, emits
        // the authentic error and drops the oversized packet.
        string sourceJoin = string.Join(" or ", sourceTerms);
        string pmtuJoin = string.Join(" or ", pmtuTerms);
        return $"!impostor and (((ifIdx == {options.EgressInterfaceIndex}) and ({sourceJoin})) or ((ifIdx == {options.TunInterfaceIndex}) and ({pmtuJoin})))";
    }

    internal static string BuildInboundFilter(L3WinDivertEngineOptions options)
    {
        var terms = new List<string>();
        if (options.ExternalV4 is not null) terms.Add($"(ip and ip.DstAddr == {options.ExternalV4})");
        if (options.ExternalV6 is not null) terms.Add($"(ipv6 and ipv6.DstAddr == {options.ExternalV6})");
        if (terms.Count == 0) return "false";
        return "inbound and !impostor and (" + string.Join(" or ", terms) + ")";
    }

    internal static IPAddress LastAddress(L3IpPrefix prefix)
    {
        byte[] bytes = prefix.Network.GetAddressBytes();
        int hostBits = bytes.Length * 8 - prefix.PrefixLength;
        for (int bit = 0; bit < hostBits; bit++)
        {
            int index = bytes.Length - 1 - bit / 8;
            bytes[index] |= (byte)(1 << (bit % 8));
        }
        return new IPAddress(bytes);
    }

    public bool TryClearLease(IPAddress? ipv4, IPAddress? ipv6, bool hasV4, bool hasV6, out int removed)
    {
        removed = 0;
        if (!Healthy) return false;
        lock (_gate)
        {
            List<(IPAddress Lease, bool Ipv6, ushort OriginalId, IPAddress Destination)>? icmpKeys = null;
            foreach (var key in _byLease.Keys)
            {
                bool match = (hasV4 && !key.Ipv6 && ipv4 is not null && key.Lease.Equals(ipv4))
                    || (hasV6 && key.Ipv6 && ipv6 is not null && key.Lease.Equals(ipv6));
                if (match) (icmpKeys ??= []).Add(key);
            }
            if (icmpKeys is not null)
            {
                foreach (var key in icmpKeys)
                {
                    if (_byLease.Remove(key, out IcmpMapping? mapping)) _byExternal.Remove((mapping.Ipv6, mapping.ExternalId));
                }
                removed += icmpKeys.Count;
            }
            List<(IPAddress Lease, bool Ipv6, byte Protocol, ushort OriginalPort, IPAddress Destination, ushort DestinationPort)>? flowKeys = null;
            foreach (var key in _flowsByLease.Keys)
            {
                bool match = (hasV4 && !key.Ipv6 && ipv4 is not null && key.Lease.Equals(ipv4))
                    || (hasV6 && key.Ipv6 && ipv6 is not null && key.Lease.Equals(ipv6));
                if (match) (flowKeys ??= []).Add(key);
            }
            if (flowKeys is not null)
            {
                foreach (var key in flowKeys)
                {
                    if (_flowsByLease.Remove(key, out FlowMapping? flow)) _flowsByExternal.Remove((flow.Ipv6, flow.Protocol, flow.ExternalPort));
                }
                removed += flowKeys.Count;
            }
            List<string>? pmtuKeys = null;
            foreach (KeyValuePair<string, PendingPmtu> pair in _pendingPmtu)
            {
                bool match = (hasV4 && !pair.Value.Ipv6 && ipv4 is not null && pair.Value.Lease.Equals(ipv4))
                    || (hasV6 && pair.Value.Ipv6 && ipv6 is not null && pair.Value.Lease.Equals(ipv6));
                if (match) (pmtuKeys ??= []).Add(pair.Key);
            }
            if (pmtuKeys is not null) foreach (string key in pmtuKeys) _pendingPmtu.Remove(key);
            return _byLease.Keys.All(k => !((hasV4 && !k.Ipv6 && ipv4 is not null && k.Lease.Equals(ipv4)) || (hasV6 && k.Ipv6 && ipv6 is not null && k.Lease.Equals(ipv6))))
                && _flowsByLease.Keys.All(k => !((hasV4 && !k.Ipv6 && ipv4 is not null && k.Lease.Equals(ipv4)) || (hasV6 && k.Ipv6 && ipv6 is not null && k.Lease.Equals(ipv6))));
        }
    }

    private void ForwardLoop()
    {
        while (!_stopping)
        {
            if (!_forward.TryReceive(_forwardBuffer, out int length, out L3WinDivertAddress address, out int error))
            {
                if (_stopping) break;
                SetFault($"WinDivert forward receive failed with Win32 error {error} ({new System.ComponentModel.Win32Exception(error).Message}).");
                break;
            }
            Interlocked.Increment(ref _capturedForward);
            try { ProcessForward(_forwardBuffer, length, address); }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _droppedForward);
                Record($"FORWARD_ERROR {ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    private void InboundLoop()
    {
        while (!_stopping)
        {
            if (!_inbound.TryReceive(_inboundBuffer, out int length, out L3WinDivertAddress address, out int error))
            {
                if (_stopping) break;
                SetFault($"WinDivert inbound receive failed with Win32 error {error} ({new System.ComponentModel.Win32Exception(error).Message}).");
                break;
            }
            Interlocked.Increment(ref _capturedInbound);
            try { ProcessInbound(_inboundBuffer, length, address); }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _rejectedInbound);
                Record($"INBOUND_ERROR {ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    private void Sweep()
    {
        long now = Environment.TickCount64;
        int expiredCount = 0;
        lock (_gate)
        {
            List<(IPAddress Lease, bool Ipv6, ushort OriginalId, IPAddress Destination)>? expiredIcmp = null;
            foreach (var pair in _byLease)
            {
                if (now - pair.Value.LastSeenTicks > (long)_icmpIdle.TotalMilliseconds) (expiredIcmp ??= []).Add(pair.Key);
            }
            if (expiredIcmp is not null)
            {
                foreach (var key in expiredIcmp)
                {
                    if (_byLease.Remove(key, out IcmpMapping? mapping)) { _byExternal.Remove((mapping.Ipv6, mapping.ExternalId)); expiredCount++; }
                }
            }
            List<(IPAddress Lease, bool Ipv6, byte Protocol, ushort OriginalPort, IPAddress Destination, ushort DestinationPort)>? expiredFlows = null;
            foreach (var pair in _flowsByLease)
            {
                long idleMs = (long)(pair.Value.Protocol == L3WinDivertPackets.ProtocolTcp ? _tcpIdle : _udpIdle).TotalMilliseconds;
                if (now - pair.Value.LastSeenTicks > idleMs) (expiredFlows ??= []).Add(pair.Key);
            }
            if (expiredFlows is not null)
            {
                foreach (var key in expiredFlows)
                {
                    if (_flowsByLease.Remove(key, out FlowMapping? flow)) { _flowsByExternal.Remove((flow.Ipv6, flow.Protocol, flow.ExternalPort)); expiredCount++; }
                }
            }
        }
        if (expiredCount > 0) { Interlocked.Add(ref _expired, expiredCount); Record($"EXPIRED mappings={expiredCount}"); }
        lock (_gate)
        {
            long nowPmtu = Environment.TickCount64;
            List<string>? expiredPmtu = null;
            foreach (KeyValuePair<string, PendingPmtu> pair in _pendingPmtu)
            {
                if (nowPmtu - pair.Value.CreatedTicks > (long)PmtuPendingTtl.TotalMilliseconds) (expiredPmtu ??= []).Add(pair.Key);
            }
            if (expiredPmtu is not null) foreach (string key in expiredPmtu) _pendingPmtu.Remove(key);
        }
    }

    private void ProcessForward(byte[] buffer, int length, L3WinDivertAddress address)
    {
        if (address.Impostor)
        {
            Interlocked.Increment(ref _droppedForward);
            SetFault("Self-capture detected on the WinDivert forward handle (impostor packet).");
            return;
        }
        if (!L3WinDivertPackets.TryParse(buffer.AsSpan(0, length), out L3WinDivertPacketInfo? info, out bool fragment, out bool unsupportedExtension) || info is null)
        {
            if (fragment) { Interlocked.Increment(ref _droppedFragments); DropForward("FRAGMENT_DROPPED " + length); }
            else if (unsupportedExtension) { Interlocked.Increment(ref _droppedUnsupportedExt); DropForward("UNSUPPORTED_EXTENSION_HEADER " + length); }
            else DropForward("MALFORMED " + length);
            return;
        }
        if (!IsPoolSource(info.Source))
        {
            // Kernel-generated authentic PMTU errors (captured because they are headed for the TUN) are handled
            // statefully; any other non-pool source on this handle is dropped fail-closed.
            if (IsPoolDestination(info.Destination)) ProcessKernelPmtu(buffer, info);
            else DropForward("SOURCE_NOT_IN_POOL " + info.Source);
            return;
        }
        if (IsMandatoryDenied(info.Destination)) { DropForward("DENY_MANDATORY dst=" + info.Destination); return; }
        int l4Length = info.TotalLength - info.L4Offset;
        if (l4Length < L3WinDivertPackets.TransportHeaderMinimum(info.Protocol)) { DropForward("MALFORMED_L4 proto=" + info.Protocol); return; }
        // WinDivert interception at the forwarding layer bypasses the kernel's egress MTU handling. Rather than drop
        // silently or synthesize an ICMP error, re-inject the original packet unchanged so Windows itself evaluates
        // the MTU, emits the authentic PTB/Fragmentation-Needed and drops the oversized packet. IPv4 non-DF
        // oversized packets proceed through normal NAT and are fragmented by Windows after translation.
        if ((uint)info.TotalLength > _options.EgressMtu && (info.Ipv6 || info.DontFragment))
        {
            if (HandleOversizedForKernelPmtu(buffer, info, l4Length, ref address)) return;
        }
        if (info.Protocol == L3WinDivertPackets.ProtocolIcmp && !info.Ipv6) ProcessForwardIcmp(buffer, info, address);
        else if (info.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && info.Ipv6) ProcessForwardIcmp(buffer, info, address);
        else if (info.Protocol is L3WinDivertPackets.ProtocolTcp or L3WinDivertPackets.ProtocolUdp) ProcessForwardTransport(buffer, info, address);
        else DropForward("UNSUPPORTED_PROTOCOL " + info.Protocol);
    }

    private bool HandleOversizedForKernelPmtu(byte[] buffer, L3WinDivertPacketInfo info, int l4Length, ref L3WinDivertAddress address)
    {
        int l4 = info.L4Offset;
        bool allowed;
        if (info.Protocol == L3WinDivertPackets.ProtocolTcp)
        {
            if ((buffer[l4 + 12] >> 4) * 4 < 20 || l4Length < 20) { DropForward("MALFORMED_TCP"); return true; }
            ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 2, 2));
            allowed = PolicyAllows(_options, info.Destination, L3TransportProtocols.Tcp, destinationPort);
            if (!allowed) DropForward($"DENY_ALLOWLIST proto=6 dst={info.Destination} dport={destinationPort}");
        }
        else if (info.Protocol == L3WinDivertPackets.ProtocolUdp)
        {
            ushort udpLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
            if (udpLength < 8 || udpLength > l4Length) { DropForward("MALFORMED_UDP"); return true; }
            ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 2, 2));
            allowed = PolicyAllows(_options, info.Destination, L3TransportProtocols.Udp, destinationPort);
            if (!allowed) DropForward($"DENY_ALLOWLIST proto=17 dst={info.Destination} dport={destinationPort}");
        }
        else if (info.Protocol == L3WinDivertPackets.ProtocolIcmp && !info.Ipv6)
        {
            allowed = buffer[l4] == 8 && PolicyAllows(_options, info.Destination, L3TransportProtocols.Icmp, 0);
        }
        else if (info.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && info.Ipv6)
        {
            allowed = buffer[l4] == 128 && PolicyAllows(_options, info.Destination, L3TransportProtocols.Icmpv6, 0);
        }
        else
        {
            return false;
        }
        if (!allowed)
        {
            // An oversized disallowed packet is dropped without generating any PMTU signal.
            Interlocked.Increment(ref _droppedMtu);
            DropForward($"MTU_EXCEEDED_PACKET_DROPPED len={info.TotalLength} egress_mtu={_options.EgressMtu}");
            return true;
        }
        byte[] original = buffer.AsSpan(0, info.TotalLength).ToArray();
        int prefixLength = Math.Min(8, l4Length);
        string key = BuildPmtuKey(info.Source, info.Ipv6, info.Destination, info.Protocol, info.DeclaredLength, original.AsSpan(l4, prefixLength));
        long now = Environment.TickCount64;
        lock (_gate)
        {
            List<string>? expired = null;
            foreach (KeyValuePair<string, PendingPmtu> pair in _pendingPmtu)
            {
                if (now - pair.Value.CreatedTicks > (long)PmtuPendingTtl.TotalMilliseconds) (expired ??= []).Add(pair.Key);
            }
            if (expired is not null) foreach (string stale in expired) _pendingPmtu.Remove(stale);
            while (_pendingPmtu.Count >= MaxPendingPmtu)
            {
                string first = _pendingPmtu.Keys.First();
                _pendingPmtu.Remove(first);
            }
            _pendingPmtu[key] = new PendingPmtu
            {
                Lease = info.Source,
                Ipv6 = info.Ipv6,
                Destination = info.Destination,
                Protocol = info.Protocol,
                DeclaredLength = info.DeclaredLength,
                L4PrefixHex = Convert.ToHexString(original.AsSpan(l4, prefixLength)),
                CreatedTicks = now,
            };
        }
        if (_forward.TrySend(original, original.Length, ref address, out int error))
        {
            Interlocked.Increment(ref _kernelPmtuRequested);
            Record($"KERNEL_PMTU_REQUEST reinjected len={info.TotalLength} lease={info.Source} dst={info.Destination} proto={info.Protocol} egress_mtu={_options.EgressMtu}");
        }
        else
        {
            Interlocked.Increment(ref _droppedMtu);
            Record($"KERNEL_PMTU_REQUEST_FAIL err={error} len={info.TotalLength} lease={info.Source} dst={info.Destination}");
        }
        return true;
    }

    private static string BuildPmtuKey(IPAddress lease, bool ipv6, IPAddress destination, byte protocol, int declaredLength, ReadOnlySpan<byte> l4Prefix) =>
        lease + "|" + (ipv6 ? "6" : "4") + "|" + destination + "|" + protocol + "|" + declaredLength + "|" + Convert.ToHexString(l4Prefix);

    private void ProcessKernelPmtu(byte[] buffer, L3WinDivertPacketInfo info)
    {
        int l4 = info.L4Offset;
        if (info.TotalLength - l4 < 8) { RejectKernelPmtu("TRUNCATED"); return; }
        bool validType = info.Ipv6
            ? info.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && buffer[l4] == 2 && buffer[l4 + 1] == 0
            : info.Protocol == L3WinDivertPackets.ProtocolIcmp && buffer[l4] == 3 && buffer[l4 + 1] == 4;
        if (!validType) { RejectKernelPmtu("UNEXPECTED_TYPE proto=" + info.Protocol); return; }
        if (!_options.MandatoryDenyDestinations.Any(a => a.Equals(info.Source)) || IsPoolSource(info.Source))
        {
            RejectKernelPmtu("SOURCE_NOT_LOCAL " + info.Source);
            return;
        }
        byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
        if (info.Ipv6)
        {
            if (!L3WinDivertPackets.VerifyIcmpv6Checksum(packet, l4)) { RejectKernelPmtu("BAD_ICMPV6_CHECKSUM"); return; }
        }
        else
        {
            ushort ipFold = L3WinDivertPackets.Fold(packet.AsSpan(0, l4));
            ushort icmpFold = packet.Length >= l4 + 8 ? L3WinDivertPackets.Fold(packet.AsSpan(l4)) : (ushort)1;
            if (ipFold != 0 || icmpFold != 0)
            {
                Record($"KERNEL_PMTU_IPV4_CHECKSUM_DEBUG ip_fold=0x{ipFold:x4} icmp_fold=0x{icmpFold:x4} len={packet.Length} ihl={l4} ttl={packet[8]} ip_chk=0x{BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(10, 2)):x4} icmp_chk=0x{BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(l4 + 2, 2)):x4}");
                int embeddedIhl = packet.Length >= l4 + 8 + 20 ? (packet[l4 + 8] & 0x0f) * 4 : 20;
                int meaningfulIcmp = 8 + (embeddedIhl >= 20 ? embeddedIhl : 20) + 8;
                ushort meaningfulFold = packet.Length >= l4 + meaningfulIcmp ? L3WinDivertPackets.Fold(packet.AsSpan(l4, meaningfulIcmp)) : (ushort)1;
                Record($"KERNEL_PMTU_IPV4_CHECKSUM_DEBUG icmp_meaningful={meaningfulIcmp} icmp_fold_meaningful=0x{meaningfulFold:x4}");
                if (icmpFold != 0 && meaningfulFold == 0)
                {
                    // Windows pads short ICMP error NBLs on Wintun; trailing padding may not be covered by Windows' ICMP
                    // checksum. Trim only down to the RFC 792 content (ICMP header + embedded IP header + 8 bytes); the
                    // original length/header checksum are then normalized. No ICMP content is generated or altered.
                    int trimmedTotal = l4 + meaningfulIcmp;
                    packet = packet.AsSpan(0, trimmedTotal).ToArray();
                    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)trimmedTotal);
                    icmpFold = 0;
                    ipFold = 1;
                    Record($"KERNEL_PMTU_IPV4_PADDING_TRIMMED from={info.TotalLength} to={trimmedTotal}");
                }
                if (icmpFold != 0) { RejectKernelPmtu("BAD_ICMPV4_CHECKSUM"); return; }
                if (ipFold != 0)
                {
                    L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
                    Record("KERNEL_PMTU_IPV4_HEADER_CHECKSUM_NORMALIZED");
                    if (L3WinDivertPackets.Fold(packet.AsSpan(0, l4)) != 0) { RejectKernelPmtu("BAD_ICMPV4_HEADER_CHECKSUM"); return; }
                }
            }
        }
        int embeddedOffset = l4 + 8;
        if (embeddedOffset + 20 > info.TotalLength) { RejectKernelPmtu("EMBEDDED_TRUNCATED"); return; }
        if (!L3WinDivertPackets.TryParse(buffer.AsSpan(embeddedOffset, info.TotalLength - embeddedOffset), out L3WinDivertPacketInfo? embedded, out _, out _, allowTruncated: true) || embedded is null)
        {
            RejectKernelPmtu("EMBEDDED_MALFORMED");
            return;
        }
        if (embedded.Ipv6 != info.Ipv6 || !embedded.Source.Equals(info.Destination))
        {
            RejectKernelPmtu("EMBEDDED_MISMATCH");
            return;
        }
        int available = info.TotalLength - embeddedOffset - embedded.L4Offset;
        if (available <= 0) { RejectKernelPmtu("EMBEDDED_L4_TRUNCATED"); return; }
        int prefixLength = Math.Min(8, available);
        string key = BuildPmtuKey(embedded.Source, embedded.Ipv6, embedded.Destination, embedded.Protocol, embedded.DeclaredLength, buffer.AsSpan(embeddedOffset + embedded.L4Offset, prefixLength));
        bool matched;
        long now = Environment.TickCount64;
        lock (_gate)
        {
            matched = _pendingPmtu.TryGetValue(key, out PendingPmtu? pending) && now - pending.CreatedTicks <= (long)PmtuPendingTtl.TotalMilliseconds;
            if (matched) _pendingPmtu.Remove(key);
        }
        if (!matched)
        {
            RejectKernelPmtu($"UNMATCHED dst={info.Destination} embedded={embedded.Source}->{embedded.Destination} proto={embedded.Protocol}");
            return;
        }
        uint mtu = info.Ipv6
            ? BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(l4 + 4, 4))
            : BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 6, 2));
        L3WinDivertAddress toTun = ForwardSendAddress(_options.TunInterfaceIndex, info.Ipv6);
        if (_forward.TrySend(packet, packet.Length, ref toTun, out int error))
        {
            Interlocked.Increment(ref _kernelPmtuDelivered);
            Record($"KERNEL_PMTU_DELIVERED type={(info.Ipv6 ? "icmpv6-ptb" : "icmpv4-fragneeded")} mtu={mtu} lease={info.Destination} embedded={embedded.Source}->{embedded.Destination} proto={embedded.Protocol}");
        }
        else
        {
            Interlocked.Increment(ref _kernelPmtuRejected);
            Record($"KERNEL_PMTU_SEND_FAIL err={error} dst={info.Destination}");
        }
    }

    private void RejectKernelPmtu(string reason)
    {
        Interlocked.Increment(ref _kernelPmtuRejected);
        Record("KERNEL_PMTU_REJECTED " + reason);
    }

    private void ProcessForwardTransport(byte[] buffer, L3WinDivertPacketInfo info, L3WinDivertAddress address)
    {
        byte proto = info.Protocol;
        int l4 = info.L4Offset;
        int l4Length = info.TotalLength - l4;
        ushort sourcePort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4, 2));
        ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 2, 2));
        if (proto == L3WinDivertPackets.ProtocolTcp)
        {
            int tcpHeaderLength = (buffer[l4 + 12] >> 4) * 4;
            if (tcpHeaderLength < 20 || l4Length < tcpHeaderLength) { DropForward("MALFORMED_TCP"); return; }
        }
        else
        {
            ushort udpLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
            if (udpLength < 8 || udpLength > l4Length) { DropForward("MALFORMED_UDP"); return; }
            info.TotalLength = l4 + udpLength;
        }
        L3TransportProtocols policyProtocol = proto == L3WinDivertPackets.ProtocolTcp ? L3TransportProtocols.Tcp : L3TransportProtocols.Udp;
        if (!PolicyAllows(_options, info.Destination, policyProtocol, destinationPort))
        {
            DropForward($"DENY_ALLOWLIST proto={proto} dst={info.Destination} dport={destinationPort}");
            return;
        }
        IPAddress? external = info.Ipv6 ? _options.ExternalV6 : _options.ExternalV4;
        if (external is null) { DropForward("NO_EXTERNAL_ADDRESS"); return; }
        FlowMapping? flow = null;
        bool exhausted = false;
        long now = Environment.TickCount64;
        lock (_gate)
        {
            var key = (info.Source, info.Ipv6, proto, sourcePort, info.Destination, destinationPort);
            if (_flowsByLease.TryGetValue(key, out flow)) flow.LastSeenTicks = now;
            else
            {
                ushort? allocated = AllocatePortLocked(info.Ipv6, proto);
                if (allocated is null) exhausted = true;
                else
                {
                    flow = new FlowMapping
                    {
                        Lease = info.Source,
                        Ipv6 = info.Ipv6,
                        Protocol = proto,
                        OriginalPort = sourcePort,
                        Destination = info.Destination,
                        DestinationPort = destinationPort,
                        ExternalPort = allocated.Value,
                        LastSeenTicks = now,
                    };
                    _flowsByLease.Add(key, flow);
                    _flowsByExternal.Add((info.Ipv6, proto, allocated.Value), flow);
                }
            }
        }
        if (exhausted || flow is null)
        {
            Interlocked.Increment(ref _portExhausted);
            DropForward($"PORT_EXHAUSTED proto={proto} lease={info.Source}:{sourcePort}");
            return;
        }
        byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
        external.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 8 : 12);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4, 2), flow.ExternalPort);
        if (proto == L3WinDivertPackets.ProtocolTcp)
        {
            L3WinDivertPackets.WriteTcpUdpChecksum(packet, info, 16);
            Interlocked.Increment(ref _forwardedTcp);
            if (!info.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
            string flags = packet.Length > l4 + 13 ? $" flags=0x{packet[l4 + 13]:x2}" : string.Empty;
            SendForwardTranslated(packet, ref address, "FORWARD_TCP", $"src={external}:{flow.ExternalPort} dst={info.Destination}:{destinationPort} lease={info.Source}:{sourcePort}{flags}");
        }
        else
        {
            L3WinDivertPackets.WriteTcpUdpChecksum(packet, info, 6, preserveZeroUdp: true);
            Interlocked.Increment(ref _forwardedUdp);
            if (!info.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
            SendForwardTranslated(packet, ref address, "FORWARD_UDP", $"src={external}:{flow.ExternalPort} dst={info.Destination}:{destinationPort} lease={info.Source}:{sourcePort}");
        }
    }

    private void ProcessForwardIcmp(byte[] buffer, L3WinDivertPacketInfo info, L3WinDivertAddress address)
    {
        int l4 = info.L4Offset;
        byte type = buffer[l4];
        if ((!info.Ipv6 && type == 8) || (info.Ipv6 && type == 128))
        {
            if (!PolicyAllows(_options, info.Destination, info.Ipv6 ? L3TransportProtocols.Icmpv6 : L3TransportProtocols.Icmp, 0))
            {
                DropForward($"DENY_ALLOWLIST icmp dst={info.Destination}");
                return;
            }
            IPAddress? external = info.Ipv6 ? _options.ExternalV6 : _options.ExternalV4;
            if (external is null) { DropForward($"NO_EXTERNAL_ADDRESS ipv6={info.Ipv6}"); return; }
            ushort originalId = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
            IcmpMapping mapping = GetOrCreateIcmp(info.Source, info.Ipv6, originalId, info.Destination);
            byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
            external.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 8 : 12);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 4, 2), mapping.ExternalId);
            if (info.Ipv6) L3WinDivertPackets.WriteIcmpv6Checksum(packet, l4);
            else L3WinDivertPackets.WriteIcmpv4Checksums(packet, l4);
            SendForwardTranslated(packet, ref address, "FORWARD_TRANSLATED", $"src={external} dst={info.Destination} id=0x{mapping.ExternalId:x4} lease={info.Source} original_id=0x{originalId:x4}");
            return;
        }
        if (IsIcmpErrorType(type, info.Ipv6)) { ProcessForwardIcmpError(buffer, info, address); return; }
        DropForward($"ICMP_TYPE_NOT_FORWARDABLE type={type}");
    }

    private void ProcessForwardIcmpError(byte[] buffer, L3WinDivertPacketInfo info, L3WinDivertAddress address)
    {
        if (!PolicyAllows(_options, info.Destination, info.Ipv6 ? L3TransportProtocols.Icmpv6 : L3TransportProtocols.Icmp, 0))
        {
            DropForward($"DENY_ALLOWLIST icmp-error dst={info.Destination}");
            return;
        }
        int l4 = info.L4Offset;
        int embeddedOffset = l4 + 8;
        if (embeddedOffset + 20 > info.TotalLength) { DropForward("ICMP_ERROR_TRUNCATED"); return; }
        byte[] embedded = buffer.AsSpan(embeddedOffset, info.TotalLength - embeddedOffset).ToArray();
        if (!L3WinDivertPackets.TryParse(embedded, out L3WinDivertPacketInfo? e, out bool efrag, out bool eext, allowTruncated: true) || e is null)
        {
            DropForward(efrag ? "ICMP_ERROR_EMBEDDED_FRAGMENT" : eext ? "ICMP_ERROR_EMBEDDED_EXT" : "ICMP_ERROR_EMBEDDED_MALFORMED");
            return;
        }
        if (e.Ipv6 != info.Ipv6) { DropForward("ICMP_ERROR_EMBEDDED_FAMILY_MISMATCH"); return; }
        int eL4 = e.L4Offset;
        int eLength = e.TotalLength - eL4;
        if (eLength < L3WinDivertPackets.TransportHeaderMinimum(e.Protocol)) { DropForward("ICMP_ERROR_EMBEDDED_TRUNCATED_L4"); return; }
        IPAddress? external = info.Ipv6 ? _options.ExternalV6 : _options.ExternalV4;
        if (external is null) { DropForward("NO_EXTERNAL_ADDRESS"); return; }
        long now = Environment.TickCount64;
        string detail;
        if (e.Protocol is L3WinDivertPackets.ProtocolTcp or L3WinDivertPackets.ProtocolUdp)
        {
            ushort embeddedSourcePort = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4, 2));
            ushort embeddedDestinationPort = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2));
            FlowMapping? flow;
            lock (_gate)
            {
                _flowsByLease.TryGetValue((e.Destination, e.Ipv6, e.Protocol, embeddedDestinationPort, e.Source, embeddedSourcePort), out flow);
                if (flow is not null) flow.LastSeenTicks = now;
            }
            if (flow is null) { DropForward($"ICMP_ERROR_NO_FLOW proto={e.Protocol} embedded={e.Source}:{embeddedSourcePort}->{e.Destination}:{embeddedDestinationPort}"); return; }
            byte[] oldDestination = e.Destination.GetAddressBytes();
            byte[] newDestination = external.GetAddressBytes();
            newDestination.CopyTo(embedded, e.DestinationOffset);
            BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2), flow.ExternalPort);
            int checksumOffset = eL4 + (e.Protocol == L3WinDivertPackets.ProtocolTcp ? 16 : 6);
            if (checksumOffset + 2 <= e.TotalLength)
            {
                ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(checksumOffset, 2));
                checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldDestination, newDestination);
                byte[] oldPort = [(byte)(embeddedDestinationPort >> 8), (byte)embeddedDestinationPort];
                byte[] newPort = [(byte)(flow.ExternalPort >> 8), (byte)flow.ExternalPort];
                checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldPort, newPort);
                BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(checksumOffset, 2), checksum);
            }
            if (!e.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(embedded, 0);
            detail = $"embedded_proto={e.Protocol} dst={e.Destination}:{embeddedDestinationPort}->{external}:{flow.ExternalPort}";
        }
        else if ((e.Protocol == L3WinDivertPackets.ProtocolIcmp && !e.Ipv6) || (e.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && e.Ipv6))
        {
            byte embeddedType = embedded[eL4];
            if (!IsIcmpEchoRequest(embeddedType, e.Ipv6)) { DropForward($"ICMP_ERROR_EMBEDDED_NOT_ECHO type={embeddedType}"); return; }
            ushort embeddedId = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4 + 4, 2));
            IcmpMapping? mapping;
            lock (_gate)
            {
                _byLease.TryGetValue((e.Destination, e.Ipv6, embeddedId, e.Source), out mapping);
                if (mapping is not null) mapping.LastSeenTicks = now;
            }
            if (mapping is null) { DropForward($"ICMP_ERROR_NO_FLOW echo={e.Source}->{e.Destination} id=0x{embeddedId:x4}"); return; }
            byte[] oldDestination = e.Destination.GetAddressBytes();
            byte[] newDestination = external.GetAddressBytes();
            newDestination.CopyTo(embedded, e.DestinationOffset);
            BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(eL4 + 4, 2), mapping.ExternalId);
            if (eL4 + 4 <= e.TotalLength)
            {
                ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2));
                byte[] oldId = [(byte)(embeddedId >> 8), (byte)embeddedId];
                byte[] newId = [(byte)(mapping.ExternalId >> 8), (byte)mapping.ExternalId];
                checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldId, newId);
                if (e.Ipv6) checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldDestination, newDestination);
                BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2), checksum);
            }
            if (!e.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(embedded, 0);
            detail = $"embedded_echo dst={e.Destination}->{external} id=0x{embeddedId:x4}->0x{mapping.ExternalId:x4}";
        }
        else { DropForward($"ICMP_ERROR_EMBEDDED_PROTOCOL {e.Protocol}"); return; }
        byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
        embedded.CopyTo(packet, embeddedOffset);
        external.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 8 : 12);
        if (info.Ipv6) L3WinDivertPackets.WriteIcmpv6Checksum(packet, l4);
        else L3WinDivertPackets.WriteIcmpv4PacketChecksums(packet, info);
        SendForwardTranslated(packet, ref address, "FORWARD_ICMP_ERROR", $"type={packet[l4]} code={packet[l4 + 1]} src={external} dst={info.Destination} {detail}");
    }

    private void ProcessInbound(byte[] buffer, int length, L3WinDivertAddress address)
    {
        if (address.Impostor)
        {
            Interlocked.Increment(ref _rejectedInbound);
            SetFault("Self-capture detected on the WinDivert inbound handle (impostor packet).");
            return;
        }
        if (!L3WinDivertPackets.TryParse(buffer.AsSpan(0, length), out L3WinDivertPacketInfo? info, out bool fragment, out bool unsupportedExtension, allowTruncated: true) || info is null)
        {
            ReinjectInboundUnchanged(buffer, length, address, fragment ? "FRAGMENT_OR_UNSUPPORTED_HOST" : unsupportedExtension ? "UNSUPPORTED_EXT_HOST" : "MALFORMED_HOST");
            return;
        }
        IPAddress? external = info.Ipv6 ? _options.ExternalV6 : _options.ExternalV4;
        if (external is null || !info.Destination.Equals(external)) { ReinjectInboundUnchanged(buffer, length, address, "NON_EXTERNAL_DST"); return; }
        int l4 = info.L4Offset;
        int l4Length = info.TotalLength - l4;
        if (l4Length < L3WinDivertPackets.TransportHeaderMinimum(info.Protocol)) { ReinjectInboundUnchanged(buffer, length, address, "TRUNCATED_L4"); return; }
        if (info.Protocol is L3WinDivertPackets.ProtocolTcp or L3WinDivertPackets.ProtocolUdp) ProcessInboundTransport(buffer, length, info, address, external);
        else if ((info.Protocol == L3WinDivertPackets.ProtocolIcmp && !info.Ipv6) || (info.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && info.Ipv6))
            ProcessInboundIcmp(buffer, length, info, address, external);
        else ReinjectInboundUnchanged(buffer, length, address, "UNSUPPORTED_PROTOCOL_HOST");
    }

    private void ProcessInboundTransport(byte[] buffer, int length, L3WinDivertPacketInfo info, L3WinDivertAddress address, IPAddress external)
    {
        byte proto = info.Protocol;
        int l4 = info.L4Offset;
        int l4Length = info.TotalLength - l4;
        if (proto == L3WinDivertPackets.ProtocolTcp)
        {
            int tcpHeaderLength = (buffer[l4 + 12] >> 4) * 4;
            if (tcpHeaderLength < 20 || l4Length < tcpHeaderLength) { ReinjectInboundUnchanged(buffer, length, address, "MALFORMED_TCP_HOST"); return; }
        }
        else
        {
            ushort udpLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
            if (udpLength < 8 || udpLength > l4Length) { ReinjectInboundUnchanged(buffer, length, address, "MALFORMED_UDP_HOST"); return; }
            info.TotalLength = l4 + udpLength;
        }
        ushort sourcePort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4, 2));
        ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 2, 2));
        FlowMapping? flow;
        lock (_gate)
        {
            _flowsByExternal.TryGetValue((info.Ipv6, proto, destinationPort), out flow);
            if (flow is null || !flow.Destination.Equals(info.Source) || flow.DestinationPort != sourcePort)
            {
                ReinjectInboundUnchanged(buffer, length, address, $"NO_NAT_FLOW proto={proto} dstPort={destinationPort} src={info.Source}:{sourcePort}");
                return;
            }
            flow.LastSeenTicks = Environment.TickCount64;
        }
        byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
        flow.Lease.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 24 : 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 2, 2), flow.OriginalPort);
        if (proto == L3WinDivertPackets.ProtocolTcp)
        {
            L3WinDivertPackets.WriteTcpUdpChecksum(packet, info, 16);
            if (!info.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
            string flags = packet.Length > l4 + 13 ? $" flags=0x{packet[l4 + 13]:x2}" : string.Empty;
            SendReturnToTun(packet, info, $"RETURN_TCP src={info.Source}:{sourcePort} dst={flow.Lease}:{flow.OriginalPort} external_port={destinationPort}{flags}");
        }
        else
        {
            L3WinDivertPackets.WriteTcpUdpChecksum(packet, info, 6, preserveZeroUdp: true);
            if (!info.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
            SendReturnToTun(packet, info, $"RETURN_UDP src={info.Source}:{sourcePort} dst={flow.Lease}:{flow.OriginalPort} external_port={destinationPort}");
        }
    }

    private void ProcessInboundIcmp(byte[] buffer, int length, L3WinDivertPacketInfo info, L3WinDivertAddress address, IPAddress external)
    {
        int l4 = info.L4Offset;
        byte type = buffer[l4];
        bool echoReply = (!info.Ipv6 && type == 0) || (info.Ipv6 && type == 129);
        if (echoReply)
        {
            ushort externalId = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
            IcmpMapping? mapping = null;
            lock (_gate)
            {
                if (_byExternal.TryGetValue((info.Ipv6, externalId), out mapping))
                {
                    if (!mapping.Destination.Equals(info.Source)) mapping = null;
                    else mapping.LastSeenTicks = Environment.TickCount64;
                }
            }
            if (mapping is null) { ReinjectInboundUnchanged(buffer, length, address, $"NO_NAT_ICMP id=0x{externalId:x4}"); return; }
            byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
            mapping.Lease.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 24 : 16);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 4, 2), mapping.OriginalId);
            if (info.Ipv6) L3WinDivertPackets.WriteIcmpv6Checksum(packet, l4);
            else L3WinDivertPackets.WriteIcmpv4PacketChecksums(packet, info);
            SendReturnToTun(packet, info, $"RETURN_TRANSLATED src={info.Source} dst={mapping.Lease} id=0x{mapping.OriginalId:x4} external_id=0x{externalId:x4}");
            return;
        }
        if (IsIcmpErrorType(type, info.Ipv6)) { ProcessInboundIcmpError(buffer, length, info, address, external); return; }
        ReinjectInboundUnchanged(buffer, length, address, $"HOST_TRAFFIC type={type}");
    }

    private void ProcessInboundIcmpError(byte[] buffer, int length, L3WinDivertPacketInfo info, L3WinDivertAddress address, IPAddress external)
    {
        int l4 = info.L4Offset;
        int embeddedOffset = l4 + 8;
        if (embeddedOffset + 20 > info.TotalLength) { ReinjectInboundUnchanged(buffer, length, address, "ERROR_TRUNCATED_HOST"); return; }
        byte[] embedded = buffer.AsSpan(embeddedOffset, info.TotalLength - embeddedOffset).ToArray();
        if (!L3WinDivertPackets.TryParse(embedded, out L3WinDivertPacketInfo? e, out bool efrag, out bool eext, allowTruncated: true) || e is null)
        {
            ReinjectInboundUnchanged(buffer, length, address, efrag ? "ERROR_EMBEDDED_FRAGMENT_HOST" : eext ? "ERROR_EMBEDDED_EXT_HOST" : "ERROR_EMBEDDED_MALFORMED_HOST");
            return;
        }
        if (e.Ipv6 != info.Ipv6) { ReinjectInboundUnchanged(buffer, length, address, "ERROR_EMBEDDED_FAMILY_MISMATCH_HOST"); return; }
        int eL4 = e.L4Offset;
        int eLength = e.TotalLength - eL4;
        if (eLength < L3WinDivertPackets.TransportHeaderMinimum(e.Protocol)) { ReinjectInboundUnchanged(buffer, length, address, "ERROR_EMBEDDED_TRUNCATED_HOST"); return; }
        byte[] oldSource = e.Source.GetAddressBytes();
        long now = Environment.TickCount64;
        string detail;
        IPAddress lease;
        if (e.Protocol is L3WinDivertPackets.ProtocolTcp or L3WinDivertPackets.ProtocolUdp)
        {
            ushort embeddedSourcePort = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4, 2));
            ushort embeddedDestinationPort = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2));
            FlowMapping? flow = null;
            lock (_gate)
            {
                if (external.Equals(e.Source) && _flowsByExternal.TryGetValue((e.Ipv6, e.Protocol, embeddedSourcePort), out flow))
                {
                    if (!flow.Destination.Equals(e.Destination) || flow.DestinationPort != embeddedDestinationPort) flow = null;
                    else flow.LastSeenTicks = now;
                }
            }
            if (flow is null) { ReinjectInboundUnchanged(buffer, length, address, $"NO_NAT_FLOW_ERROR proto={e.Protocol} embedded={e.Source}:{embeddedSourcePort}->{e.Destination}:{embeddedDestinationPort}"); return; }
            lease = flow.Lease;
            byte[] newSource = flow.Lease.GetAddressBytes();
            newSource.CopyTo(embedded, e.Ipv6 ? 8 : 12);
            BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(eL4, 2), flow.OriginalPort);
            int checksumOffset = eL4 + (e.Protocol == L3WinDivertPackets.ProtocolTcp ? 16 : 6);
            if (checksumOffset + 2 <= e.TotalLength)
            {
                ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(checksumOffset, 2));
                checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldSource, newSource);
                byte[] oldPort = [(byte)(embeddedSourcePort >> 8), (byte)embeddedSourcePort];
                byte[] newPort = [(byte)(flow.OriginalPort >> 8), (byte)flow.OriginalPort];
                checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldPort, newPort);
                BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(checksumOffset, 2), checksum);
            }
            if (!e.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(embedded, 0);
            detail = $"embedded_proto={e.Protocol} src={external}:{embeddedSourcePort}->{flow.Lease}:{flow.OriginalPort} peer={e.Destination}:{embeddedDestinationPort}";
        }
        else if ((e.Protocol == L3WinDivertPackets.ProtocolIcmp && !e.Ipv6) || (e.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && e.Ipv6))
        {
            byte embeddedType = embedded[eL4];
            if (!IsIcmpEchoRequest(embeddedType, e.Ipv6) || !external.Equals(e.Source)) { ReinjectInboundUnchanged(buffer, length, address, "ERROR_EMBEDDED_NOT_NAT_HOST"); return; }
            ushort externalId = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4 + 4, 2));
            IcmpMapping? mapping = null;
            lock (_gate)
            {
                if (_byExternal.TryGetValue((e.Ipv6, externalId), out mapping))
                {
                    if (!mapping.Destination.Equals(e.Destination)) mapping = null;
                    else mapping.LastSeenTicks = now;
                }
            }
            if (mapping is null) { ReinjectInboundUnchanged(buffer, length, address, $"NO_NAT_ICMP_ERROR id=0x{externalId:x4}"); return; }
            lease = mapping.Lease;
            byte[] newSource = mapping.Lease.GetAddressBytes();
            newSource.CopyTo(embedded, e.Ipv6 ? 8 : 12);
            BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(eL4 + 4, 2), mapping.OriginalId);
            if (eL4 + 4 <= e.TotalLength)
            {
                ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2));
                byte[] oldId = [(byte)(externalId >> 8), (byte)externalId];
                byte[] newId = [(byte)(mapping.OriginalId >> 8), (byte)mapping.OriginalId];
                checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldId, newId);
                if (e.Ipv6) checksum = L3WinDivertPackets.IncrementalChecksum(checksum, oldSource, newSource);
                BinaryPrimitives.WriteUInt16BigEndian(embedded.AsSpan(eL4 + 2, 2), checksum);
            }
            if (!e.Ipv6) L3WinDivertPackets.WriteIpv4HeaderChecksum(embedded, 0);
            detail = $"embedded_echo src={external}->{mapping.Lease} peer={e.Destination} id=0x{mapping.OriginalId:x4}";
        }
        else { ReinjectInboundUnchanged(buffer, length, address, $"ERROR_EMBEDDED_PROTOCOL_HOST {e.Protocol}"); return; }
        byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
        embedded.CopyTo(packet, embeddedOffset);
        lease.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 24 : 16);
        if (info.Ipv6) L3WinDivertPackets.WriteIcmpv6Checksum(packet, l4);
        else L3WinDivertPackets.WriteIcmpv4PacketChecksums(packet, info);
        Interlocked.Increment(ref _returnedIcmpErrors);
        SendReturnToTun(packet, info, $"RETURN_ICMP_ERROR type={packet[l4]} code={packet[l4 + 1]} src={info.Source} dst={lease} {detail}");
    }

    private static bool IsIcmpEchoRequest(byte type, bool ipv6) => ipv6 ? type == 128 : type == 8;

    private static bool IsIcmpErrorType(byte type, bool ipv6) => ipv6 ? type is 1 or 2 or 3 or 4 : type is 3 or 11 or 12;

    private void SendForwardTranslated(byte[] packet, ref L3WinDivertAddress address, string kind, string detail)
    {
        if (_forward.TrySend(packet, packet.Length, ref address, out int error))
        {
            Interlocked.Increment(ref _sentForward);
            Record(kind + " " + detail);
        }
        else
        {
            DropForward($"SEND_FAIL err={error} {kind} {detail}");
        }
    }

    private void SendReturnToTun(byte[] packet, L3WinDivertPacketInfo info, string detail)
    {
        L3WinDivertAddress forwardAddress = ForwardSendAddress(_options.TunInterfaceIndex, info.Ipv6);
        if (_forward.TrySend(packet, packet.Length, ref forwardAddress, out int error))
        {
            Interlocked.Increment(ref _returnedToTun);
            Record(detail);
        }
        else
        {
            Interlocked.Increment(ref _rejectedInbound);
            Record($"RETURN_SEND_FAIL err={error} {detail}");
        }
    }

    private void ReinjectInboundUnchanged(byte[] buffer, int length, L3WinDivertAddress address, string reason)
    {
        byte[] packet = buffer.AsSpan(0, length).ToArray();
        if (_inbound.TrySend(packet, packet.Length, ref address, out int error))
        {
            Interlocked.Increment(ref _reinjectedHost);
            Record("REINJECT_HOST " + reason + $" len={length}");
        }
        else
        {
            Interlocked.Increment(ref _rejectedInbound);
            Record($"REINJECT_HOST_FAIL err={error} {reason}");
        }
    }

    private ushort? AllocatePortLocked(bool ipv6, byte protocol)
    {
        int range = _portEnd - _portStart + 1;
        for (int i = 0; i < range; i++)
        {
            int candidate = _portStart + ((_nextExternalPort - _portStart + i) % range);
            if (!_flowsByExternal.ContainsKey((ipv6, protocol, (ushort)candidate)))
            {
                _nextExternalPort = _portStart + ((candidate - _portStart + 1) % range);
                return (ushort)candidate;
            }
        }
        return null;
    }

    private bool IsPoolSource(IPAddress source) =>
        _options.PoolPrefixes.Any(p => p.Network.AddressFamily == source.AddressFamily && p.Contains(source));

    private bool IsPoolDestination(IPAddress destination) =>
        _options.PoolPrefixes.Any(p => p.Network.AddressFamily == destination.AddressFamily && p.Contains(destination));

    private IcmpMapping GetOrCreateIcmp(IPAddress lease, bool ipv6, ushort originalId, IPAddress destination)
    {
        lock (_gate)
        {
            var key = (lease, ipv6, originalId, destination);
            if (_byLease.TryGetValue(key, out IcmpMapping? existing))
            {
                existing.LastSeenTicks = Environment.TickCount64;
                return existing;
            }
            ushort externalId;
            int attempts = 0;
            do
            {
                externalId = (ushort)_nextExternalId;
                _nextExternalId = _nextExternalId >= 0xffff ? 0x8000 : _nextExternalId + 1;
                if (++attempts > 0x7fff) throw new InvalidOperationException("No external ICMP identifier is free.");
            } while (_byExternal.ContainsKey((ipv6, externalId)));
            var mapping = new IcmpMapping { Lease = lease, Ipv6 = ipv6, OriginalId = originalId, Destination = destination, ExternalId = externalId, LastSeenTicks = Environment.TickCount64 };
            _byLease.Add(key, mapping);
            _byExternal.Add((ipv6, externalId), mapping);
            return mapping;
        }
    }

    private void DropForward(string reason)
    {
        Interlocked.Increment(ref _droppedForward);
        Record("DROPPED_FORWARD " + reason);
    }

    private void Record(string line)
    {
        _events.Enqueue(line);
        while (_events.Count > 512 && _events.TryDequeue(out _)) { }
    }

    private void SetFault(string message)
    {
        if (Interlocked.CompareExchange(ref _fault, message, null) is not null) return;
        Record("FAULT " + message);
        try { Faulted?.Invoke(message); } catch (Exception) { }
    }

    public void Dispose()
    {
        if (_stopping) return;
        _stopping = true;
        _sweepTimer.Dispose();
        try { _forward.Shutdown(L3WinDivert.ShutdownBoth); } catch (Exception) { }
        try { _inbound.Shutdown(L3WinDivert.ShutdownBoth); } catch (Exception) { }
        _forwardThread.Join(TimeSpan.FromSeconds(3));
        _inboundThread.Join(TimeSpan.FromSeconds(3));
        _forward.Dispose();
        _inbound.Dispose();
    }

    internal static L3WinDivertAddress ForwardSendAddress(uint tunIndex, bool ipv6)
    {
        uint flags = (1u << 17);
        if (ipv6) flags |= 1u << 20;
        return new L3WinDivertAddress { Flags = flags, IfIdx = tunIndex, SubIfIdx = 0 };
    }

    private bool IsMandatoryDenied(IPAddress destination) => IsMandatoryDeniedCore(_options, destination);

    internal static bool IsMandatoryDeniedCore(L3WinDivertEngineOptions options, IPAddress destination)
    {
        if (L3SpecialAddresses.IsSpecial(destination)) return true;
        if (options.PoolPrefixes.Any(p => p.Contains(destination))) return true;
        return options.MandatoryDenyDestinations.Contains(destination);
    }

    internal static bool PolicyAllowsIcmpCore(L3WinDivertEngineOptions options, IPAddress destination, bool ipv6) =>
        PolicyAllows(options, destination, ipv6 ? L3TransportProtocols.Icmpv6 : L3TransportProtocols.Icmp, 0);

    internal static bool PolicyAllows(L3WinDivertEngineOptions options, IPAddress destination, L3TransportProtocols protocol, ushort destinationPort)
    {
        foreach (L3PolicyRule rule in options.Policy.Rules)
        {
            if (!rule.Destination.Contains(destination) || (rule.Protocols & protocol) == 0) continue;
            if (protocol is L3TransportProtocols.Tcp or L3TransportProtocols.Udp)
            {
                if (rule.Ports is not { } ports || !ports.Contains(destinationPort)) continue;
            }
            return true;
        }
        return false;
    }

    internal static bool TryParseIcmp(byte[] buffer, int length, out bool ipv6, out IPAddress source, out IPAddress destination, out int icmpOffset, out byte icmpType, out ushort icmpId)
    {
        ipv6 = false; source = IPAddress.None; destination = IPAddress.None; icmpOffset = 0; icmpType = 0; icmpId = 0;
        if (length > buffer.Length || !L3WinDivertPackets.TryParse(buffer.AsSpan(0, length), out L3WinDivertPacketInfo? info, out _, out _) || info is null) return false;
        int l4 = info.L4Offset;
        if (info.TotalLength - l4 < 8) return false;
        if (info.Ipv6)
        {
            if (info.Protocol != L3WinDivertPackets.ProtocolIcmpv6 || l4 != 40) return false;
            if (buffer[l4] != 128 && buffer[l4] != 129) return false;
        }
        else
        {
            if (info.Protocol != L3WinDivertPackets.ProtocolIcmp) return false;
            if (buffer[l4] != 8 && buffer[l4] != 0) return false;
        }
        ipv6 = info.Ipv6;
        source = info.Source;
        destination = info.Destination;
        icmpOffset = l4;
        icmpType = buffer[l4];
        icmpId = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
        return true;
    }

    internal static void WriteIcmpv4Checksums(byte[] packet, int icmpOffset) => L3WinDivertPackets.WriteIcmpv4Checksums(packet, icmpOffset);
    internal static void WriteIcmpv6Checksum(byte[] packet, int icmpOffset) => L3WinDivertPackets.WriteIcmpv6Checksum(packet, icmpOffset);
    internal static bool VerifyIcmpv6Checksum(byte[] packet, int icmpOffset) => L3WinDivertPackets.VerifyIcmpv6Checksum(packet, icmpOffset);
    internal static bool VerifyIcmpv4Checksums(byte[] packet, int icmpOffset) => L3WinDivertPackets.VerifyIcmpv4Checksums(packet, icmpOffset);
}