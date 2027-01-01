using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Lingran.L3;

namespace Lingran.L3.Hosts;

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
    uint EgressMtu = 1500,
    uint TunMtu = 1500);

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
    private readonly Dictionary<string, Queue<PendingPmtu>> _pendingPmtu = new(StringComparer.Ordinal);
    private int _pendingPmtuCount;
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
    private long _droppedBadChecksumForward;
    private long _droppedBadChecksumInbound;
    private long _returnMtuDropped;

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
        if (options.TunMtu < 1280) throw new ArgumentOutOfRangeException(nameof(options), "TUN MTU must be at least 1280 bytes.");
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
    public long DroppedBadChecksumForward => Interlocked.Read(ref _droppedBadChecksumForward);
    public long DroppedBadChecksumInbound => Interlocked.Read(ref _droppedBadChecksumInbound);
    public long ReturnMtuDropped => Interlocked.Read(ref _returnMtuDropped);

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
            foreach (KeyValuePair<string, Queue<PendingPmtu>> pair in _pendingPmtu)
            {
                bool match = pair.Value.Any(p => (hasV4 && !p.Ipv6 && ipv4 is not null && p.Lease.Equals(ipv4))
                    || (hasV6 && p.Ipv6 && ipv6 is not null && p.Lease.Equals(ipv6)));
                if (match) (pmtuKeys ??= []).Add(pair.Key);
            }
            if (pmtuKeys is not null)
            {
                foreach (string key in pmtuKeys)
                {
                    Queue<PendingPmtu> queue = _pendingPmtu[key];
                    var remaining = new Queue<PendingPmtu>();
                    foreach (PendingPmtu pending in queue)
                    {
                        bool match = (hasV4 && !pending.Ipv6 && ipv4 is not null && pending.Lease.Equals(ipv4))
                            || (hasV6 && pending.Ipv6 && ipv6 is not null && pending.Lease.Equals(ipv6));
                        if (match) _pendingPmtuCount--;
                        else remaining.Enqueue(pending);
                    }
                    if (remaining.Count == 0) _pendingPmtu.Remove(key);
                    else _pendingPmtu[key] = remaining;
                }
            }
            return _byLease.Keys.All(k => !((hasV4 && !k.Ipv6 && ipv4 is not null && k.Lease.Equals(ipv4)) || (hasV6 && k.Ipv6 && ipv6 is not null && k.Lease.Equals(ipv6))))
                && _flowsByLease.Keys.All(k => !((hasV4 && !k.Ipv6 && ipv4 is not null && k.Lease.Equals(ipv4)) || (hasV6 && k.Ipv6 && ipv6 is not null && k.Lease.Equals(ipv6))))
                && _pendingPmtu.Values.All(q => q.All(p => !((hasV4 && !p.Ipv6 && ipv4 is not null && p.Lease.Equals(ipv4)) || (hasV6 && p.Ipv6 && ipv6 is not null && p.Lease.Equals(ipv6)))));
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
        lock (_gate) PrunePendingPmtuLocked(Environment.TickCount64, 0);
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
            if (IsPoolDestination(info.Destination)) ProcessKernelPmtu(buffer, info, address);
            else DropForward("SOURCE_NOT_IN_POOL " + info.Source);
            return;
        }
        if (IsMandatoryDenied(info.Destination)) { DropForward("DENY_MANDATORY dst=" + info.Destination); return; }
        int l4Length = info.TotalLength - info.L4Offset;
        if (l4Length < L3WinDivertPackets.TransportHeaderMinimum(info.Protocol)) { DropForward("MALFORMED_L4 proto=" + info.Protocol); return; }
        if (!ValidateInputChecksums(buffer, info, l4Length, address, out string badReason))
        {
            if (badReason is "UDP_LENGTH" or "TCP_HEADER_LENGTH") DropForward($"MALFORMED_{badReason} proto={info.Protocol} len={l4Length}");
            else DropBadChecksumForward($"{badReason} proto={info.Protocol} src={info.Source} dst={info.Destination}");
            return;
        }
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
            PrunePendingPmtuLocked(now, 1);
            if (!_pendingPmtu.TryGetValue(key, out Queue<PendingPmtu>? queue))
            {
                queue = new Queue<PendingPmtu>();
                _pendingPmtu.Add(key, queue);
            }
            queue.Enqueue(new PendingPmtu
            {
                Lease = info.Source,
                Ipv6 = info.Ipv6,
                Destination = info.Destination,
                Protocol = info.Protocol,
                DeclaredLength = info.DeclaredLength,
                L4PrefixHex = Convert.ToHexString(original.AsSpan(l4, prefixLength)),
                CreatedTicks = now,
            });
            _pendingPmtuCount++;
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

    private void PrunePendingPmtuLocked(long now, int reserve)
    {
        List<string>? emptyKeys = null;
        List<string> keys = new(_pendingPmtu.Keys);
        foreach (string k in keys)
        {
            Queue<PendingPmtu> q = _pendingPmtu[k];
            while (q.Count > 0 && now - q.Peek().CreatedTicks > (long)PmtuPendingTtl.TotalMilliseconds)
            {
                q.Dequeue();
                _pendingPmtuCount--;
            }
            if (q.Count == 0) (emptyKeys ??= []).Add(k);
        }
        if (emptyKeys is not null) foreach (string k in emptyKeys) _pendingPmtu.Remove(k);
        while (_pendingPmtuCount + reserve > MaxPendingPmtu && _pendingPmtu.Count > 0)
        {
            string oldestKey = string.Empty;
            long oldestTicks = long.MaxValue;
            foreach (KeyValuePair<string, Queue<PendingPmtu>> pair in _pendingPmtu)
            {
                if (pair.Value.Count > 0 && pair.Value.Peek().CreatedTicks < oldestTicks)
                {
                    oldestTicks = pair.Value.Peek().CreatedTicks;
                    oldestKey = pair.Key;
                }
            }
            if (oldestKey.Length == 0) break;
            Queue<PendingPmtu> q = _pendingPmtu[oldestKey];
            q.Dequeue();
            _pendingPmtuCount--;
            if (q.Count == 0) _pendingPmtu.Remove(oldestKey);
        }
    }

    private static string BuildPmtuKey(IPAddress lease, bool ipv6, IPAddress destination, byte protocol, int declaredLength, ReadOnlySpan<byte> l4Prefix) =>
        lease + "|" + (ipv6 ? "6" : "4") + "|" + destination + "|" + protocol + "|" + declaredLength + "|" + Convert.ToHexString(l4Prefix);

    private void ProcessKernelPmtu(byte[] buffer, L3WinDivertPacketInfo info, L3WinDivertAddress address)
    {
        int l4 = info.L4Offset;
        if (info.TotalLength - l4 < 8) { RejectKernelPmtu("TRUNCATED"); return; }
        bool validType = info.Ipv6
            ? info.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && buffer[l4] == 2 && buffer[l4 + 1] == 0
            : info.Protocol == L3WinDivertPackets.ProtocolIcmp && buffer[l4] == 3 && buffer[l4 + 1] == 4;
        if (!validType) { RejectKernelPmtu("UNEXPECTED_TYPE proto=" + info.Protocol); return; }
        IPAddress? expectedLocal = info.Ipv6 ? _options.ExternalV6 : _options.ExternalV4;
        if (expectedLocal is null || !info.Source.Equals(expectedLocal))
        {
            RejectKernelPmtu("SOURCE_NOT_EXTERNAL " + info.Source);
            return;
        }
        byte[] packet = buffer.AsSpan(0, info.TotalLength).ToArray();
        bool outerChecksumUncomputed = false;
        if (info.Ipv6)
        {
            if (!L3WinDivertPackets.VerifyIcmpv6Checksum(packet, l4)) { RejectKernelPmtu("BAD_ICMPV6_CHECKSUM"); return; }
        }
        else
        {
            if (!TryValidateKernelPmtuIpv4OuterHeader(packet, l4, out outerChecksumUncomputed, out string outerReason))
            {
                RejectKernelPmtu($"{outerReason} ip_checksum_flag={address.IpChecksum}");
                return;
            }
            if (outerChecksumUncomputed)
                Record($"KERNEL_PMTU_IPV4_HEADER_UNCOMPUTED ip_checksum_flag={address.IpChecksum} len={packet.Length} total_length={info.TotalLength}");
            ushort icmpFold = L3WinDivertPackets.Fold(packet.AsSpan(l4));
            if (icmpFold != 0)
            {
                int embeddedIhl = packet.Length >= l4 + 8 + 20 ? (packet[l4 + 8] & 0x0f) * 4 : 20;
                int meaningfulIcmp = 8 + (embeddedIhl >= 20 ? embeddedIhl : 20) + 8;
                ushort meaningfulFold = packet.Length >= l4 + meaningfulIcmp ? L3WinDivertPackets.Fold(packet.AsSpan(l4, meaningfulIcmp)) : (ushort)1;
                Record($"KERNEL_PMTU_IPV4_PADDING_DEBUG len={packet.Length} icmp_fold=0x{icmpFold:x4} meaningful={meaningfulIcmp} meaningful_fold=0x{meaningfulFold:x4}");
                if (meaningfulFold != 0) { RejectKernelPmtu("BAD_ICMPV4_CHECKSUM"); return; }
                // Windows pads short ICMP error NBLs on Wintun; trailing padding is not covered by Windows' ICMP checksum.
                // Trim only down to RFC 792 content (ICMP header + embedded IP header + 8 bytes) and fix the outer length
                // and header checksum accordingly. No ICMP content/type/code/MTU is generated or altered.
                int trimmedTotal = l4 + meaningfulIcmp;
                byte[] trimmed = packet.AsSpan(0, trimmedTotal).ToArray();
                BinaryPrimitives.WriteUInt16BigEndian(trimmed.AsSpan(2, 2), (ushort)trimmedTotal);
                L3WinDivertPackets.WriteIpv4HeaderChecksum(trimmed, 0);
                if (L3WinDivertPackets.Fold(trimmed.AsSpan(0, l4)) != 0) { RejectKernelPmtu("BAD_ICMPV4_HEADER_CHECKSUM"); return; }
                Record($"KERNEL_PMTU_IPV4_PADDING_TRIMMED from={packet.Length} to={trimmedTotal}");
                packet = trimmed;
                outerChecksumUncomputed = false;
            }
            if (outerChecksumUncomputed)
            {
                // Observed WinDivert 2.2.2/Wintun behavior for Windows' own kernel-emitted ICMPv4 Fragmentation Needed:
                // WinDivert reports IPChecksum=1 and Outbound=1, yet the captured outer IPv4 header checksum field is
                // 0x0000 (total length 576 due Wintun NBL padding). Accept ONLY a zero checksum field as uncomputed,
                // then compute the header checksum after all ICMP/embedded/pending checks pass. A nonzero invalid header
                // checksum is rejected by TryValidateKernelPmtuIpv4OuterHeader and is never repaired here.
                L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
                if (L3WinDivertPackets.Fold(packet.AsSpan(0, l4)) != 0) { RejectKernelPmtu("BAD_ICMPV4_HEADER_CHECKSUM"); return; }
                Record("KERNEL_PMTU_IPV4_HEADER_CHECKSUM_NORMALIZED");
            }
        }
        int embeddedOffset = l4 + 8;
        if (embeddedOffset + 20 > packet.Length) { RejectKernelPmtu("EMBEDDED_TRUNCATED"); return; }
        if (!L3WinDivertPackets.TryParse(packet.AsSpan(embeddedOffset, packet.Length - embeddedOffset), out L3WinDivertPacketInfo? embedded, out _, out _, allowTruncated: true) || embedded is null)
        {
            RejectKernelPmtu("EMBEDDED_MALFORMED");
            return;
        }
        if (!embedded.Ipv6 && !L3WinDivertPackets.VerifyIpv4HeaderChecksum(packet.AsSpan(embeddedOffset), embedded.IpHeaderLength))
        {
            RejectKernelPmtu("EMBEDDED_BAD_IPV4_HEADER_CHECKSUM");
            return;
        }
        if (embedded.Ipv6 != info.Ipv6 || !embedded.Source.Equals(info.Destination))
        {
            RejectKernelPmtu("EMBEDDED_MISMATCH");
            return;
        }
        int available = packet.Length - embeddedOffset - embedded.L4Offset;
        if (available <= 0) { RejectKernelPmtu("EMBEDDED_L4_TRUNCATED"); return; }
        int prefixLength = Math.Min(8, available);
        string key = BuildPmtuKey(embedded.Source, embedded.Ipv6, embedded.Destination, embedded.Protocol, embedded.DeclaredLength, packet.AsSpan(embeddedOffset + embedded.L4Offset, prefixLength));
        bool matched = false;
        long now = Environment.TickCount64;
        lock (_gate)
        {
            PrunePendingPmtuLocked(now, 0);
            if (_pendingPmtu.TryGetValue(key, out Queue<PendingPmtu>? queue))
            {
                if (queue.Count > 0)
                {
                    queue.Dequeue();
                    _pendingPmtuCount--;
                    matched = true;
                }
                if (queue.Count == 0) _pendingPmtu.Remove(key);
            }
        }
        if (!matched)
        {
            RejectKernelPmtu($"UNMATCHED dst={info.Destination} embedded={embedded.Source}->{embedded.Destination} proto={embedded.Protocol}");
            return;
        }
        uint mtu = info.Ipv6
            ? BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(l4 + 4, 4))
            : BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(l4 + 6, 2));
        L3WinDivertAddress toTun = ForwardSendAddress(_options.TunInterfaceIndex, info.Ipv6);
        if (_forward.TrySend(packet, packet.Length, ref toTun, out int error))
        {
            Interlocked.Increment(ref _kernelPmtuDelivered);
            Record($"KERNEL_PMTU_DELIVERED type={(info.Ipv6 ? "icmpv6-ptb" : "icmpv4-fragneeded")} mtu={mtu} lease={info.Destination} embedded={embedded.Source}->{embedded.Destination} proto={embedded.Protocol} ip_checksum_flag={(info.Ipv6 ? "n/a" : address.IpChecksum.ToString())}");
        }
        else
        {
            Interlocked.Increment(ref _kernelPmtuRejected);
            Record($"KERNEL_PMTU_SEND_FAIL err={error} dst={info.Destination}");
        }
    }

    /// <summary>
    /// Validates the outer IPv4 header of a kernel-generated PMTU error before any padding trim. A header that folds
    /// to zero is valid. A zero checksum field is returned as <paramref name="uncomputed"/> (WinDivert 2.2.2 on Wintun
    /// reports IPChecksum=1 for Windows' own ICMPv4 Fragmentation Needed while capturing the field as 0x0000); the
    /// caller normalizes it only after all ICMP, embedded-header and pending-request checks pass. Any nonzero invalid
    /// checksum field is rejected and never repaired.
    /// </summary>
    internal static bool TryValidateKernelPmtuIpv4OuterHeader(byte[] packet, int ihl, out bool uncomputed, out string reason)
    {
        uncomputed = false;
        reason = string.Empty;
        if (L3WinDivertPackets.VerifyIpv4HeaderChecksum(packet, ihl)) return true;
        ushort field = ihl >= 12 ? BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(10, 2)) : (ushort)0;
        if (field == 0)
        {
            uncomputed = true;
            return true;
        }
        reason = $"BAD_ICMPV4_HEADER_CHECKSUM field=0x{field:x4} fold=0x{L3WinDivertPackets.Fold(packet.AsSpan(0, Math.Min(ihl, packet.Length))):x4}";
        return false;
    }

    private void RejectKernelPmtu(string reason)
    {
        Interlocked.Increment(ref _kernelPmtuRejected);
        Record("KERNEL_PMTU_REJECTED " + reason);
    }

    /// <summary>
    /// Validates captured input before any translation. Length/consistency checks always run. L3/L4 checksum bytes are
    /// verified only when the WinDivert address reports that checksum as valid (IPChecksum/TCPChecksum/UDPChecksum);
    /// when a checksum was offloaded to the NIC (flag clear), bytes may be arbitrary at capture time and are not
    /// treated as a failed checksum. ICMP/ICMPv6 checksums have no offload flag and are always verified. Every NAT
    /// rewrite recomputes the affected software checksums, so an offloaded input never produces a bad output checksum.
    /// </summary>
    internal static bool ValidateInputChecksums(byte[] buffer, L3WinDivertPacketInfo info, int l4Length, L3WinDivertAddress address, out string reason)
    {
        reason = string.Empty;
        if (!info.Ipv6 && address.IpChecksum && !L3WinDivertPackets.VerifyIpv4HeaderChecksum(buffer, info.IpHeaderLength))
        {
            reason = "IPV4_HEADER";
            return false;
        }
        int l4 = info.L4Offset;
        if (info.Protocol == L3WinDivertPackets.ProtocolTcp)
        {
            int headerLength = (buffer[l4 + 12] >> 4) * 4;
            if (headerLength < 20 || headerLength > l4Length) { reason = "TCP_HEADER_LENGTH"; return false; }
            if (address.TcpChecksum && !L3WinDivertPackets.VerifyTcpUdpChecksum(buffer, info, 16)) { reason = "TCP"; return false; }
        }
        else if (info.Protocol == L3WinDivertPackets.ProtocolUdp)
        {
            int udpLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(l4 + 4, 2));
            if (udpLength < 8 || udpLength != l4Length) { reason = "UDP_LENGTH"; return false; }
            if (address.UdpChecksum && !L3WinDivertPackets.VerifyTcpUdpChecksum(buffer, info, 6)) { reason = "UDP"; return false; }
        }
        else if (info.Protocol == L3WinDivertPackets.ProtocolIcmp && !info.Ipv6)
        {
            if (!L3WinDivertPackets.VerifyIcmpv4Checksums(buffer, l4)) { reason = "ICMPV4"; return false; }
        }
        else if (info.Protocol == L3WinDivertPackets.ProtocolIcmpv6 && info.Ipv6)
        {
            if (!L3WinDivertPackets.VerifyIcmpv6Checksum(buffer, l4)) { reason = "ICMPV6"; return false; }
        }
        return true;
    }

    private void DropBadChecksumForward(string reason)
    {
        Interlocked.Increment(ref _droppedForward);
        Interlocked.Increment(ref _droppedBadChecksumForward);
        Record("DROPPED_FORWARD BAD_CHECKSUM " + reason);
    }

    private void DropBadChecksumInbound(string reason)
    {
        Interlocked.Increment(ref _rejectedInbound);
        Interlocked.Increment(ref _droppedBadChecksumInbound);
        Record("DROPPED_INBOUND BAD_CHECKSUM " + reason);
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
        int l4 = info.L4Offset;
        if (!PolicyAllowsForwardIcmpError(_options, info.Destination, info.Ipv6, buffer[l4], buffer[l4 + 1]))
        {
            DropForward($"DENY_ALLOWLIST icmp-error dst={info.Destination}");
            return;
        }
        int embeddedOffset = l4 + 8;
        if (embeddedOffset + 20 > info.TotalLength) { DropForward("ICMP_ERROR_TRUNCATED"); return; }
        byte[] embedded = buffer.AsSpan(embeddedOffset, info.TotalLength - embeddedOffset).ToArray();
        if (!L3WinDivertPackets.TryParse(embedded, out L3WinDivertPacketInfo? e, out bool efrag, out bool eext, allowTruncated: true) || e is null)
        {
            DropForward(efrag ? "ICMP_ERROR_EMBEDDED_FRAGMENT" : eext ? "ICMP_ERROR_EMBEDDED_EXT" : "ICMP_ERROR_EMBEDDED_MALFORMED");
            return;
        }
        if (e.Ipv6 != info.Ipv6) { DropForward("ICMP_ERROR_EMBEDDED_FAMILY_MISMATCH"); return; }
        if (!e.Ipv6 && !L3WinDivertPackets.VerifyIpv4HeaderChecksum(embedded, e.IpHeaderLength)) { DropBadChecksumForward("ICMP_ERROR_EMBEDDED_IPV4_HEADER"); return; }
        int eL4 = e.L4Offset;
        int eLength = e.TotalLength - eL4;
        int minEmbedded = L3WinDivertPackets.EmbeddedTransportMinimum(e.Protocol);
        if (minEmbedded == 0 || eLength < minEmbedded) { DropForward("ICMP_ERROR_EMBEDDED_TRUNCATED_L4"); return; }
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
            if (!IsIcmpEcho(embeddedType, e.Ipv6)) { DropForward($"ICMP_ERROR_EMBEDDED_NOT_ECHO type={embeddedType}"); return; }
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
        if (l4Length < L3WinDivertPackets.TransportHeaderMinimum(info.Protocol)) { DropBadChecksumInbound($"TRUNCATED_L4 proto={info.Protocol} len={l4Length}"); return; }
        if (info.TotalLength != info.DeclaredLength) { DropBadChecksumInbound($"TRUNCATED_IP proto={info.Protocol} actual={info.TotalLength} declared={info.DeclaredLength}"); return; }
        if (!ValidateInputChecksums(buffer, info, l4Length, address, out string badReason))
        {
            DropBadChecksumInbound($"{badReason} proto={info.Protocol} src={info.Source} dst={info.Destination}");
            return;
        }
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
            if (udpLength < 8 || udpLength != l4Length) { DropBadChecksumInbound($"UDP_LENGTH_HOST len={udpLength} payload={l4Length}"); return; }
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
        if (!e.Ipv6 && !L3WinDivertPackets.VerifyIpv4HeaderChecksum(embedded, e.IpHeaderLength)) { DropBadChecksumInbound("ERROR_EMBEDDED_IPV4_HEADER"); return; }
        int eL4 = e.L4Offset;
        int eLength = e.TotalLength - eL4;
        int minEmbedded = L3WinDivertPackets.EmbeddedTransportMinimum(e.Protocol);
        if (minEmbedded == 0 || eLength < minEmbedded) { ReinjectInboundUnchanged(buffer, length, address, "ERROR_EMBEDDED_TRUNCATED_HOST"); return; }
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
        IPAddress outerSource = NormalizeInboundIcmpErrorOuterSource(packet, info, external, _options.PoolPrefixes);
        if (info.Ipv6) L3WinDivertPackets.WriteIcmpv6Checksum(packet, l4);
        else L3WinDivertPackets.WriteIcmpv4PacketChecksums(packet, info);
        Interlocked.Increment(ref _returnedIcmpErrors);
        SendReturnToTun(packet, info, $"RETURN_ICMP_ERROR type={packet[l4]} code={packet[l4 + 1]} src={outerSource} dst={lease} {detail}");
    }

    /// <summary>
    /// Router-generated ICMP errors on the WAN often carry a link-local/special or pool outer source. L3QuicServer
    /// rejects special and pool sources on its TUN read path, so a translated error is emitted as coming from the
    /// external NAT address (the outer checksum callers recompute immediately afterwards).
    /// </summary>
    internal static IPAddress NormalizeInboundIcmpErrorOuterSource(
        byte[] packet, L3WinDivertPacketInfo info, IPAddress external, IReadOnlyList<L3IpPrefix> poolPrefixes)
    {
        IPAddress outerSource = info.Source;
        bool inPool = poolPrefixes.Any(p => p.Network.AddressFamily == outerSource.AddressFamily && p.Contains(outerSource));
        if (L3SpecialAddresses.IsSpecial(outerSource) || inPool)
        {
            external.GetAddressBytes().CopyTo(packet, info.Ipv6 ? 8 : 12);
            return external;
        }
        return outerSource;
    }

    private static bool IsIcmpEchoRequest(byte type, bool ipv6) => ipv6 ? type == 128 : type == 8;
    private static bool IsIcmpEcho(byte type, bool ipv6) => ipv6 ? type is 128 or 129 : type is 8 or 0;

    private static bool IsIcmpErrorType(byte type, bool ipv6) => ipv6 ? type is 1 or 2 or 3 or 4 : type is 3 or 11 or 12;
    internal static bool IsPmtuError(byte type, byte code, bool ipv6) => ipv6 ? type == 2 && code == 0 : type == 3 && code == 4;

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
        if ((uint)packet.Length > _options.TunMtu)
        {
            Interlocked.Increment(ref _rejectedInbound);
            Interlocked.Increment(ref _returnMtuDropped);
            Record($"RETURN_EXCEEDS_TUN_MTU len={packet.Length} tun_mtu={_options.TunMtu} {detail}");
            return;
        }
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

    internal void InjectFaultForTest(string reason) => SetFault(reason);

    private int _disposeState; // 0 = not disposed, 1 = disposing/disposed cleanly, 2 = reader thread stuck (native handles retained)

    public void Dispose()
    {
        int prior = Interlocked.CompareExchange(ref _disposeState, 1, 0);
        if (prior == 2)
            throw new L3GatewayException("WinDivert engine reader thread did not stop within 3 seconds; native handles are retained (fail-closed).");
        if (prior != 0) return;
        _stopping = true;
        _sweepTimer.Dispose();
        try { _forward.Shutdown(L3WinDivert.ShutdownBoth); } catch (Exception) { }
        try { _inbound.Shutdown(L3WinDivert.ShutdownBoth); } catch (Exception) { }
        bool forwardStopped = _forwardThread.Join(TimeSpan.FromSeconds(3));
        bool inboundStopped = Thread.CurrentThread != _inboundThread ? _inboundThread.Join(TimeSpan.FromSeconds(3)) : !_inboundThread.IsAlive;
        if (!forwardStopped || !inboundStopped)
        {
            Volatile.Write(ref _disposeState, 2);
            Record($"READER_THREAD_STUCK forward_stopped={forwardStopped} inbound_stopped={inboundStopped}");
            throw new L3GatewayException("WinDivert engine reader thread did not stop within 3 seconds; native handles are retained (fail-closed).");
        }
        // Only free native libraries once both reader threads are confirmed stopped; never unload while a native
        // WinDivertRecv call may still be executing.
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

    /// <summary>
    /// Policy gate for lease-sourced ICMP errors intercepted on the forward path. A rule that allows the family's
    /// ICMP protocol already admits all error types; otherwise only the exact PMTU error that the shared QUIC-L3
    /// server synthesizes (IPv4 type 3 code 4 / IPv6 type 2 code 0) is admitted for an allowlisted destination.
    /// Mandatory-destination denials always win, and every other ICMP error type/code remains fail-closed.
    /// </summary>
    internal static bool PolicyAllowsForwardIcmpError(L3WinDivertEngineOptions options, IPAddress destination, bool ipv6, byte type, byte code) =>
        !IsMandatoryDeniedCore(options, destination)
        && (PolicyAllows(options, destination, ipv6 ? L3TransportProtocols.Icmpv6 : L3TransportProtocols.Icmp, 0)
            || (IsPmtuError(type, code, ipv6) && PolicyAllowsAnyDestination(options, destination)));

    private static bool PolicyAllowsAnyDestination(L3WinDivertEngineOptions options, IPAddress destination)
    {
        foreach (L3PolicyRule rule in options.Policy.Rules)
        {
            if (rule.Destination.Contains(destination)) return true;
        }
        return false;
    }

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
