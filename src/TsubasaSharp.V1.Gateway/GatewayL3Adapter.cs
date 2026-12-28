using System.Net;
using System.Net.Sockets;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.V1.Gateway;

public enum GatewayL3AcceptOutcome
{
    Accepted,
    NotPending,
    WrongKind,
    InvalidBinding,
    PolicyDenied,
    FlowLimit,
    BindingConflict,
    Faulted,
}

public enum GatewayL3RouteOutcome
{
    Sent,
    DroppedMalformed,
    DroppedTooLarge,
    DroppedPolicy,
    DroppedUnroutable,
    DroppedAdmission,
    DroppedClosed,
    Faulted,
}

/// <summary>Bounds and packet-size settings for the userspace L3 flow adapter.</summary>
public sealed record GatewayL3Options
{
    public int Mtu { get; init; } = 1500;
    public int MaxBoundFlows { get; init; } = 1024;
    public int MaxBoundFlowsPerClient { get; init; } = 256;
    public int MaxPacketsPerPump { get; init; } = 64;
    public int MaxPacketsPerFlowPerPump { get; init; } = 16;

    public void Validate()
    {
        if (Mtu is < 68 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(Mtu), Mtu, "mtu must be between 68 and 65535.");
        if (MaxBoundFlows is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxBoundFlows), MaxBoundFlows, "maxBoundFlows must be between 1 and 1000000.");
        if (MaxBoundFlowsPerClient is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxBoundFlowsPerClient), MaxBoundFlowsPerClient, "maxBoundFlowsPerClient must be between 1 and 1000000.");
        if (MaxPacketsPerPump is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxPacketsPerPump), MaxPacketsPerPump, "maxPacketsPerPump must be between 1 and 1000000.");
        if (MaxPacketsPerFlowPerPump is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxPacketsPerFlowPerPump), MaxPacketsPerFlowPerPump, "maxPacketsPerFlowPerPump must be between 1 and 1000000.");
    }
}

/// <summary>An already-authenticated client binding for one transport tuple. The adapter never derives it from a packet.</summary>
public sealed record GatewayL3FlowBinding
{
    public GatewayL3FlowBinding(string clientId, IPAddress clientAddress, ushort clientPort,
        IPAddress remoteAddress, ushort remotePort, GatewayIpProtocol protocol)
    {
        if (string.IsNullOrWhiteSpace(clientId) || clientId.Length > 128 || clientId.Any(char.IsControl) || clientId.Any(char.IsWhiteSpace))
            throw new ArgumentException("clientId must be 1-128 non-whitespace, non-control characters.", nameof(clientId));
        ArgumentNullException.ThrowIfNull(clientAddress);
        ArgumentNullException.ThrowIfNull(remoteAddress);
        if (protocol is not (GatewayIpProtocol.Tcp or GatewayIpProtocol.Udp))
            throw new ArgumentException("Only TCP and UDP bindings are valid.", nameof(protocol));
        if (clientPort == 0 || remotePort == 0)
            throw new ArgumentException("Binding ports must be non-zero.", nameof(clientPort));
        if (clientAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) ||
            remoteAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("Binding addresses must be IPv4 or IPv6.", nameof(clientAddress));
        if (clientAddress.AddressFamily != remoteAddress.AddressFamily)
            throw new ArgumentException("Client and remote addresses must use the same address family.", nameof(remoteAddress));
        if (!IsUnicastAddress(clientAddress) || !IsUnicastAddress(remoteAddress))
            throw new ArgumentException("Binding addresses must be unicast.", nameof(clientAddress));
        ClientId = clientId;
        ClientAddress = clientAddress;
        ClientPort = clientPort;
        RemoteAddress = remoteAddress;
        RemotePort = remotePort;
        Protocol = protocol;
    }

    public string ClientId { get; }
    public IPAddress ClientAddress { get; }
    public ushort ClientPort { get; }
    public IPAddress RemoteAddress { get; }
    public ushort RemotePort { get; }
    public GatewayIpProtocol Protocol { get; }

    public GatewayL3FiveTuple ForwardTuple => new(ClientAddress, ClientPort, RemoteAddress, RemotePort, Protocol);
    public GatewayL3FiveTuple ReplyTuple => new(RemoteAddress, RemotePort, ClientAddress, ClientPort, Protocol);

    private static bool IsUnicastAddress(IPAddress address)
    {
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast)) return false;
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return address.GetAddressBytes()[0] < 224;
        return address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv6Multicast && !address.IsIPv4MappedToIPv6;
    }
}

public readonly record struct GatewayL3FiveTuple(
    IPAddress SourceAddress, ushort SourcePort, IPAddress DestinationAddress, ushort DestinationPort, GatewayIpProtocol Protocol);

/// <summary>MTU arithmetic for one negotiated flow direction. It never splits a packet.</summary>
public static class GatewayL3Mtu
{
    public const int MinimumIpv6Mtu = 1280;

    public static int EffectiveMtu(int configuredMtu, int receiveSymbolSize)
    {
        if (configuredMtu is < 68 or > 65535) throw new ArgumentOutOfRangeException(nameof(configuredMtu));
        if (receiveSymbolSize <= 0) throw new ArgumentOutOfRangeException(nameof(receiveSymbolSize));
        return Math.Min(configuredMtu, receiveSymbolSize);
    }

    public static bool SupportsIpv6(int effectiveMtu) => effectiveMtu >= MinimumIpv6Mtu;
}

/// <summary>Stable counter names emitted by the L3 adapter. TS1 internal counters remain owned by TS1.</summary>
public static class GatewayL3CounterNames
{
    public const string L3PacketsIn = "l3_packets_in";
    public const string L3PacketsOut = "l3_packets_out";
    public const string FlowsAccepted = "flows_accepted";
    public const string FlowsClosedNormal = "flows_closed_normal";
    public const string FlowsClosedError = "flows_closed_error";
    public const string FlowOpenRefusedPolicy = "flow_open_refused_policy";
    public const string FlowOpenRefusedLimit = "flow_open_refused_limit";
    public const string FlowOpenRefusedInvalid = "flow_open_refused_invalid";
    public const string FlowOpenRefusedConflict = "flow_open_refused_conflict";
    public const string IngressDropTooLarge = "ingress_drop_too_large";
    public const string IngressDropMalformed = "ingress_drop_malformed";
    public const string IngressDropPolicy = "ingress_drop_policy";
    public const string IngressDropUnroutable = "ingress_drop_unroutable";
    public const string IngressDropAdmission = "ingress_drop_admission";
    public const string IngressDropClosed = "ingress_drop_closed";
    public const string IngressDropFaulted = "ingress_drop_faulted";
    public const string EgressDropTooLarge = "egress_drop_too_large";
    public const string EgressDropMalformed = "egress_drop_malformed";
    public const string EgressDropPolicy = "egress_drop_policy";
    public const string EgressDropBindingMismatch = "egress_drop_binding_mismatch";
    public const string SinkWriteFailures = "sink_write_failures";
    public const string AdapterFailClosed = "adapter_fail_closed";
    public const string FlowsResetByAdapter = "flows_reset_by_adapter";
}

/// <summary>
/// Candidate A adapter seam: binds an inbound TS1 ReliableIpPackets flow to one server-side TCP
/// tuple and exchanges complete validated IP packets with a sink (a kernel gateway TUN). It does
/// not implement model B TCP termination, UDP/ICMP flows, routing, NAT, full-cone or hairpin.
/// The adapter is single-threaded: serialize calls with the owning FabricSession.
/// </summary>
public sealed class GatewayL3Adapter : IGatewayFlowAttachment
{
    private sealed class ActiveFlow
    {
        public ActiveFlow(ReliableIpPacketsFlow flow, GatewayL3FlowBinding binding)
        {
            Flow = flow;
            Binding = binding;
        }

        public ReliableIpPacketsFlow Flow { get; }
        public GatewayL3FlowBinding Binding { get; }
    }

    private readonly record struct RouteEntry(uint FlowId, bool IsReply);

    private readonly FabricSession _session;
    private readonly GatewayL3Options _options;
    private readonly IGatewayL3Policy _policy;
    private readonly IGatewayL3PacketSink _sink;
    private readonly Dictionary<uint, ActiveFlow> _active = new();
    private readonly Dictionary<GatewayL3FiveTuple, RouteEntry> _routes = new();
    private readonly Dictionary<string, long> _counters = new(StringComparer.Ordinal);
    private int _roundRobinCursor;
    private bool _faulted;
    private string? _faultReason;

    public GatewayL3Adapter(FabricSession session, IGatewayL3Policy policy, IGatewayL3PacketSink sink,
        GatewayL3Options? options = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sink);
        _options = options ?? new GatewayL3Options();
        _options.Validate();
        _session = session;
        _policy = policy;
        _sink = sink;
        if (session.IsClosed)
        {
            _faulted = true;
            _faultReason = "session_closed";
        }
    }

    public GatewayL3Options Options => _options;
    public GatewayFlowAttachmentModel Model => GatewayFlowAttachmentModel.ReliableIpPacketsToTun;
    public bool IsFaulted => _faulted;
    public string? FaultReason => _faultReason;
    public int BoundFlowCount => _active.Count;

    public long GetCounter(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return _counters.TryGetValue(name, out long value) ? value : 0;
    }

    public IReadOnlyDictionary<string, long> GetCountersSnapshot() => new Dictionary<string, long>(_counters, StringComparer.Ordinal);

    /// <summary>Accepts one pending inbound ReliableIpPackets flow only after its binding passes the policy gate.</summary>
    public GatewayL3AcceptOutcome TryAcceptInboundFlow(uint flowId, GatewayL3FlowBinding binding,
        FlowReceiveParameters? receiveParameters = null, byte? priorityGranted = null)
    {
        if (_session.IsClosed)
        {
            MarkSessionClosed();
            return GatewayL3AcceptOutcome.Faulted;
        }
        if (_faulted) return GatewayL3AcceptOutcome.Faulted;
        CleanupClosedFlows();
        if (!_session.TryGetFlow(flowId, out Flow? candidate) || candidate is null || candidate.State != FlowPhase.AcceptPending)
            return GatewayL3AcceptOutcome.NotPending;
        if (candidate.Kind != FlowKind.ReliableIpPackets) return GatewayL3AcceptOutcome.WrongKind;
        if (binding is null || binding.Protocol != GatewayIpProtocol.Tcp)
            return RefusePending(flowId, GatewayL3AcceptOutcome.InvalidBinding, GatewayL3CounterNames.FlowOpenRefusedInvalid, Ts1ErrorCode.ParameterError);
        if (!_policy.IsAddressFamilyEnabled(binding.ClientAddress.AddressFamily) ||
            !_policy.IsClientAddressAllowed(binding.ClientAddress) ||
            !_policy.IsDestinationAllowed(binding.RemoteAddress, binding.Protocol))
            return RefusePending(flowId, GatewayL3AcceptOutcome.PolicyDenied, GatewayL3CounterNames.FlowOpenRefusedPolicy, Ts1ErrorCode.Policy);
        if (binding.ClientAddress.AddressFamily == AddressFamily.InterNetworkV6 &&
            !Ipv6MtuFits(candidate, receiveParameters))
            return RefusePending(flowId, GatewayL3AcceptOutcome.PolicyDenied, GatewayL3CounterNames.FlowOpenRefusedPolicy, Ts1ErrorCode.Policy);
        if (_active.Count >= _options.MaxBoundFlows || CountClientFlows(binding.ClientId) >= _options.MaxBoundFlowsPerClient)
            return RefusePending(flowId, GatewayL3AcceptOutcome.FlowLimit, GatewayL3CounterNames.FlowOpenRefusedLimit, Ts1ErrorCode.Limit);
        GatewayL3FiveTuple forward = binding.ForwardTuple;
        GatewayL3FiveTuple reply = binding.ReplyTuple;
        if (forward.Equals(reply) || _routes.ContainsKey(forward) || _routes.ContainsKey(reply))
            return RefusePending(flowId, GatewayL3AcceptOutcome.BindingConflict, GatewayL3CounterNames.FlowOpenRefusedConflict, Ts1ErrorCode.Busy);
        Flow accepted;
        try
        {
            accepted = _session.AcceptFlow(flowId, receiveParameters, priorityGranted);
        }
        catch (InvalidOperationException)
        {
            return GatewayL3AcceptOutcome.NotPending;
        }
        if (accepted is not ReliableIpPacketsFlow reliable)
        {
            accepted.Reset(Ts1ErrorCode.ParameterError);
            return GatewayL3AcceptOutcome.WrongKind;
        }
        _active.Add(flowId, new ActiveFlow(reliable, binding));
        _routes.Add(forward, new RouteEntry(flowId, false));
        _routes.Add(reply, new RouteEntry(flowId, true));
        AddCounter(GatewayL3CounterNames.FlowsAccepted);
        return GatewayL3AcceptOutcome.Accepted;
    }

    // An IPv6 flow is refused up front when either negotiated direction would be capped below the
    // IPv6 minimum MTU. This adapter never splits a packet and never silently carries IPv6 on a
    // link where 1280-byte packets cannot cross the configured MTU and TS1 receive symbol size.
    private bool Ipv6MtuFits(Flow candidate, FlowReceiveParameters? receiveParameters)
    {
        FlowReceiveParameters local = receiveParameters ?? candidate.LocalReceiveParameters;
        if (candidate.PeerReceiveParameters is not { } peer) return false;
        if (local.SymbolSize <= 0 || peer.SymbolSize <= 0) return false;
        return GatewayL3Mtu.SupportsIpv6(GatewayL3Mtu.EffectiveMtu(_options.Mtu, local.SymbolSize)) &&
               GatewayL3Mtu.SupportsIpv6(GatewayL3Mtu.EffectiveMtu(_options.Mtu, peer.SymbolSize));
    }

    /// <summary>Drains at most the configured number of ready packets from accepted flows to the sink.</summary>
    public async ValueTask<int> PumpAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_session.IsClosed)
        {
            MarkSessionClosed();
            return 0;
        }
        if (_faulted) return 0;
        CleanupClosedFlows();
        if (_active.Count == 0) return 0;
        uint[] ids = _active.Keys.ToArray();
        int start = _roundRobinCursor % ids.Length;
        _roundRobinCursor = (start + 1) % ids.Length;
        int delivered = 0;
        int budget = _options.MaxPacketsPerPump;
        for (int i = 0; i < ids.Length && budget > 0; i++)
        {
            uint flowId = ids[(start + i) % ids.Length];
            if (!_active.TryGetValue(flowId, out ActiveFlow? active)) continue;
            int perFlow = 0;
            while (budget > 0 && perFlow < _options.MaxPacketsPerFlowPerPump)
            {
                if (!active.Flow.TryReceivePacket(out byte[]? packet) || packet is null) break;
                budget--;
                perFlow++;
                if (await DeliverFlowPacketAsync(flowId, active, packet, cancellationToken).ConfigureAwait(false))
                    delivered++;
                if (_faulted || !_active.ContainsKey(flowId)) break;
            }
            if (_faulted) break;
        }
        CleanupClosedFlows();
        return delivered;
    }

    /// <summary>Sends one complete reply packet from the TUN into its owning flow. Never queues or retries.</summary>
    public GatewayL3RouteOutcome RouteFromTun(ReadOnlySpan<byte> packet)
    {
        if (_session.IsClosed)
        {
            MarkSessionClosed();
            AddCounter(GatewayL3CounterNames.IngressDropFaulted);
            return GatewayL3RouteOutcome.Faulted;
        }
        if (_faulted)
        {
            AddCounter(GatewayL3CounterNames.IngressDropFaulted);
            return GatewayL3RouteOutcome.Faulted;
        }
        if (!GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out _))
        {
            AddCounter(GatewayL3CounterNames.IngressDropMalformed);
            return GatewayL3RouteOutcome.DroppedMalformed;
        }
        GatewayL3FiveTuple tuple = new(info.SourceAddress, info.SourcePort, info.DestinationAddress, info.DestinationPort, info.Protocol);
        if (!_routes.TryGetValue(tuple, out RouteEntry route) || !route.IsReply ||
            !_active.TryGetValue(route.FlowId, out ActiveFlow? active))
        {
            AddCounter(GatewayL3CounterNames.IngressDropUnroutable);
            return GatewayL3RouteOutcome.DroppedUnroutable;
        }
        ReliableIpPacketsFlow flow = active.Flow;
        if (flow.State == FlowPhase.Closed)
        {
            CleanupClosedFlows();
            AddCounter(GatewayL3CounterNames.IngressDropClosed);
            return GatewayL3RouteOutcome.DroppedClosed;
        }
        if (flow.State != FlowPhase.Established || flow.PeerReceiveParameters is not FlowReceiveParameters peer)
        {
            AddCounter(GatewayL3CounterNames.IngressDropAdmission);
            return GatewayL3RouteOutcome.DroppedAdmission;
        }
        int limit = GatewayL3Mtu.EffectiveMtu(_options.Mtu, peer.SymbolSize);
        if (packet.Length > limit)
        {
            AddCounter(GatewayL3CounterNames.IngressDropTooLarge);
            return GatewayL3RouteOutcome.DroppedTooLarge;
        }
        if ((info.IsIpv6 && !GatewayL3Mtu.SupportsIpv6(limit)) ||
            !_policy.IsAddressFamilyEnabled(info.AddressFamily) ||
            !_policy.IsDestinationAllowed(info.SourceAddress, info.Protocol) ||
            !_policy.IsClientAddressAllowed(info.DestinationAddress))
        {
            AddCounter(GatewayL3CounterNames.IngressDropPolicy);
            return GatewayL3RouteOutcome.DroppedPolicy;
        }
        if (!flow.TrySendPacket(packet))
        {
            AddCounter(GatewayL3CounterNames.IngressDropAdmission);
            return GatewayL3RouteOutcome.DroppedAdmission;
        }
        AddCounter(GatewayL3CounterNames.L3PacketsOut);
        return GatewayL3RouteOutcome.Sent;
    }

    /// <summary>
    /// Requests the local FIN for an established flow once TS1 has no pending outbound reliable data.
    /// Draining still continues until both sides finish. Returns false while the request must wait.
    /// </summary>
    public bool FinishFlow(uint flowId)
    {
        if (_faulted || !_active.TryGetValue(flowId, out ActiveFlow? active) || active.Flow.State != FlowPhase.Established)
            return false;
        if (active.Flow.LocalFinSent) return true;
        active.Flow.Finish();
        return true;
    }

    /// <summary>Resets one active flow and immediately stops associating its tuples with packets.</summary>
    public bool ResetFlow(uint flowId, Ts1ErrorCode reason = Ts1ErrorCode.Cancelled)
    {
        if (_faulted || !_active.TryGetValue(flowId, out ActiveFlow? active)) return false;
        if (active.Flow.State != FlowPhase.Closed) active.Flow.Reset(reason);
        RemoveActive(flowId);
        AddCounter(GatewayL3CounterNames.FlowsResetByAdapter);
        return true;
    }

    /// <summary>Stops injection and resets all active flows. The adapter stays failed closed.</summary>
    public void FailClosed(Ts1ErrorCode reason = Ts1ErrorCode.CarrierLost)
    {
        if (_faulted) return;
        _faulted = true;
        _faultReason = "fail_closed";
        try
        {
            foreach (ActiveFlow active in _active.Values)
            {
                if (active.Flow.State == FlowPhase.Closed) continue;
                try { active.Flow.Reset(reason); }
                catch (InvalidOperationException) { }
            }
        }
        finally
        {
            _active.Clear();
            _routes.Clear();
            AddCounter(GatewayL3CounterNames.AdapterFailClosed);
        }
    }

    private async ValueTask<bool> DeliverFlowPacketAsync(uint flowId, ActiveFlow active, byte[] packet, CancellationToken cancellationToken)
    {
        if (!GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out _))
        {
            AddCounter(GatewayL3CounterNames.EgressDropMalformed);
            return false;
        }
        GatewayL3FlowBinding binding = active.Binding;
        if (info.Protocol != GatewayIpProtocol.Tcp ||
            !info.SourceAddress.Equals(binding.ClientAddress) ||
            !info.DestinationAddress.Equals(binding.RemoteAddress) ||
            info.SourcePort != binding.ClientPort || info.DestinationPort != binding.RemotePort)
        {
            AddCounter(GatewayL3CounterNames.EgressDropBindingMismatch);
            RejectBindingMismatch(flowId, active);
            return false;
        }
        if (!_policy.IsAddressFamilyEnabled(info.AddressFamily) ||
            !_policy.IsClientAddressAllowed(info.SourceAddress) ||
            !_policy.IsDestinationAllowed(info.DestinationAddress, info.Protocol))
        {
            AddCounter(GatewayL3CounterNames.EgressDropPolicy);
            return false;
        }
        int limit = GatewayL3Mtu.EffectiveMtu(_options.Mtu, active.Flow.LocalReceiveParameters.SymbolSize);
        if (packet.Length > limit)
        {
            AddCounter(GatewayL3CounterNames.EgressDropTooLarge);
            return false;
        }
        if (info.IsIpv6 && !GatewayL3Mtu.SupportsIpv6(limit))
        {
            AddCounter(GatewayL3CounterNames.EgressDropPolicy);
            return false;
        }
        try
        {
            await _sink.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            AddCounter(GatewayL3CounterNames.SinkWriteFailures);
            FailClosedCore(Ts1ErrorCode.CarrierLost, "sink_write_failed");
            throw;
        }
        AddCounter(GatewayL3CounterNames.L3PacketsIn);
        return true;
    }

    private void RejectBindingMismatch(uint flowId, ActiveFlow active)
    {
        if (active.Flow.State != FlowPhase.Closed)
        {
            try { active.Flow.Reset(Ts1ErrorCode.PacketEntryError); }
            catch (InvalidOperationException) { }
        }
        RemoveActive(flowId);
        AddCounter(GatewayL3CounterNames.FlowsResetByAdapter);
    }

    private GatewayL3AcceptOutcome RefusePending(uint flowId, GatewayL3AcceptOutcome outcome, string counter, Ts1ErrorCode reason)
    {
        AddCounter(counter);
        try { _session.RefuseFlow(flowId, reason); }
        catch (InvalidOperationException) { return GatewayL3AcceptOutcome.NotPending; }
        return outcome;
    }

    private int CountClientFlows(string clientId)
    {
        int count = 0;
        foreach (ActiveFlow active in _active.Values)
            if (string.Equals(active.Binding.ClientId, clientId, StringComparison.Ordinal)) count++;
        return count;
    }

    private void CleanupClosedFlows()
    {
        if (_active.Count == 0) return;
        foreach (uint flowId in _active.Keys.ToArray())
        {
            if (!_active.TryGetValue(flowId, out ActiveFlow? active) || active.Flow.State != FlowPhase.Closed) continue;
            bool normal = active.Flow.ClosedNormally;
            RemoveActive(flowId);
            AddCounter(normal ? GatewayL3CounterNames.FlowsClosedNormal : GatewayL3CounterNames.FlowsClosedError);
        }
    }

    private void RemoveActive(uint flowId)
    {
        if (!_active.TryGetValue(flowId, out ActiveFlow? active)) return;
        GatewayL3FiveTuple forward = active.Binding.ForwardTuple;
        GatewayL3FiveTuple reply = active.Binding.ReplyTuple;
        if (_routes.TryGetValue(forward, out RouteEntry forwardEntry) && forwardEntry.FlowId == flowId) _routes.Remove(forward);
        if (_routes.TryGetValue(reply, out RouteEntry replyEntry) && replyEntry.FlowId == flowId) _routes.Remove(reply);
        _active.Remove(flowId);
    }

    private void MarkSessionClosed()
    {
        if (_faulted) return;
        CleanupClosedFlows();
        int remaining = _active.Count;
        _faulted = true;
        _faultReason = "session_closed";
        _active.Clear();
        _routes.Clear();
        if (remaining > 0) AddCounter(GatewayL3CounterNames.FlowsClosedError, remaining);
        AddCounter(GatewayL3CounterNames.AdapterFailClosed);
    }

    private void FailClosedCore(Ts1ErrorCode reason, string faultReason)
    {
        if (_faulted) return;
        _faulted = true;
        _faultReason = faultReason;
        try
        {
            foreach (ActiveFlow active in _active.Values)
            {
                if (active.Flow.State == FlowPhase.Closed) continue;
                try { active.Flow.Reset(reason); }
                catch (InvalidOperationException) { }
            }
        }
        finally
        {
            _active.Clear();
            _routes.Clear();
            AddCounter(GatewayL3CounterNames.AdapterFailClosed);
        }
    }

    private void AddCounter(string name, long delta = 1)
        => _counters[name] = (_counters.TryGetValue(name, out long value) ? value : 0) + delta;
}
