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
    L3PolicyTable Policy);

/// <summary>
/// Phase-2 stage A WinDivert data-plane engine. Outbound: captures pool-sourced packets at NETWORK_FORWARD, enforces
/// mandatory destination denies and the destination allowlist, translates ICMPv4/ICMPv6 echo source + identifier,
/// recomputes checksums and reinjects at the forward layer. Return: captures inbound packets to the external NAT
/// address(es) at NETWORK (before local delivery), de-translates established echo replies and forward-injects them
/// toward the TUN; unmatched inbound packets are re-injected unchanged so host services remain reachable.
/// Stage A handles ICMPv4/ICMPv6 echo only; TCP/UDP/ICMP errors/fragments/extensions are counted and dropped (pending
/// later stages) so they never leak untranslated. Must be started in an elevated process.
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

    private readonly L3WinDivertEngineOptions _options;
    private readonly L3WinDivert _forward;
    private readonly L3WinDivert _inbound;
    private readonly Thread _forwardThread;
    private readonly Thread _inboundThread;
    private readonly object _gate = new();
    private readonly Dictionary<(IPAddress Lease, bool Ipv6, ushort OriginalId, IPAddress Destination), IcmpMapping> _byLease = new();
    private readonly Dictionary<(bool Ipv6, ushort ExternalId), IcmpMapping> _byExternal = new();
    private readonly ConcurrentQueue<string> _events = new();
    private readonly Timer _sweepTimer;
    private readonly TimeSpan _icmpIdle = TimeSpan.FromSeconds(60);
    private readonly byte[] _forwardBuffer = new byte[65535];
    private readonly byte[] _inboundBuffer = new byte[65535];
    private int _nextExternalId = 0x8000;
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
        _options = options;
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
        Record($"ENGINE_OPEN forward_filter='{forwardFilter}' inbound_filter='{inboundFilter}'");
        _forwardThread = new Thread(ForwardLoop) { IsBackground = true, Name = "tsl3-windivert-forward" };
        _inboundThread = new Thread(InboundLoop) { IsBackground = true, Name = "tsl3-windivert-inbound" };
        _forwardThread.Start();
        _inboundThread.Start();
        _sweepTimer = new Timer(_ => Sweep(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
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

    public int ActiveMappings
    {
        get { lock (_gate) return _byLease.Count; }
    }

    public string[] EventsSnapshot() => _events.ToArray();

    internal static string BuildForwardFilter(L3WinDivertEngineOptions options)
    {
        var familyTerms = new List<string>();
        foreach (L3IpPrefix pool in options.PoolPrefixes)
        {
            if (pool.PrefixLength <= 0) continue;
            IPAddress last = LastAddress(pool);
            if (pool.Network.AddressFamily == AddressFamily.InterNetwork)
                familyTerms.Add($"(ip and ip.SrcAddr >= {pool.Network} and ip.SrcAddr <= {last})");
            else if (pool.Network.AddressFamily == AddressFamily.InterNetworkV6)
                familyTerms.Add($"(ipv6 and ipv6.SrcAddr >= {pool.Network} and ipv6.SrcAddr <= {last})");
        }
        if (familyTerms.Count == 0) return "false";
        return $"ifIdx == {options.EgressInterfaceIndex} and !impostor and (" + string.Join(" or ", familyTerms) + ")";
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
            List<(IPAddress Lease, bool Ipv6, ushort OriginalId, IPAddress Destination)>? keys = null;
            foreach (var key in _byLease.Keys)
            {
                bool match = (hasV4 && !key.Ipv6 && ipv4 is not null && key.Lease.Equals(ipv4))
                    || (hasV6 && key.Ipv6 && ipv6 is not null && key.Lease.Equals(ipv6));
                if (match) (keys ??= []).Add(key);
            }
            if (keys is null) return true;
            foreach (var key in keys)
            {
                if (_byLease.Remove(key, out IcmpMapping? mapping)) _byExternal.Remove((mapping.Ipv6, mapping.ExternalId));
            }
            removed = keys.Count;
            return _byLease.Keys.All(k => !((hasV4 && !k.Ipv6 && ipv4 is not null && k.Lease.Equals(ipv4))
                || (hasV6 && k.Ipv6 && ipv6 is not null && k.Lease.Equals(ipv6))));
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

    private void ProcessForward(byte[] buffer, int length, L3WinDivertAddress address)
    {
        if (address.Impostor)
        {
            Interlocked.Increment(ref _droppedForward);
            SetFault("Self-capture detected on the WinDivert forward handle (impostor packet).");
            return;
        }
        if (!TryParseIcmp(buffer, length, out bool ipv6, out IPAddress source, out IPAddress destination, out int icmpOffset, out byte icmpType, out ushort icmpId))
        {
            DropForward("UNSUPPORTED_OR_MALFORMED_OR_FRAGMENT " + length);
            return;
        }
        if (!_options.PoolPrefixes.Any(p => p.Network.AddressFamily == source.AddressFamily && p.Contains(source)))
        {
            DropForward($"SOURCE_NOT_IN_POOL {source}");
            return;
        }
        if (IsMandatoryDenied(destination))
        {
            DropForward($"DENY_MANDATORY dst={destination}");
            return;
        }
        if (!PolicyAllowsIcmp(destination, ipv6))
        {
            DropForward($"DENY_ALLOWLIST dst={destination}");
            return;
        }
        bool request = ipv6 ? icmpType == 128 : icmpType == 8;
        if (!request)
        {
            DropForward($"ICMP_TYPE_NOT_ECHO_REQUEST type={icmpType}");
            return;
        }
        IPAddress? external = ipv6 ? _options.ExternalV6 : _options.ExternalV4;
        if (external is null)
        {
            DropForward($"NO_EXTERNAL_ADDRESS ipv6={ipv6}");
            return;
        }
        IcmpMapping mapping = GetOrCreate(source, ipv6, icmpId, destination);
        byte[] packet = buffer.AsSpan(0, length).ToArray();
        external.GetAddressBytes().CopyTo(packet, ipv6 ? 8 : 12);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 4, 2), mapping.ExternalId);
        if (ipv6) WriteIcmpv6Checksum(packet, icmpOffset);
        else WriteIcmpv4Checksums(packet, icmpOffset);
        if (_forward.TrySend(packet, packet.Length, ref address, out int sendError))
        {
            Interlocked.Increment(ref _sentForward);
            Record($"FORWARD_TRANSLATED src={external} dst={destination} id=0x{mapping.ExternalId:x4} lease={source} original_id=0x{icmpId:x4}");
        }
        else
        {
            DropForward($"SEND_FAIL err={sendError} src={source} dst={destination}");
        }
    }

    private void ProcessInbound(byte[] buffer, int length, L3WinDivertAddress address)
    {
        if (address.Impostor)
        {
            Interlocked.Increment(ref _rejectedInbound);
            SetFault("Self-capture detected on the WinDivert inbound handle (impostor packet).");
            return;
        }
        if (!TryParseIcmp(buffer, length, out bool ipv6, out IPAddress source, out IPAddress destination, out int icmpOffset, out byte icmpType, out ushort icmpId))
        {
            ReinjectInboundUnchanged(buffer, length, address, "NOT_ICMP");
            return;
        }
        IPAddress? external = ipv6 ? _options.ExternalV6 : _options.ExternalV4;
        bool reply = ipv6 ? icmpType == 129 : icmpType == 0;
        IcmpMapping? mapping = null;
        if (external is not null && destination.Equals(external) && reply)
        {
            lock (_gate) _byExternal.TryGetValue((ipv6, icmpId), out mapping);
        }
        if (mapping is null || !mapping.Ipv6.Equals(ipv6) || !mapping.Destination.Equals(source))
        {
            // Unmatched inbound traffic (including TCP/UDP and ICMP to host services) must still reach the local stack.
            ReinjectInboundUnchanged(buffer, length, address, reply ? "NO_NAT_MATCH" : $"HOST_TRAFFIC type={icmpType}");
            return;
        }
        byte[] packet = buffer.AsSpan(0, length).ToArray();
        mapping.Lease.GetAddressBytes().CopyTo(packet, ipv6 ? 24 : 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 4, 2), mapping.OriginalId);
        if (ipv6) WriteIcmpv6Checksum(packet, icmpOffset);
        else WriteIcmpv4Checksums(packet, icmpOffset);
        L3WinDivertAddress forwardAddress = ForwardSendAddress(_options.TunInterfaceIndex, ipv6);
        if (_forward.TrySend(packet, packet.Length, ref forwardAddress, out int sendError))
        {
            Interlocked.Increment(ref _returnedToTun);
            lock (_gate) mapping.LastSeenTicks = Environment.TickCount64;
            Record($"RETURN_TRANSLATED src={source} dst={mapping.Lease} id=0x{mapping.OriginalId:x4} external_id=0x{icmpId:x4}");
        }
        else
        {
            Interlocked.Increment(ref _rejectedInbound);
            Record($"RETURN_SEND_FAIL err={sendError} src={source} dst={mapping.Lease}");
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

    internal static L3WinDivertAddress ForwardSendAddress(uint tunIndex, bool ipv6)
    {
        uint flags = (1u << 17);
        if (ipv6) flags |= 1u << 20;
        return new L3WinDivertAddress { Flags = flags, IfIdx = tunIndex, SubIfIdx = 0 };
    }

    private bool IsMandatoryDenied(IPAddress destination) => IsMandatoryDeniedCore(_options, destination);

    private bool PolicyAllowsIcmp(IPAddress destination, bool ipv6) => PolicyAllowsIcmpCore(_options, destination, ipv6);

    internal static bool IsMandatoryDeniedCore(L3WinDivertEngineOptions options, IPAddress destination)
    {
        if (L3SpecialAddresses.IsSpecial(destination)) return true;
        if (options.PoolPrefixes.Any(p => p.Contains(destination))) return true;
        return options.MandatoryDenyDestinations.Contains(destination);
    }

    internal static bool PolicyAllowsIcmpCore(L3WinDivertEngineOptions options, IPAddress destination, bool ipv6)
    {
        L3TransportProtocols protocol = ipv6 ? L3TransportProtocols.Icmpv6 : L3TransportProtocols.Icmp;
        foreach (L3PolicyRule rule in options.Policy.Rules)
        {
            if (rule.Destination.Contains(destination) && (rule.Protocols & protocol) != 0) return true;
        }
        return false;
    }

    private IcmpMapping GetOrCreate(IPAddress lease, bool ipv6, ushort originalId, IPAddress destination)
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

    private void Sweep()
    {
        long now = Environment.TickCount64;
        long idleMs = (long)_icmpIdle.TotalMilliseconds;
        lock (_gate)
        {
            List<(IPAddress Lease, bool Ipv6, ushort OriginalId, IPAddress Destination)>? expired = null;
            foreach (var pair in _byLease)
            {
                if (now - pair.Value.LastSeenTicks > idleMs) (expired ??= []).Add(pair.Key);
            }
            if (expired is null) return;
            foreach (var key in expired)
            {
                if (_byLease.Remove(key, out IcmpMapping? mapping)) _byExternal.Remove((mapping.Ipv6, mapping.ExternalId));
            }
            Interlocked.Add(ref _expired, expired.Count);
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

    internal static bool TryParseIcmp(byte[] buffer, int length, out bool ipv6, out IPAddress source, out IPAddress destination, out int icmpOffset, out byte icmpType, out ushort icmpId)
    {
        ipv6 = false; source = IPAddress.None; destination = IPAddress.None; icmpOffset = 0; icmpType = 0; icmpId = 0;
        if (length < 28) return false;
        int version = buffer[0] >> 4;
        if (version == 4)
        {
            int ihl = (buffer[0] & 0x0f) * 4;
            if (ihl < 20 || length < ihl + 8) return false;
            int total = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(2, 2));
            if (total < ihl + 8 || total > length) return false;
            ushort frag = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(6, 2));
            if ((frag & 0x3fff) != 0) return false; // MF or fragment offset: stage A drops fragments
            if (buffer[9] != 1) return false;
            if (buffer[ihl] != 8 && buffer[ihl] != 0) return false;
            source = new IPAddress(buffer.AsSpan(12, 4));
            destination = new IPAddress(buffer.AsSpan(16, 4));
            icmpOffset = ihl;
            icmpType = buffer[ihl];
            icmpId = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(ihl + 4, 2));
            return true;
        }
        if (version == 6)
        {
            if (length < 48) return false;
            int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(4, 2));
            if (payloadLength + 40 > length || payloadLength < 8) return false;
            if (buffer[6] != 58) return false; // stage A: no extension headers
            if (buffer[40] != 128 && buffer[40] != 129) return false;
            ipv6 = true;
            source = new IPAddress(buffer.AsSpan(8, 16));
            destination = new IPAddress(buffer.AsSpan(24, 16));
            icmpOffset = 40;
            icmpType = buffer[40];
            icmpId = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(44, 2));
            return true;
        }
        return false;
    }

    internal static void WriteIcmpv4Checksums(byte[] packet, int icmpOffset)
    {
        int ihl = icmpOffset;
        packet[10] = 0; packet[11] = 0;
        ushort headerChecksum = Fold(packet.AsSpan(0, ihl));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), headerChecksum);
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2));
        packet[icmpOffset + 2] = 0; packet[icmpOffset + 3] = 0;
        ushort icmpChecksum = Fold(packet.AsSpan(icmpOffset, total - icmpOffset));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 2, 2), icmpChecksum);
    }

    internal static void WriteIcmpv6Checksum(byte[] packet, int icmpOffset)
    {
        int total = 40 + BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        packet[icmpOffset + 2] = 0; packet[icmpOffset + 3] = 0;
        uint sum = 0;
        AddWords(packet.AsSpan(8, 32), ref sum);
        AddUInt32((uint)(total - 40), ref sum);
        AddUInt32(58, ref sum);
        AddWords(packet.AsSpan(icmpOffset, total - icmpOffset), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        ushort checksum = (ushort)~sum;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 2, 2), checksum);
    }

    internal static bool VerifyIcmpv6Checksum(byte[] packet, int icmpOffset)
    {
        int total = 40 + BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        uint sum = 0;
        AddWords(packet.AsSpan(8, 32), ref sum);
        AddUInt32((uint)(total - 40), ref sum);
        AddUInt32(58, ref sum);
        AddWords(packet.AsSpan(icmpOffset, total - icmpOffset), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)sum == 0xffff;
    }

    internal static bool VerifyIcmpv4Checksums(byte[] packet, int icmpOffset)
    {
        if (Fold(packet.AsSpan(0, icmpOffset)) != 0) return false;
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2));
        return Fold(packet.AsSpan(icmpOffset, total - icmpOffset)) == 0;
    }

    private static ushort Fold(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        AddWords(data, ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void AddWords(ReadOnlySpan<byte> data, ref uint sum)
    {
        int i = 0;
        for (; i + 1 < data.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
        if (i < data.Length) sum += (uint)data[i] << 8;
    }

    private static void AddUInt32(uint value, ref uint sum)
    {
        sum += value >> 16;
        sum += value & 0xffff;
    }
}
