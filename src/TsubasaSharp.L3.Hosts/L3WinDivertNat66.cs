using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Feasibility-spike ONLY: stateful ICMPv6 echo NAT66 with a destination allowlist over WinDivert's
/// NETWORK_FORWARD layer. The external source address comes from a routed NAT prefix (not a local adapter address).
/// Deliberately minimal: no TCP/UDP, no extension headers, no fragments, no IPv4, not wired into any gateway host or
/// L3WindowsGatewayBackend. It exists to prove on a real elevated Windows runner what WinDivert's forward layer can
/// and cannot do before a production design is chosen.
/// </summary>
internal sealed class L3WinDivertNat66Engine : IDisposable
{
    internal const string CaptureFilter = "ipv6 and icmpv6 and (icmpv6.Type == 128 or icmpv6.Type == 129)";

    private sealed class NatState
    {
        public required IPAddress LeaseAddress { get; init; }
        public required ushort OriginalId { get; init; }
        public required IPAddress Destination { get; init; }
        public required ushort ExternalId { get; init; }
    }

    private readonly object _gate = new();
    private readonly Dictionary<(IPAddress Lease, ushort Id, IPAddress Destination), NatState> _byLease = new();
    private readonly Dictionary<ushort, NatState> _byExternalId = new();
    private readonly ConcurrentQueue<string> _events = new();
    private readonly L3IpPrefix _pool;
    private readonly IPAddress _external;
    private readonly L3PolicyTable _policy;
    private readonly L3WinDivert _api;
    private readonly Thread _thread;
    private readonly byte[] _buffer = new byte[65535];
    private int _nextExternalId = 0x8000;
    private volatile bool _stopping;
    private long _captured;
    private long _sent;
    private long _dropped;

    public L3WinDivertNat66Engine(string winDivertDllDirectory, L3IpPrefix pool, IPAddress externalAddress, L3PolicyTable policy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(winDivertDllDirectory);
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(externalAddress);
        ArgumentNullException.ThrowIfNull(policy);
        if (pool.Network.AddressFamily != AddressFamily.InterNetworkV6 || externalAddress.AddressFamily != AddressFamily.InterNetworkV6)
            throw new ArgumentException("The NAT66 spike engine accepts IPv6 prefixes and addresses only.");
        _pool = pool;
        _external = externalAddress;
        _policy = policy;
        _api = new L3WinDivert(winDivertDllDirectory);
        try
        {
            _api.Open(CaptureFilter, L3WinDivert.LayerNetworkForward, 0, 0);
        }
        catch
        {
            _api.Dispose();
            throw;
        }
        _thread = new Thread(Loop) { IsBackground = true, Name = "tsl3-windivert-nat66-spike" };
        _thread.Start();
    }

    public long CapturedPackets => Interlocked.Read(ref _captured);
    public long SentPackets => Interlocked.Read(ref _sent);
    public long DroppedPackets => Interlocked.Read(ref _dropped);

    public int ActiveStateCount
    {
        get { lock (_gate) return _byLease.Count; }
    }

    public string[] EventsSnapshot() => _events.ToArray();

    public int ClearLease(IPAddress lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        List<(IPAddress Lease, ushort Id, IPAddress Destination)>? keys = null;
        lock (_gate)
        {
            foreach (var key in _byLease.Keys)
            {
                if (key.Lease.Equals(lease)) (keys ??= []).Add(key);
            }
            if (keys is null) return 0;
            foreach (var key in keys)
            {
                if (_byLease.Remove(key, out NatState? state)) _byExternalId.Remove(state.ExternalId);
            }
            return keys.Count;
        }
    }

    private void Loop()
    {
        while (!_stopping)
        {
            if (!_api.TryReceive(_buffer, out int length, out L3WinDivertAddress address, out int error))
            {
                if (_stopping) break;
                Record($"RECV_ERROR err={error}");
                if (error is 6 or 232 or 995 or 1168) break;
                Thread.Sleep(10);
                continue;
            }
            Interlocked.Increment(ref _captured);
            try
            {
                Process(_buffer, length, address);
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _dropped);
                Record($"PROCESS_ERROR {ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    private void Process(byte[] buffer, int length, L3WinDivertAddress address)
    {
        if (length < 48 || (buffer[0] >> 4) != 6 || buffer[6] != 58)
        {
            Drop("NON_ICMPV6_OR_TRUNCATED");
            return;
        }
        IPAddress source = new(buffer.AsSpan(8, 16));
        IPAddress destination = new(buffer.AsSpan(24, 16));
        byte type = buffer[40];
        ushort identifier = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(44, 2));
        Record($"CAPTURE type={type} src={source} dst={destination} id=0x{identifier:x4} ifIdx={address.IfIdx} subIfIdx={address.SubIfIdx} outbound={address.Outbound} loopback={address.Loopback} impostor={address.Impostor}");
        if (type == 128)
        {
            if (!_pool.Contains(source))
            {
                Drop($"DENY_SOURCE src={source} dst={destination}");
                return;
            }
            if (!PolicyAllowsIcmpv6(destination))
            {
                Drop($"DENY_ALLOWLIST src={source} dst={destination}");
                return;
            }
            NatState state = GetOrCreate(source, identifier, destination);
            byte[] packet = buffer.AsSpan(0, length).ToArray();
            _external.GetAddressBytes().CopyTo(packet, 8);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), state.ExternalId);
            WriteIcmpv6Checksum(packet);
            Send(packet, address, $"OUT_TRANSLATED src={_external} dst={destination} id=0x{state.ExternalId:x4} lease={source} original_id=0x{identifier:x4}");
            return;
        }
        if (type == 129)
        {
            if (!destination.Equals(_external))
            {
                Drop($"DENY_UNMATCHED_RETURN src={source} dst={destination}");
                return;
            }
            NatState? state;
            lock (_gate) _byExternalId.TryGetValue(identifier, out state);
            if (state is null || !state.Destination.Equals(source))
            {
                Drop($"DENY_NO_STATE src={source} dst={destination} id=0x{identifier:x4}");
                return;
            }
            byte[] packet = buffer.AsSpan(0, length).ToArray();
            state.LeaseAddress.GetAddressBytes().CopyTo(packet, 24);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), state.OriginalId);
            WriteIcmpv6Checksum(packet);
            Send(packet, address, $"IN_TRANSLATED src={source} dst={state.LeaseAddress} id=0x{state.OriginalId:x4} external_id=0x{identifier:x4}");
            return;
        }
        Drop($"UNEXPECTED_TYPE type={type}");
    }

    private bool PolicyAllowsIcmpv6(IPAddress destination)
    {
        if (L3SpecialAddresses.IsSpecial(destination)) return false;
        foreach (L3PolicyRule rule in _policy.Rules)
        {
            if (rule.Destination.Contains(destination) && (rule.Protocols & L3TransportProtocols.Icmpv6) != 0) return true;
        }
        return false;
    }

    private NatState GetOrCreate(IPAddress lease, ushort originalId, IPAddress destination)
    {
        lock (_gate)
        {
            var key = (lease, originalId, destination);
            if (_byLease.TryGetValue(key, out NatState? existing)) return existing;
            ushort externalId;
            int attempts = 0;
            do
            {
                externalId = (ushort)_nextExternalId;
                _nextExternalId = _nextExternalId >= 0xffff ? 0x8000 : _nextExternalId + 1;
                if (++attempts > 0x7fff) throw new InvalidOperationException("No external ICMPv6 identifier is free.");
            } while (_byExternalId.ContainsKey(externalId));
            var state = new NatState { LeaseAddress = lease, OriginalId = originalId, Destination = destination, ExternalId = externalId };
            _byLease.Add(key, state);
            _byExternalId.Add(externalId, state);
            return state;
        }
    }

    private void Send(byte[] packet, L3WinDivertAddress address, string description)
    {
        if (_api.TrySend(packet, packet.Length, ref address, out int error))
        {
            Interlocked.Increment(ref _sent);
            Record("SENT " + description);
        }
        else
        {
            Interlocked.Increment(ref _dropped);
            Record($"SEND_FAIL err={error} {description}");
        }
    }

    private void Drop(string reason)
    {
        Interlocked.Increment(ref _dropped);
        Record("DROPPED " + reason);
    }

    private void Record(string line) => _events.Enqueue(line);

    public void Dispose()
    {
        _stopping = true;
        _api.Shutdown(L3WinDivert.ShutdownBoth);
        _thread.Join(TimeSpan.FromSeconds(3));
        _api.Dispose();
    }

    /// <summary>Zeroes and rewrites the ICMPv6 checksum over the IPv6 pseudo-header and ICMPv6 message.</summary>
    internal static void WriteIcmpv6Checksum(byte[] packet)
    {
        if (packet.Length < 48 || (packet[0] >> 4) != 6 || packet[6] != 58) throw new ArgumentException("Not an IPv6 ICMPv6 packet.", nameof(packet));
        packet[42] = 0;
        packet[43] = 0;
        uint sum = ComputeFoldedSum(packet);
        ushort checksum = (ushort)~sum;
        packet[42] = (byte)(checksum >> 8);
        packet[43] = (byte)checksum;
    }

    internal static bool VerifyIcmpv6Checksum(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 48 || (packet[0] >> 4) != 6 || packet[6] != 58) return false;
        return (ushort)ComputeFoldedSum(packet.ToArray()) == 0xffff;
    }

    private static uint ComputeFoldedSum(byte[] packet)
    {
        uint sum = 0;
        AddWords(packet.AsSpan(8, 32), ref sum);
        AddUInt32((uint)(packet.Length - 40), ref sum);
        AddUInt32(58, ref sum);
        AddWords(packet.AsSpan(40), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return sum;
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
