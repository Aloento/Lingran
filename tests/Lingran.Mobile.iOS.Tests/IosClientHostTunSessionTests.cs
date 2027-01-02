using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Entry;
using Lingran.L3;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;
using Lingran.Mobile.iOS.Core;
using Xunit;
using Xunit.Sdk;

namespace Lingran.Mobile.iOS.Tests;

public sealed class IosClientHostTunSessionTests
{
    private static readonly IPAddress ClientV4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress RemoteV4 = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress ClientV6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress RemoteV6 = IPAddress.Parse("2001:db8:1::10");

    private static async Task WaitUntilAsync(Func<bool> predicate, string because, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!predicate())
        {
            if (DateTime.UtcNow > deadline) throw new XunitException("Timed out waiting for " + because + ".");
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Global_tunnel_applies_settings_runs_dual_stack_roundtrip_reasserts_and_stops()
    {
        var device = new TestPacketDevice(1400);
        var flows = new List<TestUdpFlow>();
        var dispatcher = new TestDispatcher
        {
            UdpFactory = (source, _, _) =>
            {
                var flow = new TestUdpFlow
                {
                    ReplyOnSend = source.AddressFamily == AddressFamily.InterNetwork ? [9, 8] : [6, 7],
                };
                lock (flows) flows.Add(flow);
                return ValueTask.FromResult<IEntryUdpFlow>(flow);
            },
        };
        MobileGlobalTunPlan plan = MobileGlobalTunPlan.Create(1400);
        var platform = new TestPlatform
        {
            GlobalHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device),
        };
        var session = new IosTunnelSession(platform);

        await session.StartAsync(() => new ClientHostTunClient(dispatcher, plan));
        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.Contains(IosTunnelSession.ClientHostRunningMessage, session.Status.Message);
        Assert.Equal(1, platform.GlobalEstablishCalls);
        Assert.Equal(0, platform.LegacyApplyCalls);
        Assert.Equal(0, platform.LegacyCreateCalls);
        Assert.Same(plan, platform.LastGlobalPlan);
        Assert.Equal(1400, platform.LastGlobalPlan!.Mtu);
        Assert.Equal(2, platform.LastGlobalPlan.Routes.Count);

        await device.EnqueueAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1, 2, 3, 4]));
        byte[] reply4 = await device.ReadWrittenAsync();
        Packets.AssertUdpReply(reply4, ipv6: false, RemoteV4, 5353, ClientV4, 53000, [9, 8]);
        await device.EnqueueAsync(Packets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, [5, 6, 7]));
        byte[] reply6 = await device.ReadWrittenAsync();
        Packets.AssertUdpReply(reply6, ipv6: true, RemoteV6, 53, ClientV6, 40000, [6, 7]);
        Assert.Equal(2, dispatcher.UdpCalls.Count);

        await session.ReassertAsync("path changed");
        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.Equal(1, platform.GlobalReassertCalls);
        Assert.Equal(0, platform.LegacyApplyCalls);
        Assert.Same(plan, platform.LastReassertPlan);

        await session.StopAsync("done");
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.Equal(1, device.DisposeCalls);
        Assert.True(platform.ClearCalls >= 1);
        Assert.False(platform.SettingsInstalled);
        Assert.Contains(false, platform.ReassertingValues);
        lock (flows) Assert.All(flows, flow => Assert.Equal(1, flow.DisposeCalls));
    }

    [Fact]
    public async Task Global_client_fault_cleans_up_settings_and_publishes_faulted_status()
    {
        var faultGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var device = new TestPacketDevice(1400)
        {
            ReadFault = new IOException("simulated ios tun read failure"),
            ReadFaultGate = faultGate.Task,
        };
        var platform = new TestPlatform { GlobalHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device) };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create()));
        await WaitUntilAsync(() => session.Status.Phase == IosTunnelPhase.Running, "session Running");

        faultGate.TrySetResult();
        await WaitUntilAsync(() => platform.LastStatus?.Phase == IosTunnelPhase.Faulted, "session Faulted");
        Assert.Contains("ClientHost TUN terminated", platform.LastStatus!.Message);
        Assert.Contains("simulated ios tun read failure", platform.LastStatus.Message);
        await WaitUntilAsync(() => device.DisposeCalls == 1 && platform.ClearCalls >= 1, "fault cleanup");
        Assert.False(platform.SettingsInstalled);
        await session.DisposeAsync();
    }

    [Fact]
    public async Task Fallback_notice_is_surfaced_when_the_existing_l3_client_is_used()
    {
        var platform = new TestPlatform();
        var session = new IosTunnelSession(platform);
        var client = new LegacyClient();
        await session.StartAsync(() => client, MobileDataPlaneResolver.ClientHostFallbackNotice);

        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.Contains(IosTunnelSession.RunningMessage, session.Status.Message);
        Assert.Contains("falling back to the configured L3 path", session.Status.Message);
        Assert.Equal(1, platform.LegacyApplyCalls);
        Assert.Equal(0, platform.GlobalEstablishCalls);
        Assert.NotNull(platform.LegacyDevice);

        await session.StopAsync("done");
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.Equal(1, platform.LegacyDevice!.DisposeCalls);
        Assert.Equal(1, platform.ClearCalls);
    }

    [Fact]
    public async Task Global_client_without_a_global_platform_fails_closed_and_clears_settings()
    {
        var platform = new LegacyOnlyPlatform();
        var session = new IosTunnelSession(platform);
        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            session.StartAsync(() => new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create())).AsTask());
        Assert.Contains("global TUN", error.Message);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
        Assert.Contains("global TUN", session.Status.Message);
        Assert.Equal(0, platform.ApplyCalls);
        Assert.Equal(0, platform.CreateCalls);
        Assert.True(platform.ClearCalls >= 1);
    }

    private sealed class TestPlatform : IIosTunnelPlatform, IClientHostTunPlatform
    {
        private readonly object _sync = new();
        private readonly List<IosTunnelStatus> _published = [];
        private readonly List<bool> _reasserting = [];
        private int _legacyApplyCalls, _clearCalls, _legacyCreateCalls, _globalEstablishCalls, _globalReassertCalls;
        public Func<MobileGlobalTunPlan, CancellationToken, ValueTask<IL3TunDevice>>? GlobalHandler { get; set; }
        public int LegacyApplyCalls => Volatile.Read(ref _legacyApplyCalls);
        public int ClearCalls => Volatile.Read(ref _clearCalls);
        public int LegacyCreateCalls => Volatile.Read(ref _legacyCreateCalls);
        public int GlobalEstablishCalls => Volatile.Read(ref _globalEstablishCalls);
        public int GlobalReassertCalls => Volatile.Read(ref _globalReassertCalls);
        public bool SettingsInstalled { get; private set; }
        public MobileGlobalTunPlan? LastGlobalPlan { get; private set; }
        public MobileGlobalTunPlan? LastReassertPlan { get; private set; }
        public TestPacketDevice? LegacyDevice { get; private set; }
        public IosTunnelStatus? LastStatus { get { lock (_sync) return _published.Count == 0 ? null : _published[^1]; } }
        public IReadOnlyList<bool> ReassertingValues { get { lock (_sync) return _reasserting.ToArray(); } }

        public ValueTask ApplySettingsAsync(IosTunnelPlan plan, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _legacyApplyCalls);
            SettingsInstalled = true;
            return ValueTask.CompletedTask;
        }

        public ValueTask ClearSettingsAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _clearCalls);
            SettingsInstalled = false;
            return ValueTask.CompletedTask;
        }

        public IL3TunDevice CreateTunnelDevice(IosTunnelPlan plan)
        {
            Interlocked.Increment(ref _legacyCreateCalls);
            LegacyDevice = new TestPacketDevice(plan.Mtu);
            return LegacyDevice;
        }

        public async ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _globalEstablishCalls);
            LastGlobalPlan = plan;
            if (GlobalHandler is null) throw new InvalidOperationException("No global TUN handler is configured.");
            IL3TunDevice device = await GlobalHandler(plan, cancellationToken).ConfigureAwait(false);
            SettingsInstalled = true;
            return device;
        }

        public ValueTask ReassertGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _globalReassertCalls);
            LastReassertPlan = plan;
            SettingsInstalled = true;
            return ValueTask.CompletedTask;
        }

        public void SetReasserting(bool reasserting)
        {
            lock (_sync) _reasserting.Add(reasserting);
        }

        public void Publish(IosTunnelStatus status)
        {
            lock (_sync) _published.Add(status);
        }
    }

    private sealed class LegacyOnlyPlatform : IIosTunnelPlatform
    {
        private int _applyCalls, _createCalls, _clearCalls;
        public int ApplyCalls => Volatile.Read(ref _applyCalls);
        public int CreateCalls => Volatile.Read(ref _createCalls);
        public int ClearCalls => Volatile.Read(ref _clearCalls);
        public ValueTask ApplySettingsAsync(IosTunnelPlan plan, CancellationToken cancellationToken) { Interlocked.Increment(ref _applyCalls); return ValueTask.CompletedTask; }
        public ValueTask ClearSettingsAsync(CancellationToken cancellationToken) { Interlocked.Increment(ref _clearCalls); return ValueTask.CompletedTask; }
        public IL3TunDevice CreateTunnelDevice(IosTunnelPlan plan) { Interlocked.Increment(ref _createCalls); throw new InvalidOperationException("Legacy device must not be created."); }
        public void SetReasserting(bool reasserting) { }
        public void Publish(IosTunnelStatus status) { }
    }

    private sealed class LegacyClient : IL3TunClient
    {
        private L3TunClientStatus _status = new(L3TunClientState.Ready, "ready");
        private IL3TunDevice? _device;
        public L3TunClientStatus Status => _status;
        public event Action<L3TunClientStatus>? StatusChanged;

        public async ValueTask StartAsync(Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun, CancellationToken cancellationToken = default)
        {
            var lease = new L3LeaseSnapshot(9, L3LeaseState.Reserved, L3AddressFamilies.All, 1360, 60,
                IPAddress.Parse("192.0.2.20"), IPAddress.Parse("2001:db8::20"), TimeSpan.Zero, TimeSpan.FromSeconds(10));
            _device = await establishTun(lease, cancellationToken).ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Running, "running"));
        }

        public async ValueTask StopAsync(CancellationToken cancellationToken = default)
        {
            IL3TunDevice? device = _device;
            _device = null;
            if (device is not null) await device.DisposeAsync().ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Stopped, "stopped"));
        }

        public ValueTask DisposeAsync() => StopAsync();
        private void Publish(L3TunClientStatus status) { _status = status; StatusChanged?.Invoke(status); }
    }

    private sealed class TestDispatcher : IClientHostTunDispatcher
    {
        private readonly object _lock = new();
        public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>>? UdpFactory { get; set; }
        public List<(IPEndPoint Source, IPEndPoint Destination)> UdpCalls { get; } = [];
        public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
        {
            lock (_lock) UdpCalls.Add((source, destination));
            return UdpFactory is null
                ? ValueTask.FromException<IEntryUdpFlow>(new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "UDP dispatch is unavailable in this test."))
                : UdpFactory(source, destination, cancellationToken);
        }
        public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<IEntryTcpFlow>(new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "TCP dispatch is unavailable in this test."));
        public ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<IEntryIcmpFlow>(new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "ICMP dispatch is unavailable in this test."));
    }

    private sealed class TestUdpFlow : IEntryUdpFlow
    {
        private readonly Channel<EntryDatagram?> _replies = Channel.CreateUnbounded<EntryDatagram?>();
        private readonly object _lock = new();
        private int _disposeCalls;
        public byte[]? ReplyOnSend { get; set; }
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);
        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_lock) _replies.Writer.TryWrite(new EntryDatagram((ReplyOnSend ?? []).ToArray()));
            return ValueTask.CompletedTask;
        }
        public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default) => _replies.Reader.ReadAsync(cancellationToken);
        public ValueTask DisposeAsync() { Interlocked.Exchange(ref _disposeCalls, 1); _replies.Writer.TryComplete(); return ValueTask.CompletedTask; }
    }

    private sealed class TestPacketDevice : IL3TunDevice
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>();
        private readonly CancellationTokenSource _disposeCts = new();
        private int _disposeCalls, _writeCalls;
        public TestPacketDevice(int mtu) => Mtu = mtu;
        public string Name => "ne-packet-tunnel";
        public int Mtu { get; }
        public Exception? ReadFault { get; set; }
        public Task? ReadFaultGate { get; set; }
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);
        public int WriteCalls => Volatile.Read(ref _writeCalls);
        public ValueTask EnqueueAsync(byte[] packet) => _inbound.Writer.WriteAsync(packet);
        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (ReadFault is { } fault)
            {
                try
                {
                    if (ReadFaultGate is { } gate) await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_disposeCts.IsCancellationRequested || cancellationToken.IsCancellationRequested) { return 0; }
                if (Volatile.Read(ref _disposeCalls) != 0) return 0;
                ReadFault = null;
                throw fault;
            }
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
            try
            {
                if (!await _inbound.Reader.WaitToReadAsync(linked.Token).ConfigureAwait(false)) return 0;
                if (!_inbound.Reader.TryRead(out byte[]? packet)) return 0;
                if (Volatile.Read(ref _disposeCalls) != 0) return 0;
                if (packet.Length > buffer.Length) throw new IOException("Packet does not fit the read buffer.");
                packet.CopyTo(buffer.Span);
                return packet.Length;
            }
            catch (OperationCanceledException) when (_disposeCts.IsCancellationRequested || cancellationToken.IsCancellationRequested) { return 0; }
            catch (ChannelClosedException) { return 0; }
        }
        public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            if (Volatile.Read(ref _disposeCalls) != 0) throw new ObjectDisposedException(nameof(TestPacketDevice));
            Interlocked.Increment(ref _writeCalls);
            await _outbound.Writer.WriteAsync(packet.ToArray(), cancellationToken).ConfigureAwait(false);
        }
        public async ValueTask<byte[]> ReadWrittenAsync(TimeSpan? timeout = null)
        {
            using var cts = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(5));
            return await _outbound.Reader.ReadAsync(cts.Token).ConfigureAwait(false);
        }
        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposeCalls, 1) == 0)
            {
                _disposeCts.Cancel();
                _inbound.Writer.TryComplete();
                _outbound.Writer.TryComplete();
            }
            return ValueTask.CompletedTask;
        }
    }

    private static class Packets
    {
        public static byte[] BuildIpv4Udp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload) =>
            BuildIpv4(17, source, destination, BuildUdp(source, sourcePort, destination, destinationPort, payload));
        public static byte[] BuildIpv6Udp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload) =>
            BuildIpv6(17, source, destination, BuildUdp(source, sourcePort, destination, destinationPort, payload));

        private static byte[] BuildUdp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload)
        {
            byte[] udp = new byte[8 + payload.Length];
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), (ushort)sourcePort);
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), (ushort)destinationPort);
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
            payload.CopyTo(udp.AsSpan(8));
            ushort checksum = TransportChecksum(source, destination, 17, udp);
            if (checksum == 0) checksum = 0xFFFF;
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6, 2), checksum);
            return udp;
        }

        private static byte[] BuildIpv4(byte protocol, IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
        {
            byte[] packet = new byte[20 + payload.Length];
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
            packet[8] = 64; packet[9] = protocol;
            source.GetAddressBytes().CopyTo(packet, 12); destination.GetAddressBytes().CopyTo(packet, 16);
            payload.CopyTo(packet.AsSpan(20));
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Checksum(packet.AsSpan(0, 20)));
            return packet;
        }

        private static byte[] BuildIpv6(byte nextHeader, IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
        {
            byte[] packet = new byte[40 + payload.Length];
            packet[0] = 0x60; packet[6] = nextHeader; packet[7] = 64;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
            source.GetAddressBytes().CopyTo(packet, 8); destination.GetAddressBytes().CopyTo(packet, 24);
            payload.CopyTo(packet.AsSpan(40));
            return packet;
        }

        public static void AssertUdpReply(ReadOnlySpan<byte> packet, bool ipv6, IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload)
        {
            int headerLength = ipv6 ? 40 : 20;
            if (packet.Length != headerLength + 8 + payload.Length) throw new XunitException("Reply length mismatch.");
            if (ipv6)
            {
                if ((packet[0] >> 4) != 6 || packet[6] != 17) throw new XunitException("IPv6 UDP header mismatch.");
                if (BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2)) != payload.Length + 8) throw new XunitException("IPv6 payload length mismatch.");
                if (!source.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(8, 16)) || !destination.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(24, 16))) throw new XunitException("IPv6 endpoints mismatch.");
            }
            else
            {
                if ((packet[0] >> 4) != 4 || packet[9] != 17) throw new XunitException("IPv4 UDP header mismatch.");
                if (Checksum(packet.Slice(0, 20)) != 0) throw new XunitException("IPv4 header checksum mismatch.");
                if (!source.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(12, 4)) || !destination.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(16, 4))) throw new XunitException("IPv4 endpoints mismatch.");
            }
            ReadOnlySpan<byte> udp = packet.Slice(headerLength);
            if (BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2)) != sourcePort || BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2)) != destinationPort) throw new XunitException("UDP ports mismatch.");
            if (TransportChecksum(source, destination, 17, udp) != 0) throw new XunitException("UDP checksum mismatch.");
            if (!payload.SequenceEqual(udp.Slice(8))) throw new XunitException("UDP payload mismatch.");
        }

        private static ushort Checksum(ReadOnlySpan<byte> data)
        {
            uint sum = AddWords(0, data);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        private static ushort TransportChecksum(IPAddress source, IPAddress destination, byte nextHeader, ReadOnlySpan<byte> data)
        {
            Span<byte> header = stackalloc byte[40];
            int length = 0;
            source.GetAddressBytes().CopyTo(header); length += source.GetAddressBytes().Length;
            destination.GetAddressBytes().CopyTo(header.Slice(length)); length += destination.GetAddressBytes().Length;
            if (source.AddressFamily == AddressFamily.InterNetwork)
            {
                header[length++] = 0; header[length++] = nextHeader;
                BinaryPrimitives.WriteUInt16BigEndian(header.Slice(length, 2), (ushort)data.Length); length += 2;
            }
            else
            {
                BinaryPrimitives.WriteUInt32BigEndian(header.Slice(length, 4), (uint)data.Length); length += 4;
                header[length++] = 0; header[length++] = 0; header[length++] = 0; header[length++] = nextHeader;
            }
            uint sum = AddWords(0, header.Slice(0, length));
            sum = AddWords(sum, data);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        private static uint AddWords(uint sum, ReadOnlySpan<byte> data)
        {
            int index = 0;
            for (; index + 1 < data.Length; index += 2) sum += (uint)((data[index] << 8) | data[index + 1]);
            if (index < data.Length) sum += (uint)(data[index] << 8);
            return sum;
        }
    }
}
