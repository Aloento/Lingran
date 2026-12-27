using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Tun;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.TunnelHost.Tests;

public sealed class RawIpTunnelHostReconnectTests
{
    private static readonly byte[] Ipv4Packet = [0x45, 0, 0, 20, 0, 0, 0, 0, 64, 253, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];

    private sealed class FakeTunDevice : ITunDevice, IBlockingTunReader, IBlockingTunWriter
    {
        private readonly BlockingCollection<byte[]> _read = new();
        private readonly BlockingCollection<byte[]> _written = new();
        private int _disposeCalls;
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);
        public string? InterfaceName => null;

        public void EnqueueRead(byte[] packet) => _read.Add(packet);

        public int ReadPacketBlocking(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                byte[] packet = _read.Take(cancellationToken);
                packet.CopyTo(buffer);
                return packet.Length;
            }
            catch (OperationCanceledException)
            {
                return 0;
            }
            catch (InvalidOperationException)
            {
                return 0;
            }
        }

        public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(ReadPacketBlocking(buffer, cancellationToken));

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            try
            {
                _written.Add(packet.ToArray());
            }
            catch (InvalidOperationException)
            {
            }
            return ValueTask.CompletedTask;
        }

        public bool TryWritePacketBlocking(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            try
            {
                _written.Add(packet.ToArray());
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        public bool TryTakeWritten(int timeoutMs, out byte[] packet) => _written.TryTake(out packet!, timeoutMs);

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCalls);
            _read.CompleteAdding();
            try { _written.CompleteAdding(); } catch (ObjectDisposedException) { }
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeRecoveringTransport : IRawIpTransport, IRawIpTransportRecovery, IRawIpTransportRelayMonitor
    {
        private readonly object _sentGate = new();
        private readonly List<byte[]> _sent = new();
        private int _sendCalls;
        private int _reconnectCalls;
        private bool _answerIpv6Probe;
        public int EchoRequestsSeen;
        public int RepliesBuilt;

        public bool IsEstablished => true;
        public volatile bool FailSends;
        public bool AnswerIpv6Probe { get => Volatile.Read(ref _answerIpv6Probe); set => Volatile.Write(ref _answerIpv6Probe, value); }
        public Func<CancellationToken, Task<RawIpTransportReconnectResult>>? OnReconnect { get; set; }
        public IReadOnlyList<IPAddress>? NextRelayChange { get; set; }
        public int ReconnectCalls => Volatile.Read(ref _reconnectCalls);
        public int SendCalls => Volatile.Read(ref _sendCalls);
        public event Action<RawIpDatagram>? DatagramReceived;

        public byte[][] Sent
        {
            get { lock (_sentGate) return _sent.ToArray(); }
        }

        public Task SendAsync(ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _sendCalls);
            if (FailSends) throw new IOException("transport down");
            byte[] packet = rawIp.ToArray();
            lock (_sentGate) _sent.Add(packet);
            if (AnswerIpv6Probe && packet.Length >= 48 && (packet[0] >> 4) == 6 && packet[6] == 58 && packet[40] == 128)
            {
                Interlocked.Increment(ref EchoRequestsSeen);
                byte[]? reply = BuildIcmpv6EchoReply(packet);
                if (reply is not null)
                {
                    Interlocked.Increment(ref RepliesBuilt);
                    var source = new IPAddress(reply.AsSpan(8, 16));
                    var destination = new IPAddress(reply.AsSpan(24, 16));
                    DatagramReceived?.Invoke(new RawIpDatagram(source, destination, reply));
                }
            }
            return Task.CompletedTask;
        }

        public Task<RawIpTransportReconnectResult> ReconnectAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _reconnectCalls);
            cancellationToken.ThrowIfCancellationRequested();
            return OnReconnect is not null
                ? OnReconnect(cancellationToken)
                : Task.FromResult(new RawIpTransportReconnectResult());
        }

        public Task<IReadOnlyList<IPAddress>?> GetChangedRelayAddressesAsync(CancellationToken cancellationToken)
        {
            IReadOnlyList<IPAddress>? change = NextRelayChange;
            NextRelayChange = null;
            return Task.FromResult(change);
        }

        public void Receive(RawIpDatagram datagram) => DatagramReceived?.Invoke(datagram);

        private static byte[]? BuildIcmpv6EchoReply(byte[] request)
        {
            if ((request[0] >> 4) != 6 || request[6] != 58 || request[40] != 128) return null;
            int payloadLength = (request[4] << 8) | request[5];
            if (payloadLength != request.Length - 40) return null;
            byte[] reply = (byte[])request.Clone();
            request.AsSpan(8, 16).CopyTo(reply.AsSpan(24, 16));
            request.AsSpan(24, 16).CopyTo(reply.AsSpan(8, 16));
            reply[40] = 129;
            reply[42] = 0;
            reply[43] = 0;
            int sum = 0;
            // Sum only the IPv6 source and destination addresses (bytes 8..39), not the
            // IPv6 header, as the pseudo-header requires.
            for (int i = 8; i < 40; i += 2) sum += (reply[i] << 8) | reply[i + 1];
            sum += (payloadLength >> 16) & 0xFFFF;
            sum += payloadLength & 0xFFFF;
            sum += 58;
            for (int i = 40; i < reply.Length; i += 2) sum += (reply[i] << 8) | (i + 1 < reply.Length ? reply[i + 1] : 0);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            ushort checksum = (ushort)~(sum & 0xFFFF);
            reply[42] = (byte)(checksum >> 8);
            reply[43] = (byte)checksum;
            return reply;
        }
    }

    private sealed class StrictSnapshotPlatform : ITunnelPlatform
    {
        private readonly object _gate = new();
        private readonly Dictionary<int, TunnelPlatformRequest> _snapshots = new();
        private int _nextSnapshot;
        private int _captures;
        private int _applies;
        private int _restores;

        public string Id => "strict-platform";
        public int Captures => Volatile.Read(ref _captures);
        public int Applies => Volatile.Read(ref _applies);
        public int Restores => Volatile.Read(ref _restores);

        public TunnelPlatformRequest[] CaptureRequests
        {
            get { lock (_gate) return _captureRequests.ToArray(); }
        }
        private readonly List<TunnelPlatformRequest> _captureRequests = new();

        public ValueTask<TunnelPlatformSnapshot> CaptureAsync(TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int id;
            lock (_gate)
            {
                id = ++_nextSnapshot;
                _snapshots[id] = request;
                _captureRequests.Add(request);
            }
            Interlocked.Increment(ref _captures);
            JsonElement state = JsonDocument.Parse("{\"id\":" + id + "}").RootElement.Clone();
            return ValueTask.FromResult(new TunnelPlatformSnapshot
            {
                PlatformId = Id,
                InterfaceName = request.InterfaceName,
                OriginalState = state,
            });
        }

        public ValueTask ApplyAsync(TunnelPlatformSnapshot original, TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Validate(original, request);
            Interlocked.Increment(ref _applies);
            return ValueTask.CompletedTask;
        }

        public ValueTask RestoreAsync(TunnelPlatformSnapshot original, TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Validate(original, request);
            Interlocked.Increment(ref _restores);
            return ValueTask.CompletedTask;
        }

        private void Validate(TunnelPlatformSnapshot original, TunnelPlatformRequest request)
        {
            TunnelPlatformRequest? captured = null;
            lock (_gate)
            {
                _snapshots.TryGetValue(original.OriginalState.GetProperty("id").GetInt32(), out captured);
            }
            if (captured is null
                || captured.InterfaceName != request.InterfaceName
                || captured.TunnelAddress != request.TunnelAddress
                || captured.PrefixLength != request.PrefixLength
                || captured.EnableIpv6 != request.EnableIpv6
                || captured.BlockIpv6 != request.BlockIpv6
                || captured.Ipv6TunnelAddress != request.Ipv6TunnelAddress
                || captured.Ipv6PrefixLength != request.Ipv6PrefixLength
                || captured.Mtu != request.Mtu
                || !captured.DnsServers.SequenceEqual(request.DnsServers)
                || !captured.BypassAddresses.SequenceEqual(request.BypassAddresses)
                || !captured.Routes.SequenceEqual(request.Routes))
                throw new TunnelPlatformException(Id, "snapshot was captured for a different request");
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string what, int timeoutMs = 8000, Func<string>? diagnostics = null)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new Xunit.Sdk.XunitException("Timed out waiting for " + what + (diagnostics is null ? "" : " (" + diagnostics() + ")"));
            await Task.Delay(15);
        }
    }

    private static RawIpTunnelHostOptions CreateOptions(
        TempFolder temp, ITunnelPlatform platform, FakeTunDevice device, TunnelIpv6Policy ipv6 = TunnelIpv6Policy.Off,
        int maxAttempts = 0, int initialDelayMs = 15, int maxDelayMs = 40, int healthMs = 5000,
        IReadOnlyList<IPAddress>? bypass = null, IReadOnlyList<IPAddress>? dns = null, IReadOnlyList<TunnelCidr>? routes = null) => new()
    {
        JournalPath = temp.JournalPath,
        Platform = platform,
        DeviceFactory = _ => device,
        Ipv6Policy = ipv6,
        Ipv6ProbeTimeout = TimeSpan.FromMilliseconds(80),
        Ipv6ProbeAttempts = 1,
        DnsServers = dns ?? [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("9.9.9.9")],
        BypassAddresses = bypass ?? Array.Empty<IPAddress>(),
        Routes = routes ?? Array.Empty<TunnelCidr>(),
        Reconnect = new TunnelReconnectOptions
        {
            Enabled = true,
            InitialDelay = TimeSpan.FromMilliseconds(initialDelayMs),
            MaxDelay = TimeSpan.FromMilliseconds(maxDelayMs),
            AttemptTimeout = TimeSpan.FromSeconds(2),
            HealthCheckInterval = TimeSpan.FromMilliseconds(healthMs),
            MaxAttempts = maxAttempts,
        },
    };

    [Fact]
    public async Task Send_failure_reconnects_reapplies_network_and_resumes_pumps_without_reopening_tun()
    {
        using var temp = new TempFolder();
        var device = new FakeTunDevice();
        var platform = new FakeTunnelPlatform(temp.JournalPath);
        var transport = new FakeRecoveringTransport();
        IPAddress newRelay = IPAddress.Parse("198.51.100.20");
        transport.OnReconnect = _ =>
        {
            transport.FailSends = false;
            return Task.FromResult(new RawIpTransportReconnectResult { RelayAddresses = [newRelay] });
        };
        RawIpTunnelHostOptions options = CreateOptions(temp, platform, device, bypass: [IPAddress.Parse("203.0.113.10")]);
        await using var host = new RawIpTunnelHost(options, transport);
        try
        {
            await host.StartAsync();
            Assert.Equal(TunnelHostState.Running, host.State);
            Assert.True(File.Exists(temp.JournalPath));

            transport.FailSends = true;
            device.EnqueueRead(Ipv4Packet);
            await WaitUntilAsync(() => platform.CaptureCalls >= 2 && platform.ApplyCalls >= 2, "recovery apply and pump restart");
            await WaitUntilAsync(() => transport.ReconnectCalls == 1, "one reconnect");
            Assert.Equal(TunnelHostState.Running, host.State);
            Assert.Equal(2, platform.CaptureCalls);
            Assert.Equal(1, platform.RestoreCalls);
            Assert.Equal(0, device.DisposeCalls);
            Assert.Contains(newRelay, platform.LastCaptureRequest!.BypassAddresses);
            Assert.DoesNotContain(IPAddress.Parse("203.0.113.10"), platform.LastCaptureRequest!.BypassAddresses);
            Assert.True(File.Exists(temp.JournalPath));

            int sentBefore = transport.Sent.Length;
            device.EnqueueRead(Ipv4Packet);
            await WaitUntilAsync(() => transport.Sent.Length > sentBefore, "upload after recovery");
            Assert.Equal(Ipv4Packet, transport.Sent[^1]);
            transport.Receive(new RawIpDatagram(IPAddress.Parse("10.0.0.2"), IPAddress.Parse("10.0.0.1"), Ipv4Packet));
            Assert.True(device.TryTakeWritten(3000, out byte[] written));
            Assert.Equal(Ipv4Packet, written);
        }
        finally
        {
            await host.StopAsync();
        }
        Assert.Equal(TunnelHostState.Stopped, host.State);
        Assert.Equal(1, device.DisposeCalls);
        Assert.False(File.Exists(temp.JournalPath));
    }

    [Fact]
    public async Task Stop_cancels_recovery_backoff_promptly_and_restores_once()
    {
        using var temp = new TempFolder();
        var device = new FakeTunDevice();
        var platform = new FakeTunnelPlatform(temp.JournalPath);
        var transport = new FakeRecoveringTransport { FailSends = true };
        RawIpTunnelHostOptions options = CreateOptions(temp, platform, device, initialDelayMs: 60000, maxDelayMs: 60000);
        await using var host = new RawIpTunnelHost(options, transport);
        await host.StartAsync();
        device.EnqueueRead(Ipv4Packet);
        await WaitUntilAsync(() => transport.SendCalls >= 1, "failed upload");
        await Task.Delay(80);

        Task stop = host.StopAsync();
        Task finished = await Task.WhenAny(stop, Task.Delay(5000));
        Assert.Same(stop, finished);
        await stop;
        Assert.Equal(0, transport.ReconnectCalls);
        Assert.Equal(TunnelHostState.Stopped, host.State);
        Assert.Equal(1, device.DisposeCalls);
        Assert.False(File.Exists(temp.JournalPath));
        Assert.Equal(1, platform.RestoreCalls);
    }

    [Fact]
    public async Task Exhausted_reconnect_attempts_teardown_device_journal_and_move_to_degraded()
    {
        using var temp = new TempFolder();
        var device = new FakeTunDevice();
        var platform = new FakeTunnelPlatform(temp.JournalPath);
        var transport = new FakeRecoveringTransport { FailSends = true };
        transport.OnReconnect = _ => Task.FromException<RawIpTransportReconnectResult>(new IOException("still offline"));
        RawIpTunnelHostOptions options = CreateOptions(temp, platform, device, maxAttempts: 2);
        await using var host = new RawIpTunnelHost(options, transport);
        await host.StartAsync();
        device.EnqueueRead(Ipv4Packet);
        await WaitUntilAsync(() => host.State == TunnelHostState.Degraded, "degraded state after retries");
        Assert.Equal(2, transport.ReconnectCalls);
        Assert.Equal(TunnelHostErrorCode.DataPlaneExited, host.LastErrorCode);
        Assert.Equal(1, device.DisposeCalls);
        Assert.False(File.Exists(temp.JournalPath));
        Assert.Equal(1, platform.RestoreCalls);
        await host.StopAsync();
        Assert.Equal(TunnelHostState.Stopped, host.State);
    }

    [Fact]
    public async Task Relay_address_change_triggers_reconnect_and_repins_the_new_endpoint()
    {
        using var temp = new TempFolder();
        var device = new FakeTunDevice();
        var platform = new FakeTunnelPlatform(temp.JournalPath);
        var transport = new FakeRecoveringTransport();
        IPAddress oldRelay = IPAddress.Parse("203.0.113.10");
        IPAddress newRelay = IPAddress.Parse("203.0.113.20");
        transport.NextRelayChange = [newRelay];
        transport.OnReconnect = _ => Task.FromResult(new RawIpTransportReconnectResult { RelayAddresses = [newRelay] });
        RawIpTunnelHostOptions options = CreateOptions(temp, platform, device, healthMs: 25, bypass: [oldRelay]);
        await using var host = new RawIpTunnelHost(options, transport);
        await host.StartAsync();
        await WaitUntilAsync(() => platform.CaptureCalls >= 2 && transport.ReconnectCalls == 1, "roaming reconnect");
        Assert.Equal([newRelay], platform.LastCaptureRequest!.BypassAddresses);
        Assert.Equal(TunnelHostState.Running, host.State);
        await host.StopAsync();
        Assert.Equal(1, device.DisposeCalls);
        Assert.False(File.Exists(temp.JournalPath));
    }

    [Fact]
    public async Task Auto_ipv6_failure_recaptures_for_the_blocked_request_and_stays_journal_consistent()
    {
        using var temp = new TempFolder();
        var device = new FakeTunDevice();
        var platform = new StrictSnapshotPlatform();
        var transport = new FakeRecoveringTransport();
        RawIpTunnelHostOptions options = CreateOptions(temp, platform, device, TunnelIpv6Policy.Auto,
            dns: [IPAddress.Parse("192.0.2.53"), IPAddress.Parse("2001:db8::53")],
            bypass: [IPAddress.Parse("192.0.2.10"), IPAddress.Parse("2001:db8::10")],
            routes: [TunnelCidr.Parse("10.0.0.0/8"), TunnelCidr.Parse("2001:db8:10::/48")]);
        await using var host = new RawIpTunnelHost(options, transport);
        await host.StartAsync();
        Assert.Equal(TunnelHostState.Running, host.State);
        Assert.Equal(TunnelIpv6Status.Blocked, host.Ipv6Status);
        Assert.Equal(2, platform.Captures);
        Assert.Equal(2, platform.Applies);
        Assert.Equal(1, platform.Restores);
        TunnelPlatformRequest blocked = platform.CaptureRequests[1];
        Assert.True(blocked.BlockIpv6);
        Assert.Equal([IPAddress.Parse("192.0.2.53")], blocked.DnsServers);
        Assert.Equal([IPAddress.Parse("192.0.2.10")], blocked.BypassAddresses);
        Assert.Equal([TunnelCidr.Parse("10.0.0.0/8")], blocked.Routes);
        var store = new TunnelJournalStore(temp.JournalPath);
        TunnelJournal? journal = store.Read();
        Assert.NotNull(journal);
        Assert.True(journal!.Request.BlockIpv6);
        Assert.Equal([TunnelCidr.Parse("10.0.0.0/8")], journal.Request.Routes);
        await host.StopAsync();
        Assert.Equal(2, platform.Restores);
        Assert.False(File.Exists(temp.JournalPath));
        Assert.Equal(1, device.DisposeCalls);
    }

    [Fact]
    public async Task Reconnect_auto_ipv6_probe_failure_recaptures_blocked_state_without_marking_rollback_failed()
    {
        using var temp = new TempFolder();
        var device = new FakeTunDevice();
        var platform = new StrictSnapshotPlatform();
        var transport = new FakeRecoveringTransport { AnswerIpv6Probe = true };
        RawIpTunnelHostOptions options = CreateOptions(temp, platform, device, TunnelIpv6Policy.Auto,
            dns: [IPAddress.Parse("192.0.2.53"), IPAddress.Parse("2001:db8::53")],
            bypass: [IPAddress.Parse("192.0.2.10"), IPAddress.Parse("2001:db8::10")],
            routes: [TunnelCidr.Parse("10.0.0.0/8"), TunnelCidr.Parse("2001:db8:10::/48")]);
        transport.OnReconnect = _ =>
        {
            transport.FailSends = false;
            transport.AnswerIpv6Probe = false;
            return Task.FromResult(new RawIpTransportReconnectResult());
        };
        await using var host = new RawIpTunnelHost(options, transport);
        try
        {
            await host.StartAsync();
            Assert.True(transport.RepliesBuilt > 0, "probe reply was not built; requests seen=" + transport.EchoRequestsSeen);
            Assert.Equal(TunnelIpv6Status.Active, host.Ipv6Status);
            Assert.Equal(1, platform.Captures);
            transport.FailSends = true;
            device.EnqueueRead(Ipv4Packet);
            await WaitUntilAsync(() => platform.Captures >= 3 && host.Ipv6Status == TunnelIpv6Status.Blocked && host.State == TunnelHostState.Running, "blocked recovery", diagnostics: () => $"state={host.State} ipv6={host.Ipv6Status} errorCode={host.LastErrorCode} error={host.LastError} captures={platform.Captures} applies={platform.Applies} restores={platform.Restores}");
            Assert.Equal(3, platform.Captures);
            Assert.Equal(3, platform.Applies);
            Assert.Equal(2, platform.Restores);
            TunnelPlatformRequest blocked = platform.CaptureRequests[2];
            Assert.True(blocked.BlockIpv6);
            Assert.Equal([IPAddress.Parse("192.0.2.53")], blocked.DnsServers);
            Assert.Equal([IPAddress.Parse("192.0.2.10")], blocked.BypassAddresses);
            Assert.Equal([TunnelCidr.Parse("10.0.0.0/8")], blocked.Routes);
            TunnelJournal? journal = new TunnelJournalStore(temp.JournalPath).Read();
            Assert.NotNull(journal);
            Assert.True(journal!.Request.BlockIpv6);
        }
        finally
        {
            await host.StopAsync();
        }
        Assert.Equal(TunnelHostState.Stopped, host.State);
        Assert.Equal(3, platform.Restores);
        Assert.False(File.Exists(temp.JournalPath));
    }
}
