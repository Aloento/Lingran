using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Entry;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Windows;
using TunDevice = TsubasaSharp.Tun.ITunDevice;
using TunIpPacketParser = TsubasaSharp.Tun.Packets.IpPacketParser;
using TunParsedIpPacket = TsubasaSharp.Tun.Packets.ParsedIpPacket;

namespace TsubasaSharp.Tun.Host.Tests;

internal sealed class RecordingPlatformBackend : ITunPlatformBackend, ITunJournalAdapterScope
{
    public string PlatformId { get; set; } = "windows-tun";
    public List<PlatformTunPlan> Plans { get; } = [];
    public Dictionary<string, string> State { get; } = new(StringComparer.Ordinal);
    public List<string> WriteLog { get; } = [];
    public string? FailApplyKeyContains { get; set; }
    public string? FailRollbackKeyContains { get; set; }
    public int WriteCalls { get; private set; }
    private bool _failedApply;

    public bool OwnsJournal(PlatformTransactionJournal journal, string interfaceName) =>
        journal.Description.Contains(interfaceName, StringComparison.Ordinal);

    public ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Plans.Add(plan);
        var changes = ImmutableArray.CreateBuilder<PlatformResourceChange>();
        changes.Add(Change("test.interface.mtu", plan.Interface.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        changes.Add(Change("test.interface.address", plan.Interface.IPv4Address + "/32"));
        foreach (PlatformRouteRequirement route in plan.BypassRoutes.Where(static route => route.Prefix.IsIPv4))
            changes.Add(Change("test.route.bypass|" + route.Prefix, "bypass:" + route.Prefix));
        foreach (PlatformRouteRequirement route in plan.CaptureRoutes.Where(static route => route.Prefix.IsIPv4))
            changes.Add(Change("test.route.capture|" + route.Prefix, "capture:" + route.Prefix));
        return ValueTask.FromResult(new PlatformChangeSet
        {
            Description = "scripted plan for " + plan.Interface.Name,
            Changes = changes.ToImmutable(),
        });
    }

    public ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(State.TryGetValue(key.ToString(), out string? value) ? value : null);
    }

    public ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WriteCalls++;
        string name = key.ToString();
        WriteLog.Add((value is null ? "-" : "+") + name + "=" + value);
        if (value is null && FailRollbackKeyContains is { } rollback && name.Contains(rollback, StringComparison.Ordinal))
            throw new IOException("scripted rollback failure");
        if (value is not null && FailApplyKeyContains is { } apply && !_failedApply && name.Contains(apply, StringComparison.Ordinal))
        {
            _failedApply = true;
            throw new IOException("scripted apply failure");
        }
        if (value is null)
            State.Remove(name);
        else
            State[name] = value;
        return ValueTask.CompletedTask;
    }

    private static PlatformResourceChange Change(string name, string value) => new()
    {
        Key = new PlatformResourceKey("test", name),
        Value = value,
    };
}

internal sealed class FakeWintunDevice : TunDevice
{
    private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
    private int _disposed;

    public FakeWintunDevice(WindowsTunOpenOptions options)
    {
        Options = options;
        Name = options.InterfaceName!;
        Mtu = options.Mtu;
        MaxPacketBytes = options.Mtu + 40;
    }

    public WindowsTunOpenOptions Options { get; }
    public string Name { get; }
    public int Mtu { get; }
    public int MaxPacketBytes { get; }
    public bool Disposed => Volatile.Read(ref _disposed) != 0;
    public int WrittenPackets => _written.Reader.Count;

    public void Inject(byte[] packet) => _incoming.Writer.TryWrite(packet);

    public async ValueTask<TunParsedIpPacket> ReadPacketAsync(CancellationToken cancellationToken = default)
    {
        byte[] packet;
        try
        {
            packet = await _incoming.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException exception)
        {
            throw new IOException("The fake TUN device is closed.", exception);
        }
        return TunIpPacketParser.ParseSingle(packet);
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Disposed, this);
        cancellationToken.ThrowIfCancellationRequested();
        _written.Writer.TryWrite(packet.ToArray());
        return ValueTask.CompletedTask;
    }

    public async Task<byte[]> ReadWrittenAsync()
    {
        byte[] packet = await _written.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        return packet;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _incoming.Writer.TryComplete();
            _written.Writer.TryComplete();
        }
        return ValueTask.CompletedTask;
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
}

internal sealed class FakeEntryTcpFlow : IEntryTcpFlow
{
    private readonly Channel<byte[]> _clientToUpstream = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _upstreamToClient = Channel.CreateUnbounded<byte[]>();
    private byte[]? _pending;
    private int _pendingOffset;

    public bool Disposed { get; private set; }

    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _clientToUpstream.Writer.TryWrite(source.ToArray());
        return ValueTask.CompletedTask;
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        _clientToUpstream.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        while (_pending is null || _pendingOffset >= _pending.Length)
        {
            try
            {
                _pending = await _upstreamToClient.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
            _pendingOffset = 0;
            if (_pending.Length == 0)
                _pending = null;
        }
        int count = Math.Min(destination.Length, _pending.Length - _pendingOffset);
        _pending.AsSpan(_pendingOffset, count).CopyTo(destination.Span);
        _pendingOffset += count;
        return count;
    }

    public ValueTask WriteUpstreamAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _upstreamToClient.Writer.TryWrite(data.ToArray());
        return ValueTask.CompletedTask;
    }

    public async Task<byte[]> ReadClientAsync(int count, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            byte[] chunk = await _clientToUpstream.Reader.ReadAsync(cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            int take = Math.Min(count - offset, chunk.Length);
            chunk.AsSpan(0, take).CopyTo(buffer.AsSpan(offset));
            offset += take;
        }
        return buffer;
    }

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        _clientToUpstream.Writer.TryComplete();
        _upstreamToClient.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}

internal static class HostTestPackets
{
    public static readonly IPAddress ClientAddress = IPAddress.Parse("10.77.0.1");
    public static readonly IPAddress ServerAddress = IPAddress.Parse("203.0.113.10");
    public const int ClientPort = 40000;
    public const int ServerPort = 443;

    public static byte[] BuildClientPacket(TcpFlags flags, uint sequence, uint acknowledgment, ReadOnlySpan<byte> payload = default) =>
        IpPacketWriter.BuildTcp(
            IpVersion.IPv4,
            TsubasaSharp.Client.Net.IpAddress.Parse("10.77.0.1"),
            ClientPort,
            TsubasaSharp.Client.Net.IpAddress.Parse("203.0.113.10"),
            ServerPort,
            sequence,
            acknowledgment,
            flags,
            payload: payload);

    public static void ParseTcp(byte[] packet, out ParsedIpPacket ip, out ParsedTcpSegment tcp)
    {
        Assert.True(IpPacketCodec.TryParse(packet, out ip, out PacketError ipError), "IP parse failed: " + ipError);
        Assert.True(TcpCodec.TryParse(packet, ip, out tcp, out PacketError tcpError), "TCP parse failed: " + tcpError);
    }

    public static WindowsTunHostOptions Options(
        RecordingPlatformBackend backend,
        FakeWintunDevice device,
        Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>>? openFlow = null,
        IPlatformJournalStore? store = null,
        string capture = "203.0.113.0/24",
        string relay = "198.51.100.10") =>
        new()
        {
            InterfaceName = "ts-tun-test",
            Mtu = 1500,
            Capture = TsubasaSharp.SplitTun.Routing.CaptureConfiguration.Split(IpPrefix.Parse(capture)),
            RelayEndpoints = [IPAddress.Parse(relay)],
            LocalInterfaces = [new TsubasaSharp.SplitTun.Protection.LocalInterface(IPAddress.Parse("192.168.1.20"), 24)],
            Backend = backend,
            OpenDevice = options => device,
            JournalStore = store,
            OpenTcpFlow = openFlow ?? (static (_, _, _) => ValueTask.FromResult<IEntryTcpFlow>(new FakeEntryTcpFlow())),
            TcpOptions = new TcpStack.VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
        };
}
