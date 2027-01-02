using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.Entry;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;

namespace Lingran.Tun.Host.Tests;

/// <summary>In-memory TUN device for exercising the shared pipeline and the proxy host without kernel devices.</summary>
internal sealed class ProxyFakeDevice : Lingran.Client.Net.ITunDevice
{
    private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
    private int _disposed;

    public ProxyFakeDevice(string? interfaceName = "ts-proxy-test") => InterfaceName = interfaceName;

    public string? InterfaceName { get; set; }
    public bool Disposed => Volatile.Read(ref _disposed) != 0;
    public int DisposeCount => Volatile.Read(ref _disposed);
    public int WrittenPackets => _written.Reader.Count;

    public void Inject(byte[] packet) => _incoming.Writer.TryWrite(packet);

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        byte[] packet;
        try
        {
            packet = await _incoming.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            return 0;
        }
        if (packet.Length > buffer.Length) return -1;
        packet.AsSpan().CopyTo(buffer.Span);
        return packet.Length;
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Disposed, this);
        _written.Writer.TryWrite(packet.ToArray());
        return ValueTask.CompletedTask;
    }

    public async Task<byte[]> ReadWrittenAsync(int timeoutMilliseconds = 5000)
    {
        byte[] packet = await _written.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(timeoutMilliseconds)).ConfigureAwait(false);
        return packet;
    }

    public async Task<byte[]> ReadWrittenAsync(CancellationToken cancellationToken) =>
        await _written.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    public bool TryReadWritten(out byte[] packet) => _written.Reader.TryRead(out packet!);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _incoming.Writer.TryComplete();
            _written.Writer.TryComplete();
        }
        return ValueTask.CompletedTask;
    }
}

/// <summary>Scripted dual-stack platform backend that records plans and route/address writes for assertions.</summary>
internal sealed class ProxyRecordingBackend : ITunPlatformBackend, ITunJournalAdapterScope
{
    public string PlatformId { get; set; } = "windows-tun";
    public List<PlatformTunPlan> Plans { get; } = [];
    public Dictionary<string, string> State { get; } = new(StringComparer.Ordinal);
    public List<string> WriteLog { get; } = [];
    public string? FailApplyKeyContains { get; set; }
    public string? FailRollbackKeyContains { get; set; }
    public Action<PlatformResourceKey, string?>? BeforeWrite { get; set; }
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
        changes.Add(Change("test.interface.address|ipv4", plan.Interface.IPv4Address + "/32"));
        if (plan.Interface.IPv6Address is { } ipv6)
            changes.Add(Change("test.interface.address|ipv6", ipv6 + "/128"));
        foreach (PlatformRouteRequirement route in plan.BypassRoutes)
            changes.Add(Change("test.route.bypass|" + route.Prefix, "bypass:" + route.Prefix));
        foreach (PlatformRouteRequirement route in plan.CaptureRoutes)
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
        BeforeWrite?.Invoke(key, value);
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

/// <summary>Scripted entry UDP flow that records sends, accepts pushed upstream replies and tracks disposal.</summary>
internal sealed class ProxyFakeUdpFlow : IEntryUdpFlow
{
    private readonly Channel<byte[]> _sent = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _replies = Channel.CreateUnbounded<byte[]>();
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _disposeCount;

    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public Task Disposed => _disposed.Task;
    public bool FailSends { get; set; }
    public bool FailReceives { get; set; }
    public TimeSpan ReceiveFailureDelay { get; set; }

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _disposeCount) != 0) throw new ObjectDisposedException(nameof(ProxyFakeUdpFlow));
        if (FailSends) throw new IOException("scripted send failure");
        _sent.Writer.TryWrite(datagram.ToArray());
        return ValueTask.CompletedTask;
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        if (FailReceives)
        {
            if (ReceiveFailureDelay > TimeSpan.Zero)
                await Task.Delay(ReceiveFailureDelay, cancellationToken).ConfigureAwait(false);
            throw new IOException("scripted receive failure");
        }
        try
        {
            byte[] payload = await _replies.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            return new EntryDatagram(payload);
        }
        catch (ChannelClosedException)
        {
            return null;
        }
    }

    public void PushReply(byte[] payload) => _replies.Writer.TryWrite(payload);

    public void CompleteReplies() => _replies.Writer.TryComplete();

    public async Task<byte[]> ReadSentAsync(int timeoutMilliseconds = 5000) =>
        await _sent.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(timeoutMilliseconds)).ConfigureAwait(false);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Increment(ref _disposeCount) == 1)
        {
            _sent.Writer.TryComplete();
            _replies.Writer.TryComplete();
            _disposed.TrySetResult();
        }
        return ValueTask.CompletedTask;
    }
}

/// <summary>Scripted entry ICMP flow with a pluggable echo body, payload recording and disposal tracking.</summary>
internal sealed class ProxyFakeIcmpFlow : IEntryIcmpFlow
{
    private readonly Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>?>> _echo;
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<byte[]> _echoPayloads = [];
    private int _disposeCount;

    public ProxyFakeIcmpFlow(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>?>>? echo = null) =>
        _echo = echo ?? EchoPayload;

    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public Task Disposed => _disposed.Task;
    public int EchoCalls => _echoPayloads.Count;

    public byte[][] EchoPayloads
    {
        get { lock (_echoPayloads) return _echoPayloads.ToArray(); }
    }

    private static ValueTask<ReadOnlyMemory<byte>?> EchoPayload(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<ReadOnlyMemory<byte>?>(payload.ToArray());
    }

    public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        lock (_echoPayloads) _echoPayloads.Add(payload.ToArray());
        return _echo(payload, cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Increment(ref _disposeCount) == 1) _disposed.TrySetResult();
        return ValueTask.CompletedTask;
    }
}

/// <summary>Flow opener harness shared by proxy host tests; records every opener call and streams created flows.</summary>
internal sealed class ProxyFlowHarness
{
    private readonly object _lock = new();
    private readonly Channel<FakeEntryTcpFlow> _tcpFlows = Channel.CreateUnbounded<FakeEntryTcpFlow>();
    private readonly Channel<ProxyFakeUdpFlow> _udpFlows = Channel.CreateUnbounded<ProxyFakeUdpFlow>();
    private readonly Channel<ProxyFakeIcmpFlow> _icmpFlows = Channel.CreateUnbounded<ProxyFakeIcmpFlow>();
    private readonly List<(IPEndPoint Source, IPEndPoint Destination)> _tcpOpens = [];
    private readonly List<(IPEndPoint Source, IPEndPoint Destination)> _udpOpens = [];
    private readonly List<(IPEndPoint Source, IPAddress Destination)> _icmpOpens = [];

    public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>>? OpenTcpOverride { get; set; }
    public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>>? OpenUdpOverride { get; set; }
    public Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>>? OpenIcmpOverride { get; set; }

    public (IPEndPoint Source, IPEndPoint Destination)[] TcpOpens { get { lock (_lock) return _tcpOpens.ToArray(); } }
    public (IPEndPoint Source, IPEndPoint Destination)[] UdpOpens { get { lock (_lock) return _udpOpens.ToArray(); } }
    public (IPEndPoint Source, IPAddress Destination)[] IcmpOpens { get { lock (_lock) return _icmpOpens.ToArray(); } }
    public int TotalOpenCalls { get { lock (_lock) return _tcpOpens.Count + _udpOpens.Count + _icmpOpens.Count; } }

    public async ValueTask<IEntryTcpFlow> OpenTcpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken)
    {
        lock (_lock) _tcpOpens.Add((source, destination));
        if (OpenTcpOverride is not null) return await OpenTcpOverride(source, destination, cancellationToken).ConfigureAwait(false);
        var flow = new FakeEntryTcpFlow();
        _tcpFlows.Writer.TryWrite(flow);
        return flow;
    }

    public async ValueTask<IEntryUdpFlow> OpenUdpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken)
    {
        lock (_lock) _udpOpens.Add((source, destination));
        if (OpenUdpOverride is not null) return await OpenUdpOverride(source, destination, cancellationToken).ConfigureAwait(false);
        var flow = new ProxyFakeUdpFlow();
        _udpFlows.Writer.TryWrite(flow);
        return flow;
    }

    public async ValueTask<IEntryIcmpFlow> OpenIcmpAsync(IPEndPoint source, IPAddress destination, CancellationToken cancellationToken)
    {
        lock (_lock) _icmpOpens.Add((source, destination));
        if (OpenIcmpOverride is not null) return await OpenIcmpOverride(source, destination, cancellationToken).ConfigureAwait(false);
        return await OpenIcmpDefaultAsync().ConfigureAwait(false);
    }

    public ValueTask<IEntryIcmpFlow> OpenIcmpDefaultAsync()
    {
        var flow = new ProxyFakeIcmpFlow();
        _icmpFlows.Writer.TryWrite(flow);
        return ValueTask.FromResult<IEntryIcmpFlow>(flow);
    }

    public async Task<FakeEntryTcpFlow> NextTcpFlowAsync(int timeoutMilliseconds = 5000) =>
        await _tcpFlows.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(timeoutMilliseconds)).ConfigureAwait(false);

    public async Task<ProxyFakeUdpFlow> NextUdpFlowAsync(int timeoutMilliseconds = 5000) =>
        await _udpFlows.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(timeoutMilliseconds)).ConfigureAwait(false);

    public async Task<ProxyFakeIcmpFlow> NextIcmpFlowAsync(int timeoutMilliseconds = 5000) =>
        await _icmpFlows.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(timeoutMilliseconds)).ConfigureAwait(false);
}