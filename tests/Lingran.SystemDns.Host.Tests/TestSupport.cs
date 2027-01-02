using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using Lingran.Config;
using Lingran.Dns;

namespace Lingran.SystemDns.Host.Tests;

internal static class TestConfig
{
    public static DnsConfig Custom(params DnsUpstreamConfig[] upstreams) => new()
    {
        Mode = DnsMode.Custom,
        Pools = [new DnsPoolConfig { Id = "pool", Upstreams = ImmutableArray.Create(upstreams) }],
        DefaultPool = "pool",
    };

    public static DnsUpstreamConfig Udp(int port, string address = "127.0.0.1") =>
        new() { Type = DnsUpstreamKind.Udp, Address = address, Port = port };

    public static DnsUpstreamConfig Tcp(int port, string address = "127.0.0.1") =>
        new() { Type = DnsUpstreamKind.Tcp, Address = address, Port = port };

    public static DnsUpstreamConfig Doh(string url) => new() { Type = DnsUpstreamKind.Doh, Url = url };

    public static DnsUpstreamConfig Dot(string host, int port = 853) =>
        new() { Type = DnsUpstreamKind.Dot, Host = host, Port = port };

    public static DnsConfig WithFakeIp(DnsConfig config) => config with { FakeIp = new FakeIpConfig { Enabled = true, Prefixes = ["198.18.0.0/16"] } };
}

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lingran-system-dns-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string Combine(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}

internal static class RealDns
{
    public static DnsMessage Query(string name) =>
        DnsQueryFactory.CreateQuery(DnsName.Parse(name), DnsRecordType.A, DnsClass.IN, 0x4242, true, null);

    public static DnsMessage Reply(DnsMessage query, string address)
    {
        DnsMessage response = DnsResponses.Create(query, DnsRcode.NoError);
        response.RecursionAvailable = true;
        response.Answers.Add(DnsRecord.CreateA(query.Questions[0].Name, IPAddress.Parse(address), 60));
        return response;
    }

    public static IPAddress Address(DnsMessage response)
    {
        DnsRecord record = Assert.Single(response.Answers);
        Assert.True(record.TryGetAddress(out IPAddress? address));
        return address!;
    }

    public static async Task<DnsMessage> UdpQueryAsync(IPEndPoint endpoint, DnsMessage query, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        IPAddress local = endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        using var client = new UdpClient(new IPEndPoint(local, 0));
        await client.SendAsync(DnsWireCodec.Encode(query), endpoint, timeout.Token);
        UdpReceiveResult received = await client.ReceiveAsync(timeout.Token);
        return DnsWireCodec.Decode(received.Buffer);
    }

    public static async Task<DnsMessage> TcpQueryAsync(IPEndPoint endpoint, DnsMessage query, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var client = new TcpClient(endpoint.AddressFamily);
        await client.ConnectAsync(endpoint.Address, endpoint.Port, timeout.Token);
        using NetworkStream stream = client.GetStream();
        byte[] wire = DnsWireCodec.Encode(query);
        byte[] frame = new byte[2 + wire.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
        wire.CopyTo(frame, 2);
        await stream.WriteAsync(frame, timeout.Token);
        await stream.FlushAsync(timeout.Token);
        byte[] lengthBytes = new byte[2];
        await stream.ReadExactlyAsync(lengthBytes, timeout.Token);
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
        byte[] response = new byte[length];
        await stream.ReadExactlyAsync(response, timeout.Token);
        return DnsWireCodec.Decode(response);
    }
}

internal sealed class LoopbackUdpDnsUpstream : IAsyncDisposable
{
    private readonly UdpClient _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private int _queryCount;
    private int _disposed;

    public LoopbackUdpDnsUpstream(string answer = "203.0.113.7")
    {
        _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_listener.Client.LocalEndPoint!).Port;
        _loop = Task.Run(async () =>
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    UdpReceiveResult received = await _listener.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                    DnsMessage query = DnsWireCodec.Decode(received.Buffer);
                    Interlocked.Increment(ref _queryCount);
                    QueriedNames.Enqueue(query.Questions[0].Name.ToCanonicalString());
                    byte[] wire = DnsWireCodec.Encode(RealDns.Reply(query, answer));
                    await _listener.SendAsync(wire.AsMemory(), received.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
            }
        });
    }

    public int Port { get; }
    public int QueryCount => Volatile.Read(ref _queryCount);
    public ConcurrentQueue<string> QueriedNames { get; } = new();

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        _listener.Dispose();
        try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}

/// <summary>In-memory backend with a single mutable server value; no operating-system write is performed.</summary>
internal sealed class MemoryDnsBackend : ISystemDnsBackend
{
    public SystemDnsPlatform Platform { get; init; } = SystemDnsPlatform.Linux;
    public string BackendId { get; init; } = "tests.memory.dns";
    public string TargetDescription { get; init; } = "memory test target";
    public string Original { get; set; } = "198.51.100.53";
    public string Desired { get; set; } = "127.0.0.1";
    public string Current { get; set; } = "198.51.100.53";
    public bool FailApply { get; set; }
    public bool FailApplyWithPermission { get; set; }
    public bool ApplyThenThrow { get; set; }
    public bool FailRestore { get; set; }
    public Action<int>? OnCapture { get; set; }
    public bool FailClassify { get; set; }
    public int ApplyCalls { get; private set; }
    public int RestoreCalls { get; private set; }
    public int CaptureCalls { get; private set; }
    public List<string> Events { get; } = [];

    public ValueTask<SystemDnsCapturedState> CaptureAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CaptureCalls++;
        Events.Add("capture");
        var captured = new SystemDnsCapturedState(BackendId, Platform, Current, Current == Desired);
        OnCapture?.Invoke(CaptureCalls);
        return ValueTask.FromResult(captured);
    }

    public ValueTask ApplyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ApplyCalls++;
        Events.Add("apply");
        if (FailApplyWithPermission)
            throw new SystemDnsBackendException(SystemDnsBackendError.PermissionDenied, "Synthetic permission failure.");
        if (FailApply)
            throw new SystemDnsBackendException(SystemDnsBackendError.CommandFailed, "Synthetic apply failure.");
        Current = Desired;
        if (ApplyThenThrow)
            throw new SystemDnsBackendException(SystemDnsBackendError.CommandFailed, "Synthetic apply failure after changing the value.");
        return ValueTask.CompletedTask;
    }

    public ValueTask RestoreAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        RestoreCalls++;
        Events.Add("restore");
        if (FailRestore)
            throw new SystemDnsBackendException(SystemDnsBackendError.PermissionDenied, "Synthetic restore permission failure.");
        Current = Original;
        return ValueTask.CompletedTask;
    }

    public ValueTask<SystemDnsStateMatch> ClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (FailClassify)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "Synthetic classify failure.");
        SystemDnsStateMatch match = Current == Original ? SystemDnsStateMatch.Original
            : Current == Desired ? SystemDnsStateMatch.Desired : SystemDnsStateMatch.Foreign;
        return ValueTask.FromResult(match);
    }
}
