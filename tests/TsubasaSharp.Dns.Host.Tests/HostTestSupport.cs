using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.Config;

namespace TsubasaSharp.Dns.Host.Tests;

internal static class HostConfig
{
    public static DnsConfig System() => ParseDocument(new { mode = "system" });

    public static DnsConfig Custom(object[] pools, string defaultPool, bool fakeIpEnabled = false, string[]? fakeIpPrefixes = null) =>
        ParseDocument(new
        {
            mode = "custom",
            pools,
            defaultPool,
            fakeIp = new { enabled = fakeIpEnabled, prefixes = fakeIpPrefixes ?? [] },
        });

    public static DnsConfig One(object upstream, string poolId = "pool", bool fakeIpEnabled = false, string[]? fakeIpPrefixes = null) =>
        Custom([Pool(poolId, upstream)], poolId, fakeIpEnabled, fakeIpPrefixes);

    public static object Pool(string id, params object[] upstreams) => new { id, upstreams };

    public static object Udp(int port, string address = "127.0.0.1") => new { type = "udp", address, port };

    public static object Tcp(int port, string address = "127.0.0.1") => new { type = "tcp", address, port };

    public static object Doh(string url) => new { type = "doh", url };

    public static object Dot(string host, int port) => new { type = "dot", host, port };

    private static DnsConfig ParseDocument(object dns)
    {
        string json = JsonSerializer.Serialize(new
        {
            version = 1,
            nodes = new[] { new { id = "node-a", endpoint = "https://node.test.invalid:443/ts1" } },
            pools = new[] { new { id = "client-pool", members = new[] { "node-a" } } },
            policy = new { defaultPool = "client-pool" },
            dns,
        });
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(json);
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        return result.GetDocumentOrThrow().Dns;
    }
}

internal static class HostReply
{
    public static DnsMessage AnswerAaaa(DnsMessage query, string address, uint ttl = 60)
    {
        DnsMessage response = TestDns.Reply(query);
        response.Answers.Add(DnsRecord.CreateAaaa(query.Questions[0].Name, IPAddress.Parse(address), ttl));
        return response;
    }

    public static DnsMessage NameError(DnsMessage query, uint ttl = 30, uint minimum = 10)
    {
        DnsMessage response = TestDns.Reply(query, DnsRcode.NameError);
        response.Authority.Add(new DnsRecord(
            DnsName.Parse("test.invalid"),
            DnsRecordType.SOA,
            DnsClass.IN,
            ttl,
            TestWire.SoaRData("ns.test.invalid", "hostmaster.test.invalid", 1, 3600, 600, 86400, minimum)));
        return response;
    }

    public static DnsMessage AnswerPtr(DnsMessage query, DnsName target, uint ttl = 60)
    {
        DnsMessage response = TestDns.Reply(query);
        response.Answers.Add(DnsRecord.CreatePtr(query.Questions[0].Name, target, ttl));
        return response;
    }

    public static IPAddress Address(DnsMessage response)
    {
        DnsRecord record = Assert.Single(response.Answers);
        Assert.True(record.TryGetAddress(out IPAddress? address));
        return address!;
    }

    public static DnsName Name(DnsMessage response)
    {
        DnsRecord record = Assert.Single(response.Answers);
        Assert.True(record.TryGetSingleName(out DnsName? name));
        return name!;
    }
}

internal static class HostStub
{
    public static async Task<(DnsMessage Response, byte[] Wire)> UdpQueryAsync(
        IPEndPoint endpoint,
        DnsMessage query,
        CancellationToken cancellationToken = default,
        TimeSpan? timeout = null)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout ?? TimeSpan.FromSeconds(5));
        IPAddress local = endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        using var client = new UdpClient(new IPEndPoint(local, 0));
        byte[] wire = DnsWireCodec.Encode(query);
        await client.SendAsync(wire.AsMemory(), endpoint, timeoutCts.Token);
        UdpReceiveResult received = await client.ReceiveAsync(timeoutCts.Token);
        return (DnsWireCodec.Decode(received.Buffer), received.Buffer);
    }

    public static async Task<(DnsMessage Response, byte[] Wire)> TcpQueryAsync(IPEndPoint endpoint, DnsMessage query, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var client = new TcpClient(endpoint.AddressFamily);
        await client.ConnectAsync(endpoint.Address, endpoint.Port, timeout.Token);
        using NetworkStream stream = client.GetStream();
        return await TcpQueryAsync(stream, query, timeout.Token);
    }

    public static async Task<(DnsMessage Response, byte[] Wire)> TcpQueryAsync(Stream stream, DnsMessage query, CancellationToken cancellationToken = default)
    {
        byte[] wire = DnsWireCodec.Encode(query);
        byte[] frame = new byte[2 + wire.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
        wire.CopyTo(frame, 2);
        await stream.WriteAsync(frame, cancellationToken);
        await stream.FlushAsync(cancellationToken);
        byte[] lengthBytes = new byte[2];
        await stream.ReadExactlyAsync(lengthBytes, cancellationToken);
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
        byte[] response = new byte[length];
        await stream.ReadExactlyAsync(response, cancellationToken);
        return (DnsWireCodec.Decode(response), response);
    }
}

internal sealed class LocalUdpDnsServer : IAsyncDisposable
{
    private readonly UdpClient _listener;
    private readonly Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private int _queryCount;
    private int _disposed;

    public LocalUdpDnsServer(Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> handler)
    {
        _handler = handler;
        _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_listener.Client.LocalEndPoint!).Port;
        _loop = Task.Run(RunAsync);
    }

    public int Port { get; }

    public int QueryCount => Volatile.Read(ref _queryCount);

    public ConcurrentQueue<string> QueriedNames { get; } = new();

    public ConcurrentQueue<Exception> ServerErrors { get; } = new();

    public string ServerErrorText => string.Join(" | ", ServerErrors.Select(static error => error.ToString()));

    private async Task RunAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                UdpReceiveResult received = await _listener.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                try
                {
                    DnsMessage query = DnsWireCodec.Decode(received.Buffer);
                    QueriedNames.Enqueue(query.Questions.Count == 0 ? string.Empty : query.Questions[0].Name.ToCanonicalString());
                    Interlocked.Increment(ref _queryCount);
                    DnsMessage? response = await _handler(query, _cts.Token).ConfigureAwait(false);
                    if (response is null) continue;
                    byte[] wire = DnsWireCodec.Encode(response);
                    await _listener.SendAsync(wire.AsMemory(), received.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    ServerErrors.Enqueue(ex);
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
        }
        catch (Exception ex)
        {
            ServerErrors.Enqueue(ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        _listener.Dispose();
        try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}

internal sealed class LocalTcpDnsServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentBag<Task> _connections = new();
    private int _queryCount;
    private int _disposed;

    public LocalTcpDnsServer(Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> handler)
    {
        _handler = handler;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }

    public int QueryCount => Volatile.Read(ref _queryCount);

    public ConcurrentQueue<Exception> ServerErrors { get; } = new();

    public string ServerErrorText => string.Join(" | ", ServerErrors.Select(static error => error.ToString()));

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                _connections.Add(Task.Run(() => HandleConnectionAsync(client, _cts.Token)));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
        }
        catch (Exception ex)
        {
            ServerErrors.Enqueue(ex);
        }
    }

    private async Task HandleConnectionAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        {
            try
            {
                using NetworkStream stream = client.GetStream();
                byte[] lengthBytes = new byte[2];
                while (!cancellationToken.IsCancellationRequested)
                {
                    try
                    {
                        await stream.ReadExactlyAsync(lengthBytes, cancellationToken).ConfigureAwait(false);
                    }
                    catch (EndOfStreamException)
                    {
                        break;
                    }
                    int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
                    if (length < 12) break;
                    byte[] request = new byte[length];
                    await stream.ReadExactlyAsync(request, cancellationToken).ConfigureAwait(false);
                    DnsMessage query = DnsWireCodec.Decode(request);
                    Interlocked.Increment(ref _queryCount);
                    DnsMessage? response = await _handler(query, cancellationToken).ConfigureAwait(false);
                    if (response is null) break;
                    byte[] wire = DnsWireCodec.Encode(response);
                    byte[] frame = new byte[2 + wire.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
                    wire.CopyTo(frame, 2);
                    await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
            }
            catch (Exception ex)
            {
                ServerErrors.Enqueue(ex);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        _listener.Stop();
        try { await _acceptLoop.ConfigureAwait(false); } catch (Exception) { }
        try { await Task.WhenAll(_connections.ToArray()).ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}
