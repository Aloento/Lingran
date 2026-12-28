using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Dns;
using TsubasaSharp.V1.Dns.Host;
using TsubasaSharp.V1.Policy;

namespace TsubasaSharp.V1.ClientHost.Tests;

internal static class DomainNames
{
    public const string Dual = "dual.example.test";
    public const string Ipv6Only = "ipv6-only.example.test";
    public const string Mixed = "mixed.example.test";
    public const string PrivateOnly = "private-only.example.test";
    public const string LoopbackOnly = "loopback-only.example.test";
    public const string Empty = "empty.example.test";
}

internal static class DomainDns
{
    public static DnsMessage Reply(DnsMessage query, DnsRcode rcode = DnsRcode.NoError, params DnsRecord[] answers)
    {
        var reply = new DnsMessage
        {
            Id = query.Id,
            IsResponse = true,
            Opcode = query.Opcode,
            RecursionDesired = query.RecursionDesired,
            RecursionAvailable = true,
            Rcode = rcode,
        };
        foreach (DnsQuestion question in query.Questions)
            reply.Questions.Add(new DnsQuestion(question.Name, question.Type, question.Class));
        reply.Answers.AddRange(answers);
        return reply;
    }

    public static DnsRecord A(DnsName name, string address) =>
        DnsRecord.CreateA(name, IPAddress.Parse(address), 60);

    public static DnsRecord Aaaa(DnsName name, string address) =>
        DnsRecord.CreateAaaa(name, IPAddress.Parse(address), 60);

    public static ValueTask<DnsMessage?> Answer(DnsMessage query, DnsRecordType type)
    {
        DnsQuestion question = query.Questions[0];
        if (question.Name.Equals(DnsName.Parse(DomainNames.Dual)))
        {
            return ValueTask.FromResult<DnsMessage?>(type == DnsRecordType.A
                ? Reply(query, answers: A(question.Name, "203.0.113.10"))
                : Reply(query));
        }
        if (question.Name.Equals(DnsName.Parse(DomainNames.Ipv6Only)))
        {
            return ValueTask.FromResult<DnsMessage?>(type == DnsRecordType.AAAA
                ? Reply(query, answers: Aaaa(question.Name, "2001:db8::10"))
                : Reply(query));
        }
        if (question.Name.Equals(DnsName.Parse(DomainNames.Mixed)))
        {
            return ValueTask.FromResult<DnsMessage?>(type == DnsRecordType.A
                ? Reply(query, answers: A(question.Name, "127.0.0.1"))
                : Reply(query, answers: Aaaa(question.Name, "2001:db8::42")));
        }
        if (question.Name.Equals(DnsName.Parse(DomainNames.PrivateOnly)) && type == DnsRecordType.A)
            return ValueTask.FromResult<DnsMessage?>(Reply(query, answers: A(question.Name, "10.0.0.7")));
        if (question.Name.Equals(DnsName.Parse(DomainNames.LoopbackOnly)) && type == DnsRecordType.A)
            return ValueTask.FromResult<DnsMessage?>(Reply(query, answers: A(question.Name, "127.0.0.53")));
        return ValueTask.FromResult<DnsMessage?>(Reply(query));
    }
}

internal sealed class LoopbackUdpDnsServer : IAsyncDisposable
{
    private readonly UdpClient _listener;
    private readonly Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private int _queryCount;
    private int _disposed;

    public LoopbackUdpDnsServer(Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> handler)
    {
        _handler = handler;
        _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_listener.Client.LocalEndPoint!).Port;
        _loop = Task.Run(RunAsync);
    }

    public int Port { get; }
    public int QueryCount => Volatile.Read(ref _queryCount);
    public ConcurrentQueue<DnsRecordType> QueryTypes { get; } = new();
    public ConcurrentQueue<Exception> ServerErrors { get; } = new();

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
                    if (query.Questions.Count > 0)
                        QueryTypes.Enqueue(query.Questions[0].Type);
                    Interlocked.Increment(ref _queryCount);
                    DnsMessage? response = await _handler(query, _cts.Token).ConfigureAwait(false);
                    if (response is null)
                        continue;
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
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _cts.Cancel();
        _listener.Dispose();
        try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}

internal sealed class DomainDnsFixture : IAsyncDisposable
{
    private readonly LoopbackUdpDnsServer _server;
    private readonly DnsHost _host;
    private int _disposed;

    private DomainDnsFixture(LoopbackUdpDnsServer server, DnsHost host)
    {
        _server = server;
        _host = host;
        Resolver = new DnsHostDomainResolver(host);
    }

    public DnsHostDomainResolver Resolver { get; }
    public int QueryCount => _server.QueryCount;
    public IReadOnlyCollection<DnsRecordType> QueryTypes => _server.QueryTypes.ToArray();
    public IReadOnlyCollection<Exception> ServerErrors => _server.ServerErrors.ToArray();

    public static DomainDnsFixture Create(Func<DnsMessage, DnsRecordType, ValueTask<DnsMessage?>> handler)
    {
        LoopbackUdpDnsServer? server = null;
        try
        {
            server = new LoopbackUdpDnsServer((query, cancellationToken) =>
            {
                DnsRecordType type = query.Questions.Count > 0 ? query.Questions[0].Type : default;
                return handler(query, type);
            });
            DnsConfig config = new()
            {
                Mode = DnsMode.Custom,
                Pools = [new DnsPoolConfig
                {
                    Id = "test-resolver-pool",
                    Upstreams = [new DnsUpstreamConfig
                    {
                        Type = DnsUpstreamKind.Udp,
                        Address = IPAddress.Loopback.ToString(),
                        Port = server.Port,
                    }],
                }],
                DefaultPool = "test-resolver-pool",
            };
            DnsHostCreateResult created = DnsHost.Create(config);
            if (!created.Succeeded || created.Host is null)
                throw new InvalidOperationException("Could not create the test DNS host: " + created.Error?.Code + " " + created.Error?.Message);
            return new DomainDnsFixture(server, created.Host);
        }
        catch
        {
            if (server is not null)
                server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        await _host.DisposeAsync().ConfigureAwait(false);
        await _server.DisposeAsync().ConfigureAwait(false);
    }
}

internal sealed class CountingDomainResolver : IClientHostDomainResolver
{
    private readonly IClientHostDomainResolver _inner;
    private int _calls;

    public CountingDomainResolver(IClientHostDomainResolver inner) => _inner = inner;

    public int Calls => Volatile.Read(ref _calls);

    public ValueTask<ClientHostDomainResolution> ResolveAsync(string domain, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        return _inner.ResolveAsync(domain, cancellationToken);
    }
}

internal sealed class DelegateDomainResolver : IClientHostDomainResolver
{
    private readonly Func<string, CancellationToken, ValueTask<ClientHostDomainResolution>> _handler;
    private int _calls;

    public DelegateDomainResolver(Func<string, CancellationToken, ValueTask<ClientHostDomainResolution>> handler) =>
        _handler = handler;

    public int Calls => Volatile.Read(ref _calls);

    public ValueTask<ClientHostDomainResolution> ResolveAsync(string domain, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        return _handler(domain, cancellationToken);
    }
}

internal static class DomainPolicy
{
    public static PolicyRuleDefinition Rule(string id, MatcherDefinition matcher, PolicyActionDefinition action) =>
        new(matcher, action, id);

    public static CompiledPolicySnapshot Compile(params PolicyRuleDefinition[] rules)
    {
        var document = new PolicyDocument
        {
            Id = "domain-entry-clienthost-test-policy",
            Rules = rules,
            ExitPools = [new ExitPoolDefinition(ClientHostTestData.PoolId, [new ExitCandidateDefinition(ClientHostTestData.NodeId)])],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", ClientHostTestData.PoolId, ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, "Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }

    public static CompiledPolicySnapshot OneAction(PolicyActionDefinition action) =>
        Compile(Rule("only", PolicyMatcher.MatchAll(), action));

    public static CompiledPolicySnapshot DomainRouteWithIpRule(string domain, string prefix, PolicyActionDefinition ipAction) =>
        Compile(
            Rule("ip-rule", PolicyMatcher.DestinationPrefix(prefix), ipAction),
            Rule("domain-route", PolicyMatcher.DomainExact(domain), PolicyActionDefinition.Route("route-primary")),
            Rule("default-block", PolicyMatcher.MatchAll(), PolicyActionDefinition.Block()));

    public static PolicyActionDefinition Action(PolicyActionKind kind) => kind switch
    {
        PolicyActionKind.Direct => PolicyActionDefinition.Direct(),
        PolicyActionKind.Block => PolicyActionDefinition.Block(),
        PolicyActionKind.Reject => PolicyActionDefinition.Reject(),
        PolicyActionKind.Dns => PolicyActionDefinition.Dns("test-dns-behavior"),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };
}
