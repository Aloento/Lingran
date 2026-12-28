using System.Net;
using TsubasaSharp.V1.Entry;
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Policy.Entry;
using Xunit;

namespace TsubasaSharp.V1.Policy.Entry.Tests;

internal static class GateFixtures
{
    public const string Domain = "app.example";
    public const string OtherDomain = "other.example";
    public const int DestinationPort = 443;
    public const int SourcePort = 41000;

    public static readonly IPAddress Loopback = IPAddress.Loopback;
    public static readonly IPEndPoint SourceEndpoint = new(Loopback, SourcePort);
    public static readonly IPEndPoint ListenerEndpoint = new(Loopback, 1080);

    public static EntryFlowRequest TcpDomain(
        string host = Domain,
        EntryProtocol protocol = EntryProtocol.Socks5Connect,
        int port = DestinationPort,
        IPEndPoint? source = null,
        IPEndPoint? listener = null)
    {
        return new EntryFlowRequest(
            protocol,
            EntryTransportProtocol.Tcp,
            EntryDestination.FromDomain(host, port),
            source ?? SourceEndpoint,
            listener ?? ListenerEndpoint);
    }

    public static EntryFlowRequest UdpDomain(
        string host = Domain,
        int port = DestinationPort,
        IPEndPoint? source = null,
        IPEndPoint? listener = null)
    {
        return new EntryFlowRequest(
            EntryProtocol.Socks5UdpAssociate,
            EntryTransportProtocol.Udp,
            EntryDestination.FromDomain(host, port),
            source ?? SourceEndpoint,
            listener ?? ListenerEndpoint);
    }

    public static EntryFlowRequest TcpAddress(
        string address,
        int port = DestinationPort,
        EntryProtocol protocol = EntryProtocol.Socks5Connect)
    {
        return new EntryFlowRequest(
            protocol,
            EntryTransportProtocol.Tcp,
            EntryDestination.FromAddress(IPAddress.Parse(address), port),
            SourceEndpoint,
            ListenerEndpoint);
    }

    public static PolicyRuleDefinition Rule(string id, MatcherDefinition matcher, PolicyActionDefinition action) =>
        new(matcher, action, id);

    public static PolicyRuleDefinition CatchAll(PolicyActionDefinition action, string id = "catch-all") =>
        Rule(id, PolicyMatcher.MatchAll(), action);

    public static PolicyDocument Document(string id, params PolicyRuleDefinition[] rules) =>
        new() { Id = id, Rules = [.. rules] };

    public static PolicyDocument BlockDomainDocument(string id = "entry-block-domain") =>
        Document(
            id,
            Rule("block-domain", PolicyMatcher.DomainExact(Domain), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct(), "default-direct"));

    public static PolicyEvaluationContext HealthyContext(params (string NodeId, int LatencyMs)[] observations)
    {
        ExitObservation[] exits = observations
            .Select(o => new ExitObservation(o.NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(o.LatencyMs), 1.0))
            .ToArray();
        return new PolicyEvaluationContext { Health = ExitHealthSnapshot.From(exits) };
    }

    public static EntryPolicyGeneration Publish(
        EntryPolicySnapshotProvider provider,
        PolicyDocument document,
        string? generationId = null,
        PolicyCompileOptions? options = null)
    {
        EntryPolicyPublishResult result = provider.Publish(document, options, generationId);
        Assert.True(result.Succeeded, FormatDiagnostics(result.Diagnostics));
        return Assert.IsType<EntryPolicyGeneration>(result.ActiveGeneration);
    }

    public static string FormatDiagnostics(IEnumerable<PolicyDiagnostic> diagnostics) =>
        string.Join(Environment.NewLine, diagnostics.Select(d => $"{d.Severity} {d.Code}: {d.Message}"));
}

internal sealed class RecordingDispatcher : IEntryFlowDispatcher
{
    private int _tcpCalls;
    private int _udpCalls;

    public StubTcpFlow TcpFlow { get; } = new();
    public StubUdpFlow UdpFlow { get; } = new();
    public int TcpCalls => Volatile.Read(ref _tcpCalls);
    public int UdpCalls => Volatile.Read(ref _udpCalls);
    public List<EntryFlowRequest> TcpRequests { get; } = [];
    public List<EntryFlowRequest> UdpRequests { get; } = [];
    public List<CancellationToken> TcpTokens { get; } = [];
    public List<CancellationToken> UdpTokens { get; } = [];

    public ValueTask<IEntryTcpFlow> DispatchTcpAsync(EntryFlowRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _tcpCalls);
        TcpRequests.Add(request);
        TcpTokens.Add(cancellationToken);
        return ValueTask.FromResult<IEntryTcpFlow>(TcpFlow);
    }

    public ValueTask<IEntryUdpFlow> DispatchUdpAsync(EntryFlowRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _udpCalls);
        UdpRequests.Add(request);
        UdpTokens.Add(cancellationToken);
        return ValueTask.FromResult<IEntryUdpFlow>(UdpFlow);
    }
}

internal sealed class StubTcpFlow : IEntryTcpFlow
{
    public ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(0);

    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default) =>
        ValueTask.CompletedTask;

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default) =>
        ValueTask.CompletedTask;

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class StubUdpFlow : IEntryUdpFlow
{
    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default) =>
        ValueTask.CompletedTask;

    public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<EntryDatagram?>(null);

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
