using TsubasaSharp.Routing;

namespace TsubasaSharp.Tun.Runtime.Tests;

internal sealed class RecordingRouter : IFlowRouter
{
    private readonly object _gate = new();
    private readonly List<(FlowKey Flow, string? Domain)> _calls = new();

    public Func<FlowKey, string?, FlowDecision> Handler { get; set; } = static (_, _) => FlowDecision.Reject("default-deny");
    public (FlowKey Flow, string? Domain)[] Calls { get { lock (_gate) return _calls.ToArray(); } }

    public FlowDecision Decide(FlowKey flow, string? domain)
    {
        lock (_gate)
            _calls.Add((flow, domain));
        return Handler(flow, domain);
    }
}

internal sealed class RecordingFakeIpLookup : IFakeIpDomainLookup
{
    private readonly Dictionary<IpAddress, string> _domains = new();
    private int _calls;
    public Exception? Exception { get; set; }
    public int Calls => Volatile.Read(ref _calls);

    public void Map(string address, string domain) => _domains[IpAddress.Parse(address)] = domain;

    public bool TryGetDomain(IpAddress address, out string domain)
    {
        Interlocked.Increment(ref _calls);
        if (Exception is { } exception)
            throw exception;
        return _domains.TryGetValue(address, out domain!);
    }
}

internal sealed class RecordingDirectTcpConnector : IDirectTcpConnector, IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly List<IPEndPoint> _calls = new();
    private readonly Func<IPEndPoint, CancellationToken, ValueTask<Stream>>? _handler;
    private int _disposeCalls;

    public RecordingDirectTcpConnector(Func<IPEndPoint, CancellationToken, ValueTask<Stream>>? handler = null) => _handler = handler;
    public IPEndPoint[] Calls { get { lock (_gate) return _calls.ToArray(); } }
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);

    public ValueTask<Stream> ConnectAsync(IPEndPoint destination, CancellationToken cancellationToken = default)
    {
        lock (_gate)
            _calls.Add(destination);
        return _handler is null
            ? ValueTask.FromException<Stream>(new IOException("No direct test stream."))
            : _handler(destination, cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCalls);
        return ValueTask.CompletedTask;
    }
}

internal sealed class RecordingProxyTcpConnector : IProxyTcpConnector, IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly List<(string Host, int Port)> _calls = new();
    private readonly Func<string, int, CancellationToken, ValueTask<Stream>>? _handler;
    private int _disposeCalls;

    public RecordingProxyTcpConnector(Func<string, int, CancellationToken, ValueTask<Stream>>? handler = null) => _handler = handler;
    public (string Host, int Port)[] Calls { get { lock (_gate) return _calls.ToArray(); } }
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);

    public ValueTask<Stream> OpenTcpAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        lock (_gate)
            _calls.Add((host, port));
        return _handler is null
            ? ValueTask.FromException<Stream>(new IOException("No proxy test stream."))
            : _handler(host, port, cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCalls);
        return ValueTask.CompletedTask;
    }
}
