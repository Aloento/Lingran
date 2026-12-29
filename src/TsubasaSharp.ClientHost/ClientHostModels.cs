using System.Net;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost;

/// <summary>Lifecycle of the local client host. Faulted means start failed and cleanup was attempted.</summary>
public enum ClientHostState
{
    Created,
    Starting,
    Running,
    Stopping,
    Stopped,
    Faulted,
}

/// <summary>
/// A deliberately safe status projection; raw runtime error text is not exposed. Health is
/// derived from the live exit runtime (never a network probe): only Connected with a live
/// session is Healthy; Idle, Connecting and Reconnecting are Unknown; Unavailable, Faulted
/// and Closed are Unhealthy.
/// </summary>
public sealed record ClientHostExitStatus(
    string NodeId,
    ClientRuntimeState State,
    ClientCarrierKind? CurrentCarrier,
    ExitHealth Health);

public sealed record ClientHostStatus(
    ClientHostState State,
    IPEndPoint? LocalProxyEndPoint,
    int ActiveConnections,
    IReadOnlyList<ClientHostExitStatus> Exits);

/// <summary>A start refusal with a stable code and a fixed, non-secret message.</summary>
public sealed class ClientHostStartException : Exception
{
    public ClientHostStartException(string code, string message)
        : base(message)
    {
        Code = code;
    }

    public string Code { get; }
}

/// <summary>Bounded relay and session settings for the local host slice.</summary>
public sealed class ClientHostOptions
{
    /// <summary>
    /// Caller policy context. ClientHost preserves Sticky, StickyKey and
    /// ManualUnhealthyConfirmed, but always replaces Health with a fresh runtime-derived
    /// snapshot and clears EvaluationTime/MaxObservationAge before evaluation.
    /// </summary>
    public PolicyEvaluationContext PolicyContext { get; init; } = PolicyEvaluationContext.Empty;
    public ClientRuntimeOptions RuntimeOptions { get; init; } = new();
    /// <summary>Legacy TS1 runtime tuning retained only while the TS1 runtime is still compiled in.</summary>
    public Ts1SessionRuntimeOptions? LegacyRuntimeOptions { get; init; }
    /// <summary>
    /// Optional caller-owned resolver for explicit domain targets on TCP CONNECT and SOCKS5 UDP ASSOCIATE entries.
    /// Null keeps all domain targets denied: the client host never creates, discovers or disposes a resolver and
    /// never falls back to an operating-system lookup.
    /// </summary>
    public IClientHostDomainResolver? DomainResolver { get; init; }
    public TimeSpan FlowEstablishTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan RelayPollInterval { get; init; } = TimeSpan.FromMilliseconds(5);
    public int RelayBufferSize { get; init; } = 16 * 1024;
    public int MaxConnections { get; init; } = 512;
    public int MaxConnectionsPerSource { get; init; } = 64;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);

    internal void Validate()
    {
        if (PolicyContext is null)
            throw new ArgumentException("A policy evaluation context is required.", nameof(PolicyContext));
        if (RuntimeOptions is null)
            throw new ArgumentException("Runtime options are required.", nameof(RuntimeOptions));
        if (FlowEstablishTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(FlowEstablishTimeout));
        if (RelayPollInterval <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(RelayPollInterval));
        if (RelayBufferSize is < 512 or > 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(RelayBufferSize));
        if (MaxConnections is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxConnections));
        if (MaxConnectionsPerSource is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerSource));
        if (HandshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout));
    }
}

/// <summary>
/// Optional direct TCP-exit transport owned by one configured node (for example the QUIC-STREAM/1 profile).
/// ClientHost consults it only after the same plan, policy and runtime-health checks as TS1 carriers; it
/// carries no UDP flows and never exposes a path around policy, domain resolution or exit selection.
/// </summary>
public interface IClientHostDirectTcpExit : IAsyncDisposable
{
    string NodeId { get; }
    ClientCarrierKind CarrierKind { get; }
    ClientRuntimeState State { get; }
    ValueTask StartAsync(CancellationToken cancellationToken = default);
    ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default);
    ValueTask CloseAsync();
}

/// <summary>
/// Caller-owned TS1 carrier factories and authentication gate, or a direct TCP-exit transport, for
/// exactly one configured node. A node is wired to either the TS1 carrier path or the direct path,
/// never both, so ClientHost has no hidden fallback carrier. ClientHost never creates a carrier,
/// discovers endpoints, or substitutes a test or direct path.
/// </summary>
public sealed class ClientHostExit
{
    private readonly ITs1CarrierFactory[] _carrierFactories;

    public ClientHostExit(
        string nodeId,
        IEnumerable<ITs1CarrierFactory> carrierFactories,
        ITs1AuthenticationGate authenticationGate)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(carrierFactories);
        ArgumentNullException.ThrowIfNull(authenticationGate);
        ITs1CarrierFactory[] factories = carrierFactories.ToArray();
        if (factories.Length == 0)
            throw new ArgumentException("At least one injected carrier factory is required for a TS1 exit.", nameof(carrierFactories));
        if (factories.Any(static factory => factory is null))
            throw new ArgumentException("A carrier factory entry cannot be null.", nameof(carrierFactories));
        NodeId = nodeId;
        _carrierFactories = factories;
        AuthenticationGate = authenticationGate;
        DirectTcpExit = null;
    }

    /// <summary>Wires a direct TCP-exit transport (for example QUIC-STREAM/1) for one node, with no TS1 carriers or authentication gate.</summary>
    public ClientHostExit(string nodeId, IClientHostDirectTcpExit directTcpExit)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(directTcpExit);
        if (!string.Equals(directTcpExit.NodeId, nodeId, StringComparison.Ordinal))
            throw new ArgumentException("The direct TCP exit belongs to a different node.", nameof(directTcpExit));
        NodeId = nodeId;
        _carrierFactories = [];
        AuthenticationGate = null;
        DirectTcpExit = directTcpExit;
    }

    public string NodeId { get; }
    public IReadOnlyList<ITs1CarrierFactory> CarrierFactories => _carrierFactories;
    public ITs1AuthenticationGate? AuthenticationGate { get; }
    public IClientHostDirectTcpExit? DirectTcpExit { get; }

    public override string ToString() => $"client host exit wiring for {NodeId}";
}
