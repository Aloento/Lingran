using System.Net;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Policy;

namespace Lingran.ClientHost;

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
/// derived from the live direct exit (never a network probe): only Connected is Healthy;
/// Idle, Connecting and Reconnecting are Unknown; Unavailable, Faulted and Closed are Unhealthy.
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

/// <summary>Bounded relay settings for the local host slice.</summary>
public sealed class ClientHostOptions
{
    /// <summary>
    /// Caller policy context. ClientHost preserves Sticky, StickyKey and
    /// ManualUnhealthyConfirmed, but always replaces Health with a fresh runtime-derived
    /// snapshot and clears EvaluationTime/MaxObservationAge before evaluation.
    /// </summary>
    public PolicyEvaluationContext PolicyContext { get; init; } = PolicyEvaluationContext.Empty;
    /// <summary>
    /// Optional caller-owned resolver for explicit domain targets on TCP CONNECT and UDP ASSOCIATE entries.
    /// Null keeps all domain targets denied: the client host never creates, discovers or disposes a resolver and
    /// never falls back to an operating-system lookup. SOCKS5 UDP ASSOCIATE is accepted only when an injected
    /// direct exit explicitly advertises UDP DATAGRAM support.
    /// </summary>
    public IClientHostDomainResolver? DomainResolver { get; init; }
    public TimeSpan FlowEstablishTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan RelayPollInterval { get; init; } = TimeSpan.FromMilliseconds(5);
    public int RelayBufferSize { get; init; } = 16 * 1024;
    /// <summary>Optional fixed kernel socket buffer size (bytes) for accepted local proxy TCP sockets; 0 keeps the OS default.</summary>
    public int RelaySocketBufferBytes { get; init; } = 0;
    /// <summary>Optional receive-only kernel socket buffer size (bytes) for accepted local proxy TCP sockets; 0 falls back to <see cref="RelaySocketBufferBytes"/>.</summary>
    public int RelayReceiveSocketBufferBytes { get; init; } = 0;
    /// <summary>Optional steady-state receive buffer (bytes) applied after the local ingress startup ramp; 0 disables the ramp.</summary>
    public int RelayReceiveSocketBufferSteadyBytes { get; init; } = 0;
    /// <summary>Delay before applying the steady local ingress receive buffer; required positive when a steady size is set.</summary>
    public int RelayReceiveSocketBufferRampMilliseconds { get; init; } = 0;
    /// <summary>Minimum locally forwarded upload bytes before applying the steady receive buffer; 0 disables the byte gate.</summary>
    public int RelayReceiveSocketBufferRampAfterBytes { get; init; } = 0;
    public int MaxConnections { get; init; } = 512;
    public int MaxConnectionsPerSource { get; init; } = 64;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Optional FastTCP bootstrap acquisition applied to injected carriers before they start.</summary>
    public ClientHostFastTcpBootstrapOptions? FastTcpBootstrap { get; init; }

    internal void Validate()
    {
        if (PolicyContext is null)
            throw new ArgumentException("A policy evaluation context is required.", nameof(PolicyContext));
        if (FlowEstablishTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(FlowEstablishTimeout));
        if (RelayPollInterval <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(RelayPollInterval));
        if (RelayBufferSize is < 512 or > 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(RelayBufferSize));
        if (RelaySocketBufferBytes != 0 && RelaySocketBufferBytes is < 4096 or > 16 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(RelaySocketBufferBytes));
        if (RelayReceiveSocketBufferBytes != 0 && RelayReceiveSocketBufferBytes is < 4096 or > 16 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(RelayReceiveSocketBufferBytes));
        if (RelayReceiveSocketBufferSteadyBytes != 0 && RelayReceiveSocketBufferSteadyBytes is < 4096 or > 16 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(RelayReceiveSocketBufferSteadyBytes));
        if (RelayReceiveSocketBufferRampMilliseconds != 0 && RelayReceiveSocketBufferRampMilliseconds is < 1 or > 60_000)
            throw new ArgumentOutOfRangeException(nameof(RelayReceiveSocketBufferRampMilliseconds));
        if (RelayReceiveSocketBufferRampAfterBytes != 0 && RelayReceiveSocketBufferRampAfterBytes is < 4096 or > 256 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(RelayReceiveSocketBufferRampAfterBytes));
        if (RelayReceiveSocketBufferSteadyBytes != 0 && RelayReceiveSocketBufferRampMilliseconds == 0 && RelayReceiveSocketBufferRampAfterBytes == 0)
            throw new ArgumentOutOfRangeException(nameof(RelayReceiveSocketBufferRampMilliseconds), "A receive-buffer ramp trigger (delay or forwarded-byte threshold) is required when a steady receive buffer is configured.");
        if (RelayReceiveSocketBufferSteadyBytes != 0 && RelayReceiveSocketBufferSteadyBytes < RelayReceiveSocketBufferBytes)
            throw new ArgumentOutOfRangeException(nameof(RelayReceiveSocketBufferSteadyBytes), "The steady receive buffer must not be smaller than the initial receive buffer.");
        if (MaxConnections is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxConnections));
        if (MaxConnectionsPerSource is < 1 or > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerSource));
        if (HandshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout));
        FastTcpBootstrap?.Validate();
    }
}

/// <summary>
/// Direct TCP-exit transport owned by one configured node (for example the QUIC-STREAM/1 profile).
/// ClientHost consults it only after the same plan, policy and runtime-health checks; it carries
/// no hidden fallback and never exposes a path around policy, domain resolution or exit selection.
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
/// Optional readiness probe implemented by a direct exit whose StartAsync only validates local state
/// (for example the per-flow StreamCoreV1 exit). The composite adapter calls this after StartAsync for
/// initial carrier start and recovery attempts; true means the real transport handshake/admission
/// succeeded and the exit may serve new flows. A false result never replays or migrates existing flows.
/// </summary>
public interface IClientHostDirectTcpExitProbe
{
    ValueTask<bool> ProbeAsync(TimeSpan timeout, CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional UDP capability implemented by a direct exit that can open best-effort UDP associations
/// (for example QUIC-STREAM/1 with RFC 9221 DATAGRAM negotiated). ClientHost consults it only after
/// the same plan, policy and runtime-health checks as TCP flows.
/// </summary>
public interface IClientHostDirectUdpExit
{
    /// <summary>True only when this direct exit is configured to offer UDP DATAGRAM support.</summary>
    bool IsUdpEnabled { get; }

    /// <summary>Opens one UDP association; fails closed as Unavailable when DATAGRAM was not negotiated.</summary>
    ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default);
}

/// <summary>
/// Caller-owned direct TCP-exit transport for exactly one configured node. ClientHost has no other
/// carrier path and no hidden fallback: it never creates a carrier, discovers endpoints, or substitutes
/// a test or direct path.
/// </summary>
public sealed class ClientHostExit
{
    /// <summary>Wires a direct TCP-exit transport (for example QUIC-STREAM/1) for one node.</summary>
    public ClientHostExit(string nodeId, IClientHostDirectTcpExit directTcpExit)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(directTcpExit);
        if (!string.Equals(directTcpExit.NodeId, nodeId, StringComparison.Ordinal))
            throw new ArgumentException("The direct TCP exit belongs to a different node.", nameof(directTcpExit));
        NodeId = nodeId;
        DirectTcpExit = directTcpExit;
    }

    public string NodeId { get; }
    public IClientHostDirectTcpExit DirectTcpExit { get; }

    public override string ToString() => $"client host exit wiring for {NodeId}";
}
