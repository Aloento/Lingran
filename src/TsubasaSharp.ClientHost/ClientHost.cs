using System.Net;
using TsubasaSharp.Dns;
using System.Runtime.ExceptionServices;
using TsubasaSharp.TS1;
using TsubasaSharp.Config;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost;

/// <summary>
/// Bounded local client host: injected carrier factories feed V1.Session runtimes, and the
/// V1.Entry loopback proxy dispatches only policy-selected, healthy exits over reliable TS1 flows.
/// It has no built-in carrier, credential source, direct egress, or DNS resolver.
/// </summary>
public sealed class ClientHost : IAsyncDisposable
{
    private readonly ClientHostOptions _options;
    private readonly IPEndPoint _localProxyEndPoint;
    private readonly CompiledPolicySnapshot _policySnapshot;
    private readonly Dictionary<string, ClientHostPool> _pools;
    private readonly Dictionary<string, Ts1SessionRuntime> _runtimes;
    private readonly Dictionary<string, IClientHostDirectTcpExit> _directExits;
    private readonly string[] _orderedNodeIds;
    private readonly Ts1SessionRuntime?[] _orderedRuntimes;
    private readonly IClientHostDirectTcpExit?[] _orderedDirectExits;
    private readonly ClientHostSecrets _secrets;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _secretsDisposed;
    private EntryServer? _entry;
    private int _state = (int)ClientHostState.Created;
    private int _disposed;
    private string? _lastTcpDispatchDiagnostic;

    /// <summary>Test-only diagnostic text for the last failed TCP dispatch; never includes credentials or payload.</summary>
    internal string? LastTcpDispatchDiagnostic => Volatile.Read(ref _lastTcpDispatchDiagnostic);

    private ClientHost(
        ClientHostOptions options,
        IPEndPoint localProxyEndPoint,
        CompiledPolicySnapshot policySnapshot,
        Dictionary<string, ClientHostPool> pools,
        Dictionary<string, Ts1SessionRuntime> runtimes,
        Dictionary<string, IClientHostDirectTcpExit> directExits,
        string[] orderedNodeIds,
        Ts1SessionRuntime?[] orderedRuntimes,
        IClientHostDirectTcpExit?[] orderedDirectExits,
        ClientHostSecrets secrets)
    {
        _options = options;
        _localProxyEndPoint = localProxyEndPoint;
        _policySnapshot = policySnapshot;
        _pools = pools;
        _runtimes = runtimes;
        _directExits = directExits;
        _orderedNodeIds = orderedNodeIds;
        _orderedRuntimes = orderedRuntimes;
        _orderedDirectExits = orderedDirectExits;
        _secrets = secrets;
    }

    private ClientHostState State
    {
        get => (ClientHostState)Volatile.Read(ref _state);
        set => Volatile.Write(ref _state, (int)value);
    }

    /// <summary>A snapshot with safe runtime status fields only (never Ts1RuntimeStatus.LastError).</summary>
    public ClientHostStatus Status
    {
        get
        {
            EntryServer? entry = Volatile.Read(ref _entry);
            var exits = new ClientHostExitStatus[_orderedNodeIds.Length];
            for (int i = 0; i < exits.Length; i++)
            {
                Ts1SessionRuntime? runtime = _orderedRuntimes[i];
                IClientHostDirectTcpExit? direct = _orderedDirectExits[i];
                if (direct is not null)
                {
                    // When the thin profile refused the ALPN before any bearer was sent and the
                    // legacy TS1 runtime is the carrier actually serving traffic, report the
                    // effective runtime state and carrier rather than the idle thin session.
                    bool legacyFallbackActive = direct.State == Ts1RuntimeState.Unavailable && direct.AllowsLegacyFallback
                        && runtime is not null && runtime.Status.State == Ts1RuntimeState.Connected
                        && runtime.CurrentSession is { IsClosed: false };
                    if (legacyFallbackActive)
                    {
                        Ts1RuntimeStatus fallbackStatus = runtime!.Status;
                        ExitHealth fallbackHealth = ClientHostRuntimeExitHealth.Observe(fallbackStatus, runtime.CurrentSession);
                        exits[i] = new ClientHostExitStatus(_orderedNodeIds[i], fallbackStatus.State, fallbackStatus.CurrentCarrier, fallbackHealth);
                        continue;
                    }
                    ExitHealth directHealth = ClientHostRuntimeExitHealth.Observe(direct, runtime);
                    exits[i] = new ClientHostExitStatus(_orderedNodeIds[i], direct.State, direct.CarrierKind, directHealth);
                    continue;
                }
                Ts1RuntimeStatus runtimeStatus = runtime!.Status;
                ExitHealth health = ClientHostRuntimeExitHealth.Observe(runtimeStatus, runtime.CurrentSession);
                exits[i] = new ClientHostExitStatus(_orderedNodeIds[i], runtimeStatus.State, runtimeStatus.CurrentCarrier, health);
            }
            return new ClientHostStatus(State, entry?.BoundEndPoint, entry?.ActiveConnections ?? 0, exits);
        }
    }

    /// <summary>
    /// Captures a fresh runtime-derived exit-health snapshot. This is a local TS1 runtime
    /// observation (no network probe); only a Connected runtime with a live session is Healthy.
    /// </summary>
    public ExitHealthSnapshot CaptureExitHealth() =>
        ClientHostRuntimeExitHealth.Capture(_orderedNodeIds, _orderedRuntimes, _orderedDirectExits);

    /// <summary>Composes injected exits without starting any carrier or binding a socket.</summary>
    public static ClientHost Create(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        IReadOnlyList<ClientHostExit> exits,
        ClientHostSecrets secrets,
        ClientHostOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(policySnapshot);
        ArgumentNullException.ThrowIfNull(exits);
        ArgumentNullException.ThrowIfNull(secrets);
        options ??= new ClientHostOptions();
        options.Validate();
        ValidatePlan(plan);

        if (exits.Any(static exit => exit is null))
            throw new ArgumentException("An exit entry cannot be null.", nameof(exits));
        if (exits.Count != plan.Nodes.Count)
            throw new ArgumentException("Exactly one exit must be supplied for every configured node.", nameof(exits));
        var exitByNode = new Dictionary<string, ClientHostExit>(StringComparer.Ordinal);
        foreach (ClientHostExit exit in exits)
        {
            if (!exitByNode.TryAdd(exit.NodeId, exit))
                throw new ArgumentException("Two exit entries target the same node.", nameof(exits));
        }
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!exitByNode.ContainsKey(node.Id))
                throw new ArgumentException("Every configured node requires exactly one exit entry.", nameof(exits));
        }

        if (secrets.Count != plan.Nodes.Count)
            throw new ArgumentException("The supplied secrets must cover exactly the configured nodes.", nameof(secrets));
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out _))
                throw new ArgumentException("The supplied secrets do not cover every configured node.", nameof(secrets));
        }

        var pools = new Dictionary<string, ClientHostPool>(StringComparer.Ordinal);
        foreach (ClientHostPool pool in plan.Pools)
            pools.Add(pool.Id, pool);

        var runtimes = new Dictionary<string, Ts1SessionRuntime>(StringComparer.Ordinal);
        var directExits = new Dictionary<string, IClientHostDirectTcpExit>(StringComparer.Ordinal);
        var orderedRuntimes = new Ts1SessionRuntime?[plan.Nodes.Count];
        var orderedDirectExits = new IClientHostDirectTcpExit?[plan.Nodes.Count];
        var orderedNodeIds = new string[plan.Nodes.Count];
        int created = 0;
        try
        {
            for (int i = 0; i < plan.Nodes.Count; i++)
            {
                ClientHostNode node = plan.Nodes[i];
                ClientHostExit exit = exitByNode[node.Id];
                orderedNodeIds[i] = node.Id;
                if (exit.CarrierFactories.Count > 0)
                {
                    var runtime = new Ts1SessionRuntime(exit.CarrierFactories, exit.AuthenticationGate!, options.RuntimeOptions);
                    orderedRuntimes[i] = runtime;
                    runtimes.Add(node.Id, runtime);
                }
                if (exit.DirectTcpExit is not null)
                {
                    orderedDirectExits[i] = exit.DirectTcpExit;
                    directExits.Add(node.Id, exit.DirectTcpExit);
                }
                created = i + 1;
            }
        }
        catch
        {
            for (int i = 0; i < created; i++)
            {
                try
                {
                    orderedRuntimes[i]?.DisposeAsync().AsTask().GetAwaiter().GetResult();
                }
                catch
                {
                }
                try
                {
                    orderedDirectExits[i]?.DisposeAsync().AsTask().GetAwaiter().GetResult();
                }
                catch
                {
                }
            }
            throw;
        }

        return new ClientHost(options, plan.LocalProxyEndPoint, policySnapshot, pools, runtimes, directExits, orderedNodeIds, orderedRuntimes, orderedDirectExits, secrets);
    }

    /// <summary>
    /// Starts every injected runtime. If none reaches Connected, no listener is constructed and no
    /// direct or fallback path is attempted. The caller cancellation token only bounds startup.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (State != ClientHostState.Created)
                throw new InvalidOperationException("The client host can only be started once.");
            State = ClientHostState.Starting;
            bool entryAttempted = false;
            EntryServer? entry = null;
            try
            {
                foreach (Ts1SessionRuntime? runtime in _orderedRuntimes)
                {
                    if (runtime is not null)
                        await runtime.StartAsync(cancellationToken).ConfigureAwait(false);
                }
                foreach (IClientHostDirectTcpExit? direct in _orderedDirectExits)
                {
                    if (direct is null)
                        continue;
                    try
                    {
                        await direct.StartAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        // A direct exit records its own failure state; startup still evaluates remaining exits.
                    }
                }
                cancellationToken.ThrowIfCancellationRequested();

                int connected = 0;
                bool faulted = false;
                for (int i = 0; i < _orderedRuntimes.Length; i++)
                {
                    Ts1SessionRuntime? runtime = _orderedRuntimes[i];
                    IClientHostDirectTcpExit? direct = _orderedDirectExits[i];
                    bool runtimeConnected = runtime is not null
                        && runtime.Status.State == Ts1RuntimeState.Connected
                        && runtime.CurrentSession is { IsClosed: false };
                    if (direct is not null)
                    {
                        if (direct.State == Ts1RuntimeState.Connected || (direct.State == Ts1RuntimeState.Unavailable && direct.AllowsLegacyFallback && runtimeConnected))
                            connected++;
                        if (direct.State == Ts1RuntimeState.Faulted || (runtime?.Status.State == Ts1RuntimeState.Faulted && direct.State != Ts1RuntimeState.Connected))
                            faulted = true;
                    }
                    else
                    {
                        if (runtimeConnected)
                            connected++;
                        if (runtime?.Status.State == Ts1RuntimeState.Faulted)
                            faulted = true;
                    }
                }
                if (connected == 0)
                {
                    if (faulted)
                    {
                        throw new ClientHostStartException(
                            "client_host.authentication_or_security_fault",
                            "A TS1 carrier authentication gate or security check faulted; no carrier connected and the local proxy was not started.");
                    }
                    throw new ClientHostStartException(
                        "client_host.no_eligible_carrier",
                        "No injected carrier reached the Connected state; the local proxy was not started.");
                }

                entryAttempted = true;
                entry = new EntryServer(BuildEntryOptions(), new ClientHostFlowDispatcher(this));
                Volatile.Write(ref _entry, entry);
                await entry.StartAsync(CancellationToken.None).ConfigureAwait(false);
                State = ClientHostState.Running;
            }
            catch (Exception ex)
            {
                Volatile.Write(ref _entry, null);
                if (entry is not null)
                    await SafeDisposeEntryAsync(entry).ConfigureAwait(false);
                await CleanupRuntimesAsync().ConfigureAwait(false);
                DisposeSecretsOnce();
                State = ClientHostState.Faulted;

                if (ex is OperationCanceledException && cancellationToken.IsCancellationRequested)
                    ExceptionDispatchInfo.Capture(ex).Throw();
                if (ex is ClientHostStartException)
                    throw;
                if (entryAttempted)
                {
                    throw new ClientHostStartException(
                        "client_host.entry_start_failed", "The local proxy entry could not be started; startup was aborted and cleaned up.");
                }
                throw new ClientHostStartException(
                    "client_host.start_failed", "The local client host could not be started; startup was aborted and cleaned up.");
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Stops accepting, cancels active entry relays, then closes runtimes and wipes secrets.</summary>
    public async Task StopAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (State is ClientHostState.Stopped or ClientHostState.Stopping)
                return;
            if (State is ClientHostState.Created or ClientHostState.Faulted)
            {
                if (State == ClientHostState.Created)
                    await CleanupRuntimesAsync().ConfigureAwait(false);
                DisposeSecretsOnce();
                State = ClientHostState.Stopped;
                return;
            }
            if (State != ClientHostState.Running)
                return;

            State = ClientHostState.Stopping;
            EntryServer? entry = Volatile.Read(ref _entry);
            Volatile.Write(ref _entry, null);
            if (entry is not null)
                await SafeDisposeEntryAsync(entry).ConfigureAwait(false);
            await CleanupRuntimesAsync().ConfigureAwait(false);
            DisposeSecretsOnce();
            State = ClientHostState.Stopped;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        await StopAsync().ConfigureAwait(false);
    }

    internal async ValueTask<IEntryTcpFlow> DispatchTcpAsync(EntryFlowRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        Volatile.Write(ref _lastTcpDispatchDiagnostic, null);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientHostState.Running)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The local client host is not running.");
        if (request.Transport != EntryTransportProtocol.Tcp
            || request.Protocol is not (EntryProtocol.Socks5Connect or EntryProtocol.HttpConnect))
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "Only TCP CONNECT requests are supported.");
        }

        bool domainTarget = request.TargetKind == EntryTargetKind.Domain;
        IPAddress? destinationAddress = request.DestinationAddress;
        if (domainTarget)
        {
            if (_options.DomainResolver is null)
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "Domain targets are not resolved by this client host slice.");
            if (!IsValidDomainTarget(request.Host))
                throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination domain is not a valid DNS name.");
            if (request.DestinationPort is < 1 or > 65535)
                throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination port is not valid.");
        }
        else if (destinationAddress is null || request.DestinationPort is < 1 or > 65535)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a valid numeric endpoint.");
        }

        // Policy sees only the explicit domain first. No resolver is invoked until it explicitly selects
        // a policy exit. This also bounds a resolver to domains policy actually permits.
        PolicyDecision policyDecision = EvaluateFlowPolicy(request, destinationAddress, TransportProtocol.Tcp);
        if (!PermitsPolicyExit(policyDecision))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy does not select a permitted TS1 exit for this flow.");
        if (domainTarget)
            _ = ResolveExit(policyDecision);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.FlowEstablishTimeout);
        CancellationToken timeoutToken = timeout.Token;

        if (!domainTarget)
        {
            return await OpenTcpExitFlowAsync(
                request, destinationAddress!, policyDecision, timeoutToken, cancellationToken).ConfigureAwait(false);
        }

        ClientHostDomainResolution resolution = await ResolveDomainAsync(request.Host, timeoutToken, cancellationToken).ConfigureAwait(false);

        // The real address is an additional fact, never a replacement for the explicit domain. Each
        // answer is evaluated independently: loopback/private protections, IP rules, Direct, Block,
        // Reject, DNS and an invalid exit all exclude that address from the TS1 path.
        EntryFlowDispatchException? lastFailure = null;
        bool attempted = false;
        foreach (IPAddress address in resolution.Addresses)
        {
            if (address is null)
                continue;
            PolicyDecision addressDecision;
            try
            {
                addressDecision = EvaluateFlowPolicy(request, address, TransportProtocol.Tcp);
            }
            catch (EntryFlowDispatchException)
            {
                continue;
            }
            if (!PermitsPolicyExit(addressDecision))
                continue;

            attempted = true;
            try
            {
                return await OpenTcpExitFlowAsync(
                    request, address, addressDecision, timeoutToken, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (EntryFlowDispatchException ex) when (ex.Failure == EntryFlowFailure.Timeout)
            {
                throw;
            }
            catch (EntryFlowDispatchException ex)
            {
                lastFailure = ex;
            }
            catch (Exception)
            {
                lastFailure = new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 flow could not be established.");
            }
        }

        if (!attempted)
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "No resolved address is permitted by policy for this flow.");
        throw lastFailure ?? new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 flow could not be established.");
    }

    private static bool PermitsPolicyExit(PolicyDecision? decision) =>
        decision is not null && !decision.IsFailClosed && decision.UsesPolicyExit && decision.Exit is not null;

    private static bool IsValidDomainTarget(string host)
    {
        return host.Length != 0
            && !host.Contains('\\', StringComparison.Ordinal)
            && DnsName.TryParse(host, out DnsName? name)
            && name is not null
            && !name.IsRoot;
    }

    private async ValueTask<ClientHostDomainResolution> ResolveDomainAsync(
        string host, CancellationToken timeoutToken, CancellationToken cancellationToken)
    {
        ClientHostDomainResolution? resolution;
        try
        {
            resolution = await _options.DomainResolver!.ResolveAsync(host, timeoutToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "Domain resolution did not complete in time.");
        }
        catch (Exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "Domain resolution failed.");
        }

        if (resolution is null)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "Domain resolution failed.");
        if (resolution.Status == ClientHostDomainResolutionStatus.TimedOut)
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "Domain resolution did not complete in time.");
        if (resolution.Status != ClientHostDomainResolutionStatus.Resolved)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "Domain resolution failed.");
        if (resolution.Addresses.Count == 0)
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The domain resolved to no address permitted by policy.");
        return resolution;
    }

    private PolicyDecision EvaluateFlowPolicy(
        EntryFlowRequest request, IPAddress? destinationAddress, TransportProtocol transport)
    {
        try
        {
            FlowFactsBuilder facts = new FlowFactsBuilder()
                .SetDestinationPort(request.DestinationPort)
                .SetSourceAddress(request.SourceEndPoint.Address)
                .SetSourcePort(request.SourceEndPoint.Port)
                .SetTransport(transport);
            if (request.TargetKind == EntryTargetKind.Domain)
                facts.SetExplicitRequestDomain(request.Host);
            if (destinationAddress is not null)
                facts.SetDestinationAddress(destinationAddress);
            // Runtime truth always replaces caller-supplied health, so a static Healthy
            // observation can never make a not-Connected runtime eligible. Capture is done
            // for every evaluation (initial and per-resolved-address), never cached across
            // flows. A new context record leaves the caller's options immutable and shares
            // the thread-safe sticky side-table used by load-balance selectors.
                PolicyEvaluationContext runtimeContext = _options.PolicyContext with
                {
                    Health = ClientHostRuntimeExitHealth.Capture(_orderedNodeIds, _orderedRuntimes, _orderedDirectExits),
                // These describe externally supplied observations. The runtime snapshot is
                // taken now, so callers cannot make it stale (or future-dated).
                EvaluationTime = null,
                MaxObservationAge = null,
            };
            return PolicyEvaluator.Evaluate(_policySnapshot, facts.Build(), runtimeContext);
        }
        catch (Exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "Policy evaluation failed closed.");
        }
    }

    private readonly record struct ResolvedExit(Ts1SessionRuntime? Runtime, Ts1Session? Session, IClientHostDirectTcpExit? Direct);

    private ResolvedExit ResolveExit(PolicyDecision decision)
    {
        ExitSelection exitSelection = decision.Exit!;
        string? selectedNodeId = exitSelection.SelectedNodeId;
        string? poolId = exitSelection.PoolId;
        if (string.IsNullOrEmpty(selectedNodeId) || string.IsNullOrEmpty(poolId))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy exit selection is incomplete.");
        if (!_pools.TryGetValue(poolId, out ClientHostPool? pool))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy selected a pool that is not mapped by the client host.");
        if (!Enum.IsDefined(exitSelection.Selector) || (int)exitSelection.Selector - 1 != (int)pool.Selector)
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy selector does not match the mapped pool selector.");
        if (!pool.Members.Contains(selectedNodeId, StringComparer.Ordinal))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy selected a node outside the mapped pool.");
        if (pool.Selector == Config.ExitSelectorKind.Manual && !string.Equals(pool.ManualNodeId, selectedNodeId, StringComparison.Ordinal))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy selection does not match the configured manual node.");
        _runtimes.TryGetValue(selectedNodeId, out Ts1SessionRuntime? runtime);
        _directExits.TryGetValue(selectedNodeId, out IClientHostDirectTcpExit? direct);
        if (runtime is null && direct is null)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected node has no injected carrier runtime.");
        Ts1Session? session = runtime?.CurrentSession;
        bool runtimeConnected = runtime is not null && runtime.Status.State == Ts1RuntimeState.Connected && session is not null && !session.IsClosed;
        if (direct is not null)
        {
            if (direct.State == Ts1RuntimeState.Connected)
                return new ResolvedExit(runtime, session, direct);
            if (direct.State == Ts1RuntimeState.Unavailable && direct.AllowsLegacyFallback && runtimeConnected)
                return new ResolvedExit(runtime, session, null);
            Volatile.Write(ref _lastTcpDispatchDiagnostic,
                $"precheck: direct={direct.State} fallbackAllowed={direct.AllowsLegacyFallback} runtime={runtime?.Status.State}");
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected direct exit is not connected.");
        }
        if (!runtimeConnected)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic,
                $"precheck: runtime={runtime!.Status.State} sessionNull={session is null} sessionClosed={session?.IsClosed}");
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected TS1 exit is not connected.");
        }
        return new ResolvedExit(runtime, session, null);
    }

    private async ValueTask<IEntryTcpFlow> OpenTcpExitFlowAsync(
        EntryFlowRequest request,
        IPAddress destinationAddress,
        PolicyDecision decision,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        ResolvedExit resolved = ResolveExit(decision);
        TcpExitRequest exitRequest;
        try
        {
            exitRequest = new TcpExitRequest(destinationAddress, request.DestinationPort);
        }
        catch (ArgumentException)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.");
        }

        if (resolved.Direct is not null)
            return await OpenDirectTcpExitFlowAsync(resolved.Direct, exitRequest, timeoutToken, cancellationToken).ConfigureAwait(false);

        Ts1SessionRuntime runtime = resolved.Runtime!;
        Ts1Session session = resolved.Session!;

        Ts1Flow? flow = null;
        try
        {
            flow = await session.OpenReliableBytesAsync(cancellationToken: timeoutToken).ConfigureAwait(false);
            await flow.WaitUntilEstablishedAsync(timeoutToken).ConfigureAwait(false);
            if (State != ClientHostState.Running || runtime.CurrentSession != session || session.IsClosed)
            {
                Volatile.Write(ref _lastTcpDispatchDiagnostic,
                    $"post-accept state check: host={State} sameSession={ReferenceEquals(runtime.CurrentSession, session)} sessionClosed={session.IsClosed}; {DescribeFlow(flow)}");
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected TS1 session is no longer available.");
            }
            (TcpExitStatus exitStatus, long headerBytes) = await ExchangeTcpExitHeaderAsync(
                flow, exitRequest, timeoutToken).ConfigureAwait(false);
            if (exitStatus != TcpExitStatus.Success)
                throw MapTcpExitFailure(exitStatus);
            if (State != ClientHostState.Running || runtime.CurrentSession != session || session.IsClosed)
            {
                Volatile.Write(ref _lastTcpDispatchDiagnostic,
                    $"post-header state check: host={State} sameSession={ReferenceEquals(runtime.CurrentSession, session)} sessionClosed={session.IsClosed}; {DescribeFlow(flow)}");
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected TS1 session is no longer available.");
            }
            return new ClientHostTcpFlow(flow, _options.RelayPollInterval, headerBytes);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic,
                $"timeout: callerCanceled={cancellationToken.IsCancellationRequested}; {DescribeFlow(flow)}");
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The TS1 flow could not be established in time.");
        }
        catch (EntryFlowDispatchException exception)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic,
                $"dispatch {exception.Failure}: {exception.Message}; {DescribeFlow(flow)}");
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic,
                $"exception {exception}; {DescribeFlow(flow)}");
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 flow could not be established.");
        }
    }

    private static string DescribeFlow(Ts1Flow? flow) => flow is null
        ? "flow=<null>"
        : $"flow={flow.FlowId} kind={flow.Kind} phase={flow.State} closed={flow.IsClosed} peerFin={flow.PeerFinReceived} peerFinalBytes={flow.PeerFinalBytes} readable={flow.ReadableBytes} closeReason={flow.CloseReason?.ToString() ?? "<none>"}";

    private async ValueTask<IEntryTcpFlow> OpenDirectTcpExitFlowAsync(
        IClientHostDirectTcpExit direct,
        TcpExitRequest exitRequest,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        try
        {
            IEntryTcpFlow flow = await direct.OpenTcpExitAsync(exitRequest, timeoutToken).ConfigureAwait(false);
            if (State != ClientHostState.Running || direct.State != Ts1RuntimeState.Connected)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                Volatile.Write(ref _lastTcpDispatchDiagnostic, $"post-open direct state check: host={State} direct={direct.State}");
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected direct exit is no longer available.");
            }
            return flow;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic, $"timeout: direct={direct.State}");
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The direct TCP exit flow could not be established in time.");
        }
        catch (EntryFlowDispatchException exception)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic, $"dispatch {exception.Failure}: {exception.Message}; direct={direct.State}");
            throw;
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastTcpDispatchDiagnostic, $"exception {exception}; direct={direct.State}");
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct TCP exit flow could not be established.");
        }
    }

    internal async ValueTask<IEntryUdpFlow> DispatchUdpAsync(EntryFlowRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientHostState.Running)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The local client host is not running.");
        if (request.Transport != EntryTransportProtocol.Udp || request.Protocol != EntryProtocol.Socks5UdpAssociate)
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "Only SOCKS5 UDP ASSOCIATE requests are supported.");

        bool domainTarget = request.TargetKind == EntryTargetKind.Domain;
        IPAddress? destinationAddress = request.DestinationAddress;
        if (domainTarget)
        {
            if (_options.DomainResolver is null)
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "Domain targets are not resolved by this client host slice.");
            if (!IsValidDomainTarget(request.Host))
                throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination domain is not a valid DNS name.");
            if (request.DestinationPort is < 1 or > 65535)
                throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination port is not valid.");
        }
        else if (destinationAddress is null || request.DestinationPort is < 1 or > 65535)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a valid numeric endpoint.");
        }

        // Policy sees only the explicit domain first. No resolver is invoked until it explicitly selects
        // a policy exit. This also bounds a resolver to domains policy actually permits.
        PolicyDecision policyDecision = EvaluateFlowPolicy(
            request, domainTarget ? null : destinationAddress, TransportProtocol.Udp);
        if (!PermitsPolicyExit(policyDecision))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy does not select a permitted TS1 exit for this flow.");
        if (domainTarget)
            _ = ResolveExit(policyDecision);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.FlowEstablishTimeout);
        CancellationToken timeoutToken = timeout.Token;

        if (!domainTarget)
        {
            return await OpenUdpExitFlowAsync(
                request, destinationAddress!, policyDecision, timeoutToken, cancellationToken).ConfigureAwait(false);
        }

        ClientHostDomainResolution resolution = await ResolveDomainAsync(
            request.Host, timeoutToken, cancellationToken).ConfigureAwait(false);

        // The real address is an additional fact, never a replacement for the explicit domain. Each
        // answer is evaluated independently: loopback/private protections, IP rules, Direct, Block,
        // Reject, DNS and an invalid exit all exclude that address from the TS1 path.
        EntryFlowDispatchException? lastFailure = null;
        bool attempted = false;
        foreach (IPAddress address in resolution.Addresses)
        {
            if (address is null)
                continue;
            PolicyDecision addressDecision;
            try
            {
                addressDecision = EvaluateFlowPolicy(request, address, TransportProtocol.Udp);
            }
            catch (EntryFlowDispatchException)
            {
                continue;
            }
            if (!PermitsPolicyExit(addressDecision))
                continue;

            attempted = true;
            try
            {
                return await OpenUdpExitFlowAsync(
                    request, address, addressDecision, timeoutToken, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (EntryFlowDispatchException ex) when (ex.Failure == EntryFlowFailure.Timeout)
            {
                throw;
            }
            catch (EntryFlowDispatchException ex)
            {
                lastFailure = ex;
            }
            catch (Exception)
            {
                lastFailure = new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 UDP flow could not be established.");
            }
        }

        if (!attempted)
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "No resolved address is permitted by policy for this flow.");
        throw lastFailure ?? new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 UDP flow could not be established.");
    }

    private async ValueTask<IEntryUdpFlow> OpenUdpExitFlowAsync(
        EntryFlowRequest request,
        IPAddress destinationAddress,
        PolicyDecision decision,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        ResolvedExit resolved = ResolveExit(decision);
        if (resolved.Direct is not null)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected direct exit does not carry UDP flows.");
        Ts1SessionRuntime runtime = resolved.Runtime!;
        Ts1Session session = resolved.Session!;
        UdpExitRequest exitRequest;
        try
        {
            exitRequest = new UdpExitRequest(destinationAddress, request.DestinationPort);
        }
        catch (ArgumentException)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a supported numeric unicast endpoint.");
        }

        Ts1Flow? flow = null;
        try
        {
            flow = await session.OpenUnreliableMessagesAsync(cancellationToken: timeoutToken).ConfigureAwait(false);
            await flow.WaitUntilEstablishedAsync(timeoutToken).ConfigureAwait(false);
            if (State != ClientHostState.Running || runtime.CurrentSession != session || session.IsClosed)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected TS1 session is no longer available.");
            if (!await flow.TrySendMessageAsync(UdpExitProtocol.EncodeOpen(exitRequest), timeoutToken).ConfigureAwait(false))
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 UDP exit could not accept the OPEN request.");
            await WaitForUdpOpenAsync(flow, timeoutToken).ConfigureAwait(false);
            if (State != ClientHostState.Running || runtime.CurrentSession != session || session.IsClosed)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected TS1 session is no longer available.");
            return new ClientHostUdpFlow(flow, _options.RelayPollInterval);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException)
        {
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The TS1 UDP flow could not be established in time.");
        }
        catch (EntryFlowDispatchException)
        {
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw;
        }
        catch (Exception)
        {
            await QuietResetAsync(flow).ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 UDP flow could not be established.");
        }
    }

    private async ValueTask WaitForUdpOpenAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        while (true)
        {
            byte[]? response = await flow.ReceiveMessageAsync(cancellationToken).ConfigureAwait(false);
            if (response is not null)
            {
                if (!UdpExitProtocol.TryDecodeServerMessage(response, out UdpExitServerMessage? message, out _) || message is null)
                    throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 exit returned a malformed UDP response.");
                switch (message)
                {
                    case UdpExitServerMessage.StatusMessage { Status: UdpExitStatus.Success }:
                        return;
                    case UdpExitServerMessage.StatusMessage status:
                        throw MapUdpExitFailure(status.Status);
                    case UdpExitServerMessage.Data:
                        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 exit returned UDP data before confirming the flow.");
                    default:
                        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 exit returned an unsupported UDP response.");
                }
            }
            if (flow.IsClosed || flow.PeerFinReceived)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TS1 UDP flow closed before the exit confirmed the destination.");
            await Task.Delay(_options.RelayPollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private static void ValidatePlan(ClientHostPlan plan)
    {
        if (plan.Nodes.Count == 0 || plan.Pools.Count == 0)
            throw new ArgumentException("A plan requires at least one node and one pool.", nameof(plan));
        if (plan.LocalProxyEndPoint is null
            || plan.LocalProxyEndPoint.Address is null
            || !IPAddress.IsLoopback(plan.LocalProxyEndPoint.Address)
            || plan.LocalProxyEndPoint.Port is < 1 or > 65535)
        {
            throw new ArgumentException("The client host only accepts a loopback local proxy endpoint with a fixed port.", nameof(plan));
        }
        var nodeIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (node is null || !nodeIds.Add(node.Id))
                throw new ArgumentException("Plan nodes must be non-null and have unique IDs.", nameof(plan));
            if (node.Credential is null)
                throw new ArgumentException("Every plan node requires a credential reference.", nameof(plan));
        }
        var poolIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (ClientHostPool pool in plan.Pools)
        {
            if (pool is null || !poolIds.Add(pool.Id))
                throw new ArgumentException("Plan pools must be non-null and have unique IDs.", nameof(plan));
        }
        if (!poolIds.Contains(plan.DefaultPoolId))
            throw new ArgumentException("The plan default pool must exist in the plan.", nameof(plan));
    }

    private EntryServerOptions BuildEntryOptions() => new()
    {
        ListenEndPoint = _localProxyEndPoint,
        AllowLan = false,
        AllowUdpAssociate = true,
        MaxConnections = _options.MaxConnections,
        MaxConnectionsPerSource = _options.MaxConnectionsPerSource,
        HandshakeTimeout = _options.HandshakeTimeout,
        RelayBufferSize = _options.RelayBufferSize,
    };

    private async Task CleanupRuntimesAsync()
    {
        foreach (Ts1SessionRuntime? runtime in _orderedRuntimes)
        {
            if (runtime is null)
                continue;
            try
            {
                await runtime.CloseAsync().ConfigureAwait(false);
            }
            catch
            {
            }
            try
            {
                await runtime.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }
        foreach (IClientHostDirectTcpExit? direct in _orderedDirectExits)
        {
            if (direct is null)
                continue;
            try
            {
                await direct.CloseAsync().ConfigureAwait(false);
            }
            catch
            {
            }
            try
            {
                await direct.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private void DisposeSecretsOnce()
    {
        if (Interlocked.Exchange(ref _secretsDisposed, 1) != 0)
            return;
        _secrets.Dispose();
    }

    private static async ValueTask SafeDisposeEntryAsync(EntryServer entry)
    {
        try
        {
            await entry.StopAsync().ConfigureAwait(false);
        }
        catch
        {
        }
        try
        {
            await entry.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static async ValueTask QuietResetAsync(Ts1Flow? flow)
    {
        if (flow is null || flow.IsClosed)
            return;
        try
        {
            await flow.ResetAsync(Ts1ErrorCode.Cancelled, CancellationToken.None)
                .WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async ValueTask<(TcpExitStatus Status, long Consumed)> ExchangeTcpExitHeaderAsync(
        Ts1Flow flow, TcpExitRequest request, CancellationToken cancellationToken)
    {
        byte[] encoded = TcpExitProtocol.EncodeRequest(request);
        int offset = 0;
        while (offset < encoded.Length)
        {
            int written = await flow.WriteAsync(encoded.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (written > 0)
            {
                offset += written;
                continue;
            }
            if (flow.IsClosed)
                throw new IOException("The TS1 flow closed before its TCP exit header was written. " + DescribeFlow(flow));
            await Task.Delay(_options.RelayPollInterval, cancellationToken).ConfigureAwait(false);
        }

        byte[] response = new byte[TcpExitProtocol.ResponseLength];
        int got = 0;
        long consumed = 0;
        while (got < response.Length)
        {
            int read = await flow.ReadAsync(response.AsMemory(got), cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                got += read;
                consumed += read;
                continue;
            }
            if (flow.IsClosed)
                throw new IOException($"The TS1 flow closed before the TCP exit confirmed the destination. {DescribeFlow(flow)} got={got} consumed={consumed}");
            if (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)
                throw new IOException($"The TS1 exit ended the flow before confirming the TCP destination. {DescribeFlow(flow)} got={got} consumed={consumed}");
            await Task.Delay(_options.RelayPollInterval, cancellationToken).ConfigureAwait(false);
        }
        if (!TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out _))
            throw new IOException($"The TS1 exit returned a malformed status header ({Convert.ToHexString(response)}).");
        return (status, consumed);
    }

    private static EntryFlowDispatchException MapTcpExitFailure(TcpExitStatus status) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, "The selected TS1 exit denied this TCP destination."),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit could not connect to the TCP destination because the connection was refused."),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, "The TS1 exit timed out while connecting to the TCP destination."),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit could not connect to the TCP destination."),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit cannot admit this TCP flow right now."),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, "The TS1 exit rejected this TCP destination as invalid."),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit is not available for this TCP flow."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit returned an unsupported TCP exit status."),
    };

    private static EntryFlowDispatchException MapUdpExitFailure(UdpExitStatus status) => status switch
    {
        UdpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, "The selected TS1 exit denied this UDP destination."),
        UdpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit could not connect to the UDP destination."),
        UdpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, "The TS1 exit timed out while opening this UDP destination."),
        UdpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit cannot admit this UDP flow right now."),
        UdpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, "The TS1 exit rejected this UDP destination as invalid."),
        UdpExitStatus.Unreachable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit reports that the UDP destination is unreachable."),
        UdpExitStatus.SocketFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit failed to open a socket for the UDP destination."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The TS1 exit returned an unsupported UDP exit status."),
    };


    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(ClientHost));
    }
}

internal sealed class ClientHostFlowDispatcher : IEntryFlowDispatcher
{
    private readonly ClientHost _owner;

    public ClientHostFlowDispatcher(ClientHost owner)
    {
        _owner = owner;
    }

    public ValueTask<IEntryTcpFlow> DispatchTcpAsync(EntryFlowRequest request, CancellationToken cancellationToken) =>
        _owner.DispatchTcpAsync(request, cancellationToken);

    public ValueTask<IEntryUdpFlow> DispatchUdpAsync(EntryFlowRequest request, CancellationToken cancellationToken) =>
        _owner.DispatchUdpAsync(request, cancellationToken);
}
