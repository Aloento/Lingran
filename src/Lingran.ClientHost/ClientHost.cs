using System.Net;
using Lingran.Dns;
using System.Runtime.ExceptionServices;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Policy;

namespace Lingran.ClientHost;

/// <summary>
/// Bounded local client host: injected direct TCP exits (for example StreamCore or TLS-TCP) feed the
/// Entry loopback proxy, which dispatches only policy-selected, healthy exits. It has no built-in
/// carrier, credential source, direct egress, or DNS resolver. UDP flows are dispatched only when
/// an injected direct exit explicitly implements optional UDP DATAGRAM support.
/// </summary>
public sealed class ClientHost : IAsyncDisposable, IClientHostTrafficSource
{
    private readonly ClientHostOptions _options;
    private readonly IPEndPoint _localProxyEndPoint;
    private readonly CompiledPolicySnapshot _policySnapshot;
    private readonly Dictionary<string, ClientHostPool> _pools;
    private readonly Dictionary<string, IClientHostDirectTcpExit> _directExits;
    private readonly string[] _orderedNodeIds;
    private readonly IClientHostDirectTcpExit?[] _orderedDirectExits;
    private readonly ClientHostSecrets _secrets;
    private readonly ClientHostTrafficCounter _traffic;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _secretsDisposed;
    private EntryServer? _entry;
    private int _state = (int)ClientHostState.Created;
    private int _disposed;
    private string? _lastTcpDispatchDiagnostic;
    private string? _lastUdpDispatchDiagnostic;

    /// <summary>Test-only diagnostic text for the last failed TCP dispatch; never includes credentials or payload.</summary>
    internal string? LastTcpDispatchDiagnostic => Volatile.Read(ref _lastTcpDispatchDiagnostic);

    /// <summary>Test-only diagnostic text for the last failed UDP dispatch; never includes credentials or payload.</summary>
    internal string? LastUdpDispatchDiagnostic => Volatile.Read(ref _lastUdpDispatchDiagnostic);

    private ClientHost(
        ClientHostOptions options,
        IPEndPoint localProxyEndPoint,
        CompiledPolicySnapshot policySnapshot,
        Dictionary<string, ClientHostPool> pools,
        Dictionary<string, IClientHostDirectTcpExit> directExits,
        string[] orderedNodeIds,
        IClientHostDirectTcpExit?[] orderedDirectExits,
        ClientHostSecrets secrets)
    {
        _options = options;
        _localProxyEndPoint = localProxyEndPoint;
        _policySnapshot = policySnapshot;
        _pools = pools;
        _directExits = directExits;
        _orderedNodeIds = orderedNodeIds;
        _orderedDirectExits = orderedDirectExits;
        _secrets = secrets;
        _traffic = new ClientHostTrafficCounter(orderedNodeIds);
    }

    private ClientHostState State
    {
        get => (ClientHostState)Volatile.Read(ref _state);
        set => Volatile.Write(ref _state, (int)value);
    }

    /// <summary>A snapshot with safe exit status fields only (never raw runtime error text).</summary>
    public ClientHostStatus Status
    {
        get
        {
            EntryServer? entry = Volatile.Read(ref _entry);
            var exits = new ClientHostExitStatus[_orderedNodeIds.Length];
            for (int i = 0; i < exits.Length; i++)
            {
                IClientHostDirectTcpExit? direct = _orderedDirectExits[i];
                exits[i] = direct is null
                    ? new ClientHostExitStatus(_orderedNodeIds[i], ClientRuntimeState.Unavailable, null, ExitHealth.Unhealthy)
                    : new ClientHostExitStatus(_orderedNodeIds[i], direct.State, direct.CarrierKind, ClientHostRuntimeExitHealth.Observe(direct.State));
            }
            return new ClientHostStatus(State, entry?.BoundEndPoint, entry?.ActiveConnections ?? 0, exits);
        }
    }

    /// <summary>
    /// Captures a fresh exit-health snapshot. This is a local state observation (no network probe);
    /// only a Connected direct exit is Healthy.
    /// </summary>
    public ExitHealthSnapshot CaptureExitHealth() =>
        ClientHostRuntimeExitHealth.Capture(_orderedNodeIds, _orderedDirectExits);

    /// <summary>Captures a thread-safe snapshot of TCP traffic counters and active flows.</summary>
    public ClientHostTrafficSnapshot CaptureTraffic() => _traffic.Capture();

    /// <summary>
    /// Returns the actual remote endpoints of Connected direct exits that report one. Endpoints are
    /// copied; a null or unavailable exit is skipped so a TUN caller can fail closed when the set is empty.
    /// </summary>
    public IReadOnlyList<IPEndPoint> GetConnectedDirectExitEndPoints()
    {
        var endpoints = new List<IPEndPoint>(_orderedDirectExits.Length);
        foreach (IClientHostDirectTcpExit? direct in _orderedDirectExits)
        {
            if (direct is null || direct.State != ClientRuntimeState.Connected)
                continue;
            if (direct is IClientHostDirectExitEndpoint { ConnectedRemoteEndPoint: { } remote })
                endpoints.Add(new IPEndPoint(remote.Address, remote.Port));
        }
        return endpoints;
    }

    /// <summary>
    /// Dispatches one numeric TCP flow originating from the TUN data path through the same fresh-health
    /// policy evaluation and single selected direct exit as the loopback entry. It opens no socket itself
    /// and has no direct fallback; denied, unavailable or invalid requests fail closed.
    /// </summary>
    public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(
        IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        bool validFamily = source.AddressFamily is System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6
            && source.AddressFamily == destination.AddressFamily;
        if (!validFamily || destination.Port is < 1 or > 65535 || source.Port is < 0 or > 65535)
        {
            return ValueTask.FromException<IEntryTcpFlow>(new EntryFlowDispatchException(
                EntryFlowFailure.InvalidTarget, "The TUN TCP endpoints must use the same IPv4 or IPv6 family with valid ports."));
        }

        var request = new EntryFlowRequest(
            EntryProtocol.Socks5Connect,
            EntryTransportProtocol.Tcp,
            EntryDestination.FromAddress(destination.Address, destination.Port),
            source,
            new IPEndPoint(IPAddress.Loopback, 0));
        return DispatchTcpAsync(request, cancellationToken);
    }

    /// <summary>
    /// Dispatches one numeric UDP flow originating from a TUN device through the same policy and
    /// selected direct exit as the loopback proxy. IPv4 and IPv6 are supported when the selected exit
    /// implements native UDP datagram transport.
    /// </summary>
    public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(
        IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        bool validFamily = source.AddressFamily is System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6
            && source.AddressFamily == destination.AddressFamily;
        if (!validFamily || destination.Port is < 1 or > 65535 || source.Port is < 0 or > 65535)
        {
            return ValueTask.FromException<IEntryUdpFlow>(new EntryFlowDispatchException(
                EntryFlowFailure.InvalidTarget, "The TUN UDP endpoints must use the same IPv4 or IPv6 family with valid ports."));
        }
        EntryFlowRequest request;
        try
        {
            request = new EntryFlowRequest(
                EntryProtocol.Socks5UdpAssociate,
                EntryTransportProtocol.Udp,
                EntryDestination.FromAddress(destination.Address, destination.Port),
                source,
                new IPEndPoint(IPAddress.Loopback, 0));
        }
        catch (ArgumentException exception)
        {
            return ValueTask.FromException<IEntryUdpFlow>(new EntryFlowDispatchException(
                EntryFlowFailure.InvalidTarget, "The TUN UDP destination is not a numeric unicast endpoint.", exception));
        }
        return DispatchUdpAsync(request, cancellationToken);
    }

    /// <summary>
    /// Dispatches one ICMP or ICMPv6 echo flow originating from a TUN device through the same policy
    /// and selected direct exit as TCP and UDP flows. The selected exit must advertise ICMP echo support.
    /// </summary>
    public async ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(
        IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        if (source.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6)
            || source.AddressFamily != destination.AddressFamily)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TUN ICMP source and destination must use the same IPv4 or IPv6 family.");
        }
        IcmpExitRequest exitRequest;
        try
        {
            exitRequest = new IcmpExitRequest(destination);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TUN ICMP destination is not a supported numeric unicast endpoint.", exception);
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientHostState.Running)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The local client host is not running.");
        TransportProtocol transport = destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? TransportProtocol.Icmpv6
            : TransportProtocol.Icmp;
        PolicyDecision policyDecision = EvaluateNumericPolicy(source.Address, destination, transport);
        if (!PermitsPolicyExit(policyDecision))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy does not select a permitted exit for this ICMP flow.");
        IClientHostDirectTcpExit direct = ResolveExit(policyDecision);
        if (direct is not IClientHostDirectIcmpExit icmp || !icmp.IsIcmpEnabled)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "ICMP is unavailable on the selected direct exit.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.FlowEstablishTimeout);
        try
        {
            IEntryIcmpFlow flow = await icmp.OpenIcmpExitAsync(exitRequest, timeout.Token).ConfigureAwait(false);
            if (State != ClientHostState.Running || direct.State != ClientRuntimeState.Connected)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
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
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The direct ICMP exit flow could not be established in time.");
        }
        catch (EntryFlowDispatchException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct ICMP exit flow could not be established.", exception);
        }
    }

    /// <summary>Composes injected direct exits without starting any carrier or binding a socket.</summary>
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

        var directExits = new Dictionary<string, IClientHostDirectTcpExit>(StringComparer.Ordinal);
        var orderedDirectExits = new IClientHostDirectTcpExit?[plan.Nodes.Count];
        var orderedNodeIds = new string[plan.Nodes.Count];
        for (int i = 0; i < plan.Nodes.Count; i++)
        {
            ClientHostNode node = plan.Nodes[i];
            ClientHostExit exit = exitByNode[node.Id];
            IClientHostDirectTcpExit direct = exit.DirectTcpExit
                ?? throw new ArgumentException("Every exit must supply a direct TCP exit.", nameof(exits));
            orderedNodeIds[i] = node.Id;
            orderedDirectExits[i] = direct;
            directExits.Add(node.Id, direct);
        }

        return new ClientHost(options, plan.LocalProxyEndPoint, policySnapshot, pools, directExits, orderedNodeIds, orderedDirectExits, secrets);
    }

    /// <summary>
    /// Starts every injected direct TCP exit. Each node has exactly one transport path and ClientHost
    /// never opens a fallback carrier. If nothing reaches Connected, no listener is constructed.
    /// The caller cancellation token only bounds startup.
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
                if (_options.FastTcpBootstrap is { } fastTcpBootstrap)
                {
                    foreach (IClientHostDirectTcpExit? direct in _orderedDirectExits)
                    {
                        if (direct is not null && direct is not IClientHostFastTcpCarrier)
                            throw new ClientHostStartException("client_host.fasttcp_carrier_unsupported",
                                "The FastTCP bootstrap configuration requires every direct exit to implement IClientHostFastTcpCarrier.");
                    }
                    ClientHostFastTcpBootstrapContext context;
                    try
                    {
                        context = await ClientHostFastTcpBootstrap.AcquireAsync(fastTcpBootstrap, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        throw new ClientHostStartException("client_host.fasttcp_bootstrap_failed",
                            "The FastTCP bootstrap token could not be obtained from the cover front door.");
                    }
                    foreach (IClientHostDirectTcpExit? direct in _orderedDirectExits)
                    {
                        if (direct is not IClientHostFastTcpCarrier carrier)
                            continue;
                        try
                        {
                            await carrier.ConfigureFastTcpAsync(context, cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            throw;
                        }
                        catch (Exception)
                        {
                            throw new ClientHostStartException("client_host.fasttcp_carrier_configure_failed",
                                "The FastTCP carrier rejected the bootstrap token configuration.");
                        }
                    }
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
                for (int i = 0; i < _orderedDirectExits.Length; i++)
                {
                    IClientHostDirectTcpExit? direct = _orderedDirectExits[i];
                    if (direct is null)
                        continue;
                    if (direct.State == ClientRuntimeState.Connected)
                        connected++;
                    if (direct.State == ClientRuntimeState.Faulted)
                        faulted = true;
                }
                if (connected == 0)
                {
                    if (faulted)
                    {
                        throw new ClientHostStartException(
                            "client_host.authentication_or_security_fault",
                            "A direct exit reported a security or authentication fault; no exit connected and the local proxy was not started.");
                    }
                    throw new ClientHostStartException(
                        "client_host.no_eligible_carrier",
                        "No injected direct exit reached the Connected state; the local proxy was not started.");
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
                await CleanupDirectExitsAsync().ConfigureAwait(false);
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

    /// <summary>Stops accepting, cancels active entry relays, then closes direct exits and wipes secrets.</summary>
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
                    await CleanupDirectExitsAsync().ConfigureAwait(false);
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
            await CleanupDirectExitsAsync().ConfigureAwait(false);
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
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy does not select a permitted exit for this flow.");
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
        // Reject, DNS and an invalid exit all exclude that address from the direct path.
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
                lastFailure = new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct TCP exit flow could not be established.");
            }
        }

        if (!attempted)
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "No resolved address is permitted by policy for this flow.");
        throw lastFailure ?? new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct TCP exit flow could not be established.");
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
            // observation can never make a not-Connected exit eligible. Capture is done
            // for every evaluation (initial and per-resolved-address), never cached across
            // flows. A new context record leaves the caller's options immutable and shares
            // the thread-safe sticky side-table used by load-balance selectors.
            PolicyEvaluationContext runtimeContext = CreateRuntimePolicyContext();
            return PolicyEvaluator.Evaluate(_policySnapshot, facts.Build(), runtimeContext);
        }
        catch (Exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "Policy evaluation failed closed.");
        }
    }

    private PolicyDecision EvaluateNumericPolicy(IPAddress source, IPAddress destination, TransportProtocol transport)
    {
        try
        {
            FlowFacts facts = new FlowFactsBuilder()
                .SetSourceAddress(source)
                .SetDestinationAddress(destination)
                .SetTransport(transport)
                .Build();
            return PolicyEvaluator.Evaluate(_policySnapshot, facts, CreateRuntimePolicyContext());
        }
        catch (Exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "Policy evaluation failed closed.");
        }
    }

    private PolicyEvaluationContext CreateRuntimePolicyContext() => _options.PolicyContext with
    {
        Health = ClientHostRuntimeExitHealth.Capture(_orderedNodeIds, _orderedDirectExits),
        EvaluationTime = null,
        MaxObservationAge = null,
    };

    private IClientHostDirectTcpExit ResolveExit(PolicyDecision decision)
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
        if (!_directExits.TryGetValue(selectedNodeId, out IClientHostDirectTcpExit? direct) || direct is null)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected node has no injected direct TCP exit.");
        if (direct.State == ClientRuntimeState.Connected)
            return direct;
        Volatile.Write(ref _lastTcpDispatchDiagnostic, $"precheck: direct={direct.State}");
        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected direct exit is not connected.");
    }

    private async ValueTask<IEntryTcpFlow> OpenTcpExitFlowAsync(
        EntryFlowRequest request,
        IPAddress destinationAddress,
        PolicyDecision decision,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        IClientHostDirectTcpExit direct = ResolveExit(decision);
        TcpExitRequest exitRequest;
        try
        {
            exitRequest = new TcpExitRequest(destinationAddress, request.DestinationPort);
        }
        catch (ArgumentException)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.");
        }

        return await OpenDirectTcpExitFlowAsync(direct, exitRequest, timeoutToken, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<IEntryTcpFlow> OpenDirectTcpExitFlowAsync(
        IClientHostDirectTcpExit direct,
        TcpExitRequest exitRequest,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        try
        {
            IEntryTcpFlow flow = await direct.OpenTcpExitAsync(exitRequest, timeoutToken).ConfigureAwait(false);
            if (State != ClientHostState.Running || direct.State != ClientRuntimeState.Connected)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                Volatile.Write(ref _lastTcpDispatchDiagnostic, $"post-open direct state check: host={State} direct={direct.State}");
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The selected direct exit is no longer available.");
            }
            return _traffic.WrapFlow(flow, direct.NodeId);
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
        Volatile.Write(ref _lastUdpDispatchDiagnostic, null);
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
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The policy does not select a permitted exit for this flow.");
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
        // answer is evaluated independently; only addresses permitted for UDP and selecting a direct
        // UDP-capable exit are attempted.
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
                lastFailure = new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct UDP exit flow could not be established.");
            }
        }

        if (!attempted)
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "No resolved address is permitted by policy for this flow.");
        throw lastFailure ?? new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct UDP exit flow could not be established.");
    }

    private async ValueTask<IEntryUdpFlow> OpenUdpExitFlowAsync(
        EntryFlowRequest request,
        IPAddress destinationAddress,
        PolicyDecision decision,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        IClientHostDirectTcpExit direct = ResolveExit(decision);
        if (direct is not IClientHostDirectUdpExit udp || !udp.IsUdpEnabled)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "UDP is unavailable: the selected direct exit does not carry UDP flows.");
        UdpExitRequest exitRequest;
        try
        {
            exitRequest = new UdpExitRequest(destinationAddress, request.DestinationPort);
        }
        catch (ArgumentException)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a supported numeric unicast endpoint.");
        }

        return await OpenDirectUdpExitFlowAsync(direct, udp, exitRequest, timeoutToken, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<IEntryUdpFlow> OpenDirectUdpExitFlowAsync(
        IClientHostDirectTcpExit direct,
        IClientHostDirectUdpExit udp,
        UdpExitRequest exitRequest,
        CancellationToken timeoutToken,
        CancellationToken cancellationToken)
    {
        try
        {
            IEntryUdpFlow flow = await udp.OpenUdpExitAsync(exitRequest, timeoutToken).ConfigureAwait(false);
            if (State != ClientHostState.Running || direct.State != ClientRuntimeState.Connected)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                Volatile.Write(ref _lastUdpDispatchDiagnostic, "post-open direct state check: host=" + State + " direct=" + direct.State);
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
            Volatile.Write(ref _lastUdpDispatchDiagnostic, "timeout: direct=" + direct.State);
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The direct UDP exit flow could not be established in time.");
        }
        catch (EntryFlowDispatchException exception)
        {
            Volatile.Write(ref _lastUdpDispatchDiagnostic, "dispatch " + exception.Failure + ": " + exception.Message + "; direct=" + direct.State);
            throw;
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastUdpDispatchDiagnostic, "exception " + exception + "; direct=" + direct.State);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct UDP exit flow could not be established.");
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
        AllowUdpAssociate = _orderedDirectExits.Any(static direct => direct is IClientHostDirectUdpExit { IsUdpEnabled: true }),
        MaxConnections = _options.MaxConnections,
        MaxConnectionsPerSource = _options.MaxConnectionsPerSource,
        HandshakeTimeout = _options.HandshakeTimeout,
        RelayBufferSize = _options.RelayBufferSize,
        AcceptedSocketBufferBytes = _options.RelaySocketBufferBytes,
        AcceptedReceiveBufferBytes = _options.RelayReceiveSocketBufferBytes,
    };

    private async Task CleanupDirectExitsAsync()
    {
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
