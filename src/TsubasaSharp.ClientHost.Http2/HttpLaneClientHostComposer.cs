using TsubasaSharp.ClientHost;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;
using TsubasaSharp.HttpLane.Bond;

namespace TsubasaSharp.ClientHost.Http2;

/// <summary>
/// Safely composes the existing HTTPS HTTP/2 lane carrier with the existing client host plan and
/// credentials. One credential-bound <see cref="HttpLaneCarrierFactory"/> and one explicit
/// <see cref="HttpLaneAuthenticationGate"/> are created per plan node. No unapproved transport,
/// h2c/loopback exception, caller-supplied <see cref="HttpClient"/>, or fallback is accepted.
/// This type performs no network I/O and does not start a session or client host.
/// </summary>
public static class HttpLaneClientHostComposer
{
    /// <summary>
    /// Validates the plan and every node endpoint, then returns one binding per plan node in plan order.
    /// The caller keeps ownership of <paramref name="secrets"/>; this method and the returned gates and
    /// factories never dispose it. The caller must keep the secrets alive while bound gates are used.
    /// </summary>
    /// <param name="plan">The client host plan whose nodes are bound.</param>
    /// <param name="secrets">The resolved credential collection for the plan nodes.</param>
    /// <param name="options">Explicit lane, queue, packet, and time-provider settings.</param>
    /// <returns>Exactly one HTTP lane node binding per plan node, in plan order.</returns>
    /// <exception cref="ArgumentNullException">A required argument is null.</exception>
    /// <exception cref="ArgumentException">An option is missing, a plan node is null, or a node id is empty.</exception>
    /// <exception cref="HttpLaneBindingException">A path, endpoint, server name, credential, or plan id precondition is unsafe.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The existing frame codec or carrier factory rejects a size/queue option.</exception>
    public static IReadOnlyList<HttpLaneNodeBinding> Bind(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);

        if (options.LanePath is null)
        {
            throw new ArgumentException("An HTTP lane path is required.", nameof(options));
        }

        if (options.TimeProvider is null)
        {
            throw new ArgumentException("A time provider is required.", nameof(options));
        }

        // Validate the path on its own before any URI construction or credential lookup.
        _ = HttpLaneEndpointMapper.EncodeLanePath(options.LanePath);

        HashSet<string> nodeIds = new(StringComparer.Ordinal);
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (node is null)
            {
                throw new ArgumentException("The client host plan contains a null node.", nameof(plan));
            }

            if (string.IsNullOrWhiteSpace(node.Id))
            {
                throw new ArgumentException("Every client host plan node must have a non-empty node id.", nameof(plan));
            }

            if (!nodeIds.Add(node.Id))
            {
                throw new HttpLaneBindingException(
                    HttpLaneBindingErrorCodes.DuplicateNodeId,
                    "The client host plan contains duplicate node ids.");
            }
        }

        List<Uri> endpoints = new(plan.Nodes.Count);
        foreach (ClientHostNode node in plan.Nodes)
        {
            endpoints.Add(HttpLaneEndpointMapper.Map(node.Endpoint, options.LanePath, node.ServerName));
        }

        List<Ts1Credential> credentials = new(plan.Nodes.Count);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out Ts1Credential? credential) || credential is null)
            {
                throw new HttpLaneBindingException(
                    HttpLaneBindingErrorCodes.CredentialMissing,
                    "The credential for the HTTP lane node is missing.");
            }

            if (credential.IsDisposed)
            {
                throw new HttpLaneBindingException(
                    HttpLaneBindingErrorCodes.CredentialDisposed,
                    "The credential for the HTTP lane node has been disposed.");
            }

            if (credential.IsExpired(now))
            {
                throw new HttpLaneBindingException(
                    HttpLaneBindingErrorCodes.CredentialExpired,
                    "The credential for the HTTP lane node has expired.");
            }

            credentials.Add(credential);
        }

        if (secrets.Count != plan.Nodes.Count)
        {
            throw new HttpLaneBindingException(
                HttpLaneBindingErrorCodes.SecretCountMismatch,
                "The client host secrets do not contain exactly one credential per plan node.");
        }

        List<HttpLaneNodeBinding> bindings = new(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            ClientHostNode node = plan.Nodes[index];
            Ts1Credential credential = credentials[index];

            // No callbacks and no caller HttpClient: the carrier factory always creates its own
            // HTTPS/HTTP2/TLS1.3 handler. Loopback plaintext is never enabled.
            HttpLaneClientOptions laneOptions = new()
            {
                Endpoint = endpoints[index],
                BearerToken = credential.RevealToken(),
                MaxPacketSize = options.MaxPacketSize,
                OutboundQueueCapacity = options.OutboundQueueCapacity,
                MaxWriteBatchBytes = options.MaxWriteBatchBytes,
                InitialHttp2StreamWindowSize = options.InitialHttp2StreamWindowSize,
                AllowInsecureLoopback = false,
                TrustRoots = options.TrustRoots,
            };

            // The existing carrier factory validates packet, queue, batch and receive-window options using
            // the same APIs as a direct caller. Validation failures surface as ArgumentOutOfRangeException.
            HttpLaneCarrierFactory factory = new(laneOptions);
            HttpLaneAuthenticationGate gate = new(secrets, node.Id, credential, options.TimeProvider);
            ClientHostExit exit = new(node.Id, new ITs1CarrierFactory[] { factory }, gate);

            bindings.Add(new HttpLaneNodeBinding(
                node.Id,
                endpoints[index],
                factory,
                gate,
                exit,
                options.MaxPacketSize,
                options.OutboundQueueCapacity,
                options.MaxWriteBatchBytes,
                options.InitialHttp2StreamWindowSize));
        }

        return bindings.ToArray();
    }

    /// <summary>
    /// Compatibility wrapper for the original grouped API. It constructs a <see cref="BondCarrierOptions"/> with
    /// the requested fixed lane count and packet window and forwards every bound to the policy overload. The
    /// packet window accepts the new 1..65536 range; no silent clamp is applied.
    /// </summary>
    public static IReadOnlyList<HttpLaneBondedNodeBinding> BindBonded(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        int laneCount,
        int inboundWindowPackets = 64)
    {
        if (laneCount is not (2 or 4 or 8))
        {
            throw new ArgumentOutOfRangeException(nameof(laneCount), "An experimental grouped bond supports 2, 4 or 8 lanes.");
        }
        return BindBonded(plan, secrets, options, new BondCarrierOptions
        {
            LaneCount = laneCount,
            InboundWindowPackets = inboundWindowPackets,
        });
    }

    /// <summary>
    /// Experimental, default-off composition: validates the same plan and credentials as <see cref="Bind"/>, then
    /// replaces each node's single carrier factory with one <see cref="BondCarrierFactory"/> over exactly the
    /// configured number of independent owned-handler HTTPS HTTP/2 lane factories. The full validated
    /// <see cref="BondCarrierOptions"/> is retained unchanged: bounded packet and byte windows, optional bounded
    /// gap expiry and optional failed-lane retirement reach the real carrier without clamping. All child factories
    /// for one node carry a fresh random group presentation with the same group id/capability and distinct indexes;
    /// they share the node's one explicit authentication gate and credential. No connection is opened here, and
    /// the ordinary <see cref="Bind"/> path is untouched.
    /// </summary>
    public static IReadOnlyList<HttpLaneBondedNodeBinding> BindBonded(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        BondCarrierOptions bondOptions)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(bondOptions);
        bondOptions.Validate();
        if (bondOptions.LaneCount is not (2 or 4 or 8))
        {
            throw new ArgumentOutOfRangeException(nameof(bondOptions), "An experimental grouped bond supports 2, 4 or 8 lanes.");
        }

        // Reuse the existing plan, endpoint, credential and option validation; discard the single-lane factories.
        IReadOnlyList<HttpLaneNodeBinding> validated = Bind(plan, secrets, options);
        int laneCount = bondOptions.LaneCount;
        HttpLaneBondedNodeBinding[] bonded = new HttpLaneBondedNodeBinding[validated.Count];
        for (int nodeIndex = 0; nodeIndex < validated.Count; nodeIndex++)
        {
            HttpLaneNodeBinding single = validated[nodeIndex];
            ClientHostNode node = plan.Nodes[nodeIndex];
            if (!secrets.TryGetCredential(node.Id, out Ts1Credential? credential) || credential is null)
            {
                throw new HttpLaneBindingException(HttpLaneBindingErrorCodes.CredentialMissing, "The credential for the HTTP lane node is missing.");
            }

            string groupId = HttpLaneGroupAdmission.NewGroupId();
            string capability = HttpLaneGroupAdmission.NewCapability();
            HttpLaneCarrierFactory[] children = new HttpLaneCarrierFactory[laneCount];
            for (int lane = 0; lane < laneCount; lane++)
            {
                HttpLaneClientOptions laneOptions = new()
                {
                    Endpoint = single.Endpoint,
                    BearerToken = credential.RevealToken(),
                    MaxPacketSize = options.MaxPacketSize,
                    OutboundQueueCapacity = options.OutboundQueueCapacity,
                    MaxWriteBatchBytes = options.MaxWriteBatchBytes,
                    InitialHttp2StreamWindowSize = options.InitialHttp2StreamWindowSize,
                    AllowInsecureLoopback = false,
                    TrustRoots = options.TrustRoots,
                    Group = HttpLaneGroupAdmission.Create(groupId, capability, lane, laneCount),
                };
                children[lane] = new HttpLaneCarrierFactory(laneOptions);
            }

            var bondFactory = new BondCarrierFactory(children, bondOptions);
            var exit = new ClientHostExit(node.Id, new ITs1CarrierFactory[] { bondFactory }, single.AuthenticationGate);
            bonded[nodeIndex] = new HttpLaneBondedNodeBinding(
                node.Id,
                single.Endpoint,
                bondFactory,
                children,
                single.AuthenticationGate,
                exit,
                options.MaxPacketSize,
                options.OutboundQueueCapacity,
                options.MaxWriteBatchBytes,
                options.InitialHttp2StreamWindowSize,
                bondOptions);
        }
        return bonded;
    }

    /// <summary>Returns one exit per plan node carrying one composite bond factory and the shared node gate.</summary>
    public static IReadOnlyList<ClientHostExit> BindBondedExits(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        int laneCount,
        int inboundWindowPackets = 64)
    {
        IReadOnlyList<HttpLaneBondedNodeBinding> bindings = BindBonded(plan, secrets, options, laneCount, inboundWindowPackets);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    /// <summary>Returns one composite bond exit per plan node using the exact validated carrier policy.</summary>
    public static IReadOnlyList<ClientHostExit> BindBondedExits(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        BondCarrierOptions bondOptions)
    {
        IReadOnlyList<HttpLaneBondedNodeBinding> bindings = BindBonded(plan, secrets, options, bondOptions);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    /// <summary>Compatibility wrapper for the original grouped host composition; see <see cref="BindBonded(ClientHostPlan,ClientHostSecrets,HttpLaneClientHostOptions,int,int)"/>.</summary>
    public static ClientHost CreateHostBonded(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        int laneCount,
        int inboundWindowPackets = 64,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        IReadOnlyList<ClientHostExit> exits = BindBondedExits(plan, secrets, options, laneCount, inboundWindowPackets);
        return ClientHost.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }

    /// <summary>Experimental grouped counterpart of <see cref="CreateHost"/> using the exact validated bond policy; opens no connection.</summary>
    public static ClientHost CreateHostBonded(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        BondCarrierOptions bondOptions,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        IReadOnlyList<ClientHostExit> exits = BindBondedExits(plan, secrets, options, bondOptions);
        return ClientHost.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }

    /// <summary>
    /// Returns one <see cref="ClientHostExit"/> per plan node, each carrying exactly one owned-handler
    /// HTTP lane factory and its explicit node-bound authentication gate. The caller retains ownership
    /// of the supplied secrets until it passes them to <see cref="ClientHost.Create"/>.
    /// </summary>
    /// <param name="plan">The client host plan whose nodes are bound.</param>
    /// <param name="secrets">The resolved credential collection for the plan nodes.</param>
    /// <param name="options">Explicit lane, queue, packet, and time-provider settings.</param>
    /// <returns>Exactly one exit per plan node, in plan order.</returns>
    public static IReadOnlyList<ClientHostExit> BindExits(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options)
    {
        IReadOnlyList<HttpLaneNodeBinding> bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++)
        {
            exits[index] = bindings[index].Exit;
        }

        return exits;
    }

    /// <summary>
    /// Composes the bindings and calls the existing <see cref="ClientHost.Create"/> API. On success the
    /// returned client host takes ownership of <paramref name="secrets"/> under the existing host contract;
    /// the composition helper itself does not dispose them. No connection is opened by this method.
    /// </summary>
    /// <param name="plan">The client host plan whose nodes are bound.</param>
    /// <param name="policySnapshot">The compiled policy snapshot passed to <see cref="ClientHost.Create"/>.</param>
    /// <param name="secrets">The resolved credential collection for the plan nodes.</param>
    /// <param name="options">Explicit lane, queue, packet, and time-provider settings.</param>
    /// <param name="hostOptions">Optional existing client host options.</param>
    /// <returns>The configured client host. The caller owns it and must stop/dispose it normally.</returns>
    public static ClientHost CreateHost(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        HttpLaneClientHostOptions options,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);

        IReadOnlyList<ClientHostExit> exits = BindExits(plan, secrets, options);
        return ClientHost.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }
}
