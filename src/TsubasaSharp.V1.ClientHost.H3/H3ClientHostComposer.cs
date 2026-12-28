using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.H3Client;
using TsubasaSharp.V1.Nodes;
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ClientHost.H3;

/// <summary>
/// Safely composes the standards-only HTTP/3 datagram carrier with the existing client host plan and
/// credentials. One credential-bound <see cref="H3ClientCarrierFactory"/> and one explicit
/// <see cref="H3ClientAuthenticationGate"/> are created per plan node. No fallback transport, insecure
/// loopback exception, caller-supplied transport, or caller-provided network implementation is accepted.
/// This type performs no network I/O, launches no helper, and does not start a session or client host.
/// </summary>
public static class H3ClientHostComposer
{
    /// <summary>
    /// Validates the plan and every node endpoint, then returns one binding per plan node in plan order.
    /// The caller keeps ownership of <paramref name="secrets"/>; this method and the returned gates and
    /// factories never dispose it. The caller must keep the secrets alive while bound gates are used.
    /// </summary>
    /// <param name="plan">The client host plan whose nodes are bound.</param>
    /// <param name="secrets">The resolved credential collection for the plan nodes.</param>
    /// <param name="options">Explicit HTTP/3 path, helper executable, trust roots, sizes and timeout settings.</param>
    /// <returns>Exactly one HTTP/3 node binding per plan node, in plan order.</returns>
    /// <exception cref="ArgumentNullException">A required argument is null.</exception>
    /// <exception cref="ArgumentException">An option is missing, a plan node is null, or a node id is empty.</exception>
    /// <exception cref="H3ClientBindingException">A path, endpoint, credential, or plan id precondition is unsafe.</exception>
    /// <exception cref="H3ClientConfigurationException">The HTTP/3 carrier options (including required trust roots) are invalid.</exception>
    public static IReadOnlyList<H3ClientNodeBinding> Bind(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        H3ClientHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);
        if (options.LanePath is null)
        {
            throw new ArgumentException("An HTTP/3 lane path is required.", nameof(options));
        }
        if (options.TimeProvider is null)
        {
            throw new ArgumentException("A time provider is required.", nameof(options));
        }

        // Validate the path on its own before URI construction or credential lookup.
        _ = H3EndpointMapper.EncodeLanePath(options.LanePath);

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
                throw new H3ClientBindingException(
                    H3ClientBindingErrorCodes.DuplicateNodeId,
                    "The client host plan contains duplicate node ids.");
            }
        }

        List<Uri> endpoints = new(plan.Nodes.Count);
        foreach (ClientHostNode node in plan.Nodes)
        {
            endpoints.Add(H3EndpointMapper.Map(node.Endpoint, options.LanePath));
        }

        List<Ts1Credential> credentials = new(plan.Nodes.Count);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out Ts1Credential? credential) || credential is null)
            {
                throw new H3ClientBindingException(
                    H3ClientBindingErrorCodes.CredentialMissing,
                    "The credential for the HTTP/3 node is missing.");
            }
            if (credential.IsDisposed)
            {
                throw new H3ClientBindingException(
                    H3ClientBindingErrorCodes.CredentialDisposed,
                    "The credential for the HTTP/3 node has been disposed.");
            }
            if (credential.IsExpired(now))
            {
                throw new H3ClientBindingException(
                    H3ClientBindingErrorCodes.CredentialExpired,
                    "The credential for the HTTP/3 node has expired.");
            }
            credentials.Add(credential);
        }

        if (secrets.Count != plan.Nodes.Count)
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.SecretCountMismatch,
                "The client host secrets do not contain exactly one credential per plan node.");
        }

        List<H3ClientNodeBinding> bindings = new(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            ClientHostNode node = plan.Nodes[index];
            Ts1Credential credential = credentials[index];

            H3ClientOptions carrierOptions = new()
            {
                Endpoint = endpoints[index],
                ServerName = node.ServerName,
                BearerToken = credential.RevealToken(),
                TrustRoots = options.TrustRoots,
                MaxPacketSize = options.MaxPacketSize,
                QuicInitialPacketSize = options.QuicInitialPacketSize,
                HelperExecutablePath = options.HelperExecutablePath,
                StartupTimeoutMs = options.StartupTimeoutMs,
                ShutdownTimeoutMs = options.ShutdownTimeoutMs,
                HandshakeTimeoutMs = options.HandshakeTimeoutMs,
                IdleTimeoutMs = options.IdleTimeoutMs,
                KeepAliveMs = options.KeepAliveMs,
                SettingsTimeoutMs = options.SettingsTimeoutMs,
            };
            H3ClientCarrierFactory factory = new(carrierOptions);
            H3ClientAuthenticationGate gate = new(secrets, node.Id, credential, options.TimeProvider);
            ClientHostExit exit = new(node.Id, new ITs1CarrierFactory[] { factory }, gate);

            bindings.Add(new H3ClientNodeBinding(
                node.Id,
                endpoints[index],
                factory.ServerName,
                factory,
                gate,
                exit,
                options.MaxPacketSize,
                options.QuicInitialPacketSize,
                factory.DatagramPayloadCapability));
        }

        return bindings.ToArray();
    }

    /// <summary>
    /// Returns one <see cref="ClientHostExit"/> per plan node, each carrying exactly one standards-only
    /// HTTP/3 carrier factory and its explicit node-bound authentication gate. The caller retains ownership
    /// of the supplied secrets until it passes them to <see cref="ClientHost.Create"/>.
    /// </summary>
    /// <param name="plan">The client host plan whose nodes are bound.</param>
    /// <param name="secrets">The resolved credential collection for the plan nodes.</param>
    /// <param name="options">Explicit HTTP/3 path, helper executable, trust roots, sizes and timeout settings.</param>
    /// <returns>Exactly one exit per plan node, in plan order.</returns>
    public static IReadOnlyList<ClientHostExit> BindExits(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        H3ClientHostOptions options)
    {
        IReadOnlyList<H3ClientNodeBinding> bindings = Bind(plan, secrets, options);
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
    /// <param name="options">Explicit HTTP/3 path, helper executable, trust roots, sizes and timeout settings.</param>
    /// <param name="hostOptions">Optional existing client host options.</param>
    /// <returns>The configured client host. The caller owns it and must stop/dispose it normally.</returns>
    public static ClientHost CreateHost(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        H3ClientHostOptions options,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        IReadOnlyList<ClientHostExit> exits = BindExits(plan, secrets, options);
        return ClientHost.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }
}
