using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.TlsTcp;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.StreamCore.Client;

/// <summary>One composed StreamCoreV1 primary plus T1/TLS-TCP fallback binding; contains no credential material.</summary>
public sealed class StreamCoreTcpFallbackNodeBinding
{
    internal StreamCoreTcpFallbackNodeBinding(string nodeId, Uri endpoint, string serverName, ClientHostCompositeExit composite, ClientHostExit exit)
    {
        NodeId = nodeId; Endpoint = endpoint; ServerName = serverName; Composite = composite; Exit = exit;
    }

    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The node endpoint used for both the UDP primary and the TCP fallback.</summary>
    public Uri Endpoint { get; }
    /// <summary>The explicit TLS hostname / SNI used for both carriers.</summary>
    public string ServerName { get; }
    /// <summary>The effective exit wired into ClientHost; its CarrierKind reports the active path.</summary>
    public ClientHostCompositeExit Composite { get; }
    /// <summary>The ClientHostExit wiring this composite into the host.</summary>
    public ClientHostExit Exit { get; }
    /// <inheritdoc />
    public override string ToString() => $"StreamCoreV1 + T1/TLS-TCP fallback node binding {NodeId}";
}

/// <summary>
/// Default composition of the StreamCoreV1 UDP carrier with a T1/TLS-TCP fallback per node. Both
/// carriers validate the same plan, endpoint, trust roots and credentials. The primary UDP carrier
/// starts first and must pass a real StreamCore cookie/TLS 1.3/TS1Q readiness probe; the TCP carrier
/// is started only when UDP is unavailable, fails its probe or loses connectivity. Recovery probes
/// use bounded exponential backoff and switch only subsequent new flows back to UDP. Established
/// flows are never migrated or replayed, UDP exit associations fail closed on the T1 path, and no
/// DIRECT path is introduced. ClientHost keeps ownership of policy, DNS and destination checks.
/// </summary>
public static class StreamCoreTcpFallbackClientHostComposer
{
    /// <summary>Validates both carriers' options and the shared plan/credentials; performs no network I/O.</summary>
    public static IReadOnlyList<StreamCoreTcpFallbackNodeBinding> Bind(
        ClientHostPlan plan, ClientHostSecrets secrets, StreamCoreClientOptions primaryOptions,
        TlsTcpClientOptions fallbackOptions, ClientHostCompositeExitOptions? compositeOptions = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(primaryOptions);
        ArgumentNullException.ThrowIfNull(fallbackOptions);
        IReadOnlyList<StreamCoreNodeBinding> primary = StreamCoreClientHostComposer.Bind(plan, secrets, primaryOptions);
        IReadOnlyList<TlsTcpNodeBinding> fallback = TlsTcpClientHostComposer.Bind(plan, secrets, fallbackOptions);
        if (primary.Count != fallback.Count || primary.Count != plan.Nodes.Count)
            throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.OptionsInvalid, "The primary and fallback bindings must cover exactly the plan nodes.");
        var bindings = new List<StreamCoreTcpFallbackNodeBinding>(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            StreamCoreNodeBinding p = primary[index];
            TlsTcpNodeBinding f = fallback[index];
            if (!string.Equals(p.NodeId, f.NodeId, StringComparison.Ordinal))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.OptionsInvalid, "The primary and fallback bindings are not in the same node order.");
            if (!secrets.TryGetCredential(p.NodeId, out Ts1Credential? credential) || credential is null)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.CredentialMissing, "The credential for the fallback node is missing.");
            string nodeId = p.NodeId;
            Uri endpoint = p.Endpoint;
            string serverName = p.ServerName;
            if (!string.Equals(serverName, f.ServerName, StringComparison.Ordinal))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.ServerNameInvalid, "The primary and fallback TLS server names must match.");
            var composite = new ClientHostCompositeExit(
                nodeId,
                () => new StreamCoreExitSession(nodeId, endpoint, serverName, credential, primaryOptions),
                () => new TlsTcpExitSession(nodeId, endpoint, serverName, credential, fallbackOptions),
                compositeOptions);
            bindings.Add(new StreamCoreTcpFallbackNodeBinding(nodeId, endpoint, serverName, composite, new ClientHostExit(nodeId, composite)));
        }
        return bindings;
    }

    /// <summary>Creates the ClientHost wiring every node to a UDP-first composite exit; no session starts here.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        StreamCoreClientOptions primaryOptions, TlsTcpClientOptions fallbackOptions,
        ClientHostCompositeExitOptions? compositeOptions = null, ClientHostOptions? hostOptions = null)
        => CreateHost(plan, policySnapshot, secrets, primaryOptions, fallbackOptions, compositeOptions, hostOptions, out _);

    /// <summary>Creates the ClientHost and returns the per-node composite bindings for diagnostics and statistics.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        StreamCoreClientOptions primaryOptions, TlsTcpClientOptions fallbackOptions,
        ClientHostCompositeExitOptions? compositeOptions, ClientHostOptions? hostOptions,
        out IReadOnlyList<StreamCoreTcpFallbackNodeBinding> bindings)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        bindings = Bind(plan, secrets, primaryOptions, fallbackOptions, compositeOptions);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return ClientHostType.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }
}
