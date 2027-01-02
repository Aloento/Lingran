using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.TlsTcp;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.StreamCore.Client;

/// <summary>One composed StreamCoreV1 → FastTCP raw → T1/TLS-TCP binding; contains no credential material.</summary>
public sealed class StreamCoreFastTcpTcpFallbackNodeBinding
{
    internal StreamCoreFastTcpTcpFallbackNodeBinding(string nodeId, Uri endpoint, string serverName, int fastTcpPort,
        ClientHostCompositeExit composite, ClientHostExit exit)
    {
        NodeId = nodeId; Endpoint = endpoint; ServerName = serverName; FastTcpPort = fastTcpPort; Composite = composite; Exit = exit;
    }

    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The node endpoint used for the StreamCoreV1 UDP primary and the T1/TLS-TCP fallback.</summary>
    public Uri Endpoint { get; }
    /// <summary>The explicit TLS hostname / SNI used for all three carriers.</summary>
    public string ServerName { get; }
    /// <summary>The dedicated TCP port on which the raw FastTCP middle tier is served.</summary>
    public int FastTcpPort { get; }
    /// <summary>The effective exit wired into ClientHost; its CarrierKind reports the active path.</summary>
    public ClientHostCompositeExit Composite { get; }
    /// <summary>The ClientHostExit wiring this composite into the host.</summary>
    public ClientHostExit Exit { get; }
    /// <inheritdoc />
    public override string ToString() => $"StreamCoreV1 → FastTCP → T1/TLS-TCP node binding {NodeId}";
}

/// <summary>
/// Explicit opt-in composition of three ordered carriers per node: StreamCoreV1 (primary), raw FastTCP
/// (secondary) and T1/TLS-TCP (fallback). The middle raw FastTCP carrier is bound to its own bootstrap
/// target port and a dedicated server port so it can coexist with the kernel T1 listener; the node endpoint
/// port continues to serve StreamCoreV1 and T1. ClientHost acquires the bootstrap token once, the composite
/// hands it to the raw tier right before that tier starts and re-acquires a fresh lease from the retained
/// bootstrap options whenever a retired raw tier is retried. Tiers are tried strictly in order, only new
/// flows use the active tier, recovery probes switch only subsequent flows, UDP is offered only while the
/// active carrier supports it, no DIRECT path exists and when every tier is down opens fail closed.
/// </summary>
public static class StreamCoreFastTcpTcpFallbackClientHostComposer
{
    /// <summary>Validates all three carriers' options and the shared plan/credentials; performs no network I/O.</summary>
    public static IReadOnlyList<StreamCoreFastTcpTcpFallbackNodeBinding> Bind(
        ClientHostPlan plan, ClientHostSecrets secrets, StreamCoreClientOptions primaryOptions,
        ClientFastTcpRawConfig raw, byte[] admissionKey, TlsTcpClientOptions fallbackOptions,
        ClientHostCompositeExitOptions? compositeOptions = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(primaryOptions);
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(admissionKey);
        ArgumentNullException.ThrowIfNull(fallbackOptions);
        if (plan.Nodes.Count != 1)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.SingleNodeRequired,
                "The three-tier StreamCoreV1 → FastTCP → T1 composition binds exactly one configured node; add one process per node.");
        IReadOnlyList<StreamCoreNodeBinding> primary = StreamCoreClientHostComposer.Bind(plan, secrets, primaryOptions);
        IReadOnlyList<TlsTcpNodeBinding> fallback = TlsTcpClientHostComposer.Bind(plan, secrets, fallbackOptions);
        FastTcpRawClientCarrierTemplate rawTemplate = FastTcpRawClientHostComposer.CreateTemplate(
            plan, secrets, primaryOptions.TrustRoots, raw, admissionKey, primaryOptions.TlsBackend);
        if (primary.Count != fallback.Count || primary.Count != plan.Nodes.Count)
            throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.OptionsInvalid, "The primary and fallback bindings must cover exactly the plan nodes.");
        var bindings = new List<StreamCoreFastTcpTcpFallbackNodeBinding>(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            StreamCoreNodeBinding p = primary[index];
            TlsTcpNodeBinding f = fallback[index];
            if (!string.Equals(p.NodeId, f.NodeId, StringComparison.Ordinal) || !string.Equals(p.NodeId, rawTemplate.NodeId, StringComparison.Ordinal))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.OptionsInvalid, "The primary, secondary and fallback bindings are not in the same node order.");
            if (!secrets.TryGetCredential(p.NodeId, out Ts1Credential? credential) || credential is null)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.CredentialMissing, "The credential for the three-tier node is missing.");
            string nodeId = p.NodeId;
            Uri endpoint = p.Endpoint;
            string serverName = p.ServerName;
            if (!string.Equals(serverName, f.ServerName, StringComparison.Ordinal))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.ServerNameInvalid, "The StreamCoreV1 and T1 TLS server names must match.");
            int rawPort = raw.ServerPort ?? rawTemplate.Bootstrap.TargetPort;
            if (rawPort == endpoint.Port)
                throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                    "fastTcpRaw.serverPort must differ from the node endpoint port so raw FastTCP does not collide with the T1 listener.");
            var composite = new ClientHostCompositeExit(
                nodeId,
                [
                    () => new StreamCoreExitSession(nodeId, endpoint, serverName, credential, primaryOptions),
                    () => rawTemplate.CreateSession(),
                    () => new TlsTcpExitSession(nodeId, endpoint, serverName, credential, fallbackOptions),
                ],
                compositeOptions ?? new ClientHostCompositeExitOptions { InitialCarrierKindHint = ClientCarrierKind.StreamCore });
            bindings.Add(new StreamCoreFastTcpTcpFallbackNodeBinding(nodeId, endpoint, serverName, rawPort, composite, new ClientHostExit(nodeId, composite)));
        }
        return bindings;
    }

    /// <summary>Creates the ClientHost wiring the node to the three-tier composite exit; no session starts here.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        StreamCoreClientOptions primaryOptions, ClientFastTcpRawConfig raw, byte[] admissionKey,
        TlsTcpClientOptions fallbackOptions, ClientHostCompositeExitOptions? compositeOptions = null,
        ClientHostOptions? hostOptions = null)
        => CreateHost(plan, policySnapshot, secrets, primaryOptions, raw, admissionKey, fallbackOptions, compositeOptions, hostOptions, out _);

    /// <summary>Creates the ClientHost and returns the composite bindings for diagnostics and statistics.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        StreamCoreClientOptions primaryOptions, ClientFastTcpRawConfig raw, byte[] admissionKey,
        TlsTcpClientOptions fallbackOptions, ClientHostCompositeExitOptions? compositeOptions,
        ClientHostOptions? hostOptions, out IReadOnlyList<StreamCoreFastTcpTcpFallbackNodeBinding> bindings)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        bindings = Bind(plan, secrets, primaryOptions, raw, admissionKey, fallbackOptions, compositeOptions);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        // ClientHost acquires the initial FastTCP bootstrap context once and calls ConfigureFastTcpAsync on the
        // composite; the composite forwards/re-acquires it lazily for the raw tier only.
        ClientHostOptions options = ConfigureHostOptions(plan, secrets, primaryOptions, raw, admissionKey, hostOptions);
        return ClientHostType.Create(plan, policySnapshot, exits, secrets, options);
    }

    /// <summary>
    /// Returns a copy of the host options carrying the bootstrap source for this three-tier composition.
    /// Hosts that build the exits themselves (for example the desktop runtime) must pass the result to
    /// ClientHost.Create so the composite receives its FastTCP context before the raw tier starts.
    /// </summary>
    public static ClientHostOptions ConfigureHostOptions(ClientHostPlan plan, ClientHostSecrets secrets,
        StreamCoreClientOptions primaryOptions, ClientFastTcpRawConfig raw, byte[] admissionKey,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(primaryOptions);
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(admissionKey);
        FastTcpRawClientCarrierTemplate template = FastTcpRawClientHostComposer.CreateTemplate(
            plan, secrets, primaryOptions.TrustRoots, raw, admissionKey, primaryOptions.TlsBackend);
        return FastTcpRawClientHostComposer.ConfigureHostOptions(hostOptions, template.Bootstrap);
    }
}
