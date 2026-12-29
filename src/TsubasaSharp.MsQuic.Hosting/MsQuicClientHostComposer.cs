using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.ClientHost;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;
using TsubasaSharp.HttpLane;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Explicit opt-in composition of the direct native MsQuic carrier into the existing ClientHost.
/// It binds one carrier factory and one explicit credential gate per plan node, forces the runtime
/// carrier preference to QuicNative, and never opens a connection or substitutes another transport.
/// </summary>
public static class MsQuicClientHostComposer
{
    /// <summary>
    /// Validates the plan, options, trust roots and bound credentials, then returns one binding per
    /// plan node. The caller retains ownership of the secrets and trust roots and must keep them
    /// alive while the returned gates and factories are used. No network I/O is performed here.
    /// </summary>
    public static IReadOnlyList<MsQuicNodeBinding> Bind(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        MsQuicClientHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);
        if (options.TimeProvider is null) throw new ArgumentException("A time provider is required.", nameof(options));
        MsQuicHostTimeouts.RequireBoundedPositive(options.HandshakeTimeout, nameof(options));
        MsQuicHostTimeouts.RequireBoundedPositive(options.IdleTimeout, nameof(options));
        if (options.MaxPacketSize is < Ts1FrameCodec.MinimumMaxPacketSize or > Ts1FrameCodec.MaximumMaxPacketSize)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPacketSize must be between 64 and 65535 bytes.");
        if (options.DatagramOptions is null) throw new ArgumentException("Datagram options are required.", nameof(options));
        options.DatagramOptions.Validate();
        MsQuicReceiveWindowLimits.Validate(options.StreamReceiveWindowBytes, options.StreamReceiveBufferBytes, options.ConnectionFlowControlWindowBytes);
        if (!Enum.IsDefined(options.CongestionControlAlgorithm))
            throw new ArgumentOutOfRangeException(nameof(options), options.CongestionControlAlgorithm, "CongestionControlAlgorithm must be Default, Cubic or Bbr.");
        if (options.EnableUnreliableDatagrams && options.DatagramOptions.SendWindowBytes < options.MaxPacketSize)
            throw new ArgumentOutOfRangeException(nameof(options), "Datagram SendWindowBytes must be at least MaxPacketSize when unreliable datagrams are enabled.");

        X509Certificate2[] trustRoots = options.TrustRoots is null ? [] : options.TrustRoots.ToArray();
        if (trustRoots.Length == 0 || trustRoots.Any(static root => root is null))
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.TrustRootsInvalid,
                "At least one caller-supplied trust root certificate is required for the direct MsQuic carrier.");
        }

        HashSet<string> nodeIds = new(StringComparer.Ordinal);
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (node is null) throw new ArgumentException("The client host plan contains a null node.", nameof(plan));
            if (string.IsNullOrWhiteSpace(node.Id)) throw new ArgumentException("Every client host plan node must have a non-empty node id.", nameof(plan));
            if (!nodeIds.Add(node.Id))
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.DuplicateNodeId, "The client host plan contains duplicate node ids.");
        }

        List<(Uri Endpoint, string ServerName)> targets = new(plan.Nodes.Count);
        foreach (ClientHostNode node in plan.Nodes)
        {
            Uri endpoint = node.Endpoint;
            if (endpoint is null || !endpoint.IsAbsoluteUri)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointInvalid, "The direct MsQuic node endpoint must be an absolute HTTPS URI.");
            if (!string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointNotHttps, "The direct MsQuic node endpoint must use HTTPS; plaintext is never accepted.");
            if (endpoint.UserInfo.Length != 0)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointUserInfoForbidden, "User information is forbidden in a direct MsQuic node endpoint.");
            if (endpoint.Query.Length != 0)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointQueryForbidden, "A query is not supported in a direct MsQuic node endpoint.");
            if (endpoint.Fragment.Length != 0)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointFragmentForbidden, "A fragment is not supported in a direct MsQuic node endpoint.");
            if (string.IsNullOrWhiteSpace(endpoint.DnsSafeHost) || endpoint.Port is < 1 or > 65535)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointInvalid, "The direct MsQuic node endpoint must carry a host and a port in 1..65535.");

            string serverName = node.ServerName ?? endpoint.DnsSafeHost;
            if (string.IsNullOrWhiteSpace(serverName) || serverName.Length > 253 ||
                serverName.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
            {
                throw new MsQuicHostBindingException(
                    MsQuicHostBindingErrorCodes.ServerNameInvalid,
                    "The direct MsQuic node server name must be a non-empty hostname without whitespace or control characters.");
            }
            targets.Add((endpoint, serverName));
        }

        List<Ts1Credential> credentials = new(plan.Nodes.Count);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out Ts1Credential? credential) || credential is null)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.CredentialMissing, "The credential for the direct MsQuic node is missing.");
            if (credential.IsDisposed)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.CredentialDisposed, "The credential for the direct MsQuic node has been disposed.");
            if (credential.IsExpired(now))
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.CredentialExpired, "The credential for the direct MsQuic node has expired.");
            credentials.Add(credential);
        }

        if (secrets.Count != plan.Nodes.Count)
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.SecretCountMismatch,
                "The client host secrets do not contain exactly one credential per plan node.");
        }

        List<MsQuicNodeBinding> bindings = new(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            ClientHostNode node = plan.Nodes[index];
            (Uri endpoint, string serverName) = targets[index];
            var gate = new MsQuicAuthenticationGate(node.Id, secrets, credentials[index], options.TimeProvider);
            var factory = new MsQuicCarrierFactory(node, serverName, credentials[index], trustRoots, options);
            var exit = new ClientHostExit(node.Id, [factory], gate);
            bindings.Add(new MsQuicNodeBinding(node.Id, endpoint, serverName, factory, gate, exit));
        }
        return bindings;
    }

    /// <summary>Returns one ClientHostExit per plan node, in plan order.</summary>
    public static IReadOnlyList<ClientHostExit> BindExits(
        ClientHostPlan plan, ClientHostSecrets secrets, MsQuicClientHostOptions options)
    {
        IReadOnlyList<MsQuicNodeBinding> bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    /// <summary>
    /// Creates the real ClientHost with direct MsQuic exits and forces RuntimeOptions.PreferredCarrier
    /// to QuicNative. An explicit preference for any other carrier is rejected. The native runtime
    /// gate runs before the host is created. No connection is opened by this method.
    /// </summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        MsQuicClientHostOptions options,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        ClientHostOptions effectiveHostOptions = WithQuicNative(hostOptions);
        IReadOnlyList<ClientHostExit> exits = BindExits(plan, secrets, options);
        MsQuicHostRuntime.EnsureSupported();
        return ClientHostType.Create(plan, policySnapshot, exits, secrets, effectiveHostOptions);
    }

    /// <summary>
    /// Same as <see cref="CreateHost(ClientHostPlan, CompiledPolicySnapshot, ClientHostSecrets, MsQuicClientHostOptions, ClientHostOptions?)"/>,
    /// and returns the node bindings so callers can reach the carrier factories' diagnostic accessors,
    /// for example <see cref="MsQuicCarrierFactory.GetConnectionStatisticsSnapshots"/>.
    /// </summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        MsQuicClientHostOptions options,
        ClientHostOptions? hostOptions,
        out IReadOnlyList<MsQuicNodeBinding> bindings)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        ClientHostOptions effectiveHostOptions = WithQuicNative(hostOptions);
        bindings = Bind(plan, secrets, options);
        MsQuicHostRuntime.EnsureSupported();
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return ClientHostType.Create(plan, policySnapshot, exits, secrets, effectiveHostOptions);
    }

    internal static ClientHostOptions WithQuicNative(ClientHostOptions? hostOptions)
    {
        if (hostOptions is null)
        {
            return new ClientHostOptions
            {
                RuntimeOptions = new ClientRuntimeOptions { PreferredCarrier = ClientCarrierKind.NativeQuic },
            };
        }

        if (hostOptions.RuntimeOptions is null)
            throw new ArgumentException("ClientHost runtime options are required.", nameof(hostOptions));
        if (hostOptions.RuntimeOptions.PreferredCarrier is { } preferred && preferred != ClientCarrierKind.NativeQuic)
        {
            throw new ArgumentException(
                "The client host options explicitly prefer " + preferred + "; this composer only supplies the direct MsQuic carrier and never falls back to another carrier.",
                nameof(hostOptions));
        }

        return new ClientHostOptions
        {
            PolicyContext = hostOptions.PolicyContext,
            RuntimeOptions = hostOptions.RuntimeOptions with { PreferredCarrier = ClientCarrierKind.NativeQuic },
            LegacyRuntimeOptions = hostOptions.LegacyRuntimeOptions is { } legacy
                ? legacy with { PreferredCarrier = Ts1CarrierKind.QuicNative }
                : null,
            DomainResolver = hostOptions.DomainResolver,
            FlowEstablishTimeout = hostOptions.FlowEstablishTimeout,
            RelayPollInterval = hostOptions.RelayPollInterval,
            RelayBufferSize = hostOptions.RelayBufferSize,
            MaxConnections = hostOptions.MaxConnections,
            MaxConnectionsPerSource = hostOptions.MaxConnectionsPerSource,
            HandshakeTimeout = hostOptions.HandshakeTimeout,
        };
    }
}
