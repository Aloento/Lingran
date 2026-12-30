using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.ClientHost;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;

namespace TsubasaSharp.QuicStreams;

/// <summary>One composed QUIC-STREAM/1 node binding. It never contains credential material.</summary>
public sealed class QuicStreamNodeBinding
{
    internal QuicStreamNodeBinding(
        string nodeId,
        Uri endpoint,
        string serverName,
        QuicStreamExitSession session,
        ClientHostExit exit)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        ServerName = serverName;
        Session = session;
        Exit = exit;
    }

    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The node endpoint; only its host and port select the QUIC target and its path is not sent.</summary>
    public Uri Endpoint { get; }
    /// <summary>The explicit TLS hostname / SNI used for this node.</summary>
    public string ServerName { get; }
    /// <summary>The QUIC-STREAM/1 session for this node.</summary>
    public QuicStreamExitSession Session { get; }
    /// <summary>The ClientHostExit wiring this node to the composer.</summary>
    public ClientHostExit Exit { get; }

    /// <inheritdoc />
    public override string ToString() => $"QUIC-STREAM/1 node binding {NodeId}";
}

/// <summary>
/// Explicit opt-in composition of the QUIC-STREAM/1 profile into the existing ClientHost. It binds
/// one session and one ClientHostExit per plan node using the same plan, endpoint, trust-root and
/// credential checks as the QUIC-STREAM/1 host configuration, and never opens a connection here.
/// The thin profile is the only transport bound by this composer: there is no legacy TS1 carrier,
/// authentication gate or fallback path for a node. A refused ALPN or any other failed thin startup
/// therefore leaves that exit unavailable/faulted and never connects or authenticates elsewhere.
/// </summary>
public static class QuicStreamClientHostComposer
{
    /// <summary>Validates the plan, options, trust roots and bound credentials. No network I/O is performed.</summary>
    public static IReadOnlyList<QuicStreamNodeBinding> Bind(
        ClientHostPlan plan,
        ClientHostSecrets secrets,
        QuicStreamClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);
        List<(ClientHostNode Node, Uri Endpoint, string ServerName, Ts1Credential Credential)> validated = Validate(plan, secrets, options);
        var bindings = new List<QuicStreamNodeBinding>(validated.Count);
        for (int index = 0; index < validated.Count; index++)
        {
            ClientHostNode node = validated[index].Node;
            var session = new QuicStreamExitSession(node.Id, validated[index].Endpoint, validated[index].ServerName, validated[index].Credential, options);
            var exit = new ClientHostExit(node.Id, session);
            bindings.Add(new QuicStreamNodeBinding(node.Id, validated[index].Endpoint, validated[index].ServerName, session, exit));
        }
        return bindings;
    }

    /// <summary>Returns one ClientHostExit per plan node, in plan order.</summary>
    public static IReadOnlyList<ClientHostExit> BindExits(
        ClientHostPlan plan, ClientHostSecrets secrets, QuicStreamClientOptions options)
    {
        IReadOnlyList<QuicStreamNodeBinding> bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    /// <summary>Creates the real ClientHost with QUIC-STREAM/1 exits. The native runtime gate runs first; no connection is opened here.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        QuicStreamClientOptions options,
        ClientHostOptions? hostOptions = null)
    {
        return CreateHost(plan, policySnapshot, secrets, options, hostOptions, out _);
    }

    /// <summary>Creates the real ClientHost and returns the node bindings for diagnostics and statistics.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan,
        CompiledPolicySnapshot policySnapshot,
        ClientHostSecrets secrets,
        QuicStreamClientOptions options,
        ClientHostOptions? hostOptions,
        out IReadOnlyList<QuicStreamNodeBinding> bindings)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        bindings = Bind(plan, secrets, options);
        if (options.Profile == TsubasaSharp.Config.QuicStreamProfile.Http3Exit
            && options.LookProfile != TsubasaSharp.Config.QuicStreamLookProfile.U2Look)
            Http3NativeRuntime.EnsureSupported();
        else if (options.Profile != TsubasaSharp.Config.QuicStreamProfile.Http3Exit)
            MsQuicHostRuntime.EnsureSupported();
        return ClientHostType.Create(plan, policySnapshot, ExitsOf(bindings), secrets, hostOptions);
    }

    private static ClientHostExit[] ExitsOf(IReadOnlyList<QuicStreamNodeBinding> bindings)
    {
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    private static List<(ClientHostNode Node, Uri Endpoint, string ServerName, Ts1Credential Credential)> Validate(
        ClientHostPlan plan, ClientHostSecrets secrets, QuicStreamClientOptions options)
    {
        options.Validate();
        X509Certificate2[] trustRoots = options.TrustRoots is null ? [] : options.TrustRoots.ToArray();
        if (trustRoots.Length == 0 || trustRoots.Any(static root => root is null))
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.TrustRootsInvalid,
                "At least one caller-supplied trust root certificate is required for the QUIC-STREAM/1 client.");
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
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointInvalid, "The QUIC-STREAM/1 node endpoint must be an absolute HTTPS URI.");
            if (!string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointNotHttps, "The QUIC-STREAM/1 node endpoint must use HTTPS; plaintext is never accepted.");
            if (endpoint.UserInfo.Length != 0)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointUserInfoForbidden, "User information is forbidden in a QUIC-STREAM/1 node endpoint.");
            if (endpoint.Query.Length != 0)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointQueryForbidden, "A query is not supported in a QUIC-STREAM/1 node endpoint.");
            if (endpoint.Fragment.Length != 0)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointFragmentForbidden, "A fragment is not supported in a QUIC-STREAM/1 node endpoint.");
            if (string.IsNullOrWhiteSpace(endpoint.DnsSafeHost) || endpoint.Port is < 1 or > 65535)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.EndpointInvalid, "The QUIC-STREAM/1 node endpoint must carry a host and a port in 1..65535.");

            string serverName = node.ServerName ?? endpoint.DnsSafeHost;
            if (string.IsNullOrWhiteSpace(serverName) || serverName.Length > 253 ||
                serverName.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
            {
                throw new MsQuicHostBindingException(
                    MsQuicHostBindingErrorCodes.ServerNameInvalid,
                    "The QUIC-STREAM/1 node server name must be a non-empty hostname without whitespace or control characters.");
            }
            targets.Add((endpoint, serverName));
        }

        List<Ts1Credential> credentials = new(plan.Nodes.Count);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out Ts1Credential? credential) || credential is null)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.CredentialMissing, "The credential for the QUIC-STREAM/1 node is missing.");
            if (credential.IsDisposed)
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.CredentialDisposed, "The credential for the QUIC-STREAM/1 node has been disposed.");
            if (credential.IsExpired(now))
                throw new MsQuicHostBindingException(MsQuicHostBindingErrorCodes.CredentialExpired, "The credential for the QUIC-STREAM/1 node has expired.");
            credentials.Add(credential);
        }

        if (secrets.Count != plan.Nodes.Count)
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.SecretCountMismatch,
                "The client host secrets do not contain exactly one credential per plan node.");
        }

        var validated = new List<(ClientHostNode, Uri, string, Ts1Credential)>(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            validated.Add((plan.Nodes[index], targets[index].Endpoint, targets[index].ServerName, credentials[index]));
        }
        return validated;
    }
}
