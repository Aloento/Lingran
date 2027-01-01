using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Nodes;
using Lingran.Policy;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.StreamCore.Client;

/// <summary>One composed StreamCoreV1 node binding. It never contains credential material.</summary>
public sealed class StreamCoreNodeBinding
{
    internal StreamCoreNodeBinding(
        string nodeId, Uri endpoint, string serverName, StreamCoreExitSession session, ClientHostExit exit)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        ServerName = serverName;
        Session = session;
        Exit = exit;
    }

    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The node endpoint; only its host and port select the UDP target and its path is not sent.</summary>
    public Uri Endpoint { get; }
    /// <summary>The explicit TLS hostname / SNI used for this node.</summary>
    public string ServerName { get; }
    /// <summary>The StreamCoreV1 exit session for this node.</summary>
    public StreamCoreExitSession Session { get; }
    /// <summary>The ClientHostExit wiring this node to the composer.</summary>
    public ClientHostExit Exit { get; }

    /// <inheritdoc />
    public override string ToString() => $"StreamCoreV1 node binding {NodeId}";
}

/// <summary>
/// Explicit opt-in composition of the StreamCoreV1 profile into the existing ClientHost. It binds one
/// session and one ClientHostExit per plan node using the same plan, endpoint, trust-root and credential
/// checks as the other thin profiles, and never opens a connection here. A refused ALPN, failed TLS 1.3
/// handshake or rejected TS1Q admission leaves that flow failed and never falls back to another carrier.
/// </summary>
public static class StreamCoreClientHostComposer
{
    /// <summary>Validates the plan, options, trust roots and bound credentials. No network I/O is performed.</summary>
    public static IReadOnlyList<StreamCoreNodeBinding> Bind(
        ClientHostPlan plan, ClientHostSecrets secrets, StreamCoreClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);
        List<(ClientHostNode Node, Uri Endpoint, string ServerName, Ts1Credential Credential)> validated = Validate(plan, secrets, options);
        var bindings = new List<StreamCoreNodeBinding>(validated.Count);
        for (int index = 0; index < validated.Count; index++)
        {
            ClientHostNode node = validated[index].Node;
            var session = new StreamCoreExitSession(node.Id, validated[index].Endpoint, validated[index].ServerName, validated[index].Credential, options);
            var exit = new ClientHostExit(node.Id, session);
            bindings.Add(new StreamCoreNodeBinding(node.Id, validated[index].Endpoint, validated[index].ServerName, session, exit));
        }
        return bindings;
    }

    /// <summary>Returns one ClientHostExit per plan node, in plan order.</summary>
    public static IReadOnlyList<ClientHostExit> BindExits(
        ClientHostPlan plan, ClientHostSecrets secrets, StreamCoreClientOptions options)
    {
        IReadOnlyList<StreamCoreNodeBinding> bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    /// <summary>Creates the real ClientHost with StreamCoreV1 exits. No connection is opened here.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        StreamCoreClientOptions options, ClientHostOptions? hostOptions = null)
        => CreateHost(plan, policySnapshot, secrets, options, hostOptions, out _);

    /// <summary>Creates the real ClientHost and returns the node bindings for diagnostics and statistics.</summary>
    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        StreamCoreClientOptions options, ClientHostOptions? hostOptions,
        out IReadOnlyList<StreamCoreNodeBinding> bindings)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return ClientHostType.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }

    private static List<(ClientHostNode Node, Uri Endpoint, string ServerName, Ts1Credential Credential)> Validate(
        ClientHostPlan plan, ClientHostSecrets secrets, StreamCoreClientOptions options)
    {
        try
        {
            options.Validate();
        }
        catch (ArgumentException exception) when (string.Equals(exception.ParamName, nameof(StreamCoreClientOptions.TrustRoots), StringComparison.Ordinal))
        {
            throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.TrustRootsInvalid, exception.Message);
        }
        catch (ArgumentException exception)
        {
            throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.OptionsInvalid, exception.Message);
        }
        X509Certificate2[] trustRoots = options.TrustRoots is null ? [] : options.TrustRoots.ToArray();
        if (trustRoots.Length == 0 || trustRoots.Any(static root => root is null))
        {
            throw new StreamCoreClientHostBindingException(
                StreamCoreClientHostErrorCodes.TrustRootsInvalid,
                "At least one caller-supplied trust root certificate is required for the StreamCoreV1 client.");
        }

        HashSet<string> nodeIds = new(StringComparer.Ordinal);
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (node is null) throw new ArgumentException("The client host plan contains a null node.", nameof(plan));
            if (string.IsNullOrWhiteSpace(node.Id)) throw new ArgumentException("Every client host plan node must have a non-empty node id.", nameof(plan));
            if (!nodeIds.Add(node.Id))
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.DuplicateNodeId, "The client host plan contains duplicate node ids.");
        }

        List<(Uri Endpoint, string ServerName)> targets = new(plan.Nodes.Count);
        foreach (ClientHostNode node in plan.Nodes)
        {
            Uri endpoint = node.Endpoint;
            if (endpoint is null || !endpoint.IsAbsoluteUri)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.EndpointInvalid, "The StreamCoreV1 node endpoint must be an absolute HTTPS URI.");
            if (!string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.EndpointNotHttps, "The StreamCoreV1 node endpoint must use HTTPS; plaintext is never accepted.");
            if (endpoint.UserInfo.Length != 0)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.EndpointUserInfoForbidden, "User information is forbidden in a StreamCoreV1 node endpoint.");
            if (endpoint.Query.Length != 0)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.EndpointQueryForbidden, "A query is not supported in a StreamCoreV1 node endpoint.");
            if (endpoint.Fragment.Length != 0)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.EndpointFragmentForbidden, "A fragment is not supported in a StreamCoreV1 node endpoint.");
            if (string.IsNullOrWhiteSpace(endpoint.DnsSafeHost) || endpoint.Port is < 1 or > 65535)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.EndpointInvalid, "The StreamCoreV1 node endpoint must carry a host and a port in 1..65535.");

            string serverName = node.ServerName ?? endpoint.DnsSafeHost;
            if (string.IsNullOrWhiteSpace(serverName) || serverName.Length > 253 ||
                serverName.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
            {
                throw new StreamCoreClientHostBindingException(
                    StreamCoreClientHostErrorCodes.ServerNameInvalid,
                    "The StreamCoreV1 node server name must be a non-empty hostname without whitespace or control characters.");
            }
            targets.Add((endpoint, serverName));
        }

        List<Ts1Credential> credentials = new(plan.Nodes.Count);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out Ts1Credential? credential) || credential is null)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.CredentialMissing, "The credential for the StreamCoreV1 node is missing.");
            if (credential.IsDisposed)
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.CredentialDisposed, "The credential for the StreamCoreV1 node has been disposed.");
            if (credential.IsExpired(now))
                throw new StreamCoreClientHostBindingException(StreamCoreClientHostErrorCodes.CredentialExpired, "The credential for the StreamCoreV1 node has expired.");
            credentials.Add(credential);
        }

        if (secrets.Count != plan.Nodes.Count)
        {
            throw new StreamCoreClientHostBindingException(
                StreamCoreClientHostErrorCodes.SecretCountMismatch,
                "The client host secrets do not contain exactly one credential per plan node.");
        }

        var validated = new List<(ClientHostNode, Uri, string, Ts1Credential)>(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
            validated.Add((plan.Nodes[index], targets[index].Endpoint, targets[index].ServerName, credentials[index]));
        return validated;
    }
}
