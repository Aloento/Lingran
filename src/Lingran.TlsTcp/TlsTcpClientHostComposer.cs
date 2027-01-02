using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Nodes;
using Lingran.Policy;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.TlsTcp;

/// <summary>One composed explicit tlsTcp node binding; contains no credential material.</summary>
public sealed class TlsTcpNodeBinding
{
    internal TlsTcpNodeBinding(string nodeId, Uri endpoint, string serverName, TlsTcpExitSession session, ClientHostExit exit)
    {
        NodeId = nodeId;
        Endpoint = endpoint;
        ServerName = serverName;
        Session = session;
        Exit = exit;
    }

    public string NodeId { get; }
    public Uri Endpoint { get; }
    public string ServerName { get; }
    public TlsTcpExitSession Session { get; }
    public ClientHostExit Exit { get; }
    public override string ToString() => $"TLS-TCP node binding {NodeId}";
}

/// <summary>
/// Explicit opt-in composition of the tlsTcp profile into ClientHost. It binds one TLS-TCP session and one
/// ClientHostExit per plan node with the same endpoint, trust-root and credential checks as the other thin
/// profiles and performs no network I/O here. StartAsync opens the real TCP+TLS 1.3+StreamCore admission session, so
/// UDP reachability is irrelevant. This composer never silently falls back to another carrier.
/// </summary>
public static class TlsTcpClientHostComposer
{
    public static IReadOnlyList<TlsTcpNodeBinding> Bind(ClientHostPlan plan, ClientHostSecrets secrets, TlsTcpClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(options);
        List<(ClientHostNode Node, Uri Endpoint, string ServerName, LingranCredential Credential)> validated = Validate(plan, secrets, options);
        var bindings = new List<TlsTcpNodeBinding>(validated.Count);
        for (int index = 0; index < validated.Count; index++)
        {
            ClientHostNode node = validated[index].Node;
            var session = new TlsTcpExitSession(node.Id, validated[index].Endpoint, validated[index].ServerName, validated[index].Credential, options);
            bindings.Add(new TlsTcpNodeBinding(node.Id, validated[index].Endpoint, validated[index].ServerName, session, new ClientHostExit(node.Id, session)));
        }
        return bindings;
    }

    public static IReadOnlyList<ClientHostExit> BindExits(ClientHostPlan plan, ClientHostSecrets secrets, TlsTcpClientOptions options)
    {
        IReadOnlyList<TlsTcpNodeBinding> bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return exits;
    }

    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        TlsTcpClientOptions options, ClientHostOptions? hostOptions = null)
        => CreateHost(plan, policySnapshot, secrets, options, hostOptions, out _);

    public static ClientHostType CreateHost(
        ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        TlsTcpClientOptions options, ClientHostOptions? hostOptions,
        out IReadOnlyList<TlsTcpNodeBinding> bindings)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        bindings = Bind(plan, secrets, options);
        ClientHostExit[] exits = new ClientHostExit[bindings.Count];
        for (int index = 0; index < bindings.Count; index++) exits[index] = bindings[index].Exit;
        return ClientHostType.Create(plan, policySnapshot, exits, secrets, hostOptions);
    }

    private static List<(ClientHostNode Node, Uri Endpoint, string ServerName, LingranCredential Credential)> Validate(
        ClientHostPlan plan, ClientHostSecrets secrets, TlsTcpClientOptions options)
    {
        try
        {
            options.Validate();
        }
        catch (ArgumentException exception) when (string.Equals(exception.ParamName, nameof(TlsTcpClientOptions.TrustRoots), StringComparison.Ordinal))
        {
            throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.TrustRootsInvalid, exception.Message);
        }
        catch (ArgumentException exception)
        {
            throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.OptionsInvalid, exception.Message);
        }
        X509Certificate2[] trustRoots = options.TrustRoots is null ? [] : options.TrustRoots.ToArray();
        if (trustRoots.Length == 0 || trustRoots.Any(static root => root is null))
            throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.TrustRootsInvalid, "At least one caller-supplied trust root certificate is required for TLS-TCP.");
        HashSet<string> nodeIds = new(StringComparer.Ordinal);
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (node is null) throw new ArgumentException("The client host plan contains a null node.", nameof(plan));
            if (string.IsNullOrWhiteSpace(node.Id)) throw new ArgumentException("Every client host plan node must have a non-empty node id.", nameof(plan));
            if (!nodeIds.Add(node.Id))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.DuplicateNodeId, "The client host plan contains duplicate node ids.");
        }
        List<(Uri Endpoint, string ServerName)> targets = new(plan.Nodes.Count);
        foreach (ClientHostNode node in plan.Nodes)
        {
            Uri endpoint = node.Endpoint;
            if (endpoint is null || !endpoint.IsAbsoluteUri)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.EndpointInvalid, "The TLS-TCP node endpoint must be an absolute HTTPS URI.");
            if (!string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.EndpointNotHttps, "The TLS-TCP node endpoint must use HTTPS; plaintext is never accepted.");
            if (endpoint.UserInfo.Length != 0)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.EndpointUserInfoForbidden, "User information is forbidden in a TLS-TCP node endpoint.");
            if (endpoint.Query.Length != 0)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.EndpointQueryForbidden, "A query is not supported in a TLS-TCP node endpoint.");
            if (endpoint.Fragment.Length != 0)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.EndpointFragmentForbidden, "A fragment is not supported in a TLS-TCP node endpoint.");
            if (string.IsNullOrWhiteSpace(endpoint.DnsSafeHost) || endpoint.Port is < 1 or > 65535)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.EndpointInvalid, "The TLS-TCP node endpoint must carry a host and a port in 1..65535.");
            string serverName = node.ServerName ?? endpoint.DnsSafeHost;
            if (string.IsNullOrWhiteSpace(serverName) || serverName.Length > 253 ||
                serverName.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.ServerNameInvalid, "The TLS-TCP node server name must be a non-empty hostname without whitespace or control characters.");
            targets.Add((endpoint, serverName));
        }
        List<LingranCredential> credentials = new(plan.Nodes.Count);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        foreach (ClientHostNode node in plan.Nodes)
        {
            if (!secrets.TryGetCredential(node.Id, out LingranCredential? credential) || credential is null)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.CredentialMissing, "The credential for the TLS-TCP node is missing.");
            if (credential.IsDisposed)
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.CredentialDisposed, "The credential for the TLS-TCP node has been disposed.");
            if (credential.IsExpired(now))
                throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.CredentialExpired, "The credential for the TLS-TCP node has expired.");
            credentials.Add(credential);
        }
        if (secrets.Count != plan.Nodes.Count)
            throw new TlsTcpClientHostBindingException(TlsTcpClientHostErrorCodes.SecretCountMismatch, "The client host secrets do not contain exactly one credential per plan node.");
        var validated = new List<(ClientHostNode, Uri, string, LingranCredential)>(plan.Nodes.Count);
        for (int index = 0; index < plan.Nodes.Count; index++)
            validated.Add((plan.Nodes[index], targets[index].Endpoint, targets[index].ServerName, credentials[index]));
        return validated;
    }
}
