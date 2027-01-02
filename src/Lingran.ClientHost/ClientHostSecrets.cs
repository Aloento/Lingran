using System.Diagnostics.CodeAnalysis;
using Lingran.Config;
using Lingran.Nodes;

namespace Lingran.ClientHost;

/// <summary>
/// Explicit secret seam supplied by the caller. Implementations may read an environment variable,
/// a file or a credential store; the host never chooses a backing store or embeds a resolver.
/// </summary>
public interface IClientSecretResolver
{
    ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default);
}

/// <summary>Owns one synthetic Lingran credential per configured node. Never exposes credential names or tokens.</summary>
public sealed class ClientHostSecrets : IDisposable
{
    private readonly Dictionary<string, LingranCredential> _credentials;
    private int _disposed;

    internal ClientHostSecrets(Dictionary<string, LingranCredential> credentials)
    {
        _credentials = credentials;
    }

    public int Count => _credentials.Count;
    public IReadOnlyCollection<string> NodeIds => _credentials.Keys.ToArray();

    public bool TryGetCredential(string nodeId, [NotNullWhen(true)] out LingranCredential? credential)
    {
        ArgumentNullException.ThrowIfNull(nodeId);
        if (Volatile.Read(ref _disposed) != 0)
        {
            credential = null;
            return false;
        }
        return _credentials.TryGetValue(nodeId, out credential);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        foreach (LingranCredential credential in _credentials.Values)
            credential.Dispose();
        _credentials.Clear();
    }

    public override string ToString() => $"ClientHostSecrets(count={Count}, [redacted])";
}

/// <summary>Safe result of resolving every node credential; diagnostics never contain the reference name.</summary>
public sealed class ClientHostSecretResult
{
    private ClientHostSecretResult(ClientHostSecrets? secrets, IReadOnlyList<ClientHostDiagnostic> diagnostics)
    {
        Secrets = secrets;
        Diagnostics = diagnostics;
    }

    public ClientHostSecrets? Secrets { get; }
    public IReadOnlyList<ClientHostDiagnostic> Diagnostics { get; }
    public bool IsValid => Secrets is not null;

    public ClientHostSecrets GetSecretsOrThrow() =>
        Secrets ?? throw new ClientHostConfigException(Diagnostics);

    internal static ClientHostSecretResult Success(ClientHostSecrets secrets) =>
        new(secrets, Array.Empty<ClientHostDiagnostic>());

    internal static ClientHostSecretResult Failure(IReadOnlyList<ClientHostDiagnostic> diagnostics) =>
        new(null, diagnostics.ToArray());
}

/// <summary>Resolves every credential through the caller-provided seam and fails closed on gaps.</summary>
public static class ClientHostSecretLoader
{
    public static async ValueTask<ClientHostSecretResult> ResolveAsync(
        ClientHostPlan plan,
        IClientSecretResolver resolver,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(resolver);
        cancellationToken.ThrowIfCancellationRequested();

        var diagnostics = new List<ClientHostDiagnostic>();
        var credentials = new Dictionary<string, LingranCredential>(StringComparer.Ordinal);

        try
        {
            for (int i = 0; i < plan.Nodes.Count; i++)
            {
                ClientHostNode node = plan.Nodes[i];
                string path = $"$.nodes[{i}].credential";
                if (credentials.ContainsKey(node.Id))
                {
                    diagnostics.Add(new ClientHostDiagnostic(
                        "client_host.duplicate_node_id", path, "The plan contains duplicate node IDs, so credentials cannot be assigned safely."));
                    continue;
                }
                if (node.Credential is null)
                {
                    diagnostics.Add(new ClientHostDiagnostic(
                        "client_host.secret_missing", path, "The configured node has no credential reference."));
                    continue;
                }

                Secret? resolved = null;
                try
                {
                    resolved = await resolver.ResolveAsync(node.Credential, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    diagnostics.Add(new ClientHostDiagnostic(
                        "client_host.secret_resolution_failed", path, "The injected secret resolver failed for this node."));
                    continue;
                }

                if (resolved is null)
                {
                    diagnostics.Add(new ClientHostDiagnostic(
                        "client_host.secret_missing", path, "The injected secret resolver returned no credential for this node."));
                    continue;
                }

                bool owned = false;
                try
                {
                    var credential = new LingranCredential($"node-{i}", resolved);
                    owned = true;
                    credentials.Add(node.Id, credential);
                }
                catch (Exception)
                {
                    diagnostics.Add(new ClientHostDiagnostic(
                        "client_host.secret_invalid_format", path, "The resolved credential is not a valid Lingran credential."));
                }
                finally
                {
                    if (!owned)
                        resolved.Dispose();
                }
            }

            if (diagnostics.Count != 0)
            {
                DisposeAll(credentials);
                return ClientHostSecretResult.Failure(diagnostics);
            }

            return ClientHostSecretResult.Success(new ClientHostSecrets(credentials));
        }
        catch
        {
            DisposeAll(credentials);
            throw;
        }
    }

    private static void DisposeAll(Dictionary<string, LingranCredential> credentials)
    {
        foreach (LingranCredential credential in credentials.Values)
            credential.Dispose();
        credentials.Clear();
    }
}
