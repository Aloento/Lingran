using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Nodes;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ClientHost.H3;

/// <summary>
/// Explicit authentication gate for one client host node. On every authorization it re-reads the
/// node's own credential from the supplied secrets, requires the exact credential bound to this gate,
/// and rejects a missing, disposed, or expired credential before the session runtime connects.
/// The gate never contains or formats token material and never disposes caller-owned secrets.
/// </summary>
public sealed class H3ClientAuthenticationGate : ITs1AuthenticationGate
{
    private readonly ClientHostSecrets _secrets;
    private readonly Ts1Credential _boundCredential;
    private readonly TimeProvider _timeProvider;

    internal H3ClientAuthenticationGate(
        ClientHostSecrets secrets,
        string nodeId,
        Ts1Credential boundCredential,
        TimeProvider timeProvider)
    {
        _secrets = secrets;
        NodeId = nodeId;
        _boundCredential = boundCredential;
        _timeProvider = timeProvider;
    }

    /// <summary>The plan node id whose credential this gate checks.</summary>
    public string NodeId { get; }

    /// <summary>
    /// Re-checks the node credential immediately before the session runtime attempts a connection.
    /// Throws a fixed-message <see cref="H3ClientBindingException"/> when the credential is no longer
    /// available, disposed, or expired. The check is a point-in-time precondition and does not lock
    /// the credential against concurrent disposal or the passage of the expiry boundary during connect.
    /// </summary>
    /// <param name="context">The carrier attempt context supplied by the session runtime.</param>
    /// <param name="cancellationToken">Cancels the authorization check.</param>
    public ValueTask AuthorizeAsync(
        Ts1AuthenticationContext context,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!_secrets.TryGetCredential(NodeId, out Ts1Credential? credential) ||
            !ReferenceEquals(credential, _boundCredential))
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.CredentialMissing,
                "The credential for the HTTP/3 lane node is missing or is no longer bound to this gate.");
        }

        if (_boundCredential.IsDisposed)
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.CredentialDisposed,
                "The credential for the HTTP/3 lane node has been disposed.");
        }

        if (_boundCredential.IsExpired(_timeProvider.GetUtcNow()))
        {
            throw new H3ClientBindingException(
                H3ClientBindingErrorCodes.CredentialExpired,
                "The credential for the HTTP/3 lane node has expired.");
        }

        return ValueTask.CompletedTask;
    }

    /// <summary>Returns a diagnostic description that never contains credential material.</summary>
    public override string ToString() =>
        $"H3ClientAuthenticationGate {{ NodeId = {NodeId}, Credentials = [redacted] }}";
}
