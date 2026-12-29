using TsubasaSharp.ClientHost;
using TsubasaSharp.Nodes;
using TsubasaSharp.Session;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>
/// Node-bound precondition gate invoked by the existing TS1 runtime before a direct MsQuic
/// connection attempt. It rechecks the same ClientHostSecrets credential object bound at
/// composition time; it never exposes credential material in messages or ToString.
/// </summary>
public sealed class MsQuicAuthenticationGate : ITs1AuthenticationGate
{
    private readonly ClientHostSecrets _secrets;
    private readonly Ts1Credential _credential;
    private readonly TimeProvider _timeProvider;

    internal MsQuicAuthenticationGate(string nodeId, ClientHostSecrets secrets, Ts1Credential credential, TimeProvider timeProvider)
    {
        NodeId = nodeId;
        _secrets = secrets;
        _credential = credential;
        _timeProvider = timeProvider;
    }

    /// <summary>The client host node this gate is bound to.</summary>
    public string NodeId { get; }

    /// <summary>Authorizes the attempt only while the bound credential is present and unexpired.</summary>
    public ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (context.CarrierKind != Ts1CarrierKind.QuicNative)
            throw new InvalidOperationException("This authentication gate is bound to the direct MsQuic carrier only.");

        if (!_secrets.TryGetCredential(NodeId, out Ts1Credential? credential) || !ReferenceEquals(credential, _credential))
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.CredentialMissing,
                "The bound direct MsQuic credential is no longer available.");
        }
        if (_credential.IsDisposed)
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.CredentialDisposed,
                "The bound direct MsQuic credential has been disposed.");
        }
        if (_credential.IsExpired(_timeProvider.GetUtcNow()))
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.CredentialExpired,
                "The bound direct MsQuic credential has expired.");
        }
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public override string ToString() => $"MsQuicAuthenticationGate {{ NodeId = {NodeId}, Credential = [redacted] }}";
}