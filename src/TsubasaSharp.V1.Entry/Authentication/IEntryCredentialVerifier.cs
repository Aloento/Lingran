namespace TsubasaSharp.V1.Entry.Authentication;

/// <summary>
/// Verifies a username and credential offered to the local entry listener. The entry library does
/// not store credentials and performs no comparison of its own: it forwards the offered bytes to
/// this injected verifier and treats every error, false result or missing verifier (when
/// authentication is required) as a denial.
///
/// Implementations should compare only fixed-length digests in constant time, should not retain
/// or log the offered bytes, and should return false on every unexpected condition.
/// </summary>
public interface IEntryCredentialVerifier
{
    /// <summary>Verifies offered credential bytes.</summary>
    /// <param name="username">Raw username bytes from RFC 1929 or the HTTP Basic username part.</param>
    /// <param name="credential">Raw credential bytes from RFC 1929 or the HTTP Basic credential part.</param>
    /// <param name="cancellationToken">Cancels a pending verification.</param>
    /// <returns>True only when the pair is accepted.</returns>
    ValueTask<bool> VerifyAsync(
        ReadOnlyMemory<byte> username,
        ReadOnlyMemory<byte> credential,
        CancellationToken cancellationToken = default);
}
