namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>Thrown when a client plan cannot be composed with the direct MsQuic carrier.</summary>
public sealed class MsQuicHostBindingException : Exception
{
    /// <summary>Creates the exception with a stable, non-secret diagnostic code.</summary>
    public MsQuicHostBindingException(string code, string message) : base(message)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    /// <summary>Stable diagnostic code.</summary>
    public string Code { get; }
}

/// <summary>Stable error codes emitted while binding a client host plan to the direct MsQuic carrier.</summary>
public static class MsQuicHostBindingErrorCodes
{
    /// <summary>Two plan nodes use the same id.</summary>
    public const string DuplicateNodeId = "client_host.msquic.duplicate_node_id";
    /// <summary>The resolved secret collection has a different number of entries than the plan has nodes.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string SecretCountMismatch = "client_host.msquic.secret_count_mismatch";
    /// <summary>The node has no resolved credential.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialMissing = "client_host.msquic.credential_missing";
    /// <summary>The node credential has been disposed.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialDisposed = "client_host.msquic.credential_disposed";
    /// <summary>The node credential has expired.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialExpired = "client_host.msquic.credential_expired";
    /// <summary>The node endpoint is not an absolute URI.</summary>
    public const string EndpointInvalid = "client_host.msquic.endpoint_invalid";
    /// <summary>The node endpoint is not HTTPS; direct MsQuic uses its host and port but never plaintext.</summary>
    public const string EndpointNotHttps = "client_host.msquic.endpoint_not_https";
    /// <summary>The node endpoint contains a user-info component.</summary>
    public const string EndpointUserInfoForbidden = "client_host.msquic.endpoint_userinfo_forbidden";
    /// <summary>The node endpoint contains a query, which has no meaning for a QUIC carrier.</summary>
    public const string EndpointQueryForbidden = "client_host.msquic.endpoint_query_forbidden";
    /// <summary>The node endpoint contains a fragment.</summary>
    public const string EndpointFragmentForbidden = "client_host.msquic.endpoint_fragment_forbidden";
    /// <summary>The node server name is missing or malformed.</summary>
    public const string ServerNameInvalid = "client_host.msquic.server_name_invalid";
    /// <summary>Trust roots are required and must be non-empty.</summary>
    public const string TrustRootsInvalid = "client_host.msquic.trust_roots_invalid";
}
