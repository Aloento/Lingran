namespace TsubasaSharp.V1.ClientHost.Http2;

/// <summary>
/// Stable <see cref="HttpLaneBindingException.Code"/> values produced by the HTTP lane composition API.
/// These constants describe local preconditions only; they are not a TLS or remote authentication result.
/// </summary>
public static class HttpLaneBindingErrorCodes
{
    /// <summary>The plan contains more than one node with the same node id.</summary>
    public const string DuplicateNodeId = "client_host.http2.duplicate_node_id";

    /// <summary>The secrets collection does not contain exactly one credential per plan node.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string SecretCountMismatch = "client_host.http2.secret_count_mismatch";

    /// <summary>The node's bound credential is missing or no longer returned by the supplied secrets.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialMissing = "client_host.http2.credential_missing";

    /// <summary>The node's bound credential has been disposed.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialDisposed = "client_host.http2.credential_disposed";

    /// <summary>The node's bound credential has expired according to the configured time provider.</summary>
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialExpired = "client_host.http2.credential_expired";

    /// <summary>The configured lane path is not a safe, canonical path for the lane's exact-path server rule.</summary>
    public const string InvalidLanePath = "client_host.http2.invalid_lane_path";

    /// <summary>The node endpoint is not an absolute, representable HTTPS URI with a valid host and port.</summary>
    public const string EndpointInvalid = "client_host.http2.endpoint_invalid";

    /// <summary>The node endpoint does not use the HTTPS scheme.</summary>
    public const string EndpointNotHttps = "client_host.http2.endpoint_not_https";

    /// <summary>The node endpoint contains user information.</summary>
    public const string EndpointUserInfoForbidden = "client_host.http2.endpoint_userinfo_forbidden";

    /// <summary>The node endpoint contains a query.</summary>
    public const string EndpointQueryForbidden = "client_host.http2.endpoint_query_forbidden";

    /// <summary>The node endpoint contains a fragment.</summary>
    public const string EndpointFragmentForbidden = "client_host.http2.endpoint_fragment_forbidden";

    /// <summary>The node endpoint path cannot be combined safely with the configured lane path.</summary>
    public const string EndpointPathUnsupported = "client_host.http2.endpoint_path_unsupported";

    /// <summary>The configured server name differs from the endpoint host, which this carrier cannot override.</summary>
    public const string ServerNameUnsupported = "client_host.http2.server_name_unsupported";
}
