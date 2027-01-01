namespace Lingran.StreamCore.Client;

/// <summary>Stable machine codes for StreamCoreV1 client host binding failures.</summary>
public static class StreamCoreClientHostErrorCodes
{
    public const string TrustRootsInvalid = "streamcore.trust_roots_invalid";
    public const string OptionsInvalid = "streamcore.options_invalid";
    public const string DuplicateNodeId = "streamcore.duplicate_node_id";
    public const string EndpointInvalid = "streamcore.endpoint_invalid";
    public const string EndpointNotHttps = "streamcore.endpoint_not_https";
    public const string EndpointUserInfoForbidden = "streamcore.endpoint_userinfo_forbidden";
    public const string EndpointQueryForbidden = "streamcore.endpoint_query_forbidden";
    public const string EndpointFragmentForbidden = "streamcore.endpoint_fragment_forbidden";
    public const string ServerNameInvalid = "streamcore.server_name_invalid";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialMissing = "streamcore.credential_missing";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialDisposed = "streamcore.credential_disposed";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string CredentialExpired = "streamcore.credential_expired";
    // privacy-scan: allow-next-line secret.assignment reason="stable public error-code identifier, not a credential"
    public const string SecretCountMismatch = "streamcore.secret_count_mismatch";
}

/// <summary>Thrown when the StreamCoreV1 client plan, trust roots or resolved credentials are rejected. Messages never contain credentials.</summary>
public sealed class StreamCoreClientHostBindingException : Exception
{
    public StreamCoreClientHostBindingException(string code, string message) : base(message)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    /// <summary>Stable machine-readable rejection code.</summary>
    public string Code { get; }
}
