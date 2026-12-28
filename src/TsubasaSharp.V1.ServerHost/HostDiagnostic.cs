namespace TsubasaSharp.V1.ServerHost;

/// <summary>
/// One value-free host diagnostic. Paths are JSON-style locations in the configuration document,
/// never filesystem paths, secret names, secret values, or exception text.
/// </summary>
public sealed record HostDiagnostic(string Code, string Path, string Message)
{
    public override string ToString() => $"{Code} at {Path}: {Message}";
}

/// <summary>Stable machine codes for host-owned diagnostics.</summary>
public static class HostErrorCodes
{
    public const string ConfigFilePathRequired = "host.config_file_path_required";
    public const string ConfigFileNotFound = "host.config_file_not_found";
    public const string ConfigFileUnreadable = "host.config_file_unreadable";
    public const string ConfigFileTooLarge = "host.config_file_too_large";
    public const string AcmeUnsupported = "host.acme_unsupported";
    public const string AcmeTermsNotAgreed = "host.acme_terms_not_agreed";
    public const string AcmeIssuanceNotEnabled = "host.acme_issuance_not_enabled";
    public const string AcmeDirectoryInvalid = "host.acme_directory_invalid";
    public const string AcmeOptionsInvalid = "host.acme_options_invalid";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string AcmeAccountSecretUnavailable = "host.acme_account_unavailable";
    public const string AcmeAccountKeyInvalid = "host.acme_account_key_invalid";
    public const string AcmeDomainOwnershipConflict = "host.acme_domain_ownership_conflict";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string AcmeDnsCredentialUnavailable = "host.acme_dns_credential_unavailable";
    public const string AcmeCertificateUnavailable = "host.acme_certificate_unavailable";
    public const string AcmeChallengeServerFailed = "host.acme_challenge_server_failed";
    public const string AcmeChallengeRequired = "host.acme_challenge_required";
    public const string AcmeInitializationFailed = "host.acme_initialization_failed";
    public const string ExternalCertificatePathNotAllowed = "host.external_certificate_path_not_allowed";
    public const string CertificatePathInvalid = "host.certificate_path_invalid";
    public const string CertificateProviderFailed = "host.certificate_provider_failed";
    public const string CertificateSourceKindMismatch = "host.certificate_source_kind_mismatch";
    public const string CertificatePreflightFailed = "host.certificate_preflight_failed";
    public const string SelfSignedNotAcknowledged = "host.self_signed_not_acknowledged";
    public const string CoverOptionsRejected = "host.cover_options_rejected";
    public const string HttpLaneHandlerRequired = "host.http_lane_handler_required";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string HttpLaneBearerTokenStoreRequired = "host.http_lane_bearer_token_store_required";
    public const string HttpLaneOptionsInvalid = "host.http_lane_options_invalid";
    public const string HttpLaneTls12Conflict = "host.http_lane_tls12_conflict";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string HttpLaneCredentialStoreUnavailable = "host.http_lane_credential_store_unavailable";
    public const string H3HandlerRequired = "host.h3_handler_required";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string H3BearerTokenStoreRequired = "host.h3_bearer_token_store_required";
    public const string H3OptionsInvalid = "host.h3_options_invalid";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string H3CredentialStoreUnavailable = "host.h3_credential_store_unavailable";
    public const string H3Tls12Conflict = "host.h3_tls12_conflict";
    public const string H3AcmeConflict = "host.h3_acme_conflict";
    public const string H3StartupFailed = "host.h3_startup_failed";
    public const string HttpsStartupFailed = "host.https_startup_failed";
    public const string ListenerBindFailed = "host.listener_bind_failed";
    public const string StopFailed = "host.stop_failed";
    public const string InternalError = "host.internal_error";
    public const string ResolverNotFound = "host.secret_not_found";
    public const string ResolverInvalid = "host.secret_invalid";
    public const string ResolverUnavailable = "host.secret_unavailable";
    public const string ResolverKindUnsupported = "host.secret_kind_unsupported";
    public const string ResolverNotConfigured = "host.secret_resolver_not_configured";
}

internal static class HostWarnings
{
    // Kept identical to CoverServer.Tls12CompatibilityWarning (which is internal to Cover).
    internal const string Tls12Compatibility =
        "TLS 1.2 is explicitly enabled for legacy or test compatibility. Public HTTPS requires TLS 1.3 only; this configuration is not anti-detection eligible.";
}
