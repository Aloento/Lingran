namespace TsubasaSharp.Config;

/// <summary>
/// Stable machine-readable diagnostic codes. The values are dotted lower-case
/// literals and are part of the public contract; they can also be used directly
/// as localization keys. Human-readable diagnostic messages are intentionally
/// generic and never contain values from the input document.
/// </summary>
public static class ConfigErrorCodes
{
    public const string InvalidJson = "config.invalid_json";
    public const string JsonDepthExceeded = "config.json_depth_exceeded";
    public const string DocumentTooLarge = "config.document_too_large";
    public const string ExpectedObject = "config.expected_object";
    public const string MissingField = "config.missing_field";
    public const string UnknownField = "config.unknown_field";
    public const string DuplicateField = "config.duplicate_field";
    public const string InvalidType = "config.invalid_type";
    public const string InvalidEnum = "config.invalid_enum";
    public const string MissingVersion = "config.missing_version";
    public const string InvalidVersion = "config.invalid_version";
    public const string LegacyVersion = "config.legacy_version";
    public const string UnsupportedVersion = "config.unsupported_version";
    public const string EmptyString = "config.empty_string";
    public const string StringTooLong = "config.string_too_long";
    public const string InvalidText = "config.invalid_text";
    public const string InvalidIdentifier = "config.invalid_identifier";
    public const string InvalidHostname = "config.invalid_hostname";
    public const string InvalidIpAddress = "config.invalid_ip_address";
    public const string InvalidPort = "config.invalid_port";
    public const string InvalidCidr = "config.invalid_cidr";
    public const string InvalidUrl = "config.invalid_url";
    public const string InsecureUrl = "config.insecure_url";
    public const string UrlUserInfoForbidden = "config.url_userinfo_forbidden";
    public const string UrlComponentNotAllowed = "config.url_component_not_allowed";
    public const string RestrictedNetworkTarget = "config.restricted_network_target";
    public const string InvalidEmail = "config.invalid_email";
    public const string InvalidLanguage = "config.invalid_language";
    public const string PathNotAbsolute = "config.path_not_absolute";
    public const string InvalidPath = "config.invalid_path";
    public const string ListTooShort = "config.list_too_short";
    public const string ListTooLong = "config.list_too_long";
    public const string DuplicateValue = "config.duplicate_value";
    public const string DuplicateId = "config.duplicate_id";
    public const string OutOfRange = "config.out_of_range";
    public const string RequiredField = "config.required_field";
    public const string ReferenceNotFound = "config.reference_not_found";
    public const string OptionNotAllowed = "config.option_not_allowed";
    public const string ListenPortConflict = "config.listen_port_conflict";
    public const string QuicStreamListenerMismatch = "config.quic_stream_listener_mismatch";
    public const string PortConflict = "config.port_conflict";
    public const string SelfSignedRiskNotAcknowledged = "config.self_signed_risk_not_acknowledged";
    public const string AcmeTermsNotAgreed = "config.acme_terms_not_agreed";
    public const string AcmeIssuanceNotEnabled = "config.acme_issuance_not_enabled";
    public const string AcmeChallengeRequired = "config.acme_challenge_required";
    public const string AcmeDnsProviderRequired = "config.acme_dns_provider_required";
    // privacy-scan: allow-next-line secret.assignment reason="stable diagnostic code constant, not a credential"
    public const string AcmeDnsCredentialRequired = "config.acme_dns_credential_required";
    public const string CoverSectionRequired = "config.cover_section_required";
    public const string CoverSectionNotAllowed = "config.cover_section_not_allowed";
    public const string LanShareUnauthenticatedRiskNotAcknowledged = "config.lan_share_unauthenticated_risk_not_acknowledged";
    public const string LanShareSourcesRequired = "config.lan_share_sources_required";
    public const string TunRoutesRequired = "config.tun_routes_required";
    public const string TunRoutesNotAllowed = "config.tun_routes_not_allowed";
    public const string TunIpv6RouteRequiresIpv6 = "config.tun_ipv6_route_requires_ipv6";
    public const string DnsCustomSettingsNotAllowed = "config.dns_custom_settings_not_allowed";
    public const string FakeIpPrefixesRequired = "config.fake_ip_prefixes_required";
    public const string FakeIpPrefixesNotAllowed = "config.fake_ip_prefixes_not_allowed";
    public const string ManualSelectorRequired = "config.manual_selector_required";
    public const string ManualSelectorNotAllowed = "config.manual_selector_not_allowed";
    public const string ExternalReferenceRequired = "config.external_reference_required";
    public const string ExternalReferenceConflict = "config.external_reference_conflict";
    public const string LocalProxyBindNotLoopback = "config.local_proxy_bind_not_loopback";
    public const string InvalidSecretName = "config.invalid_secret_name";
    public const string RedactedDocument = "config.redacted_document";
    public const string L3RoutesRequired = "config.l3_routes_required";
    public const string L3RoutesNotAllowed = "config.l3_routes_not_allowed";
    public const string L3ProtocolsRequired = "config.l3_protocols_required";
    public const string L3PortsRequired = "config.l3_ports_required";
    public const string L3Conflict = "config.l3_conflict";
}
