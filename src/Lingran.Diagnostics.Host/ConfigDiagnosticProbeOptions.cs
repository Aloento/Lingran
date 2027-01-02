using System.Collections.Immutable;
using Lingran.Config;

namespace Lingran.Diagnostics.Host;

/// <summary>
/// Caller-supplied address ranges for the config.dns-fake-ip check. The ranges are facts,
/// not probed: include every range already occupied by local resolvers, loopback services
/// and reserved networking that Fake-IP must not overlap.
/// </summary>
public sealed record FakeIpPlanFacts
{
    /// <summary>CIDR strings for occupied ranges. The probe reports counts only.</summary>
    public ImmutableArray<string> OccupiedPrefixes { get; init; } = [];
}

/// <summary>
/// Caller-supplied observations for the config.encrypted-dns check. Null means not observed.
/// These values attest outcomes; this adapter performs no DNS query, TLS handshake or trust lookup.
/// </summary>
public sealed record EncryptedDnsFacts
{
    /// <summary>True when every encrypted upstream certificate was observed validating against its configured trust anchor.</summary>
    public bool? AllCertificatesValidated { get; init; }

    /// <summary>True when every encrypted upstream hostname was observed resolving through its configured bootstrap addresses.</summary>
    public bool? AllBootstrapsResolved { get; init; }

    /// <summary>True when a plaintext fallback was observed for an encrypted upstream.</summary>
    public bool? PlaintextFallbackObserved { get; init; }
}

/// <summary>
/// Caller-supplied observations for the config.lingran-auth check. These apply to every node
/// in the default exit pool. Null means not observed; no secret is resolved or read here.
/// </summary>
public sealed record LingranAuthFacts
{
    /// <summary>True when the server certificate was observed matching the configured identity.</summary>
    public bool? CertificateMatchesConfiguredIdentity { get; init; }

    /// <summary>True when the authentication material was observed valid.</summary>
    public bool? AuthenticationMaterialValid { get; init; }

    /// <summary>True when the system clock was observed inside the certificate validity window.</summary>
    public bool? ClockWithinValidityWindow { get; init; }
}

/// <summary>
/// Caller-supplied observations for the config.local-ports-acl check. The probe does not
/// enumerate listeners, inspect operating-system ACLs or test reachability.
/// </summary>
public sealed record LocalPortsAclFacts
{
    /// <summary>True when the local proxy listener was observed bound only to loopback.</summary>
    public bool? LocalProxyBoundToLoopback { get; init; }

    /// <summary>
    /// True when any LAN-share listener was observed matching the configured plan (disabled, or bound
    /// and reachable only through the configured allow-list). Required only when LAN sharing is enabled.
    /// </summary>
    public bool? LanShareListenerMatchesPlan { get; init; }

    /// <summary>True when listener access controls were observed admitting only the expected local users or processes.</summary>
    public bool? ListenerAccessControlMatchesIntent { get; init; }
}

/// <summary>Caller-supplied observation of the operating system proxy state, compared with the client plan.</summary>
public enum SystemProxyAppliedState
{
    /// <summary>No applied-state observation is available.</summary>
    Unknown = 0,
    /// <summary>System proxy settings were observed disabled.</summary>
    Disabled = 1,
    /// <summary>System proxy settings were observed pointing to the configured local proxy endpoint.</summary>
    PointsToConfiguredLocalProxy = 2,
    /// <summary>System proxy settings were observed enabled but pointing elsewhere.</summary>
    PointsElsewhere = 3,
}

/// <summary>Caller-supplied observations for the config.system-proxy check. Nothing here reads or changes OS settings.</summary>
public sealed record SystemProxyFacts
{
    /// <summary>The observed applied state of the operating system proxy.</summary>
    public SystemProxyAppliedState AppliedState { get; init; } = SystemProxyAppliedState.Unknown;

    /// <summary>True when a bypass list, stale entry or other bypassing configuration was observed; null when not observed.</summary>
    public bool? BypassOrStaleConfigurationPresent { get; init; }
}

/// <summary>
/// Input to <see cref="ConfigDiagnosticProbes"/>. It carries one validated client configuration
/// and the optional caller-supplied, non-secret facts each config-derived check consumes.
/// The probe performs no operating-system or network observation itself.
/// </summary>
public sealed record ConfigDiagnosticProbeOptions
{
    /// <summary>The validated client configuration observed by every check in this slice.</summary>
    public required ClientConfig Client { get; init; }

    /// <summary>Facts for config.dns-fake-ip. Empty by default, which yields an Indeterminate result when Fake-IP is enabled.</summary>
    public FakeIpPlanFacts FakeIp { get; init; } = new();

    /// <summary>Facts for config.encrypted-dns. Unobserved by default.</summary>
    public EncryptedDnsFacts EncryptedDns { get; init; } = new();

    /// <summary>Facts for config.lingran-auth. Unobserved by default.</summary>
    public LingranAuthFacts LingranAuth { get; init; } = new();

    /// <summary>Facts for config.local-ports-acl. Unobserved by default.</summary>
    public LocalPortsAclFacts LocalPortsAcl { get; init; } = new();

    /// <summary>Facts for config.system-proxy. Unobserved by default.</summary>
    public SystemProxyFacts SystemProxy { get; init; } = new();

    /// <summary>Wraps a client configuration after validating it with <see cref="ConfigValidator"/>.</summary>
    /// <exception cref="ConfigValidationException">The client configuration is not valid.</exception>
    public static ConfigDiagnosticProbeOptions FromClient(ClientConfig client)
    {
        ArgumentNullException.ThrowIfNull(client);
        var diagnostics = ConfigValidator.Validate(client);
        if (diagnostics.Count != 0) throw new ConfigValidationException(diagnostics);
        return new ConfigDiagnosticProbeOptions { Client = client };
    }

    /// <summary>Strictly parses a client document with <see cref="ConfigCodec.ParseClient(string)"/>.</summary>
    /// <exception cref="ConfigValidationException">The document is not valid.</exception>
    public static ConfigDiagnosticProbeOptions ParseClient(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        return FromClient(ConfigCodec.ParseClient(json).GetDocumentOrThrow());
    }
}
