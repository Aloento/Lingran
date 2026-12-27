using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.Cover;

/// <summary>One public HTTPS listener and the port actually bound for it.</summary>
public sealed record CoverListenerStatus
{
    public string Id { get; init; } = string.Empty;
    public string ListenAddress { get; init; } = string.Empty;
    public int ListenPort { get; init; }
    public IReadOnlyList<string> HttpProtocols { get; init; } = [];
    public IReadOnlyList<string> PublicHostNames { get; init; } = [];
}

/// <summary>
/// Machine-readable cover server status suitable for a <c>--check</c>-style preflight report, a
/// local-only status endpoint, or a UI. Certificate warnings stay present while their condition
/// exists. <see cref="AntiDetectionEligible"/> is false whenever a self-signed certificate is in
/// use or TLS 1.2 has been enabled for legacy/test compatibility.
/// </summary>
public sealed record CoverServerStatus
{
    public bool Running { get; init; }
    public CoverSiteMode Mode { get; init; }
    /// <summary>Primary listener address (the first enabled listener), kept for single-listener callers.</summary>
    public string ListenAddress { get; init; } = string.Empty;
    public int ListenPort { get; init; }
    public int? ManagementPort { get; init; }
    public IReadOnlyList<string> HttpProtocols { get; init; } = [];
    public IReadOnlyList<string> TlsProtocols { get; init; } = [];
    /// <summary>All enabled public listeners, with ephemeral ports resolved after startup.</summary>
    public IReadOnlyList<CoverListenerStatus> Listeners { get; init; } = [];
    public CertificateStatus Certificate { get; init; } = new();
    public bool AntiDetectionEligible { get; init; }
    public bool HighRiskSelfSignedInUse { get; init; }
    /// <summary>Human-readable warnings, including the persistent self-signed risk notice when applicable.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];
}
