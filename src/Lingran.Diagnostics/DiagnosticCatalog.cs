namespace Lingran.Diagnostics;

/// <summary>The built-in check definitions. Definitions carry no probe and perform no I/O.</summary>
public static class DiagnosticCatalog
{
    public const int ConfigurationCount = 11;
    public const int NetworkCount = 14;

    public static IReadOnlyList<DiagnosticCheckDefinition> Configuration { get; } = Array.AsReadOnly(new[]
    {
        Define("config.tun-driver"),
        Define("config.system-routing"),
        Define("config.dns-fake-ip"),
        Define("config.encrypted-dns"),
        Define("config.rules-snapshot"),
        Define("config.lingran-auth"),
        Define("config.carrier-reachability"),
        Define("config.local-ports-acl"),
        Define("config.system-proxy"),
        Define("config.firewall-cleanup"),
        Define("config.data-integrity"),
    });

    public static IReadOnlyList<DiagnosticCheckDefinition> Network { get; } = Array.AsReadOnly(new[]
    {
        Define("net.interface-route"),
        Define("net.tun-split-route"),
        Define("net.dns-encrypted-response"),
        Define("net.dns-leak"),
        Define("net.ipv4-egress-geo"),
        Define("net.ipv6-bypass"),
        Define("net.webrtc-stun"),
        Define("net.tcp-tls"),
        Define("net.quic-udp"),
        Define("net.udp-blocked-tls-tcp"),
        Define("net.mtu-fragment"),
        Define("net.latency-loss-jitter"),
        Define("net.local-proxy"),
        Define("net.lan-sharing"),
    });

    public static IReadOnlyList<DiagnosticCheckDefinition> All { get; } =
        Array.AsReadOnly(Configuration.Concat(Network).ToArray());

    private static DiagnosticCheckDefinition Define(string id) => new()
    {
        Id = id,
        Group = id.StartsWith("config.", StringComparison.Ordinal)
            ? DiagnosticCheckGroup.Configuration
            : DiagnosticCheckGroup.Network,
        TitleKey = $"check.{id}.title",
        ClaimKey = $"check.{id}.claim",
        RemediationKey = $"check.{id}.remediation",
    };
}
