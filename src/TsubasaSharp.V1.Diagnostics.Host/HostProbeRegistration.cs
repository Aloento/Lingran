namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>
/// The explicit composition point for the finite host probes. There are no ambient defaults:
/// network probes are created only from the supplied per-target options, and config-derived
/// probes only from a validated client configuration and explicit caller facts. Checks without
/// a probe remain unregistered and the core DiagnosticEngine reports them as unavailable.
/// </summary>
public sealed class HostProbeRegistration
{
    public const string RuleSetSnapshotCheckId = "config.rules-snapshot";
    public const string TcpTlsCheckId = "net.tcp-tls";
    public const string LocalProxyCheckId = "net.local-proxy";
    public const string DnsFakeIpCheckId = ConfigDiagnosticCheckIds.DnsFakeIp;
    public const string EncryptedDnsCheckId = ConfigDiagnosticCheckIds.EncryptedDns;
    public const string Ts1AuthCheckId = ConfigDiagnosticCheckIds.Ts1Auth;
    public const string LocalPortsAclCheckId = ConfigDiagnosticCheckIds.LocalPortsAcl;
    public const string SystemProxyCheckId = ConfigDiagnosticCheckIds.SystemProxy;

    private HostProbeRegistration(
        RuleSetSnapshotDiagnosticProbe ruleSetSnapshot,
        TcpTlsDiagnosticProbe? tcpTls,
        LocalProxyDiagnosticProbe? localProxy,
        ConfigDiagnosticProbes? configDerived)
    {
        RuleSetSnapshot = ruleSetSnapshot;
        TcpTls = tcpTls;
        LocalProxy = localProxy;
        ConfigDerived = configDerived;
    }

    public RuleSetSnapshotDiagnosticProbe RuleSetSnapshot { get; }
    public TcpTlsDiagnosticProbe? TcpTls { get; }
    public LocalProxyDiagnosticProbe? LocalProxy { get; }
    public ConfigDiagnosticProbes? ConfigDerived { get; }

    /// <summary>
    /// Creates the built-in snapshot probe and, only when supplied, one TCP/TLS probe, one
    /// local-proxy probe, or the five config-derived probes (from a validated client and explicit facts).
    /// </summary>
    /// <exception cref="ConfigValidationException">The config-derived options carry an invalid client configuration.</exception>
    public static HostProbeRegistration Create(
        TcpTlsProbeOptions? tcpTls = null,
        LocalProxyProbeOptions? localProxy = null,
        ConfigDiagnosticProbeOptions? config = null)
    {
        return new HostProbeRegistration(
            new RuleSetSnapshotDiagnosticProbe(),
            tcpTls is null ? null : new TcpTlsDiagnosticProbe(tcpTls),
            localProxy is null ? null : new LocalProxyDiagnosticProbe(localProxy),
            config is null ? null : ConfigDiagnosticProbes.Create(config));
    }

    /// <summary>Creates a default core registry and registers this instance's probes into it.</summary>
    public DiagnosticRegistry CreateRegistry()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        Register(registry);
        return registry;
    }

    /// <summary>Registers only the probes this instance owns; every other check definition stays probe-less.</summary>
    public void Register(DiagnosticRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        registry.RegisterProbe(RuleSetSnapshotCheckId, RuleSetSnapshot);
        if (TcpTls is not null) registry.RegisterProbe(TcpTlsCheckId, TcpTls);
        if (LocalProxy is not null) registry.RegisterProbe(LocalProxyCheckId, LocalProxy);
        ConfigDerived?.Register(registry);
    }
}
