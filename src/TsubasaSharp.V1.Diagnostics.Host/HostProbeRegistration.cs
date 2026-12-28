namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>
/// The explicit composition point for the finite host probes. There are no ambient defaults:
/// network probes are created only from the supplied per-target options. Checks without a probe
/// remain unregistered and the core DiagnosticEngine reports them as unavailable.
/// </summary>
public sealed class HostProbeRegistration
{
    public const string RuleSetSnapshotCheckId = "config.rules-snapshot";
    public const string TcpTlsCheckId = "net.tcp-tls";
    public const string LocalProxyCheckId = "net.local-proxy";

    private HostProbeRegistration(
        RuleSetSnapshotDiagnosticProbe ruleSetSnapshot,
        TcpTlsDiagnosticProbe? tcpTls,
        LocalProxyDiagnosticProbe? localProxy)
    {
        RuleSetSnapshot = ruleSetSnapshot;
        TcpTls = tcpTls;
        LocalProxy = localProxy;
    }

    public RuleSetSnapshotDiagnosticProbe RuleSetSnapshot { get; }
    public TcpTlsDiagnosticProbe? TcpTls { get; }
    public LocalProxyDiagnosticProbe? LocalProxy { get; }

    /// <summary>Creates the built-in snapshot probe and, only when supplied, one TCP/TLS or local-proxy probe.</summary>
    public static HostProbeRegistration Create(TcpTlsProbeOptions? tcpTls = null, LocalProxyProbeOptions? localProxy = null)
    {
        return new HostProbeRegistration(
            new RuleSetSnapshotDiagnosticProbe(),
            tcpTls is null ? null : new TcpTlsDiagnosticProbe(tcpTls),
            localProxy is null ? null : new LocalProxyDiagnosticProbe(localProxy));
    }

    /// <summary>Creates a default core registry and registers this instance's probes into it.</summary>
    public DiagnosticRegistry CreateRegistry()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        Register(registry);
        return registry;
    }

    /// <summary>Registers only the probes this instance owns; all other 22-25 check definitions stay probe-less.</summary>
    public void Register(DiagnosticRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        registry.RegisterProbe(RuleSetSnapshotCheckId, RuleSetSnapshot);
        if (TcpTls is not null) registry.RegisterProbe(TcpTlsCheckId, TcpTls);
        if (LocalProxy is not null) registry.RegisterProbe(LocalProxyCheckId, LocalProxy);
    }
}
