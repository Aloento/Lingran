using System.Net;
using Lingran.Config;

namespace Lingran.Diagnostics.Host;

internal sealed class LingranAuthDiagnosticProbe : ConfigDiagnosticProbe
{
    private const string Prefix = "config.lingran-auth.";

    private static readonly DiagnosticLimitation ConfigOnlyLimitation = new(
        Prefix + "config-and-facts-only",
        "Reads credential references (not their contents) from the validated client configuration and combines them with caller-supplied observations only; it does not read secrets, verify certificates or check a clock.");

    private static readonly DiagnosticLimitation ObservationsMissingLimitation = new(
        Prefix + "observations-missing",
        "Credential references are present but caller observations for certificate identity, authentication material or clock validity are incomplete.");

    private static readonly DiagnosticLimitation InvalidConfigLimitation = new(
        Prefix + "invalid-config",
        "The validated client configuration did not resolve its default pool members to nodes.");

    private readonly ClientConfig _client;
    private readonly LingranAuthFacts _facts;

    internal LingranAuthDiagnosticProbe(ClientConfig client, LingranAuthFacts facts)
    {
        _client = client;
        _facts = facts;
    }

    protected override string CheckId => ConfigDiagnosticCheckIds.LingranAuth;
    protected override string EvidencePrefix => Prefix;

    protected override DiagnosticProbeResult Evaluate(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var pool = FindDefaultPool(_client);
        if (pool is null) return Unavailable("default-pool-missing");

        var memberIds = new HashSet<string>(StringComparer.Ordinal);
        if (!pool.Members.IsDefaultOrEmpty)
        {
            foreach (var id in pool.Members) memberIds.Add(id);
        }

        if (memberIds.Count == 0) return Unavailable("default-pool-invalid");

        var nodesById = new Dictionary<string, NodeConfig>(StringComparer.Ordinal);
        if (!_client.Nodes.IsDefaultOrEmpty)
        {
            foreach (var node in _client.Nodes) nodesById[node.Id] = node;
        }

        var credentialReferences = 0;
        var missingNode = false;
        foreach (var id in memberIds)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!nodesById.TryGetValue(id, out var node))
            {
                missingNode = true;
                continue;
            }

            if (node.Credential is not null) credentialReferences++;
        }

        if (missingNode) return Unavailable("default-pool-invalid");

        var nodeCount = memberIds.Count;
        var missingReferences = nodeCount - credentialReferences;
        var evidence = new List<DiagnosticEvidence>
        {
            Ev("node-count", nodeCount),
            Ev("credential-reference-count", credentialReferences),
            Ev("missing-credential-reference-count", missingReferences),
            Ev("certificate-identity", FactText(_facts.CertificateMatchesConfiguredIdentity, "matches", "does-not-match")),
            Ev("authentication-material", FactText(_facts.AuthenticationMaterialValid, "valid", "invalid")),
            Ev("clock", FactText(_facts.ClockWithinValidityWindow, "within-validity-window", "outside-validity-window")),
        };

        if (missingReferences > 0) return Build(EvidenceConclusion.NotSupported, "credential-reference-missing", evidence);
        if (_facts.CertificateMatchesConfiguredIdentity == false)
        {
            return Build(EvidenceConclusion.NotSupported, "certificate-identity-mismatch", evidence);
        }

        if (_facts.AuthenticationMaterialValid == false)
        {
            return Build(EvidenceConclusion.NotSupported, "authentication-material-invalid", evidence);
        }

        if (_facts.ClockWithinValidityWindow == false)
        {
            return Build(EvidenceConclusion.NotSupported, "clock-outside-validity-window", evidence);
        }

        if (_facts.CertificateMatchesConfiguredIdentity != true || _facts.AuthenticationMaterialValid != true
            || _facts.ClockWithinValidityWindow != true)
        {
            return Build(EvidenceConclusion.Indeterminate, "observations-missing", evidence,
                ObservationsMissingLimitation);
        }

        return Build(EvidenceConclusion.Supported, "validated", evidence);
    }

    private static ExitPoolConfig? FindDefaultPool(ClientConfig client)
    {
        if (client.Pools.IsDefaultOrEmpty) return null;
        foreach (var candidate in client.Pools)
        {
            if (string.Equals(candidate.Id, client.Policy.DefaultPool, StringComparison.Ordinal)) return candidate;
        }

        return null;
    }

    private DiagnosticProbeResult Unavailable(string outcome) => new()
    {
        State = MeasurementState.Unavailable,
        Conclusion = EvidenceConclusion.Indeterminate,
        Evidence = [Ev("outcome", outcome)],
        Limitations = [ConfigOnlyLimitation, InvalidConfigLimitation],
    };

    private DiagnosticProbeResult Build(
        EvidenceConclusion conclusion,
        string outcome,
        IReadOnlyList<DiagnosticEvidence> evidence,
        params DiagnosticLimitation[] additionalLimitations)
    {
        var all = new List<DiagnosticEvidence>(evidence.Count + 1) { Ev("outcome", outcome) };
        all.AddRange(evidence);
        var limitations = new List<DiagnosticLimitation> { ConfigOnlyLimitation };
        limitations.AddRange(additionalLimitations);
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = conclusion,
            Evidence = all,
            Limitations = limitations,
        };
    }
}

internal sealed class LocalPortsAclDiagnosticProbe : ConfigDiagnosticProbe
{
    private const string Prefix = "config.local-ports-acl.";

    private static readonly DiagnosticLimitation ConfigOnlyLimitation = new(
        Prefix + "config-and-facts-only",
        "Evaluates the validated local listener plan against caller-supplied observations only; it does not inspect sockets, firewall rules, ACLs, processes or users.");

    private static readonly DiagnosticLimitation ObservationsMissingLimitation = new(
        Prefix + "observations-missing",
        "Listener or access-control observations are incomplete, so actual binding and admission cannot be compared with the client plan.");

    private readonly ClientConfig _client;
    private readonly LocalPortsAclFacts _facts;

    internal LocalPortsAclDiagnosticProbe(ClientConfig client, LocalPortsAclFacts facts)
    {
        _client = client;
        _facts = facts;
    }

    protected override string CheckId => ConfigDiagnosticCheckIds.LocalPortsAcl;
    protected override string EvidencePrefix => Prefix;

    protected override DiagnosticProbeResult Evaluate(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var localProxy = _client.LocalProxy;
        var lanShare = _client.LanShare;
        var localProxyLoopback = ConfigFactAddressRules.TryParseIp(localProxy.Bind, out var localProxyAddress)
            && localProxyAddress is not null && ConfigFactAddressRules.IsLoopbackAddress(localProxyAddress);
        var lanEnabled = lanShare.Enabled;
        var lanBindValid = ConfigFactAddressRules.TryParseIp(lanShare.Bind, out var lanAddress) && lanAddress is not null;
        var lanLoopback = lanBindValid && lanAddress is not null && ConfigFactAddressRules.IsLoopbackAddress(lanAddress);
        var allowedSourceCount = lanShare.AllowedSources.IsDefault ? 0 : lanShare.AllowedSources.Length;

        var planIssues = 0;
        if (!localProxyLoopback) planIssues++;
        if (localProxy.Port is < 1 or > 65535) planIssues++;
        if (lanEnabled)
        {
            if (!lanBindValid) planIssues++;
            if (lanShare.Port is < 1 or > 65535) planIssues++;
            if (lanShare.Authentication == LanShareAuthentication.None
                && !lanShare.AcknowledgeUnauthenticatedRisk) planIssues++;
            if (lanBindValid && !lanLoopback && allowedSourceCount == 0) planIssues++;
        }

        var authentication = lanShare.Authentication switch
        {
            LanShareAuthentication.None => "none",
            LanShareAuthentication.Required => "required",
            _ => "unknown",
        };
        var evidence = new List<DiagnosticEvidence>
        {
            Ev("config-plan", planIssues == 0 ? "valid" : "invalid"),
            Ev("plan-issue-count", planIssues),
            Ev("local-proxy-loopback-config", localProxyLoopback),
            Ev("lan-share-enabled", lanEnabled),
            Ev("lan-share-authentication", authentication),
            Ev("allowed-source-count", allowedSourceCount),
            Ev("local-proxy-binding", BindingText(_facts.LocalProxyBoundToLoopback)),
            Ev("lan-share-listener", ListenerText(lanEnabled, _facts.LanShareListenerMatchesPlan)),
            Ev("access-control", AccessControlText(_facts.ListenerAccessControlMatchesIntent)),
        };

        if (planIssues > 0) return Build(EvidenceConclusion.NotSupported, "config-plan-unsafe", evidence);
        if (_facts.LocalProxyBoundToLoopback == false)
        {
            return Build(EvidenceConclusion.NotSupported, "local-proxy-binding-mismatch", evidence);
        }

        if (lanEnabled && _facts.LanShareListenerMatchesPlan == false)
        {
            return Build(EvidenceConclusion.NotSupported, "lan-share-listener-mismatch", evidence);
        }

        if (_facts.ListenerAccessControlMatchesIntent == false)
        {
            return Build(EvidenceConclusion.NotSupported, "access-control-mismatch", evidence);
        }

        if (_facts.LocalProxyBoundToLoopback is null
            || _facts.ListenerAccessControlMatchesIntent is null
            || (lanEnabled && _facts.LanShareListenerMatchesPlan is null))
        {
            return Build(EvidenceConclusion.Indeterminate, "observations-missing", evidence,
                ObservationsMissingLimitation);
        }

        return Build(EvidenceConclusion.Supported, "verified", evidence);
    }

    private static string BindingText(bool? value) => value switch
    {
        true => "loopback-observed",
        false => "not-loopback-observed",
        _ => "unknown",
    };

    private static string ListenerText(bool enabled, bool? value) => !enabled
        ? "not-enabled"
        : value switch
        {
            true => "matches-plan",
            false => "does-not-match-plan",
            _ => "unknown",
        };

    private static string AccessControlText(bool? value) => value switch
    {
        true => "matches-intent",
        false => "does-not-match-intent",
        _ => "unknown",
    };

    private DiagnosticProbeResult Build(
        EvidenceConclusion conclusion,
        string outcome,
        IReadOnlyList<DiagnosticEvidence> evidence,
        params DiagnosticLimitation[] additionalLimitations)
    {
        var all = new List<DiagnosticEvidence>(evidence.Count + 1) { Ev("outcome", outcome) };
        all.AddRange(evidence);
        var limitations = new List<DiagnosticLimitation> { ConfigOnlyLimitation };
        limitations.AddRange(additionalLimitations);
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = conclusion,
            Evidence = all,
            Limitations = limitations,
        };
    }
}

internal sealed class SystemProxyDiagnosticProbe : ConfigDiagnosticProbe
{
    private const string Prefix = "config.system-proxy.";

    private static readonly DiagnosticLimitation PlanAndFactsOnlyLimitation = new(
        Prefix + "plan-and-facts-only",
        "Compares the validated system-proxy plan with caller-supplied observations only; it does not read or change operating-system proxy settings, PAC files or environment variables.");

    private static readonly DiagnosticLimitation InvalidFactsLimitation = new(
        Prefix + "invalid-facts",
        "The caller-supplied system-proxy applied state is not a recognized value.");

    private readonly ClientConfig _client;
    private readonly SystemProxyFacts _facts;

    internal SystemProxyDiagnosticProbe(ClientConfig client, SystemProxyFacts facts)
    {
        _client = client;
        _facts = facts;
    }

    protected override string CheckId => ConfigDiagnosticCheckIds.SystemProxy;
    protected override string EvidencePrefix => Prefix;

    protected override DiagnosticProbeResult Evaluate(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var planEnabled = _client.SystemProxy.Enabled;
        var localProxy = _client.LocalProxy;
        var localProxyValid = ConfigFactAddressRules.TryParseIp(localProxy.Bind, out var bindAddress)
            && bindAddress is not null && ConfigFactAddressRules.IsLoopbackAddress(bindAddress)
            && localProxy.Port is >= 1 and <= 65535;
        if (!Enum.IsDefined(_facts.AppliedState))
        {
            return new DiagnosticProbeResult
            {
                State = MeasurementState.Unavailable,
                Conclusion = EvidenceConclusion.Indeterminate,
                Evidence =
                [
                    Ev("outcome", "invalid-facts"),
                    Ev("config-plan", localProxyValid ? "valid" : "invalid"),
                    Ev("system-proxy-plan", planEnabled ? "enabled" : "disabled"),
                ],
                Limitations = [PlanAndFactsOnlyLimitation, InvalidFactsLimitation],
            };
        }

        var applied = _facts.AppliedState;
        var bypass = _facts.BypassOrStaleConfigurationPresent;
        var evidence = new List<DiagnosticEvidence>
        {
            Ev("config-plan", localProxyValid ? "valid" : "invalid"),
            Ev("system-proxy-plan", planEnabled ? "enabled" : "disabled"),
            Ev("applied-state", AppliedStateText(applied)),
            Ev("bypass-or-stale", bypass switch { true => "present", false => "absent", _ => "unknown" }),
        };

        if (!localProxyValid) return Build(EvidenceConclusion.NotSupported, "config-plan-unsafe", evidence);
        if (bypass == true) return Build(EvidenceConclusion.NotSupported, "bypass-or-stale-present", evidence);
        if (applied == SystemProxyAppliedState.Unknown)
        {
            return Build(EvidenceConclusion.Indeterminate, "applied-state-unknown", evidence);
        }

        if (bypass is null) return Build(EvidenceConclusion.Indeterminate, "bypass-state-unknown", evidence);

        if (planEnabled)
        {
            if (applied == SystemProxyAppliedState.PointsToConfiguredLocalProxy)
            {
                return Build(EvidenceConclusion.Supported, "verified", evidence);
            }

            return Build(EvidenceConclusion.NotSupported,
                applied == SystemProxyAppliedState.Disabled ? "proxy-not-applied" : "points-elsewhere",
                evidence);
        }

        return applied == SystemProxyAppliedState.Disabled
            ? Build(EvidenceConclusion.Supported, "verified", evidence)
            : Build(EvidenceConclusion.NotSupported, "proxy-not-disabled", evidence);
    }

    private static string AppliedStateText(SystemProxyAppliedState state) => state switch
    {
        SystemProxyAppliedState.Disabled => "disabled",
        SystemProxyAppliedState.PointsToConfiguredLocalProxy => "configured-local-proxy",
        SystemProxyAppliedState.PointsElsewhere => "elsewhere",
        _ => "unknown",
    };

    private DiagnosticProbeResult Build(
        EvidenceConclusion conclusion,
        string outcome,
        IReadOnlyList<DiagnosticEvidence> evidence) => new()
    {
        State = MeasurementState.Measured,
        Conclusion = conclusion,
        Evidence = [Ev("outcome", outcome), .. evidence],
        Limitations = [PlanAndFactsOnlyLimitation],
    };
}
