using System.Net;
using TsubasaSharp.V1.Diagnostics;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

public sealed class HostProbeRegistrationTests
{
    [Fact]
    public void Create_WithoutNetworkOptions_RegistersOnlySnapshotProbe()
    {
        var registration = HostProbeRegistration.Create();

        Assert.NotNull(registration.RuleSetSnapshot);
        Assert.Null(registration.TcpTls);
        Assert.Null(registration.LocalProxy);

        var registry = registration.CreateRegistry();
        Assert.Same(registration.RuleSetSnapshot, registry.GetProbe(HostProbeRegistration.RuleSetSnapshotCheckId));
        Assert.Null(registry.GetProbe(HostProbeRegistration.TcpTlsCheckId));
        Assert.Null(registry.GetProbe(HostProbeRegistration.LocalProxyCheckId));
        Assert.Equal(25, registry.Definitions.Count);
        Assert.Equal(1, registry.Definitions.Count(d => registry.GetProbe(d.Id) is not null));
    }

    [Fact]
    public void Create_WithExplicitNetworkOptions_RegistersOnlyThreeOwnedProbes()
    {
        var registration = HostProbeRegistration.Create(
            new TcpTlsProbeOptions { Host = "example.com", Port = 443 },
            new LocalProxyProbeOptions { Address = IPAddress.Loopback, Port = 1080 });

        Assert.NotNull(registration.TcpTls);
        Assert.NotNull(registration.LocalProxy);
        var registry = registration.CreateRegistry();
        Assert.Same(registration.RuleSetSnapshot, registry.GetProbe(HostProbeRegistration.RuleSetSnapshotCheckId));
        Assert.Same(registration.TcpTls, registry.GetProbe(HostProbeRegistration.TcpTlsCheckId));
        Assert.Same(registration.LocalProxy, registry.GetProbe(HostProbeRegistration.LocalProxyCheckId));
        Assert.Equal(25, registry.Definitions.Count);
        Assert.Equal(3, registry.Definitions.Count(d => registry.GetProbe(d.Id) is not null));
        var registered = registry.Definitions
            .Where(d => registry.GetProbe(d.Id) is not null)
            .Select(d => d.Id)
            .Order(StringComparer.Ordinal)
            .ToArray();
        Assert.Equal(
            new[]
            {
                HostProbeRegistration.RuleSetSnapshotCheckId,
                HostProbeRegistration.TcpTlsCheckId,
                HostProbeRegistration.LocalProxyCheckId,
            }.Order(StringComparer.Ordinal).ToArray(),
            registered);
    }

    [Fact]
    public void Register_DoesNotModifyTheCallerOwnedRegistryDefinitions()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        var registration = HostProbeRegistration.Create();
        registration.Register(registry);

        Assert.Equal(DiagnosticCatalog.All.Count, registry.Definitions.Count);
        Assert.Same(registration.RuleSetSnapshot, registry.GetProbe(HostProbeRegistration.RuleSetSnapshotCheckId));
    }

    [Fact]
    public void Register_RejectsNullRegistry()
    {
        var registration = HostProbeRegistration.Create();
        Assert.Throws<ArgumentNullException>(() => registration.Register(null!));
    }

    [Fact]
    public async Task DefaultRegistration_RunsOnlySnapshotAndLeavesEveryOtherCheckUnavailable()
    {
        var registration = HostProbeRegistration.Create();
        var engine = new DiagnosticEngine(registration.CreateRegistry());
        var report = await engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = DiagnosticCatalog.All.Select(d => d.Id).ToArray(),
            Context = HostProbeTestData.RunContext,
        });

        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.Equal(DiagnosticCatalog.All.Count, report.Results.Count);
        var snapshot = Assert.Single(report.Results,
            r => r.CheckId == HostProbeRegistration.RuleSetSnapshotCheckId);
        Assert.Equal(MeasurementState.Measured, snapshot.State);
        Assert.Equal(EvidenceConclusion.Supported, snapshot.Conclusion);
        Assert.Equal("verified",
            HostProbeTestData.EvidenceValue(snapshot.Evidence, "config.rules-snapshot.validation"));
        Assert.True(HostProbeTestData.HasLimitation(snapshot.Limitations, "config.rules-snapshot.builtin-only"));

        foreach (var result in report.Results.Where(r =>
                     r.CheckId != HostProbeRegistration.RuleSetSnapshotCheckId))
        {
            Assert.Equal(MeasurementState.Unavailable, result.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
            Assert.Empty(result.Evidence);
            Assert.True(HostProbeTestData.HasLimitation(result.Limitations, "diagnostic.probe-unavailable"));
        }
    }

    [Fact]
    public async Task EngineEvidenceBudget_TruncatesSnapshotEvidenceAndDowngradesConclusion()
    {
        var registration = HostProbeRegistration.Create();
        var engine = new DiagnosticEngine(registration.CreateRegistry());
        var report = await engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [HostProbeRegistration.RuleSetSnapshotCheckId],
            Context = HostProbeTestData.RunContext,
            Options = new DiagnosticRunOptions { MaxEvidenceItems = 2 },
        });

        var result = Assert.Single(report.Results);
        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal(2, result.Evidence.Count);
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, "diagnostic.evidence-truncated"));
    }
}
