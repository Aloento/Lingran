using System.Net;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Diagnostics;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

public sealed class ConfigDiagnosticRegistrationTests
{
    [Fact]
    public void Create_WithConfigOptions_RegistersExactlySixOwnedProbes()
    {
        var registration = HostProbeRegistration.Create(config: ConfigProbeTestData.AllSupportedOptions());
        Assert.NotNull(registration.ConfigDerived);
        Assert.Null(registration.TcpTls);
        Assert.Null(registration.LocalProxy);
        Assert.Equal(ConfigDiagnosticCheckIds.DnsFakeIp, HostProbeRegistration.DnsFakeIpCheckId);
        Assert.Equal(ConfigDiagnosticCheckIds.EncryptedDns, HostProbeRegistration.EncryptedDnsCheckId);
        Assert.Equal(ConfigDiagnosticCheckIds.Ts1Auth, HostProbeRegistration.Ts1AuthCheckId);
        Assert.Equal(ConfigDiagnosticCheckIds.LocalPortsAcl, HostProbeRegistration.LocalPortsAclCheckId);
        Assert.Equal(ConfigDiagnosticCheckIds.SystemProxy, HostProbeRegistration.SystemProxyCheckId);

        var probes = registration.ConfigDerived!;
        var registry = registration.CreateRegistry();
        Assert.Same(probes.DnsFakeIp, registry.GetProbe(ConfigDiagnosticCheckIds.DnsFakeIp));
        Assert.Same(probes.EncryptedDns, registry.GetProbe(ConfigDiagnosticCheckIds.EncryptedDns));
        Assert.Same(probes.Ts1Auth, registry.GetProbe(ConfigDiagnosticCheckIds.Ts1Auth));
        Assert.Same(probes.LocalPortsAcl, registry.GetProbe(ConfigDiagnosticCheckIds.LocalPortsAcl));
        Assert.Same(probes.SystemProxy, registry.GetProbe(ConfigDiagnosticCheckIds.SystemProxy));
        Assert.Same(registration.RuleSetSnapshot, registry.GetProbe(HostProbeRegistration.RuleSetSnapshotCheckId));
        Assert.Equal(25, registry.Definitions.Count);
        Assert.Equal(6, registry.Definitions.Count(d => registry.GetProbe(d.Id) is not null));

        foreach (var unregistered in new[]
        {
            "config.tun-driver",
            "config.system-routing",
            "config.carrier-reachability",
            "config.firewall-cleanup",
            "config.data-integrity",
        })
        {
            Assert.Null(registry.GetProbe(unregistered));
        }
    }

    [Fact]
    public void Create_WithAllOptions_RegistersEightOwnedProbes()
    {
        var registration = HostProbeRegistration.Create(
            new TcpTlsProbeOptions { Host = "example.com", Port = 443 },
            new LocalProxyProbeOptions { Address = IPAddress.Loopback, Port = 1080 },
            ConfigProbeTestData.AllSupportedOptions());
        var registry = registration.CreateRegistry();

        Assert.Equal(8, registry.Definitions.Count(d => registry.GetProbe(d.Id) is not null));
        Assert.NotNull(registry.GetProbe(HostProbeRegistration.TcpTlsCheckId));
        Assert.NotNull(registry.GetProbe(HostProbeRegistration.LocalProxyCheckId));
        Assert.NotNull(registry.GetProbe(ConfigDiagnosticCheckIds.DnsFakeIp));
    }

    [Fact]
    public async Task Create_WithConfigOptions_AllFiveAreSupportedAndOtherDefinitionsStayUnavailable()
    {
        var registry = HostProbeRegistration.Create(config: ConfigProbeTestData.AllSupportedOptions()).CreateRegistry();
        var report = await new DiagnosticEngine(registry).RunAsync(new DiagnosticRunRequest
        {
            CheckIds = DiagnosticCatalog.All.Select(d => d.Id).ToArray(),
            Context = HostProbeTestData.RunContext,
        });

        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.Equal(DiagnosticCatalog.All.Count, report.Results.Count);
        var supportedIds = new[]
        {
            HostProbeRegistration.RuleSetSnapshotCheckId,
            ConfigDiagnosticCheckIds.DnsFakeIp,
            ConfigDiagnosticCheckIds.EncryptedDns,
            ConfigDiagnosticCheckIds.Ts1Auth,
            ConfigDiagnosticCheckIds.LocalPortsAcl,
            ConfigDiagnosticCheckIds.SystemProxy,
        };
        var actualSupported = report.Results
            .Where(r => r.State == MeasurementState.Measured && r.Conclusion == EvidenceConclusion.Supported)
            .Select(r => r.CheckId)
            .Order(StringComparer.Ordinal)
            .ToArray();
        Assert.Equal(supportedIds.Order(StringComparer.Ordinal).ToArray(), actualSupported);

        foreach (var result in report.Results.Where(r => !supportedIds.Contains(r.CheckId, StringComparer.Ordinal)))
        {
            Assert.Equal(MeasurementState.Unavailable, result.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
            Assert.Empty(result.Evidence);
            Assert.True(HostProbeTestData.HasLimitation(result.Limitations, "diagnostic.probe-unavailable"));
        }
    }

    [Fact]
    public void Create_WithInvalidConfigOptions_ThrowsValidationException()
    {
        var invalid = ConfigProbeTestData.Client() with
        {
            LocalProxy = new LocalProxyConfig { Bind = "192.0.2.10", Port = 1080 },
        };
        var options = new ConfigDiagnosticProbeOptions { Client = invalid };

        var exception = Assert.Throws<ConfigValidationException>(() => HostProbeRegistration.Create(config: options));
        Assert.NotEmpty(exception.Diagnostics);
    }
}
