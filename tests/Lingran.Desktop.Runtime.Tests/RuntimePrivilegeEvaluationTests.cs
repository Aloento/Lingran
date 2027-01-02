using System.Text;
using System.Text.Json.Nodes;
using Lingran.Config;
using Lingran.Privileges;

namespace Lingran.Desktop.Runtime.Tests;

/// <summary>Verifies that desktop privilege prompts are requested only when the loaded configuration actually needs them.</summary>
public sealed class RuntimePrivilegeEvaluationTests
{
    [Fact]
    public async Task Valid_custom_dns_takeover_reports_the_system_dns_privilege_reason()
    {
        string stateDirectory = Path.Combine(Path.GetTempPath(), "lingran-privilege-dns-" + Guid.NewGuid().ToString("N"));
        JsonObject document = RuntimeTestData.SingleNode();
        document["dns"] = JsonNode.Parse("""
            {
              "mode": "custom",
              "pools": [ { "id": "dns", "upstreams": [ { "type": "udp", "address": "127.0.0.1", "port": 5353 } ] } ],
              "defaultPool": "dns"
            }
            """);
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with
        {
            EnableSystemDns = true,
            SystemDnsStateDirectory = stateDirectory,
            SystemDnsService = OperatingSystem.IsMacOS() ? "Wi-Fi" : null,
        };
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), options, CancellationToken.None);
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));

        DesktopRuntimePrivilegeRequirement requirement = await DesktopRuntimePrivileges.EvaluateAsync(loaded.Config!, CancellationToken.None);

        Assert.True(requirement.Required);
        Assert.Contains("system-dns", requirement.Reasons);
        Assert.Equal(PrivilegeEnvironment.HasPrivilege(PrivilegeCapability.Administrator), requirement.SatisfiedByCurrentProcess);
    }

    [Fact]
    public async Task Invalid_dns_takeover_and_missing_raw_admission_key_do_not_request_elevation()
    {
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with
        {
            EnableSystemDns = true,
            SystemDnsStateDirectory = Path.Combine(Path.GetTempPath(), "lingran-privilege-dns-" + Guid.NewGuid().ToString("N")),
        };
        // SingleNode uses system DNS, so the explicit system-DNS option cannot actually take effect.
        DesktopConfigLoadResult loadedDns = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(RuntimeTestData.SingleNode().ToJsonString()), options, CancellationToken.None);
        Assert.True(loadedDns.IsValid, string.Join(Environment.NewLine, loadedDns.Diagnostics));
        DesktopRuntimePrivilegeRequirement dnsRequirement = await DesktopRuntimePrivileges.EvaluateAsync(loadedDns.Config!, CancellationToken.None);
        Assert.False(dnsRequirement.Required);

        // The explicit secret environment has no FastTCP admission key, so the default raw tier resolves as skipped.
        DesktopConfigLoadResult loadedRaw = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(RuntimeTestData.SingleNode().ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(loadedRaw.IsValid, string.Join(Environment.NewLine, loadedRaw.Diagnostics));
        DesktopRuntimePrivilegeRequirement rawRequirement = await DesktopRuntimePrivileges.EvaluateAsync(loadedRaw.Config!, CancellationToken.None);
        Assert.False(rawRequirement.Required);
    }
}
