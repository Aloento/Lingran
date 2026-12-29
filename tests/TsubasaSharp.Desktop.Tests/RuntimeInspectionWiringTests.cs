using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Desktop.Core.Composition;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Services;
using TsubasaSharp.Desktop.Core.ViewModels;
using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Nodes;

namespace TsubasaSharp.Desktop.Tests;

/// <summary>Uses the real runtime with synthetic configs and secrets; no connection or network call is made.</summary>
public sealed class RuntimeInspectionWiringTests
{
    [Fact]
    public async Task Pages_report_unavailable_runtime_inspection_before_a_configuration_is_loaded()
    {
        using TempDirectory temp = new();
        AppLocalizer text = new(AppLanguage.English);
        var service = new DesktopClientRuntimeService();
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        var shell = new MainWindowViewModel(services);
        try
        {
            await shell.InitializeAsync();

            Assert.True(shell.Nodes.ShowRuntimeUnavailable);
            Assert.Equal(text["nodes.runtime.notLoaded"], shell.Nodes.RuntimeUnavailableText);
            Assert.Empty(shell.Nodes.RuntimeNodes);
            Assert.Equal(text.Format("nodes.runtime.healthSummary", text["common.notMeasured"]), shell.Nodes.RuntimeHealthText);
            Assert.True(shell.Policy.ShowRulesUnavailable);
            Assert.False(shell.Policy.HasCompiledPolicy);
            Assert.Equal(text["policy.runtime.notLoaded"], shell.Policy.RulesUnavailableText);
            Assert.True(shell.Tools.ShowDiagnosticsIdle);

            await shell.Tools.RunDiagnosticsCommand.ExecuteAsync();

            Assert.False(shell.Tools.HasDiagnostics);
            Assert.True(shell.Tools.ShowDiagnosticsUnavailable);
            Assert.Equal(text["tools.runtime.notLoaded"], shell.Tools.DiagnosticsUnavailableText);
            Assert.Empty(shell.Tools.DiagnosticsResults);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public async Task Loaded_real_configuration_feeds_nodes_compiled_policy_and_config_only_diagnostics()
    {
        using TempDirectory temp = new();
        AppLocalizer text = new(AppLanguage.English);
        var service = new DesktopClientRuntimeService();
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        var shell = new MainWindowViewModel(services);
        string token = Ts1TokenFormat.Encode(SHA256.HashData(Encoding.UTF8.GetBytes("tsubasa-desktop-test-token-seed")));
        var options = new DesktopRuntimeLoadOptions
        {
            SecretEnvironment = new Dictionary<string, string?> { [DesktopFixtures.CredentialHandle] = token },
        };
        try
        {
            await shell.InitializeAsync();
            DesktopRuntimeOperationResult loaded = await service.LoadAsync(BuildConfig(ReserveLoopbackPort()), options);
            Assert.True(loaded.Succeeded, loaded.Error?.Code + " | " + loaded.Error?.Message + " | " + string.Join(",", loaded.Diagnostics.Select(item => item.Code)));
            await shell.Policy.RefreshCommand.ExecuteAsync();

            Assert.True(shell.Nodes.HasRuntimeNodes);
            Assert.False(shell.Nodes.ShowRuntimeUnavailable);
            Assert.Equal(2, shell.Nodes.RuntimeNodes.Count);
            Assert.All(shell.Nodes.RuntimeNodes, node =>
            {
                Assert.NotEqual(string.Empty, node.Name);
                Assert.Equal(text["nodes.runtime.state.unknown"], node.StateText);
                Assert.Equal(text["nodes.runtime.health.unknown"], node.HealthText);
                Assert.Equal("—", node.CarrierText);
                Assert.Equal("—", node.ObservedText);
            });
            Assert.Equal(text.Format("nodes.runtime.healthSummary", text["common.notMeasured"]), shell.Nodes.RuntimeHealthText);

            Assert.True(shell.Policy.HasCompiledPolicy);
            Assert.Equal("primary", Assert.Single(shell.Policy.RuntimePools).Id);
            Assert.True(shell.Policy.RuntimePools[0].IsDefault);
            Assert.True(shell.Policy.RuntimeRules.Count > 0);
            Assert.Contains(shell.Policy.RuntimeRules.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), shell.Policy.RuntimeRuleCountText);
            Assert.False(string.IsNullOrWhiteSpace(shell.Policy.RuntimeRuleSetsText));
            Assert.False(string.IsNullOrWhiteSpace(shell.Policy.RuntimePolicyFingerprintText));

            await shell.Tools.RunDiagnosticsCommand.ExecuteAsync();

            Assert.True(shell.Tools.HasDiagnostics);
            Assert.Equal(25, shell.Tools.DiagnosticsResults.Count);
            Assert.Contains(shell.Tools.DiagnosticsResults, result => result.StateText == "Measured");
            Assert.Contains(shell.Tools.DiagnosticsResults, result => result.StateText == "Could not probe");
            Assert.Contains(shell.Tools.DiagnosticsResults, result => result.ConclusionText == "Cannot determine");
            Assert.All(shell.Tools.DiagnosticsResults, result => Assert.True(result.HasRationale, result.CheckId));
            int measuredCount = shell.Tools.DiagnosticsResults.Count(result => result.StateText == "Measured");
            Assert.Contains(measuredCount.ToString(System.Globalization.CultureInfo.InvariantCulture), shell.Tools.DiagnosticsSummaryText);
            Assert.Contains(text["tools.runtime.boundary"], shell.Tools.DiagnosticsBoundaryText);

            string visible = string.Join(" ", new object[]
            {
                shell.Nodes.RuntimeTitle, shell.Nodes.RuntimeNote, shell.Nodes.RuntimeUnavailableText, shell.Nodes.RuntimeHealthText,
                shell.Policy.RuntimePolicyName, shell.Policy.RuntimePolicyFingerprintText, shell.Policy.RuntimeRuleSetsText,
                shell.Tools.DiagnosticsSummaryText, shell.Tools.DiagnosticsBoundaryText,
            }.OfType<string>());
            visible += string.Join(" ", shell.Nodes.RuntimeNodes.Select(node => node.Name + " " + node.NodeId + " " + node.StateText + " " + node.HealthText));
            visible += string.Join(" ", shell.Policy.RuntimeRules.Select(rule => rule.Id + " " + rule.ActionText + " " + rule.MatcherText + " " + rule.DescriptionText));
            visible += string.Join(" ", shell.Policy.RuntimePools.Select(pool => pool.Id + " " + pool.Detail));
            visible += string.Join(" ", shell.Tools.DiagnosticsResults.Select(result => result.CheckId + " " + result.Title + " " + result.StateText + " " + result.ConclusionText + " " + result.RationaleText));
            Assert.DoesNotContain(token, visible, StringComparison.Ordinal);
            Assert.DoesNotContain(DesktopFixtures.CredentialHandle, visible, StringComparison.Ordinal);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    private static string BuildConfig(int port) =>
        "{\"version\":1,\"localProxy\":{\"bind\":\"127.0.0.1\",\"port\":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + "}," +
        "\"nodes\":[" +
        "{\"id\":\"edge-a\",\"name\":\"Edge A\",\"endpoint\":\"https://edge-a.example.com:8443/ts1\",\"serverName\":\"edge-a.example.com\",\"credential\":{\"kind\":\"environment\",\"name\":\"" + DesktopFixtures.CredentialHandle + "\"}}," +
        "{\"id\":\"edge-b\",\"name\":\"Edge B\",\"endpoint\":\"https://edge-b.example.com:8443/ts1\",\"serverName\":\"edge-b.example.com\",\"credential\":{\"kind\":\"environment\",\"name\":\"" + DesktopFixtures.CredentialHandle + "\"}}]," +
        "\"pools\":[{\"id\":\"primary\",\"members\":[\"edge-a\",\"edge-b\"],\"selector\":\"auto\"}],\"policy\":{\"defaultPool\":\"primary\"}}";

    private static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}
