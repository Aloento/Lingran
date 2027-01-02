using System.Text.Json.Nodes;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Runtime.Tests;

public sealed class RuntimeValidationTests
{
    [Fact]
    public async Task ValidateAsync_ValidConfiguration_ComposesDisposesHostWithoutOpeningListenerOrChangingSnapshot()
    {
        int port = RuntimeTestData.ReserveLoopbackPort();
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(
            RuntimeTestData.SingleNode(port).ToJsonString(), RuntimeTestData.ExplicitSecrets());
        Assert.True(load.Succeeded, load.ToString());
        DesktopRuntimeSnapshot before = runtime.Snapshot;
        int changes = 0;
        runtime.Changed += _ => changes++;
        string? beforeSerialized = before.ToString();

        DesktopRuntimeValidationReport report = await runtime.ValidateAsync();

        Assert.True(report.IsValid, report.ToString());
        Assert.Null(report.Error);
        Assert.True(report.CheckedPolicy);
        Assert.True(report.ResolvedSecrets);
        Assert.True(report.ComposedHost);
        Assert.False(report.CreatedDnsHost);
        Assert.True(report.LoadedTrustRoots);
        Assert.NotEmpty(report.NotEvaluated);
        Assert.Contains(report.NotEvaluated, item => item.Contains("server-reachability", StringComparison.Ordinal));
        Assert.Equal(0, changes);
        Assert.Equal(before.Revision, runtime.Snapshot.Revision);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Equal(port, runtime.Snapshot.Configuration?.LocalProxyPort);
        Assert.Null(runtime.Snapshot.LocalProxy);
        Assert.Null(runtime.Snapshot.Carrier);
        Assert.Equal(beforeSerialized, runtime.Snapshot.ToString());
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, report.ToString(), StringComparison.Ordinal);
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(port), "Validation must not bind the loopback entry.");

        DesktopRuntimeValidationReport second = await runtime.ValidateAsync();
        Assert.True(second.IsValid, second.ToString());
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(port));
    }

    [Fact]
    public async Task ValidateAsync_WithoutConfigurationAndPreCancelled_ReturnTypedReports()
    {
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeValidationReport noConfig = await runtime.ValidateAsync();
        Assert.False(noConfig.IsValid);
        Assert.Equal(DesktopRuntimeErrorKind.InvalidState, noConfig.Error?.Kind);
        Assert.Equal("desktop_runtime.no_configuration", noConfig.Error?.Code);
        Assert.NotEmpty(noConfig.NotEvaluated);

        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        DesktopRuntimeValidationReport report = await runtime.ValidateAsync(cancelled.Token);
        Assert.False(report.IsValid);
        Assert.Equal(DesktopRuntimeErrorKind.Cancelled, report.Error?.Kind);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
    }

    [Fact]
    public async Task LoadAsync_MissingCredentialReference_FailsClosedWithCredentialKindAndExactPath()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["nodes"]!.AsArray()[0]!.AsObject().Remove("credential");
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(document.ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.False(load.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.Credential, load.Error?.Kind);
        Assert.Equal("client_host.credential_reference_missing", load.Error?.Code);
        Assert.Equal("$.nodes[0].credential", load.Error?.Path);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
        Assert.Contains(load.Diagnostics, diagnostic => diagnostic.Code == "client_host.credential_reference_missing");
        Assert.False((await runtime.ValidateAsync()).IsValid);
    }

    [Fact]
    public async Task ValidateAsync_MissingEnvironmentSecret_IsTypedAndNeverEchoesTheCanary()
    {
        await using var runtime = new DesktopClientRuntime();
        var emptyEnvironment = new DesktopRuntimeLoadOptions
        {
            SecretEnvironment = new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["UNRELATED_TEST_VARIABLE"] = RuntimeTestData.SecretCanary,
            },
        };
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(
            RuntimeTestData.SingleNode().ToJsonString(), emptyEnvironment);
        Assert.True(load.Succeeded, load.ToString());

        DesktopRuntimeValidationReport report = await runtime.ValidateAsync();

        Assert.False(report.IsValid);
        Assert.Equal(DesktopRuntimeErrorKind.Credential, report.Error?.Kind);
        Assert.Equal("desktop_runtime.secret_environment_missing", report.Error?.Code);
        Assert.Equal("$.nodes[0].credential", report.Error?.Path);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, report.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, report.Diagnostics.ToString() ?? "", StringComparison.Ordinal);
        Assert.DoesNotContain(RuntimeTestData.SecretName, report.ToString(), StringComparison.Ordinal);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
    }

    [Fact]
    public async Task ValidateAsync_DefaultThreeTierWithoutRawKey_KeepsStreamCoreAndReportsTheRawTierWarning()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["nodes"]![0]!["endpoint"] = "https://127.0.0.1:8443/stream";
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(
            document.ToJsonString(), RuntimeTestData.ExplicitSecrets());
        Assert.True(load.Succeeded, load.ToString());

        DesktopRuntimeValidationReport report = await runtime.ValidateAsync();

        Assert.True(report.IsValid, report.ToString());
        Assert.True(report.ComposedHost);
        DesktopRuntimeDiagnostic warning = Assert.Single(report.Diagnostics,
            diagnostic => diagnostic.Code == "desktop_runtime.fasttcp_raw_skipped");
        Assert.Equal(DesktopRuntimeDiagnosticSeverity.Warning, warning.Severity);
        Assert.Equal("$.quicStream.fastTcpRaw", warning.Path);
        Assert.Contains("LINGRAN_FASTTCP_ADMISSION_KEY", warning.Message, StringComparison.Ordinal);
        Assert.Contains("StreamCore/TLS-TCP", warning.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, report.ToString(), StringComparison.Ordinal);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
    }

    [Fact]
    public async Task ValidateAsync_InvalidExplicitTrustRoot_IsTypedTrustRootFailure()
    {
        string missing = Path.Combine(Path.GetTempPath(), "tsrt-missing-trust-" + Guid.NewGuid().ToString("N") + ".pem");
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with { TrustRootPath = missing };
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), options);
        Assert.True(load.Succeeded, load.ToString());

        DesktopRuntimeValidationReport report = await runtime.ValidateAsync();

        Assert.False(report.IsValid);
        Assert.NotNull(report.Error);
        Assert.Equal(DesktopRuntimeErrorKind.TrustRoot, report.Error!.Kind);
        Assert.Contains("trust_root", report.Error.Code, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Carrier);
    }

    [Fact]
    public async Task ValidateAsync_CustomDnsHost_IsExplicitlyCreatedAndDisposedWithoutClaimingNetwork()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["dns"] = new JsonObject
        {
            ["mode"] = "custom",
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "loopback-dns",
                ["upstreams"] = new JsonArray(new JsonObject
                {
                    ["type"] = "udp",
                    ["address"] = "127.0.0.1",
                    ["port"] = 53053,
                }),
            }),
            ["defaultPool"] = "loopback-dns",
        };
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(document.ToJsonString(), RuntimeTestData.ExplicitSecrets());
        Assert.True(load.Succeeded, load.ToString());
        Assert.True(runtime.Snapshot.Configuration?.UsesCustomDns);

        DesktopRuntimeValidationReport report = await runtime.ValidateAsync();
        Assert.True(report.IsValid, report.ToString());
        Assert.True(report.CreatedDnsHost);
        Assert.Contains(report.NotEvaluated, item => item.Contains("server-reachability", StringComparison.Ordinal));
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.LocalProxy);

        DesktopRuntimeValidationReport again = await runtime.ValidateAsync();
        Assert.True(again.IsValid, again.ToString());
    }

    [Fact]
    public async Task CheckAsync_AndCheckFileAsync_AreOneShotValidationsThatComposeRealHost()
    {
        string document = RuntimeTestData.SingleNode().ToJsonString();
        DesktopRuntimeValidationReport valid = await DesktopClientRuntime.CheckAsync(document, RuntimeTestData.ExplicitSecrets());
        Assert.True(valid.IsValid, valid.ToString());
        Assert.True(valid.ComposedHost);
        Assert.True(valid.CheckedPolicy);
        Assert.True(valid.ResolvedSecrets);

        DesktopRuntimeValidationReport invalid = await DesktopClientRuntime.CheckAsync("{ not-json", RuntimeTestData.ExplicitSecrets());
        Assert.False(invalid.IsValid);
        Assert.Equal(DesktopRuntimeErrorKind.Validation, invalid.Error?.Kind);
        Assert.NotEmpty(invalid.Diagnostics);
        Assert.False(invalid.ComposedHost);
        Assert.NotEmpty(invalid.NotEvaluated);

        string path = Path.Combine(Path.GetTempPath(), "tsrt-check-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            await File.WriteAllTextAsync(path, document);
            DesktopRuntimeValidationReport fromFile = await DesktopClientRuntime.CheckFileAsync(path, RuntimeTestData.ExplicitSecrets());
            Assert.True(fromFile.IsValid, fromFile.ToString());
            Assert.True(fromFile.ComposedHost);

            File.Delete(path);
            DesktopRuntimeValidationReport missing = await DesktopClientRuntime.CheckFileAsync(path, RuntimeTestData.ExplicitSecrets());
            Assert.False(missing.IsValid);
            Assert.Equal("desktop_runtime.config_unreadable", missing.Error?.Code);
        }
        finally
        {
            if (File.Exists(path))
                File.Delete(path);
        }
    }

    [Fact]
    public async Task CheckAsync_MissingEnvironmentSecret_ReportsInvalidWithoutCreatingSharedState()
    {
        var emptyEnvironment = new DesktopRuntimeLoadOptions
        {
            SecretEnvironment = new Dictionary<string, string?>(StringComparer.Ordinal),
        };
        DesktopRuntimeValidationReport report = await DesktopClientRuntime.CheckAsync(
            RuntimeTestData.SingleNode().ToJsonString(), emptyEnvironment);
        Assert.False(report.IsValid);
        Assert.Equal(DesktopRuntimeErrorKind.Credential, report.Error?.Kind);
        Assert.Equal("desktop_runtime.secret_environment_missing", report.Error?.Code);
        Assert.False(report.ResolvedSecrets);
    }
}
