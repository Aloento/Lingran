using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Config;
using Lingran.Desktop.Runtime;
using Lingran.QuicStreams;

namespace Lingran.Desktop.Runtime.Tests;

public sealed class RuntimeConfigurationTests
{
    [Fact]
    public async Task LoadAsync_ValidConfiguration_PublishesOnlyMeaningfulSnapshotsAndSafeSummary()
    {
        int port = RuntimeTestData.ReserveLoopbackPort();
        var options = RuntimeTestData.ExplicitSecrets();
        var observed = new List<DesktopRuntimeSnapshot>();
        await using var runtime = new DesktopClientRuntime();
        runtime.Changed += snapshot => observed.Add(snapshot);

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(RuntimeTestData.SingleNode(port).ToJsonString(), options);

        Assert.True(result.Succeeded, result.ToString());
        Assert.Null(result.Error);
        Assert.Equal([DesktopRuntimeState.Loading, DesktopRuntimeState.Idle], observed.Select(static s => s.State));
        Assert.True(observed[1].Revision > observed[0].Revision);
        DesktopRuntimeSnapshot snapshot = runtime.Snapshot;
        Assert.Equal(DesktopRuntimeState.Idle, snapshot.State);
        Assert.Equal(observed[1].Revision, snapshot.Revision);
        Assert.Equal("memory", snapshot.ConfigSource?.Kind);
        Assert.Null(snapshot.ConfigSource?.Location);
        Assert.NotNull(snapshot.Configuration);
        DesktopRuntimeConfigSummary configuration = snapshot.Configuration!;
        Assert.Equal(1, configuration.NodeCount);
        Assert.Equal(1, configuration.PoolCount);
        Assert.Equal("primary", configuration.DefaultPoolId);
        Assert.Equal(port, configuration.LocalProxyPort);
        Assert.False(configuration.UsesCustomDns);
        Assert.Equal("edge-a", Assert.Single(configuration.Nodes).Id);
        Assert.Equal("Edge A", configuration.Nodes[0].Name);
        Assert.Null(snapshot.Error);
        Assert.Null(snapshot.Carrier);
        Assert.Null(snapshot.LocalProxy);
        Assert.Empty(snapshot.Exits);
        Assert.Null(snapshot.LocalProxyActiveConnections);
        Assert.Null(snapshot.ConnectedAtUtc);
        Assert.Null(snapshot.Uptime);
        Assert.Equal(DesktopRuntimeCapabilities.All, snapshot.Features);
        Assert.Contains(snapshot.Features, feature => feature.Id == "transport.quic-stream-tls13" && feature.Available);
        Assert.Contains(snapshot.Features, feature => feature.Id == "system-proxy" && !feature.Available);
        Assert.Contains(snapshot.Features, feature => feature.Id == "http3" && feature.Available);
        Assert.NotEmpty(snapshot.LogEntries);
        Assert.Equal("desktop_runtime.config_loaded", snapshot.LogEntries[^1].Code);
        Assert.True(snapshot.LogEntries.Zip(snapshot.LogEntries.Skip(1), static (a, b) => a.Sequence < b.Sequence).All(static increasing => increasing));

        string serialized = JsonSerializer.Serialize(snapshot);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, snapshot.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, options.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(RuntimeTestData.SecretName, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain("credential", serialized, StringComparison.OrdinalIgnoreCase);
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(port), "Loading must not open the local proxy listener.");
    }

    [Fact]
    public async Task LoadAsync_InvalidProperty_IsTypedFailureThatClearsPreviouslyLoadedConfiguration()
    {
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        JsonObject document = RuntimeTestData.SingleNode();
        document["madeUpCapability"] = true;

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(document.ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Error);
        Assert.Equal(DesktopRuntimeErrorKind.Validation, result.Error!.Kind);
        Assert.False(string.IsNullOrWhiteSpace(result.Error.Code));
        Assert.NotEmpty(result.Diagnostics);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
        Assert.Null(runtime.Snapshot.ConfigSource);
        Assert.Same(result.Error, runtime.Snapshot.Error);
        Assert.Empty(runtime.Snapshot.Exits);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, result.ToString(), StringComparison.Ordinal);
        Assert.False(runtime.GetNodesSnapshot().IsAvailable);
        Assert.False((await runtime.GetRulesSnapshotAsync()).IsAvailable);
        Assert.False((await runtime.RunDiagnosticsAsync()).IsAvailable);
        Assert.False((await runtime.ValidateAsync()).IsValid);
    }

    [Theory]
    [InlineData("system-proxy")]
    [InlineData("tun")]
    [InlineData("lan-share")]
    [InlineData("fake-ip")]
    [InlineData("credential-store")]
    public async Task LoadAsync_RejectsCapabilitiesThatAreNotWired(string capability)
    {
        JsonObject document = RuntimeTestData.SingleNode();
        switch (capability)
        {
            case "system-proxy":
                document["systemProxy"] = new JsonObject { ["enabled"] = true };
                break;
            case "tun":
                document["tun"] = new JsonObject
                {
                    ["mode"] = "split",
                    ["includeIpv6"] = false,
                    ["routes"] = new JsonArray("10.0.0.0/8"),
                };
                break;
            case "lan-share":
                document["lanShare"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["bind"] = "0.0.0.0",
                    ["port"] = 17890,
                    ["authentication"] = "required",
                    ["acknowledgeUnauthenticatedRisk"] = false,
                    ["allowedSources"] = new JsonArray("192.168.0.0/16", "fd00::/8"),
                    ["maxConnections"] = 128,
                    ["maxBytesPerSecond"] = 5000000,
                };
                break;
            case "fake-ip":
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
                            ["port"] = 5353,
                        }),
                    }),
                    ["defaultPool"] = "loopback-dns",
                    ["fakeIp"] = new JsonObject
                    {
                        ["enabled"] = true,
                        ["prefixes"] = new JsonArray("198.18.0.0/15"),
                    },
                };
                break;
            case "credential-store":
                document["nodes"]![0]!["credential"]!["kind"] = "store";
                break;
            default:
                throw new InvalidOperationException("Unknown test capability.");
        }

        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult result = await runtime.LoadAsync(document.ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Error);
        Assert.Equal(DesktopRuntimeErrorKind.UnsupportedCapability, result.Error!.Kind);
        Assert.Contains("unsupported", result.Error.Code, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
        Assert.Null(runtime.Snapshot.LocalProxy);
        Assert.Null(runtime.Snapshot.Carrier);
    }

    [Fact]
    public async Task LoadAsync_NonLoopbackEntry_IsRejectedBeforeAnyListenerExists()
    {
        await using var runtime = new DesktopClientRuntime();

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(
            RuntimeTestData.SingleNode(bind: "0.0.0.0").ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.False(result.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.Validation, result.Error?.Kind);
        Assert.Equal("config.local_proxy_bind_not_loopback", result.Error?.Code);
        Assert.Equal("$.localProxy.bind", result.Error?.Path);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.LocalProxy);
    }

    [Fact]
    public async Task LoadAsync_OversizeDocumentAndUnreadableFile_AreTypedValidationFailures()
    {
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult oversize = await runtime.LoadAsync(new string(' ', 262145), RuntimeTestData.ExplicitSecrets());
        Assert.False(oversize.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.Validation, oversize.Error?.Kind);
        Assert.Equal("desktop_runtime.config_too_large", oversize.Error?.Code);

        string missing = Path.Combine(Path.GetTempPath(), "tsrt-missing-" + Guid.NewGuid().ToString("N") + ".json");
        DesktopRuntimeOperationResult unreadable = await runtime.LoadFileAsync(missing);
        Assert.False(unreadable.Succeeded);
        Assert.Equal("desktop_runtime.config_unreadable", unreadable.Error?.Code);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Equal("$", unreadable.Error?.Path);
    }

    [Fact]
    public async Task LoadFileAsync_RecordsSourcePathButNeverTheDocumentBody()
    {
        string path = Path.Combine(Path.GetTempPath(), "tsrt-valid-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            await File.WriteAllTextAsync(path, RuntimeTestData.SingleNode().ToJsonString());
            await using var runtime = new DesktopClientRuntime();
            DesktopRuntimeOperationResult result = await runtime.LoadFileAsync(path, RuntimeTestData.ExplicitSecrets());

            Assert.True(result.Succeeded, result.ToString());
            Assert.Equal("file", runtime.Snapshot.ConfigSource?.Kind);
            Assert.Equal(Path.GetFullPath(path), runtime.Snapshot.ConfigSource?.Location);
            Assert.NotNull(runtime.Snapshot.Configuration);
            Assert.DoesNotContain(RuntimeTestData.SecretCanary, runtime.Snapshot.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("example.com", runtime.Snapshot.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("example.com", JsonSerializer.Serialize(runtime.Snapshot), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task NullAndBlankArguments_ReturnTypedInvalidArgument()
    {
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult nullJson = await runtime.LoadAsync(null!);
        DesktopRuntimeOperationResult blankPath = await runtime.LoadFileAsync("  ");
        Assert.Equal("desktop_runtime.invalid_argument", nullJson.Error?.Code);
        Assert.Equal(DesktopRuntimeErrorKind.Validation, nullJson.Error?.Kind);
        Assert.Equal("desktop_runtime.invalid_argument", blankPath.Error?.Code);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
    }

    [Fact]
    public async Task LoadAsync_LegacyV0DefaultsToBbrAndExplicitCubicOptsOutInDesktopQuicOptions()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = new JsonObject();
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        Assert.NotNull(loaded.Config);
        QuicStreamClientOptions defaultOptions = DesktopRuntimeComposition.BuildQuicOptions(loaded.Config!.Config, []);
        Assert.Equal(QuicStreamProfile.LegacyV0, defaultOptions.Profile);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, defaultOptions.CongestionControlAlgorithm);
        Assert.Null(defaultOptions.BbrInflightGain);
        defaultOptions.Validate();

        document["quicStream"] = new JsonObject { ["bbrInflightGain"] = 1.25 };
        DesktopConfigLoadResult tunedLoaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(tunedLoaded.IsValid, string.Join(Environment.NewLine, tunedLoaded.Diagnostics));
        Assert.NotNull(tunedLoaded.Config);
        QuicStreamClientOptions tunedOptions = DesktopRuntimeComposition.BuildQuicOptions(tunedLoaded.Config!.Config, []);
        Assert.Equal(1.25, tunedOptions.BbrInflightGain);
        tunedOptions.Validate();

        document["quicStream"] = new JsonObject { ["congestionControl"] = "cubic" };
        DesktopConfigLoadResult cubicLoaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(cubicLoaded.IsValid, string.Join(Environment.NewLine, cubicLoaded.Diagnostics));
        Assert.NotNull(cubicLoaded.Config);
        QuicStreamClientOptions cubicOptions = DesktopRuntimeComposition.BuildQuicOptions(cubicLoaded.Config!.Config, []);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, cubicOptions.CongestionControlAlgorithm);
        cubicOptions.Validate();

        document["quicStream"] = new JsonObject { ["profile"] = "http3Exit" };
        DesktopConfigLoadResult http3Loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(http3Loaded.IsValid, string.Join(Environment.NewLine, http3Loaded.Diagnostics));
        Assert.NotNull(http3Loaded.Config);
        QuicStreamClientOptions http3Options = DesktopRuntimeComposition.BuildQuicOptions(http3Loaded.Config!.Config, []);
        Assert.Equal(QuicStreamProfile.Http3Exit, http3Options.Profile);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, http3Options.CongestionControlAlgorithm);
        http3Options.Validate();
    }

    [Fact]
    public async Task LoadAsync_Http3U2LookConfiguration_PreservesProfileInDesktopQuicOptions()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = new JsonObject
        {
            ["profile"] = "http3Exit",
            ["lookProfile"] = "u2Look",
        };
        string json = document.ToJsonString();
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(json), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        Assert.NotNull(loaded.Config);
        QuicStreamClientOptions quicOptions = DesktopRuntimeComposition.BuildQuicOptions(loaded.Config!.Config, []);
        Assert.Equal(QuicStreamProfile.Http3Exit, quicOptions.Profile);
        Assert.Equal(QuicStreamLookProfile.U2Look, quicOptions.LookProfile);
        quicOptions.Validate();

        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(json, RuntimeTestData.ExplicitSecrets());
        Assert.True(load.Succeeded, load.ToString());
        DesktopRuntimeValidationReport report = await runtime.ValidateAsync();
        Assert.True(report.IsValid, report.ToString());
    }

    [Fact]
    public async Task LoadAsync_Http3U2LookWithExplicitWindowTuning_IsRejected()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = new JsonObject
        {
            ["profile"] = "http3Exit",
            ["lookProfile"] = "u2Look",
            ["streamReceiveWindowBytes"] = 8_388_608,
        };
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.False(loaded.IsValid);
        Assert.Contains(loaded.Diagnostics, diagnostic => diagnostic.Path == "$.quicStream.streamReceiveWindowBytes");
    }

    [Fact]
    public async Task LoadAsync_DesktopRejectsEnableDatagrams()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = new JsonObject { ["enableDatagrams"] = true };
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.False(loaded.IsValid);
        Assert.Contains(loaded.Diagnostics, diagnostic =>
            diagnostic.Code == DesktopRuntimeConfigLoader.UnsupportedCode &&
            diagnostic.Path == "$.quicStream.enableDatagrams");
    }
}
