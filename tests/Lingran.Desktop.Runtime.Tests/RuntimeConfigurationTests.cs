using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Config;
using Lingran.Desktop.Runtime;
using Lingran.QuicStreams;
using Lingran.StreamCore.Security;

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
        Assert.Contains(snapshot.Features, feature => feature.Id == "transport.streamcore-tls13" && feature.Available);
        Assert.Contains(snapshot.Features, feature => feature.Id == "transport.tls-tcp-t1" && feature.Available);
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
    public async Task LoadAsync_DefaultQuicStreamIsStreamCoreWithT1FallbackAndThinFieldsFailClosed()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = new JsonObject();
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        Assert.NotNull(loaded.Config);
        ClientQuicStreamConfig configured = loaded.Config!.Config.QuicStream!;
        Assert.Equal(QuicStreamProfile.StreamCoreV1, configured.Profile);
        Assert.True(configured.TcpFallbackEnabled);
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes, configured.TlsTcpFlowWindowBytes);

        using X509Certificate2 rootCertificate = X509Certificate2.CreateFromPem(File.ReadAllText(RuntimeTestData.TrustRootPath));
        X509Certificate2[] trustRoots = [rootCertificate];
        QuicStreamClientOptions http3Options = DesktopRuntimeComposition.BuildHttp3ExitOptions(loaded.Config.Config, trustRoots);
        Assert.Equal(QuicStreamProfile.Http3Exit, http3Options.Profile);
        Assert.Equal(trustRoots, http3Options.TrustRoots);
        Assert.Equal(QuicStreamLookProfile.Default, http3Options.LookProfile);
        http3Options.Validate();

        foreach (string field in new[] { "bbrInflightGain", "congestionControl", "streamReceiveWindowBytes", "fec", "udpFec", "enableDatagrams" })
        {
            document["quicStream"] = new JsonObject { [field] = field is "bbrInflightGain" ? 1.25 : field is "streamReceiveWindowBytes" ? 8_388_608 : field is "congestionControl" ? "cubic" : field is "enableDatagrams" ? true : new JsonObject() };
            DesktopConfigLoadResult rejected = await DesktopRuntimeConfigLoader.LoadUtf8Async(
                Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
            Assert.False(rejected.IsValid, field);
            Assert.Contains(rejected.Diagnostics, diagnostic => diagnostic.Path == "$.quicStream." + field);
        }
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
        using X509Certificate2 rootCertificate = X509Certificate2.CreateFromPem(File.ReadAllText(RuntimeTestData.TrustRootPath));
        QuicStreamClientOptions quicOptions = DesktopRuntimeComposition.BuildHttp3ExitOptions(loaded.Config!.Config, [rootCertificate]);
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
    public async Task LoadAsync_DesktopRejectsRemovedEnableDatagramsField()
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = new JsonObject { ["enableDatagrams"] = true };
        DesktopConfigLoadResult loaded = await DesktopRuntimeConfigLoader.LoadUtf8Async(
            Encoding.UTF8.GetBytes(document.ToJsonString()), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.False(loaded.IsValid);
        Assert.Contains(loaded.Diagnostics, diagnostic => diagnostic.Path == "$.quicStream.enableDatagrams");
    }

    [Theory]
    [InlineData("default", DesktopRuntimeCarrierMode.ThreeTier, true, false, true, false)]
    [InlineData("streamCoreOnly", DesktopRuntimeCarrierMode.StreamCoreOnly, false, false, false, false)]
    [InlineData("tlsTcp", DesktopRuntimeCarrierMode.TlsTcpOnly, false, false, false, false)]
    [InlineData("http3", DesktopRuntimeCarrierMode.Http3Exit, false, false, false, false)]
    [InlineData("rawOnly", DesktopRuntimeCarrierMode.FastTcpRawOnly, false, true, false, false)]
    [InlineData("threeTier", DesktopRuntimeCarrierMode.ThreeTier, true, false, true, false)]
    [InlineData("killSwitch", DesktopRuntimeCarrierMode.StreamCoreWithT1Fallback, true, false, false, true)]
    public void CarrierPlan_FromConfig_MirrorsConfiguredModeAndFallbackFlags(
        string shape, DesktopRuntimeCarrierMode expectedMode, bool expectedTcpFallback, bool expectedRawOnly,
        bool expectedThreeTier, bool expectedKillSwitch)
    {
        ClientQuicStreamConfig config = shape switch
        {
            "default" => new ClientQuicStreamConfig(),
            "streamCoreOnly" => new ClientQuicStreamConfig { TcpFallback = false },
            "tlsTcp" => new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcpV1 },
            "http3" => new ClientQuicStreamConfig { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look },
            "rawOnly" => new ClientQuicStreamConfig { TcpFallback = false, FastTcpRaw = RawConfig() },
            "threeTier" => new ClientQuicStreamConfig { TcpFallback = true, FastTcpFallback = true, FastTcpRaw = RawConfig() },
            "killSwitch" => new ClientQuicStreamConfig { TcpFallback = true, FastTcpFallback = false, FastTcpRaw = RawConfig() },
            _ => throw new ArgumentOutOfRangeException(nameof(shape)),
        };

        DesktopRuntimeCarrierPlan plan = DesktopRuntimeCarrierPlan.From(config);

        Assert.Equal(expectedMode, plan.Mode);
        Assert.Equal(expectedTcpFallback, plan.TcpFallbackEnabled);
        Assert.Equal(expectedRawOnly, plan.FastTcpRawOnlyEnabled);
        Assert.Equal(expectedThreeTier, plan.FastTcpFallbackEnabled);
        Assert.Equal(expectedKillSwitch, plan.FastTcpRawKillSwitch);
        if (shape is "rawOnly" or "threeTier" or "killSwitch")
        {
            Assert.True(plan.FastTcpRawConfigured);
            Assert.Equal("LINGRAN_TEST_FASTTCP_ADMISSION", plan.AdmissionKeyEnvironment);
            Assert.Equal(9443, plan.FastTcpRawServerPort);
            Assert.Equal(FastTcpRawProtocolProfile.LossyWan, plan.FastTcpRawProtocolProfile);
        }
        else if (shape == "default")
        {
            Assert.True(plan.FastTcpRawConfigured);
            Assert.Equal(ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, plan.AdmissionKeyEnvironment);
            Assert.Null(plan.FastTcpRawServerPort);
            Assert.Equal(FastTcpRawProtocolProfile.LossyWan, plan.FastTcpRawProtocolProfile);
        }
        else
        {
            Assert.False(plan.FastTcpRawConfigured);
            Assert.Null(plan.AdmissionKeyEnvironment);
        }
    }

    [Theory]
    [InlineData("rawOnly", DesktopRuntimeCarrierMode.FastTcpRawOnly, false, true, false)]
    [InlineData("threeTier", DesktopRuntimeCarrierMode.ThreeTier, true, false, true)]
    [InlineData("killSwitch", DesktopRuntimeCarrierMode.StreamCoreWithT1Fallback, true, false, false)]
    public async Task LoadAsync_RawFastTcpTriState_PublishesCarrierPlanWithMatchingMode(
        string shape, DesktopRuntimeCarrierMode expectedMode, bool expectedTcpFallback, bool expectedRawOnly, bool expectedThreeTier)
    {
        JsonObject document = RawFastTcpDocument(shape);
        await using var runtime = new DesktopClientRuntime();

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(document.ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.True(result.Succeeded, result.ToString());
        DesktopRuntimeCarrierPlan plan = Assert.IsType<DesktopRuntimeCarrierPlan>(runtime.Snapshot.Configuration?.Carrier);
        Assert.Equal(expectedMode, plan.Mode);
        Assert.Equal(expectedTcpFallback, plan.TcpFallbackEnabled);
        Assert.Equal(expectedRawOnly, plan.FastTcpRawOnlyEnabled);
        Assert.Equal(expectedThreeTier, plan.FastTcpFallbackEnabled);
        Assert.Equal(shape == "killSwitch", plan.FastTcpRawKillSwitch);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, plan.FastTcpRawProtocolProfile);
        Assert.Equal(9443, plan.FastTcpRawServerPort);
        Assert.Equal("LINGRAN_TEST_FASTTCP_ADMISSION", plan.AdmissionKeyEnvironment);
    }

    [Fact]
    public async Task LoadAsync_DefaultCarrierPlan_EnablesThreeTierWithRawDefaults()
    {
        await using var runtime = new DesktopClientRuntime();

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.True(result.Succeeded, result.ToString());
        DesktopRuntimeCarrierPlan plan = Assert.IsType<DesktopRuntimeCarrierPlan>(runtime.Snapshot.Configuration?.Carrier);
        Assert.Equal(DesktopRuntimeCarrierMode.ThreeTier, plan.Mode);
        Assert.Equal(QuicStreamProfile.StreamCoreV1, plan.Profile);
        Assert.Equal(QuicStreamTlsBackend.Auto, plan.TlsBackend);
        Assert.Null(plan.TcpFallback);
        Assert.True(plan.TcpFallbackEnabled);
        Assert.True(plan.FastTcpRawConfigured);
        Assert.Equal(ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, plan.AdmissionKeyEnvironment);
        Assert.Null(plan.FastTcpRawServerPort);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, plan.FastTcpRawProtocolProfile);
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes, plan.TlsTcpFlowWindowBytes);
        Assert.Null(plan.FastTcpFallback);
        Assert.True(plan.FastTcpFallbackEnabled);
        Assert.False(plan.FastTcpRawOnlyEnabled);
    }

    [Fact]
    public async Task LoadAsync_ThreeTierPlan_NeverPublishesAdmissionKeyValue()
    {
        const string admissionEnv = "LINGRAN_TEST_FASTTCP_ADMISSION";
        const string admissionCanary = "synthetic-fasttcp-admission-canary-value";
        JsonObject document = RawFastTcpDocument("threeTier");
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [RuntimeTestData.SecretName] = RuntimeTestData.SecretCanary,
            [admissionEnv] = admissionCanary,
        };
        var options = RuntimeTestData.ExplicitSecrets() with { SecretEnvironment = environment };
        await using var runtime = new DesktopClientRuntime();

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(document.ToJsonString(), options);

        Assert.True(result.Succeeded, result.ToString());
        DesktopRuntimeCarrierPlan plan = Assert.IsType<DesktopRuntimeCarrierPlan>(runtime.Snapshot.Configuration?.Carrier);
        Assert.Equal(DesktopRuntimeCarrierMode.ThreeTier, plan.Mode);
        Assert.Equal(admissionEnv, plan.AdmissionKeyEnvironment);
        string serialized = JsonSerializer.Serialize(runtime.Snapshot);
        Assert.Contains(admissionEnv, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(admissionCanary, serialized, StringComparison.Ordinal);
        Assert.DoesNotContain(admissionCanary, runtime.Snapshot.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(admissionCanary, result.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Capabilities_AdvertiseFastTcpRawAndThreeTierAsDefaults()
    {
        DesktopRuntimeFeature raw = Assert.Single(DesktopRuntimeCapabilities.All, feature => feature.Id == "transport.fasttcp-raw");
        DesktopRuntimeFeature threeTier = Assert.Single(DesktopRuntimeCapabilities.All, feature => feature.Id == "transport.three-tier-fallback");
        Assert.True(raw.Available);
        Assert.True(threeTier.Available);
        Assert.Contains("Enabled by default", raw.Detail, StringComparison.Ordinal);
        Assert.Contains("lossyWan", raw.Detail, StringComparison.Ordinal);
        Assert.Contains("skipped with a warning", raw.Detail, StringComparison.Ordinal);
        Assert.Contains("StreamCore/TLS-TCP", raw.Detail, StringComparison.Ordinal);
        Assert.Contains("Default for a single-node", threeTier.Detail, StringComparison.Ordinal);
        Assert.Contains("fastTcpFallback: false", threeTier.Detail, StringComparison.Ordinal);
        Assert.Contains("StreamCore/TLS-TCP", threeTier.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain(DesktopRuntimeCapabilities.All, feature => feature.Id is "entry.socks5-udp-associate" or "system-proxy" or "tun" or "fake-ip" or "lan-share" && feature.Available);
        DesktopRuntimeFeature udp = Assert.Single(DesktopRuntimeCapabilities.All, feature => feature.Id == "entry.socks5-udp-associate");
        Assert.True(udp.Available);
        Assert.Contains("StreamCore", udp.Detail, StringComparison.Ordinal);
        Assert.Contains("fail closed", udp.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(DesktopRuntimeCapabilities.All, feature => feature.Id is "system-proxy" or "tun" or "fake-ip" or "lan-share" && feature.Available);
    }

    [Theory]
    [InlineData(QuicStreamTlsBackend.Auto, StreamCoreTlsBackend.Auto)]
    [InlineData(QuicStreamTlsBackend.Platform, StreamCoreTlsBackend.Platform)]
    [InlineData(QuicStreamTlsBackend.Portable, StreamCoreTlsBackend.Portable)]
    public void CompositionTlsBackendMapping_MatchesConfiguredBackend(QuicStreamTlsBackend configured, StreamCoreTlsBackend expected)
    {
        Assert.Equal(expected, DesktopRuntimeComposition.MapTlsBackend(configured));
    }

    private static ClientFastTcpRawConfig RawConfig() => new()
    {
        CoverBaseUri = new Uri("https://cover.example.com"),
        LocalAddress = "127.0.0.1",
        ServerAddress = "127.0.0.1",
        ServerPort = 9443,
        LinuxTunInterface = "tun0",
        AdmissionKeyEnv = "LINGRAN_TEST_FASTTCP_ADMISSION",
        ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
    };

    private static JsonObject RawFastTcpDocument(string shape)
    {
        var quic = new JsonObject
        {
            ["profile"] = "streamCoreV1",
            ["tlsBackend"] = "portable",
            ["fastTcpRaw"] = new JsonObject
            {
                ["coverBaseUri"] = "https://cover.example.com",
                ["localAddress"] = "127.0.0.1",
                ["serverAddress"] = "127.0.0.1",
                ["serverPort"] = 9443,
                ["linuxTunInterface"] = "tun0",
                ["admissionKeyEnv"] = "LINGRAN_TEST_FASTTCP_ADMISSION",
                ["protocolProfile"] = "lossyWan",
            },
        };
        switch (shape)
        {
            case "rawOnly":
                quic["tcpFallback"] = false;
                break;
            case "threeTier":
                quic["tcpFallback"] = true;
                quic["fastTcpFallback"] = true;
                break;
            case "killSwitch":
                quic["tcpFallback"] = true;
                quic["fastTcpFallback"] = false;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(shape));
        }

        JsonObject document = RuntimeTestData.SingleNode();
        document["quicStream"] = quic;
        return document;
    }

}
