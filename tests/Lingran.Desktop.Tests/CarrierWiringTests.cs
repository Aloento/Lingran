using System.Globalization;
using System.Text.Json.Nodes;
using Lingran.Config;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

public sealed class CarrierSettingsDocumentTests
{
    internal const string AdmissionEnv = "LINGRAN_TEST_FASTTCP_ADMISSION";

    internal static JsonObject RawObject() => new()
    {
        ["coverBaseUri"] = "https://cover.example.com",
        ["localAddress"] = "127.0.0.1",
        ["serverAddress"] = "127.0.0.1",
        ["serverPort"] = 9443,
        ["linuxTunInterface"] = "tun0",
        ["admissionKeyEnv"] = AdmissionEnv,
        ["bootstrapPath"] = "/bootstrap",
        ["protocolProfile"] = "lossyWan",
    };

    [Theory]
    [InlineData("", CarrierDocumentError.Empty)]
    [InlineData("   ", CarrierDocumentError.Empty)]
    [InlineData("{", CarrierDocumentError.InvalidJson)]
    [InlineData("[]", CarrierDocumentError.NotObject)]
    [InlineData("{\"quicStream\":[]}", CarrierDocumentError.InvalidShape)]
    [InlineData("{\"quicStream\":{\"profile\":\"bogus\"}}", CarrierDocumentError.InvalidShape)]
    [InlineData("{\"quicStream\":{\"tlsBackend\":1}}", CarrierDocumentError.InvalidShape)]
    [InlineData("{\"quicStream\":{\"tcpFallback\":\"yes\"}}", CarrierDocumentError.RemovedField)]
    [InlineData("{\"quicStream\":{\"tcpFallback\":false,\"fastTcpRaw\":{}}}", CarrierDocumentError.RemovedField)]
    [InlineData("{\"quicStream\":{\"tlsTcpFlowWindowBytes\":\"large\"}}", CarrierDocumentError.InvalidShape)]
    [InlineData("{\"quicStream\":{\"fastTcpRaw\":[]}}", CarrierDocumentError.InvalidShape)]
    [InlineData("{\"quicStream\":{\"fastTcpRaw\":{\"serverPort\":\"9443\"}}}", CarrierDocumentError.InvalidShape)]
    public void TryRead_EmptyInvalidAndWrongShapedDocuments_ReportTypedErrors(string text, CarrierDocumentError expected)
    {
        Assert.False(CarrierSettingsDocument.TryRead(text, out CarrierDocumentState? state, out CarrierDocumentError error));
        Assert.Null(state);
        Assert.Equal(expected, error);
    }

    [Fact]
    public void TryRead_MissingQuicStream_ExposesConfigDefaults()
    {
        Assert.True(CarrierSettingsDocument.TryRead("{\"version\":1}", out CarrierDocumentState? state, out CarrierDocumentError error));
        Assert.Equal(CarrierDocumentError.None, error);
        CarrierDocumentState defaults = Assert.IsType<CarrierDocumentState>(state);
        Assert.Equal(QuicStreamProfile.StreamCore, defaults.Profile);
        Assert.Equal(QuicStreamTlsBackend.Auto, defaults.TlsBackend);
        Assert.Equal(0, defaults.NodeCount);
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes, defaults.TlsTcpFlowWindowBytes);
        Assert.False(defaults.FastTcpRawConfigured);
        Assert.Null(defaults.FastTcpFallback);
        Assert.False(defaults.HasFastTcpFallbackField);
        Assert.Equal(FastTcpMode.NotConfigured, defaults.FastTcpMode);
        Assert.Equal(string.Empty, defaults.CoverBaseUri);
        Assert.Equal(string.Empty, defaults.AdmissionKeyEnv);
        Assert.Equal(ClientFastTcpRawConfig.DefaultBootstrapPath, defaults.BootstrapPath);
        Assert.True(defaults.ValidateOfficialWinDivertSupply);
        Assert.Equal("1024", defaults.WinDivertQueueCapacity);
        Assert.Equal("32", defaults.ReceiveBatchSize);
        Assert.Equal("50", defaults.PollMilliseconds);
        Assert.Equal("1500", defaults.MtuBytes);
        Assert.False(defaults.EnableTcpTimestamps);
        Assert.Equal(FastTcpRawProtocolProfile.Default, defaults.ProtocolProfile);
    }

    [Theory]
    [InlineData("omitted", 1, FastTcpMode.ThreeTier)]
    [InlineData("omitted", 2, FastTcpMode.ThreeTier)]
    [InlineData("true", 1, FastTcpMode.ThreeTier)]
    [InlineData("true", 2, FastTcpMode.Invalid)]
    [InlineData("false", 1, FastTcpMode.KillSwitch)]
    [InlineData("false", 2, FastTcpMode.KillSwitch)]
    public void TryRead_RawDocument_ProjectsOnlyCurrentFastTcpFallbackModes(string fallback, int nodeCount, FastTcpMode expectedMode)
    {
        var quic = new JsonObject { ["profile"] = "streamCore", ["fastTcpRaw"] = RawObject() };
        if (fallback != "omitted") quic["fastTcpFallback"] = bool.Parse(fallback);
        var nodes = new JsonArray();
        for (int i = 0; i < nodeCount; i++) nodes.Add(new JsonObject { ["id"] = "node-" + i.ToString(CultureInfo.InvariantCulture) });
        string document = new JsonObject { ["nodes"] = nodes, ["quicStream"] = quic }.ToJsonString();

        Assert.True(CarrierSettingsDocument.TryRead(document, out CarrierDocumentState? state, out CarrierDocumentError error));
        Assert.Equal(CarrierDocumentError.None, error);
        CarrierDocumentState value = Assert.IsType<CarrierDocumentState>(state);
        Assert.True(value.FastTcpRawConfigured);
        Assert.Equal(expectedMode, value.FastTcpMode);
        Assert.Equal(nodeCount, value.NodeCount);
        Assert.Equal(fallback != "omitted", value.HasFastTcpFallbackField);
        Assert.Equal(fallback == "omitted" ? null : bool.Parse(fallback), value.FastTcpFallback);
        Assert.DoesNotContain("TcpFallback", typeof(CarrierDocumentState).GetProperties().Select(property => property.Name));
        Assert.Equal("https://cover.example.com", value.CoverBaseUri);
        Assert.Equal("127.0.0.1", value.LocalAddress);
        Assert.Equal("127.0.0.1", value.ServerAddress);
        Assert.Equal("9443", value.ServerPort);
        Assert.Equal("tun0", value.LinuxTunInterface);
        Assert.Equal(AdmissionEnv, value.AdmissionKeyEnv);
        Assert.Equal("/bootstrap", value.BootstrapPath);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, value.ProtocolProfile);
    }

    [Fact]
    public void TryRead_TlsTcpWithFastTcpBlocks_ProjectsInvalidModeInsteadOfRawOnly()
    {
        string document = new JsonObject
        {
            ["quicStream"] = new JsonObject
            {
                ["profile"] = "tlsTcp",
                ["fastTcpFallback"] = false,
                ["fastTcpRaw"] = RawObject(),
            },
        }.ToJsonString();

        Assert.True(CarrierSettingsDocument.TryRead(document, out CarrierDocumentState? state, out _));
        Assert.Equal(FastTcpMode.Invalid, state!.FastTcpMode);
        Assert.Equal(["NotConfigured", "ThreeTier", "KillSwitch", "Invalid"], Enum.GetNames<FastTcpMode>());
    }

    [Fact]
    public void TryRead_CompleteRawBlock_ProjectsEveryEditableField()
    {
        JsonObject raw = RawObject();
        raw["winDivertDllPath"] = "C:/WinDivert/WinDivert.dll";
        raw["winDivertFilter"] = "outbound and tcp";
        raw["validateOfficialWinDivertSupply"] = false;
        raw["winDivertQueueCapacity"] = 2048;
        raw["receiveBatchSize"] = 64;
        raw["pollMilliseconds"] = 25;
        raw["mtuBytes"] = 1400;
        raw["enableTcpTimestamps"] = true;
        string document = new JsonObject { ["quicStream"] = new JsonObject { ["fastTcpRaw"] = raw } }.ToJsonString();

        Assert.True(CarrierSettingsDocument.TryRead(document, out CarrierDocumentState? state, out _));
        CarrierDocumentState value = Assert.IsType<CarrierDocumentState>(state);
        Assert.Equal("C:/WinDivert/WinDivert.dll", value.WinDivertDllPath);
        Assert.Equal("outbound and tcp", value.WinDivertFilter);
        Assert.False(value.ValidateOfficialWinDivertSupply);
        Assert.Equal("2048", value.WinDivertQueueCapacity);
        Assert.Equal("64", value.ReceiveBatchSize);
        Assert.Equal("25", value.PollMilliseconds);
        Assert.Equal("1400", value.MtuBytes);
        Assert.True(value.EnableTcpTimestamps);
    }

    [Fact]
    public void TryEdit_PreservesUnrelatedSectionsAndCanBeReRead()
    {
        JsonNode? nodesBefore = JsonNode.Parse(JsonNode.Parse(DesktopFixtures.ClientJson)!.AsObject()["nodes"]!.ToJsonString());
        Assert.True(CarrierSettingsDocument.TryEdit(DesktopFixtures.ClientJson, quic =>
        {
            quic["profile"] = "streamCore";
            quic["tlsBackend"] = "portable";
            quic["fastTcpRaw"] = RawObject();
        }, out string updated));

        JsonObject root = JsonNode.Parse(updated)!.AsObject();
        Assert.Equal(1, root["version"]!.GetValue<int>());
        Assert.True(JsonNode.DeepEquals(nodesBefore, root["nodes"]));
        Assert.Equal("primary", root["policy"]!["defaultPool"]!.GetValue<string>());
        Assert.True(CarrierSettingsDocument.TryRead(updated, out CarrierDocumentState? state, out _));
        CarrierDocumentState value = Assert.IsType<CarrierDocumentState>(state);
        Assert.Equal(QuicStreamTlsBackend.Portable, value.TlsBackend);
        Assert.Equal(FastTcpMode.ThreeTier, value.FastTcpMode);
        Assert.Equal(AdmissionEnv, value.AdmissionKeyEnv);
        Assert.Contains("\n", updated, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("{")]
    [InlineData("{\"quicStream\":[]}")]
    public void TryEdit_RejectsInvalidDocumentsWithoutInvokingTheEdit(string document)
    {
        bool invoked = false;
        Assert.False(CarrierSettingsDocument.TryEdit(document, _ => invoked = true, out string updated));
        Assert.False(invoked);
        Assert.Equal(document, updated);
    }

    [Fact]
    public void TryEdit_PreservesOptInQualityFallbackBlockVerbatim()
    {
        JsonObject document = JsonNode.Parse(DesktopFixtures.ClientJson)!.AsObject();
        if (document["quicStream"] is not JsonObject quic)
        {
            quic = new JsonObject();
            document["quicStream"] = quic;
        }
        quic["profile"] = "streamCore";
        JsonObject quality = new()
        {
            ["windowMs"] = 750,
            ["lossThreshold"] = 0.15,
            ["degradedWindows"] = 2,
            ["healthyWindows"] = 4,
        };
        quic["qualityFallback"] = quality;

        Assert.True(CarrierSettingsDocument.TryEdit(document.ToJsonString(), target => target["tlsBackend"] = "portable", out string updated));
        JsonObject root = JsonNode.Parse(updated)!.AsObject();
        JsonObject preserved = Assert.IsType<JsonObject>(root["quicStream"]!["qualityFallback"]);
        Assert.True(JsonNode.DeepEquals(quality, preserved));
        Assert.Equal("portable", root["quicStream"]!["tlsBackend"]!.GetValue<string>());
        Assert.True(CarrierSettingsDocument.TryRead(updated, out CarrierDocumentState? state, out _));
        Assert.Equal(QuicStreamProfile.StreamCore, state!.Profile);
        Assert.Equal(FastTcpMode.NotConfigured, state.FastTcpMode);
        Assert.NotNull(quic["qualityFallback"]);
    }
}

public sealed class CarrierPresentationTests
{
    [Theory]
    [InlineData("streamcore", "StreamCore · TLS 1.3")]
    [InlineData("tls-tcp", "TLS-TCP · TLS 1.3")]
    [InlineData("fasttcp-raw", "FastTCP raw · TLS 1.3")]
    [InlineData("custom-carrier", "custom-carrier · TLS 1.3")]
    public void FormatActive_FormatsCarriersAndPreservesUnknownNames(string name, string expected)
    {
        Assert.Equal(expected, CarrierPresentation.FormatActive(new DesktopRuntimeCarrier { Name = name, TlsVersion = "tls1.3" }));
    }

    [Fact]
    public void FormatActive_WithoutCarrierOrTlsVersion_IsExplicit()
    {
        Assert.Equal("—", CarrierPresentation.FormatActive(null));
        Assert.Equal("FastTCP raw · ", CarrierPresentation.FormatActive(new DesktopRuntimeCarrier { Name = "fasttcp-raw", TlsVersion = string.Empty }));
    }

    private static DesktopRuntimeCarrierPlan PlanFor(string shape) => DesktopRuntimeCarrierPlan.From(shape switch
    {
        "default" => new ClientQuicStreamConfig(),
        "threeTier" => new ClientQuicStreamConfig { FastTcpFallback = true, FastTcpRaw = new ClientFastTcpRawConfig() },
        "killSwitch" => new ClientQuicStreamConfig { FastTcpFallback = false, FastTcpRaw = new ClientFastTcpRawConfig() },
        _ => throw new ArgumentOutOfRangeException(nameof(shape)),
    });

    [Theory]
    [InlineData("default", "streamcore", "primary", null)]
    [InlineData("default", "tls-tcp", "fallback", "TLS-TCP")]
    [InlineData("default", "fasttcp-raw", "fallback", "FastTCP raw")]
    [InlineData("threeTier", "streamcore", "primary", null)]
    [InlineData("threeTier", "fasttcp-raw", "fallback", "FastTCP raw")]
    [InlineData("threeTier", "tls-tcp", "fallback", "TLS-TCP")]
    [InlineData("killSwitch", "streamcore", "primary", null)]
    [InlineData("killSwitch", "tls-tcp", "fallback", "TLS-TCP")]
    public void ObservedTier_MapsPrimaryFallbackAndUnexpectedCarrier(string shape, string activeName, string kind, string? display)
    {
        AppLocalizer text = new(AppLanguage.English);
        string expected = kind switch
        {
            "primary" => text["carrier.active.primary"],
            "fallback" => text.Format("carrier.active.fallback", display!),
            _ => text.Format("carrier.active.unverified", display!),
        };

        string actual = CarrierPresentation.ObservedTier(text, PlanFor(shape), new DesktopRuntimeCarrier { Name = activeName, TlsVersion = "tls1.3" });

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void ObservedTier_WithoutActiveCarrierOrPlan_IsAwaitingOrUnverified()
    {
        AppLocalizer text = new(AppLanguage.English);
        Assert.Equal(text["carrier.active.awaiting"], CarrierPresentation.ObservedTier(text, PlanFor("default"), null));
        Assert.Equal(
            text.Format("carrier.active.unverified", "StreamCore"),
            CarrierPresentation.ObservedTier(text, null, new DesktopRuntimeCarrier { Name = "streamcore", TlsVersion = "tls1.3" }));
    }

    [Fact]
    public void PlanText_Default_UsesThreeTierWithLossyWanAndDefaultAdmissionEnvironment()
    {
        AppLocalizer text = new(AppLanguage.English);
        DesktopRuntimeCarrierPlan plan = PlanFor("default");
        string[] expected =
        [
            text.Format("carrier.plan.mode", text["carrier.mode.threeTier"]),
            text.Format("carrier.plan.profile", text["enum.carrier.profile.streamCore"], text["enum.carrier.tlsBackend.auto"]),
            text.Format("carrier.plan.fastTcpFallback", text["carrier.fastTcp.default"]),
            text.Format("carrier.plan.window", ConfigDefaults.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture)),
            text.Format("carrier.plan.fastTcpConfigured", text["enum.fastTcp.protocolProfile.lossyWan"], text["carrier.plan.serverPortDefaultThreeTier"], "LINGRAN_FASTTCP_ADMISSION_KEY"),
            text["carrier.plan.admissionKeyNote"],
        ];

        Assert.Equal(expected, CarrierPresentation.PlanLines(text, plan));
        Assert.Equal(string.Join("\n", expected), CarrierPresentation.PlanText(text, plan));
        Assert.DoesNotContain("fastTcpRaw", CarrierPresentation.PlanText(text, plan), StringComparison.Ordinal);
    }

    [Fact]
    public void PlanText_ThreeTier_ExposesProtocolPortAndOnlyTheAdmissionEnvironmentName()
    {
        AppLocalizer text = new(AppLanguage.English);
        var config = new ClientQuicStreamConfig
        {
            FastTcpFallback = true,
            FastTcpRaw = new ClientFastTcpRawConfig
            {
                CoverBaseUri = new Uri("https://cover.example.com"),
                LocalAddress = "127.0.0.1",
                ServerAddress = "127.0.0.1",
                ServerPort = 9443,
                LinuxTunInterface = "tun0",
                AdmissionKeyEnv = CarrierSettingsDocumentTests.AdmissionEnv,
                ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
            },
        };
        DesktopRuntimeCarrierPlan plan = DesktopRuntimeCarrierPlan.From(config);
        Assert.Equal(DesktopRuntimeCarrierMode.ThreeTier, plan.Mode);

        string rendered = CarrierPresentation.PlanText(text, plan);

        Assert.Contains(text.Format("carrier.plan.mode", text["carrier.mode.threeTier"]), rendered, StringComparison.Ordinal);
        Assert.Contains(text.Format("carrier.plan.fastTcpFallback", text["carrier.fastTcp.enabled"]), rendered, StringComparison.Ordinal);
        Assert.Contains(text.Format("carrier.plan.fastTcpConfigured",
            text["enum.fastTcp.protocolProfile.lossyWan"], "9443", CarrierSettingsDocumentTests.AdmissionEnv), rendered, StringComparison.Ordinal);
        Assert.Contains(text["carrier.plan.admissionKeyNote"], rendered, StringComparison.Ordinal);
        Assert.DoesNotContain("fasttcp-admission-canary", rendered, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret", rendered, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PlanText_KillSwitch_DescribesFastTcpFallbackAndKeepsTlsTcpFallback()
    {
        AppLocalizer text = new(AppLanguage.English);
        var raw = new ClientFastTcpRawConfig
        {
            CoverBaseUri = new Uri("https://cover.example.com"),
            LocalAddress = "127.0.0.1",
            ServerAddress = "127.0.0.1",
            LinuxTunInterface = "tun0",
            AdmissionKeyEnv = CarrierSettingsDocumentTests.AdmissionEnv,
        };
        DesktopRuntimeCarrierPlan killSwitch = DesktopRuntimeCarrierPlan.From(
            new ClientQuicStreamConfig { FastTcpFallback = false, FastTcpRaw = raw });
        Assert.Equal(DesktopRuntimeCarrierMode.StreamCoreWithTlsTcpFallback, killSwitch.Mode);
        string killText = CarrierPresentation.PlanText(text, killSwitch);
        Assert.Contains(text["carrier.plan.killSwitch"], killText, StringComparison.Ordinal);
        Assert.Contains(text.Format("carrier.plan.fastTcpFallback", text["carrier.fastTcp.killSwitch"]), killText, StringComparison.Ordinal);
        Assert.Contains(text.Format("carrier.plan.window", ConfigDefaults.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture)), killText, StringComparison.Ordinal);
        Assert.Contains(text.Format("carrier.plan.fastTcpConfigured",
            text["enum.fastTcp.protocolProfile.lossyWan"], text["carrier.plan.serverPortDefaultThreeTier"], CarrierSettingsDocumentTests.AdmissionEnv), killText, StringComparison.Ordinal);
        Assert.DoesNotContain("legacy", killText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("raw-only", killText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("tcpFallback", killText.Replace("fastTcpFallback", string.Empty, StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Compact_DescribesModeAndRelevantSelector()
    {
        AppLocalizer text = new(AppLanguage.English);
        Assert.Equal(
            text.Format("carrier.plan.compactTls", text["carrier.mode.threeTier"], text["enum.carrier.tlsBackend.auto"]),
            CarrierPresentation.Compact(text, PlanFor("default")));
        Assert.Equal(
            text["carrier.mode.tlsTcp"],
            CarrierPresentation.Compact(text, DesktopRuntimeCarrierPlan.From(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcp })));
    }
}

public sealed class CarrierSettingsViewModelTests
{
    private static SettingsPageViewModel Create(out AppLocalizer text, out WorkspaceState workspace, AppLanguage language = AppLanguage.English)
    {
        text = new AppLocalizer(language);
        workspace = new WorkspaceState();
        return new SettingsPageViewModel(text, new ClientConfigValidationService(), new LocalConfigFileSource(), workspace);
    }

    private static string WithQuic(JsonObject quic)
    {
        JsonObject root = JsonNode.Parse(DesktopFixtures.ClientJson)!.AsObject();
        root["quicStream"] = quic;
        return root.ToJsonString();
    }

    private static JsonObject Quic(SettingsPageViewModel viewModel) =>
        JsonNode.Parse(viewModel.EditorText)!.AsObject()["quicStream"]!.AsObject();

    private static JsonObject Raw(SettingsPageViewModel viewModel) => Quic(viewModel)["fastTcpRaw"]!.AsObject();

    [Fact]
    public void EmptyAndMalformedDocuments_ReplaceTheStructuredEditorWithLocalizedHints()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        Assert.False(viewModel.HasCarrierEditor);
        Assert.True(viewModel.ShowCarrierEditorUnavailable);
        Assert.Equal(text["settings.carrier.unavailable.empty"], viewModel.CarrierEditorUnavailableText);
        Assert.Contains(viewModel.CarrierProfileOptions, option => option.Key == "streamCore");
        Assert.Equal(2, viewModel.CarrierProfileOptions.Count);
        Assert.Equal(3, viewModel.CarrierTlsBackendOptions.Count);
        Assert.Equal(2, viewModel.CarrierFastTcpModeOptions.Count);
        Assert.DoesNotContain(viewModel.CarrierFastTcpModeOptions, option => option.Key == "rawOnly");
        Assert.Equal(2, viewModel.CarrierRawProtocolOptions.Count);

        viewModel.EditorText = "{";
        Assert.False(viewModel.HasCarrierEditor);
        Assert.Equal(text["settings.carrier.unavailable.json"], viewModel.CarrierEditorUnavailableText);

        viewModel.EditorText = "[]";
        Assert.False(viewModel.HasCarrierEditor);
        Assert.Equal(text["settings.carrier.unavailable.shape"], viewModel.CarrierEditorUnavailableText);

        viewModel.EditorText = "{\"quicStream\":{\"profile\":\"bogus\"}}";
        Assert.False(viewModel.HasCarrierEditor);
        Assert.Equal(text["settings.carrier.unavailable.shape"], viewModel.CarrierEditorUnavailableText);

        // The removed tcpFallback switch is never read or offered again, including the old raw-only combination.
        viewModel.EditorText = "{\"nodes\":[],\"quicStream\":{\"profile\":\"streamCore\",\"tcpFallback\":false,\"fastTcpRaw\":{}}}";
        Assert.False(viewModel.HasCarrierEditor);
        Assert.Equal(text["settings.carrier.unavailable.removed"], viewModel.CarrierEditorUnavailableText);
        Assert.NotEqual("settings.carrier.unavailable.removed", viewModel.CarrierEditorUnavailableText);

        viewModel.EditorText = DesktopFixtures.ClientJson;
        Assert.True(viewModel.HasCarrierEditor);
        Assert.False(viewModel.ShowCarrierEditorUnavailable);
        Assert.Equal(string.Empty, viewModel.CarrierEditorUnavailableText);
        Assert.Equal("streamCore", viewModel.SelectedCarrierProfile?.Key);
        Assert.Equal("auto", viewModel.SelectedCarrierTlsBackend?.Key);
        Assert.Null(viewModel.SelectedCarrierFastTcpMode);
        Assert.False(viewModel.IsFastTcpRawConfigured);
        Assert.False(viewModel.HasCarrierValidationHint);
        Assert.Equal(text["settings.carrier.title"], viewModel.CarrierTitle);
        Assert.Equal(text["settings.carrier.rawEnable.label"], viewModel.CarrierRawEnableLabel);
        Assert.Equal(text["common.enabled"], viewModel.CarrierRawOnText);
        Assert.Equal(text["common.disabled"], viewModel.CarrierRawOffText);
        Assert.Equal(text["settings.carrier.admission.help"], viewModel.CarrierAdmissionHelp);
        Assert.True(viewModel.IsCarrierTlsBackendEnabled);
        Assert.True(viewModel.IsCarrierWindowEnabled);
        Assert.False(viewModel.IsCarrierFastTcpModeEnabled);
    }

    [Fact]
    public void EnablingFastTcpRaw_IsExplicitAndWritesOnlyQuicStreamSettings()
    {
        SettingsPageViewModel viewModel = Create(out _, out _);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        JsonNode? nodesBefore = JsonNode.Parse(JsonNode.Parse(viewModel.EditorText)!.AsObject()["nodes"]!.ToJsonString());

        viewModel.IsFastTcpRawConfigured = true;

        JsonObject quic = Quic(viewModel);
        Assert.IsType<JsonObject>(quic["fastTcpRaw"]);
        Assert.False(quic.ContainsKey("tcpFallback"));
        Assert.False(quic.ContainsKey("fastTcpFallback"));
        Assert.True(JsonNode.DeepEquals(nodesBefore, JsonNode.Parse(viewModel.EditorText)!.AsObject()["nodes"]));
        Assert.True(viewModel.IsFastTcpRawConfigured);
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
        Assert.True(viewModel.IsCarrierFastTcpModeEnabled);
        Assert.True(viewModel.IsCarrierWindowEnabled);
        Assert.Equal(string.Empty, viewModel.CarrierValidationHint);

        viewModel.IsFastTcpRawConfigured = false;

        quic = Quic(viewModel);
        Assert.False(quic.ContainsKey("fastTcpRaw"));
        Assert.False(quic.ContainsKey("fastTcpFallback"));
        Assert.False(quic.ContainsKey("tcpFallback"));
        Assert.False(viewModel.IsFastTcpRawConfigured);
        Assert.Null(viewModel.SelectedCarrierFastTcpMode);
        Assert.False(viewModel.IsCarrierFastTcpModeEnabled);
        Assert.False(viewModel.HasCarrierValidationHint);
        Assert.Equal(string.Empty, viewModel.CarrierCoverBaseUri);
    }

    [Fact]
    public void RawEditor_WritesTypedFieldsAndIgnoresInvalidInput()
    {
        SettingsPageViewModel viewModel = Create(out _, out _);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        viewModel.IsFastTcpRawConfigured = true;

        viewModel.CarrierCoverBaseUri = "  https://cover.example.com  ";
        viewModel.CarrierLocalAddress = "127.0.0.1";
        viewModel.CarrierServerAddress = "198.51.100.20";
        viewModel.CarrierServerPort = "9443";
        viewModel.CarrierAdmissionKeyEnv = CarrierSettingsDocumentTests.AdmissionEnv;
        viewModel.CarrierBootstrapPath = "/bootstrap";
        viewModel.CarrierLinuxTunInterface = "tun0";
        viewModel.CarrierWinDivertDllPath = "C:/WinDivert/WinDivert.dll";
        viewModel.CarrierWinDivertFilter = "outbound and tcp";
        viewModel.CarrierValidateSupply = false;
        viewModel.CarrierQueueCapacity = "2048";
        viewModel.CarrierReceiveBatchSize = "64";
        viewModel.CarrierPollMilliseconds = "25";
        viewModel.CarrierMtuBytes = "1400";
        viewModel.CarrierEnableTcpTimestamps = true;
        viewModel.SelectedCarrierRawProtocol = viewModel.CarrierRawProtocolOptions.Single(option => option.Key == "lossyWan");

        JsonObject raw = Raw(viewModel);
        Assert.Equal("https://cover.example.com", raw["coverBaseUri"]!.GetValue<string>());
        Assert.Equal("127.0.0.1", raw["localAddress"]!.GetValue<string>());
        Assert.Equal("198.51.100.20", raw["serverAddress"]!.GetValue<string>());
        Assert.Equal(9443, raw["serverPort"]!.GetValue<int>());
        Assert.Equal(CarrierSettingsDocumentTests.AdmissionEnv, raw["admissionKeyEnv"]!.GetValue<string>());
        Assert.Equal("/bootstrap", raw["bootstrapPath"]!.GetValue<string>());
        Assert.Equal("tun0", raw["linuxTunInterface"]!.GetValue<string>());
        Assert.Equal("C:/WinDivert/WinDivert.dll", raw["winDivertDllPath"]!.GetValue<string>());
        Assert.Equal("outbound and tcp", raw["winDivertFilter"]!.GetValue<string>());
        Assert.False(raw["validateOfficialWinDivertSupply"]!.GetValue<bool>());
        Assert.Equal(2048, raw["winDivertQueueCapacity"]!.GetValue<int>());
        Assert.Equal(64, raw["receiveBatchSize"]!.GetValue<int>());
        Assert.Equal(25, raw["pollMilliseconds"]!.GetValue<int>());
        Assert.Equal(1400, raw["mtuBytes"]!.GetValue<int>());
        Assert.True(raw["enableTcpTimestamps"]!.GetValue<bool>());
        Assert.Equal("lossyWan", raw["protocolProfile"]!.GetValue<string>());
        Assert.Equal("https://cover.example.com", viewModel.CarrierCoverBaseUri);
        Assert.Equal("198.51.100.20", viewModel.CarrierServerAddress);
        Assert.Equal("9443", viewModel.CarrierServerPort);
        Assert.Equal("lossyWan", viewModel.SelectedCarrierRawProtocol?.Key);
        Assert.False(viewModel.CarrierValidateSupply);
        Assert.True(viewModel.CarrierEnableTcpTimestamps);

        string beforeInvalid = viewModel.EditorText;
        viewModel.CarrierServerPort = "9443x";
        viewModel.CarrierMtuBytes = "abc";
        Assert.Equal(beforeInvalid, viewModel.EditorText);
        Assert.False(Quic(viewModel).ContainsKey("tcpFallback"));

        viewModel.CarrierQueueCapacity = string.Empty;
        Assert.False(Raw(viewModel).ContainsKey("winDivertQueueCapacity"));
        Assert.Equal("1024", viewModel.CarrierQueueCapacity);
        viewModel.CarrierServerPort = string.Empty;
        Assert.False(Raw(viewModel).ContainsKey("serverPort"));
        Assert.Equal(string.Empty, viewModel.CarrierServerPort);
        viewModel.CarrierWinDivertDllPath = "   ";
        Assert.False(Raw(viewModel).ContainsKey("winDivertDllPath"));
        Assert.Equal(string.Empty, viewModel.CarrierWinDivertDllPath);
        viewModel.CarrierBootstrapPath = "   ";
        Assert.Equal("", Raw(viewModel)["bootstrapPath"]!.GetValue<string>());

        Assert.True(viewModel.IsCarrierWindowEnabled);
        viewModel.CarrierWindowText = "8192";
        Assert.Equal(8192, Quic(viewModel)["tlsTcpFlowWindowBytes"]!.GetValue<int>());
        Assert.Equal("8192", viewModel.CarrierWindowText);
        viewModel.CarrierWindowText = ConfigDefaults.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture);
        Assert.False(Quic(viewModel).ContainsKey("tlsTcpFlowWindowBytes"));
        Assert.Equal(ConfigDefaults.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture), viewModel.CarrierWindowText);
    }

    [Fact]
    public void ModeSelector_EmitsOnlyTheCurrentFastTcpFallbackSwitchWithoutLegacyCombinations()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        viewModel.IsFastTcpRawConfigured = true;

        // Default omitted fastTcpFallback is the three-tier chain; no legacy switch is written.
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
        Assert.False(Quic(viewModel).ContainsKey("fastTcpFallback"));
        Assert.False(Quic(viewModel).ContainsKey("tcpFallback"));
        Assert.False(viewModel.HasCarrierValidationHint);

        viewModel.SelectedCarrierFastTcpMode = viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "killSwitch");
        Assert.False(Quic(viewModel)["fastTcpFallback"]!.GetValue<bool>());
        Assert.False(Quic(viewModel).ContainsKey("tcpFallback"));
        Assert.Equal("killSwitch", viewModel.SelectedCarrierFastTcpMode?.Key);
        Assert.False(viewModel.HasCarrierValidationHint);

        viewModel.SelectedCarrierFastTcpMode = viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "threeTier");
        Assert.False(Quic(viewModel).ContainsKey("fastTcpFallback"));
        Assert.False(Quic(viewModel).ContainsKey("tcpFallback"));
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
        Assert.False(viewModel.HasCarrierValidationHint);
        Assert.Throws<InvalidOperationException>(() => viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "rawOnly"));

        // Explicit fastTcpFallback: true promises the raw middle tier and is only valid for exactly one node.
        viewModel.EditorText = WithQuic(new JsonObject
        {
            ["profile"] = "streamCore",
            ["fastTcpFallback"] = true,
            ["fastTcpRaw"] = CarrierSettingsDocumentTests.RawObject(),
        });
        Assert.Null(viewModel.SelectedCarrierFastTcpMode);
        Assert.Equal(text["settings.carrier.hint.fastTcpSingleNode"], viewModel.CarrierValidationHint);
        Assert.NotEqual("settings.carrier.hint.fastTcpSingleNode", viewModel.CarrierValidationHint);
        viewModel.SelectedCarrierFastTcpMode = viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "threeTier");
        Assert.False(Quic(viewModel).ContainsKey("fastTcpFallback"));
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
        Assert.False(viewModel.HasCarrierValidationHint);
    }

    [Fact]
    public void ProfileSelectors_GuardInapplicableFieldsAndLocalizeHints()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        var quic = new JsonObject
        {
            ["profile"] = "streamCore",
            ["tlsBackend"] = "portable",
            ["tlsTcpFlowWindowBytes"] = 8388608,
            ["fastTcpRaw"] = CarrierSettingsDocumentTests.RawObject(),
        };
        viewModel.EditorText = WithQuic(quic);
        Assert.True(viewModel.IsCarrierWindowEnabled);
        Assert.Equal(string.Empty, viewModel.CarrierValidationHint);
        Assert.Equal("8388608", viewModel.CarrierWindowText);
        viewModel.CarrierWindowText = "16384";
        Assert.Equal(16384, Quic(viewModel)["tlsTcpFlowWindowBytes"]!.GetValue<int>());

        // Switching to tlsTcp removes every streamCore-only field, including the raw middle-tier block.
        viewModel.SelectedCarrierProfile = viewModel.CarrierProfileOptions.Single(option => option.Key == "tlsTcp");
        quic = Quic(viewModel);
        Assert.Equal("tlsTcp", quic["profile"]!.GetValue<string>());
        Assert.False(quic.ContainsKey("tlsBackend"));
        Assert.False(quic.ContainsKey("tcpFallback"));
        Assert.False(quic.ContainsKey("fastTcpRaw"));
        Assert.False(quic.ContainsKey("fastTcpFallback"));
        Assert.False(viewModel.IsFastTcpRawConfigured);
        Assert.False(viewModel.HasCarrierValidationHint);
        Assert.False(viewModel.IsCarrierTlsBackendEnabled);
        Assert.True(viewModel.IsCarrierWindowEnabled);
        Assert.Equal("16384", viewModel.CarrierWindowText);

        viewModel.CarrierWindowText = "65536";
        Assert.Equal(65536, Quic(viewModel)["tlsTcpFlowWindowBytes"]!.GetValue<int>());

        viewModel.SelectedCarrierProfile = viewModel.CarrierProfileOptions.Single(option => option.Key == "streamCore");
        Assert.True(viewModel.IsCarrierTlsBackendEnabled);
        Assert.Equal("auto", viewModel.SelectedCarrierTlsBackend?.Key);
        Assert.True(viewModel.IsCarrierWindowEnabled);
        Assert.False(viewModel.HasCarrierValidationHint);

        // Manually authored tlsTcp documents with FastTCP blocks are flagged rather than shown as a valid mode.
        viewModel.EditorText = WithQuic(new JsonObject { ["profile"] = "tlsTcp", ["fastTcpFallback"] = false });
        Assert.Equal(text["settings.carrier.hint.tlsTcpFastTcp"], viewModel.CarrierValidationHint);
        viewModel.EditorText = WithQuic(new JsonObject { ["profile"] = "tlsTcp", ["fastTcpRaw"] = CarrierSettingsDocumentTests.RawObject() });
        Assert.Equal(text["settings.carrier.hint.tlsTcpFastTcp"], viewModel.CarrierValidationHint);
        Assert.Null(viewModel.SelectedCarrierFastTcpMode);
        Assert.Throws<InvalidOperationException>(() => viewModel.CarrierProfileOptions.Single(option => option.Key == "rawOnly"));

        // A kill switch without a raw block is a current-schema streamCore choice, not a legacy combination.
        viewModel.EditorText = WithQuic(new JsonObject { ["profile"] = "streamCore", ["fastTcpFallback"] = false });
        Assert.True(viewModel.HasCarrierEditor);
        Assert.False(viewModel.IsFastTcpRawConfigured);
        Assert.Equal(string.Empty, viewModel.CarrierValidationHint);
    }

    [Theory]
    [InlineData("{\"quicStream\":{\"profile\":\"streamCore\",\"fastTcpFallback\":true}}", "fastTcpSingleNode")]
    [InlineData("{\"quicStream\":{\"profile\":\"tlsTcp\",\"fastTcpFallback\":false}}", "tlsTcpFastTcp")]
    [InlineData("{\"quicStream\":{\"profile\":\"tlsTcp\",\"fastTcpRaw\":{}}}", "tlsTcpFastTcp")]
    [InlineData("{\"quicStream\":{\"profile\":\"tlsTcp\",\"tlsBackend\":\"portable\"}}", "tlsBackendProfile")]
    [InlineData("{\"quicStream\":{\"profile\":\"streamCore\",\"fastTcpFallback\":false}}", null)]
    [InlineData("{\"quicStream\":{\"profile\":\"streamCore\",\"tlsTcpFlowWindowBytes\":8192}}", null)]
    [InlineData("{\"quicStream\":{\"profile\":\"tlsTcp\",\"tlsTcpFlowWindowBytes\":8192}}", null)]
    public void ValidationHints_CoverCurrentInvalidCombinationsWithoutBlockingValidWindows(string document, string? expectedKey)
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        viewModel.EditorText = document;

        Assert.True(viewModel.HasCarrierEditor);
        if (expectedKey is null)
        {
            Assert.False(viewModel.HasCarrierValidationHint);
            Assert.Equal(string.Empty, viewModel.CarrierValidationHint);
        }
        else
        {
            Assert.True(viewModel.HasCarrierValidationHint);
            Assert.Equal(text["settings.carrier.hint." + expectedKey], viewModel.CarrierValidationHint);
        }
    }

    [Fact]
    public void ValidationHints_ExplicitFastTcpFallbackTrue_RequiresExactlyOneNode()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        viewModel.EditorText = WithQuic(new JsonObject
        {
            ["profile"] = "streamCore",
            ["fastTcpFallback"] = true,
            ["fastTcpRaw"] = CarrierSettingsDocumentTests.RawObject(),
        });
        Assert.Equal(text["settings.carrier.hint.fastTcpSingleNode"], viewModel.CarrierValidationHint);

        var root = JsonNode.Parse(viewModel.EditorText)!.AsObject();
        root["nodes"] = new JsonArray(new JsonObject { ["id"] = "edge-a" });
        viewModel.EditorText = root.ToJsonString();
        Assert.Equal(string.Empty, viewModel.CarrierValidationHint);
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
    }

    [Fact]
    public void LanguageSwitch_RelocalizesOptionsAndHints()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        string englishProfile = viewModel.SelectedCarrierProfile!.Label;
        Assert.Equal(text["enum.carrier.profile.streamCore"], englishProfile);
        viewModel.IsFastTcpRawConfigured = true;
        string englishMode = viewModel.SelectedCarrierFastTcpMode!.Label;

        text.ToggleLanguage();

        Assert.Equal(AppLanguage.Chinese, text.Language);
        Assert.Equal(text["enum.carrier.profile.streamCore"], viewModel.SelectedCarrierProfile?.Label);
        Assert.Equal(text["enum.fastTcp.mode.threeTier"], viewModel.SelectedCarrierFastTcpMode?.Label);
        Assert.NotEqual(englishMode, viewModel.SelectedCarrierFastTcpMode?.Label);
        Assert.All(viewModel.CarrierTlsBackendOptions, option => Assert.Equal(text[option.Key switch
        {
            "platform" => "enum.carrier.tlsBackend.platform",
            "portable" => "enum.carrier.tlsBackend.portable",
            _ => "enum.carrier.tlsBackend.auto",
        }], option.Label));
        Assert.Equal(text["settings.carrier.rawEnable.help"], viewModel.CarrierRawEnableHelp);
        Assert.Equal(text["common.enabled"], viewModel.CarrierRawOnText);

        viewModel.SelectedCarrierFastTcpMode = viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "killSwitch");
        Assert.Equal(text["enum.fastTcp.mode.killSwitch"], viewModel.SelectedCarrierFastTcpMode?.Label);
        Assert.Equal(text["settings.carrier.rawEnable.help"], viewModel.CarrierRawEnableHelp);
        viewModel.EditorText = WithQuic(new JsonObject { ["profile"] = "tlsTcp", ["fastTcpFallback"] = false });
        Assert.Equal(text["settings.carrier.hint.tlsTcpFastTcp"], viewModel.CarrierValidationHint);
    }
}

public sealed class CarrierPersistenceAndRuntimeVisibilityTests
{
    private const string AdmissionEnv = CarrierSettingsDocumentTests.AdmissionEnv;

    private static (ShellHarness Harness, FakeCarrierRuntimeService Runtime) CreateShell(AppLanguage language = AppLanguage.English)
    {
        AppLocalizer text = new(language);
        var service = new FakeCarrierRuntimeService();
        string missing = Path.Combine(Path.GetTempPath(), "lingran-desktop-missing-" + Guid.NewGuid().ToString("N"));
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, missing, runtime: service);
        return (new ShellHarness(services, new MainWindowViewModel(services), text), service);
    }

    private static string SingleNodeThreeTierJson()
    {
        JsonObject root = JsonNode.Parse(DesktopFixtures.ClientJson)!.AsObject();
        root["nodes"] = new JsonArray(new JsonObject
        {
            ["id"] = "edge-a",
            ["name"] = "Edge A",
            ["endpoint"] = "https://edge-a.example.com:8443/lingran",
        });
        root["pools"]![0]!["members"] = new JsonArray("edge-a");
        root["quicStream"] = new JsonObject
        {
            ["profile"] = "streamCore",
            ["tlsBackend"] = "portable",
            ["fastTcpFallback"] = true,
            ["fastTcpRaw"] = CarrierSettingsDocumentTests.RawObject(),
        };
        return root.ToJsonString();
    }

    private static string ThreeTierClientJson()
    {
        JsonObject root = JsonNode.Parse(DesktopFixtures.ClientJson)!.AsObject();
        root["quicStream"] = new JsonObject
        {
            ["profile"] = "streamCore",
            ["fastTcpRaw"] = CarrierSettingsDocumentTests.RawObject(),
        };
        return root.ToJsonString();
    }

    private static DesktopRuntimeSnapshot Snapshot(string json, bool connected, string? carrierName, long revision)
    {
        ClientConfigValidation validation = new ClientConfigValidationService().Validate(json);
        Assert.True(validation.IsValid, string.Join(", ", validation.Diagnostics.Select(diagnostic => diagnostic.Code + " " + diagnostic.Path)));
        ClientConfigSummary summary = Assert.IsType<ClientConfigSummary>(validation.Summary);
        return new DesktopRuntimeSnapshot
        {
            State = connected ? DesktopRuntimeState.Connected : DesktopRuntimeState.Idle,
            Revision = revision,
            Configuration = new DesktopRuntimeConfigSummary
            {
                NodeCount = summary.NodeCount,
                PoolCount = summary.PoolCount,
                DefaultPoolId = summary.DefaultPool,
                RuleSetIds = summary.RuleSetIds,
                LocalProxyPort = summary.LocalProxyPort,
                UsesCustomDns = summary.DnsMode != DnsMode.System,
                Carrier = summary.Carrier,
            },
            Carrier = carrierName is null ? null : new DesktopRuntimeCarrier { Name = carrierName, TlsVersion = "tls1.3" },
            LocalProxy = connected ? new DesktopRuntimeLocalProxy { Address = "127.0.0.1", Port = summary.LocalProxyPort } : null,
        };
    }

    [Fact]
    public async Task StructuredEdits_RoundTripThroughFileReloadAndValidate()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("client.json");
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel editor = new(text, new ClientConfigValidationService(), new LocalConfigFileSource(), new WorkspaceState());
        editor.EditorText = DesktopFixtures.ClientJson;
        editor.IsFastTcpRawConfigured = true;
        editor.CarrierCoverBaseUri = "https://cover.example.com";
        editor.CarrierLocalAddress = "127.0.0.1";
        editor.CarrierServerAddress = "127.0.0.1";
        editor.CarrierServerPort = "9443";
        editor.CarrierAdmissionKeyEnv = AdmissionEnv;
        editor.CarrierBootstrapPath = "/bootstrap";
        editor.CarrierLinuxTunInterface = "tun0";
        editor.CarrierMtuBytes = "1400";
        editor.SelectedCarrierRawProtocol = editor.CarrierRawProtocolOptions.Single(option => option.Key == "lossyWan");
        editor.ValidateCommand.Execute(null);
        Assert.True(editor.IsValidResult, string.Join(", ", editor.DiagnosticRows.Select(row => row.Code + " " + row.Path)));
        await File.WriteAllTextAsync(path, editor.EditorText);

        SettingsPageViewModel reloaded = new(text, new ClientConfigValidationService(), new LocalConfigFileSource(), new WorkspaceState());
        await reloaded.LoadFromFileAsync(path);

        Assert.True(reloaded.HasCarrierEditor);
        Assert.True(reloaded.IsFastTcpRawConfigured);
        Assert.Equal("threeTier", reloaded.SelectedCarrierFastTcpMode?.Key);
        Assert.Equal("https://cover.example.com", reloaded.CarrierCoverBaseUri);
        Assert.Equal("127.0.0.1", reloaded.CarrierServerAddress);
        Assert.Equal("9443", reloaded.CarrierServerPort);
        Assert.Equal(AdmissionEnv, reloaded.CarrierAdmissionKeyEnv);
        Assert.Equal("tun0", reloaded.CarrierLinuxTunInterface);
        Assert.Equal("1400", reloaded.CarrierMtuBytes);
        Assert.Equal("lossyWan", reloaded.SelectedCarrierRawProtocol?.Key);
        Assert.Equal(string.Empty, reloaded.CarrierValidationHint);
        reloaded.ValidateCommand.Execute(null);
        Assert.True(reloaded.IsValidResult, string.Join(", ", reloaded.DiagnosticRows.Select(row => row.Code + " " + row.Path)));
        Assert.Contains(text["carrier.mode.threeTier"], reloaded.SummaryBody, StringComparison.Ordinal);
        Assert.False(JsonNode.Parse(reloaded.EditorText)!["quicStream"]!.AsObject().ContainsKey("tcpFallback"));
        Assert.False(JsonNode.Parse(reloaded.EditorText)!["quicStream"]!.AsObject().ContainsKey("fastTcpFallback"));
        Assert.Contains(AdmissionEnv, reloaded.SummaryBody, StringComparison.Ordinal);
        Assert.DoesNotContain("fasttcp-admission-canary", reloaded.EditorText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ThreeTierStructuredDocument_ValidatesAndKillSwitchRoundTripsWithoutLegacyFields()
    {
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel viewModel = new(text, new ClientConfigValidationService(), new LocalConfigFileSource(), new WorkspaceState());
        viewModel.EditorText = SingleNodeThreeTierJson();

        Assert.True(viewModel.HasCarrierEditor);
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
        Assert.Equal("portable", viewModel.SelectedCarrierTlsBackend?.Key);
        Assert.Equal("9443", viewModel.CarrierServerPort);
        Assert.Equal("lossyWan", viewModel.SelectedCarrierRawProtocol?.Key);
        Assert.Equal(AdmissionEnv, viewModel.CarrierAdmissionKeyEnv);
        Assert.Equal(string.Empty, viewModel.CarrierValidationHint);
        viewModel.ValidateCommand.Execute(null);
        Assert.True(viewModel.IsValidResult, string.Join(", ", viewModel.DiagnosticRows.Select(row => row.Code + " " + row.Path)));
        Assert.Contains(text["carrier.mode.threeTier"], viewModel.SummaryBody, StringComparison.Ordinal);
        Assert.Contains(text["enum.fastTcp.protocolProfile.lossyWan"], viewModel.SummaryBody, StringComparison.Ordinal);
        Assert.Contains(AdmissionEnv, viewModel.SummaryBody, StringComparison.Ordinal);

        viewModel.SelectedCarrierFastTcpMode = viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "killSwitch");
        JsonObject quic = JsonNode.Parse(viewModel.EditorText)!.AsObject()["quicStream"]!.AsObject();
        Assert.False(quic["fastTcpFallback"]!.GetValue<bool>());
        Assert.False(quic.ContainsKey("tcpFallback"));
        Assert.True(quic.ContainsKey("fastTcpRaw"));
        Assert.Equal(string.Empty, viewModel.CarrierValidationHint);
        viewModel.ValidateCommand.Execute(null);
        Assert.True(viewModel.IsValidResult, string.Join(", ", viewModel.DiagnosticRows.Select(row => row.Code + " " + row.Path)));
        Assert.Contains(text["carrier.mode.streamCoreTlsTcp"], viewModel.SummaryBody, StringComparison.Ordinal);
        Assert.DoesNotContain(text["carrier.mode.threeTier"], viewModel.SummaryBody, StringComparison.Ordinal);

        viewModel.SelectedCarrierFastTcpMode = viewModel.CarrierFastTcpModeOptions.Single(option => option.Key == "threeTier");
        quic = JsonNode.Parse(viewModel.EditorText)!.AsObject()["quicStream"]!.AsObject();
        Assert.False(quic.ContainsKey("fastTcpFallback"));
        Assert.False(quic.ContainsKey("tcpFallback"));
        Assert.Equal("threeTier", viewModel.SelectedCarrierFastTcpMode?.Key);
        viewModel.ValidateCommand.Execute(null);
        Assert.True(viewModel.IsValidResult, string.Join(", ", viewModel.DiagnosticRows.Select(row => row.Code + " " + row.Path)));
        Assert.Contains(text["carrier.mode.threeTier"], viewModel.SummaryBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Shell_CarrierPlanAndFallbackState_AreShownWhenRuntimeSnapshotArrives()
    {
        (ShellHarness shell, FakeCarrierRuntimeService runtime) = CreateShell();
        AppLocalizer text = shell.Text;
        Assert.False(shell.ViewModel.Runtime.HasConfiguredCarrier);
        Assert.Equal(string.Empty, shell.ViewModel.Runtime.ConfiguredCarrierText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Runtime.FallbackStateText);
        Assert.False(shell.ViewModel.Dashboard.HasConfiguredCarrierText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Dashboard.FallbackStateText);
        Assert.False(shell.ViewModel.Network.HasRuntimeCarrierPlan);
        Assert.Equal(string.Empty, shell.ViewModel.Network.RuntimeCarrierPlanText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Network.FallbackStateText);
        Assert.Equal(text["tools.snapshot.sourceNone"], shell.ViewModel.Tools.SnapshotCarrierPlanText);
        Assert.Equal("—", shell.ViewModel.Tools.SnapshotActiveCarrierText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Tools.SnapshotFallbackStateText);

        string rawJson = ThreeTierClientJson();
        shell.ViewModel.Settings.EditorText = rawJson;
        shell.ViewModel.Settings.ValidateCommand.Execute(null);
        Assert.True(shell.ViewModel.Settings.IsValidResult);
        runtime.Publish(Snapshot(rawJson, connected: false, carrierName: null, revision: 1));
        DesktopRuntimeCarrierPlan rawPlan = Assert.IsType<DesktopRuntimeCarrierPlan>(runtime.Snapshot.Configuration?.Carrier);
        string expectedRawCompact = CarrierPresentation.Compact(text, rawPlan);
        string expectedRawPlan = CarrierPresentation.PlanText(text, rawPlan);
        Assert.True(shell.ViewModel.Runtime.HasConfiguredCarrier);
        Assert.Equal(expectedRawCompact, shell.ViewModel.Runtime.ConfiguredCarrierText);
        Assert.Equal(expectedRawPlan, shell.ViewModel.Runtime.CarrierPlanText);
        Assert.Contains(text["carrier.mode.threeTier"], shell.ViewModel.Runtime.ConfiguredCarrierText, StringComparison.Ordinal);
        Assert.DoesNotContain("legacy", expectedRawPlan, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(AdmissionEnv, shell.ViewModel.Runtime.CarrierPlanText, StringComparison.Ordinal);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Runtime.FallbackStateText);
        Assert.True(shell.ViewModel.Dashboard.HasConfiguredCarrierText);
        Assert.Equal(expectedRawCompact, shell.ViewModel.Dashboard.ConfiguredCarrierText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Dashboard.FallbackStateText);
        Assert.Equal(text.Format("dashboard.config.carrier", expectedRawCompact), shell.ViewModel.Dashboard.ValidatedCarrierText);
        Assert.True(shell.ViewModel.Network.HasRuntimeCarrierPlan);
        Assert.Equal(expectedRawPlan, shell.ViewModel.Network.RuntimeCarrierPlanText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Network.FallbackStateText);
        Assert.Equal(expectedRawPlan, shell.ViewModel.Tools.SnapshotCarrierPlanText);
        Assert.Equal("—", shell.ViewModel.Tools.SnapshotActiveCarrierText);
        Assert.Equal(text["carrier.active.awaiting"], shell.ViewModel.Tools.SnapshotFallbackStateText);

        runtime.Publish(Snapshot(DesktopFixtures.ClientJson, connected: true, carrierName: "tls-tcp", revision: 2));
        string expectedFallback = text.Format("carrier.active.fallback", "TLS-TCP");
        Assert.Equal("TLS-TCP · TLS 1.3", shell.ViewModel.Runtime.CarrierText);
        Assert.Equal(expectedFallback, shell.ViewModel.Runtime.FallbackStateText);
        Assert.Equal(expectedFallback, shell.ViewModel.Dashboard.FallbackStateText);
        Assert.Equal(expectedFallback, shell.ViewModel.Network.FallbackStateText);
        Assert.Equal(expectedFallback, shell.ViewModel.Tools.SnapshotFallbackStateText);
        Assert.Equal("TLS-TCP · TLS 1.3", shell.ViewModel.Tools.SnapshotActiveCarrierText);
        Assert.Contains(text["carrier.mode.threeTier"], shell.ViewModel.Dashboard.ConfiguredCarrierText, StringComparison.Ordinal);

        runtime.Publish(Snapshot(DesktopFixtures.ClientJson, connected: true, carrierName: "streamcore", revision: 3));
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Runtime.FallbackStateText);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Dashboard.FallbackStateText);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Network.FallbackStateText);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Tools.SnapshotFallbackStateText);
        Assert.Equal("StreamCore · TLS 1.3", shell.ViewModel.Tools.SnapshotActiveCarrierText);

        string threeTierJson = SingleNodeThreeTierJson();
        runtime.Publish(Snapshot(threeTierJson, connected: true, carrierName: "fasttcp-raw", revision: 4));
        string expectedRawFallback = text.Format("carrier.active.fallback", "FastTCP raw");
        Assert.Equal("FastTCP raw · TLS 1.3", shell.ViewModel.Runtime.CarrierText);
        Assert.Equal(expectedRawFallback, shell.ViewModel.Runtime.FallbackStateText);
        Assert.Equal(expectedRawFallback, shell.ViewModel.Dashboard.FallbackStateText);
        Assert.Equal(expectedRawFallback, shell.ViewModel.Network.FallbackStateText);
        Assert.Equal(expectedRawFallback, shell.ViewModel.Tools.SnapshotFallbackStateText);
        Assert.Contains(text["carrier.mode.threeTier"], shell.ViewModel.Network.RuntimeCarrierPlanText, StringComparison.Ordinal);

        runtime.Publish(Snapshot(threeTierJson, connected: true, carrierName: "streamcore", revision: 5));
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Runtime.FallbackStateText);
        Assert.Equal("StreamCore · TLS 1.3", shell.ViewModel.Dashboard.Metrics[0].Value);
        await shell.ViewModel.Runtime.DisposeAsync();
    }

    [Fact]
    public async Task Shell_CarrierStatus_LocalizesToChineseAndNeverExposesAdmissionKeyValues()
    {
        (ShellHarness shell, FakeCarrierRuntimeService runtime) = CreateShell(AppLanguage.Chinese);
        AppLocalizer text = shell.Text;
        runtime.Publish(Snapshot(ThreeTierClientJson(), connected: true, carrierName: "streamcore", revision: 1));

        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Runtime.FallbackStateText);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Dashboard.FallbackStateText);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Network.FallbackStateText);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Tools.SnapshotFallbackStateText);
        string plan = shell.ViewModel.Tools.SnapshotCarrierPlanText;
        Assert.Equal(shell.ViewModel.Runtime.CarrierPlanText, plan);
        Assert.Contains(text["carrier.mode.threeTier"], plan, StringComparison.Ordinal);
        Assert.Contains(text["enum.fastTcp.protocolProfile.lossyWan"], plan, StringComparison.Ordinal);
        Assert.Contains(text["carrier.plan.admissionKeyNote"], plan, StringComparison.Ordinal);
        Assert.Contains(AdmissionEnv, plan, StringComparison.Ordinal);
        Assert.Equal(AdmissionEnv, runtime.Snapshot.Configuration?.Carrier?.AdmissionKeyEnvironment);

        string chineseAwaiting = text["carrier.active.awaiting"];
        shell.ViewModel.ToggleLanguageCommand.Execute(null);
        Assert.Equal(AppLanguage.English, text.Language);
        Assert.Equal(text["carrier.active.primary"], shell.ViewModel.Dashboard.FallbackStateText);
        Assert.NotEqual(chineseAwaiting, text["carrier.active.awaiting"]);
        Assert.Contains(text["enum.fastTcp.protocolProfile.lossyWan"], shell.ViewModel.Dashboard.ConfiguredCarrierText + shell.ViewModel.Runtime.CarrierPlanText, StringComparison.Ordinal);
        await shell.ViewModel.Runtime.DisposeAsync();
    }
}

internal sealed class FakeCarrierRuntimeService : IClientRuntimeService
{
    public event Action<DesktopRuntimeSnapshot>? Changed;

    public DesktopRuntimeSnapshot Snapshot { get; private set; } = new();

    public void Publish(DesktopRuntimeSnapshot snapshot)
    {
        Snapshot = snapshot;
        Changed?.Invoke(snapshot);
    }

    public Task<DesktopRuntimeOperationResult> LoadAsync(
        string configurationJson,
        DesktopRuntimeLoadOptions? options = null,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

    public Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

    public Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

    public void Refresh() { }

    public void RequestCancel() { }

    public DesktopRuntimeNodesSnapshot GetNodesSnapshot() => new() { CapturedAtUtc = DateTimeOffset.UnixEpoch, IsAvailable = false };

    public Task<DesktopRuntimeRulesSnapshot> GetRulesSnapshotAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeRulesSnapshot { CapturedAtUtc = DateTimeOffset.UnixEpoch, IsAvailable = false });

    public Task<DesktopRuntimeDiagnosticsSnapshot> RunDiagnosticsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeDiagnosticsSnapshot { CapturedAtUtc = DateTimeOffset.UnixEpoch, IsAvailable = false });

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
