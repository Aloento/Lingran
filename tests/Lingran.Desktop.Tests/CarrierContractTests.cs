using Lingran.Config;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

public sealed class CarrierContractPresentationTests
{
    private static DesktopRuntimeCarrierPlan Plan(ClientQuicStreamConfig config) => DesktopRuntimeCarrierPlan.From(config);

    private static DesktopRuntimeCarrier Active(string name) => new() { Name = name, TlsVersion = "tls1.3" };

    private static CarrierStageItem Stage(CarrierContractViewModel contract, string automationId) =>
        contract.Stages.Single(stage => stage.AutomationId == automationId);

    [Fact]
    public void Build_WithoutRuntimePlan_ShowsOrderedThreeCarriersAndExplicitUnknownPlaceholders()
    {
        foreach (AppLanguage language in Enum.GetValues<AppLanguage>())
        {
            AppLocalizer text = new(language);
            CarrierContractViewModel contract = CarrierContractPresentation.Build(text, null, null);

            Assert.Equal("StreamCore → FastTCP → TLS-TCP", contract.OrderValue);
            Assert.Equal(["StreamCore", "FastTCP", "TLS-TCP"], contract.Stages.Select(stage => stage.Name));
            Assert.Equal(["streamcore", "fasttcp-raw", "tls-tcp"], contract.Stages.Select(stage => stage.Identifier));
            Assert.Equal(["01", "02", "03"], contract.Stages.Select(stage => stage.Index));
            Assert.Equal(["TCP", "UDP", "PING"], contract.Stages[0].TrafficItems);
            Assert.All(contract.Stages, stage =>
            {
                Assert.Equal("TCP · UDP · PING", stage.TrafficSummary);
                Assert.Equal(text["contract.stage.trafficLabel"], stage.TrafficLabel);
                Assert.Equal(text["contract.stage.state.unknown"], stage.Status);
                Assert.True(stage.IsNeutral);
                Assert.False(stage.IsActive || stage.IsConfigured || stage.IsSkipped);
            });
            Assert.Equal(text["contract.eyebrow"], contract.Eyebrow);
            Assert.Equal(text["contract.title"], contract.Title);
            Assert.Equal(text["contract.note"], contract.Note);
            Assert.Contains("TCP", text["contract.note"]);
            Assert.Contains("UDP", text["contract.note"]);
            Assert.Contains("PING", text["contract.note"]);
            Assert.Equal(text["contract.tun.title"], contract.GlobalTun.Title);
            Assert.Equal(text["common.unknown"], contract.GlobalTun.Status);
            Assert.Equal(text["contract.tun.target"], contract.GlobalTun.TargetText);
            Assert.Equal(text["contract.tun.detail"], contract.GlobalTun.Detail);
            Assert.Equal(text["contract.tun.source"], contract.GlobalTun.SourceText);
            Assert.True(contract.GlobalTun.IsUnknown);
        }
    }

    [Fact]
    public void Build_DefaultThreeTierPlan_UsesConfiguredAndActiveStatusesButKeepsGlobalTunUnknown()
    {
        AppLocalizer text = new(AppLanguage.English);
        DesktopRuntimeCarrierPlan plan = Plan(new ClientQuicStreamConfig());
        Assert.Equal(DesktopRuntimeCarrierMode.ThreeTier, plan.Mode);

        CarrierContractViewModel contract = CarrierContractPresentation.Build(text, plan, Active("streamcore"));

        CarrierStageItem streamCore = Stage(contract, "contract.stage.streamCore");
        CarrierStageItem fastTcp = Stage(contract, "contract.stage.fastTcp");
        CarrierStageItem tlsTcp = Stage(contract, "contract.stage.tlsTcp");
        Assert.True(streamCore.IsActive);
        Assert.False(streamCore.IsConfigured || streamCore.IsNeutral);
        Assert.Equal(text["contract.stage.state.active"], streamCore.Status);
        Assert.True(fastTcp.IsConfigured);
        Assert.False(fastTcp.IsActive || fastTcp.IsSkipped || fastTcp.IsNeutral);
        Assert.Equal(text["contract.stage.state.configured"], fastTcp.Status);
        Assert.True(tlsTcp.IsConfigured);
        Assert.Equal(text["contract.stage.state.configured"], tlsTcp.Status);
        Assert.Equal(text["common.unknown"], contract.GlobalTun.Status);
        Assert.True(contract.GlobalTun.IsUnknown);
        Assert.DoesNotContain("Active", contract.GlobalTun.Status, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Build_TlsTcpOnlyPlan_ConfiguresOnlyTlsTcp()
    {
        AppLocalizer text = new(AppLanguage.English);
        DesktopRuntimeCarrierPlan plan = Plan(new ClientQuicStreamConfig { Profile = QuicStreamProfile.TlsTcp });
        CarrierContractViewModel contract = CarrierContractPresentation.Build(text, plan, Active("tls-tcp"));

        Assert.Equal(text["contract.stage.state.notConfigured"], Stage(contract, "contract.stage.streamCore").Status);
        Assert.Equal(text["contract.stage.state.notConfigured"], Stage(contract, "contract.stage.fastTcp").Status);
        Assert.True(Stage(contract, "contract.stage.tlsTcp").IsActive);
        Assert.Equal(text["contract.stage.state.active"], Stage(contract, "contract.stage.tlsTcp").Status);
    }

    [Fact]
    public void Build_StreamCoreOnlyPlan_LeavesFastTcpAndTlsTcpUnconfigured()
    {
        AppLocalizer text = new(AppLanguage.English);
        DesktopRuntimeCarrierPlan plan = Plan(new ClientQuicStreamConfig { TcpFallback = false });
        CarrierContractViewModel contract = CarrierContractPresentation.Build(text, plan, null);

        Assert.True(Stage(contract, "contract.stage.streamCore").IsConfigured);
        Assert.Equal(text["contract.stage.state.notConfigured"], Stage(contract, "contract.stage.fastTcp").Status);
        Assert.Equal(text["contract.stage.state.notConfigured"], Stage(contract, "contract.stage.tlsTcp").Status);
    }

    [Fact]
    public void Build_KillSwitchPlan_MarksFastTcpSkippedButKeepsTlsFallbackConfigured()
    {
        AppLocalizer text = new(AppLanguage.English);
        DesktopRuntimeCarrierPlan plan = Plan(new ClientQuicStreamConfig
        {
            TcpFallback = true,
            FastTcpFallback = false,
            FastTcpRaw = new ClientFastTcpRawConfig(),
        });
        CarrierContractViewModel contract = CarrierContractPresentation.Build(text, plan, Active("streamcore"));

        CarrierStageItem fastTcp = Stage(contract, "contract.stage.fastTcp");
        Assert.True(fastTcp.IsSkipped);
        Assert.False(fastTcp.IsConfigured || fastTcp.IsActive);
        Assert.Equal(text["contract.stage.state.skipped"], fastTcp.Status);
        Assert.True(Stage(contract, "contract.stage.tlsTcp").IsConfigured);
        Assert.True(Stage(contract, "contract.stage.streamCore").IsActive);
    }

    [Fact]
    public void Build_RawOnlyPlan_ConfiguresFastTcpWithoutTlsFallback()
    {
        AppLocalizer text = new(AppLanguage.English);
        DesktopRuntimeCarrierPlan plan = Plan(new ClientQuicStreamConfig
        {
            TcpFallback = false,
            FastTcpRaw = new ClientFastTcpRawConfig(),
        });
        CarrierContractViewModel contract = CarrierContractPresentation.Build(text, plan, Active("fasttcp-raw"));

        Assert.True(Stage(contract, "contract.stage.streamCore").IsConfigured);
        Assert.True(Stage(contract, "contract.stage.fastTcp").IsActive);
        Assert.Equal(text["contract.stage.state.active"], Stage(contract, "contract.stage.fastTcp").Status);
        Assert.Equal(text["contract.stage.state.notConfigured"], Stage(contract, "contract.stage.tlsTcp").Status);
    }

    [Fact]
    public void Build_RecognizedActiveCarrierWithoutPlan_ActivatesOnlyThatStage()
    {
        AppLocalizer text = new(AppLanguage.English);
        CarrierContractViewModel contract = CarrierContractPresentation.Build(text, null, Active("fasttcp-raw"));

        Assert.True(Stage(contract, "contract.stage.fastTcp").IsActive);
        Assert.Equal(text["contract.stage.state.unknown"], Stage(contract, "contract.stage.streamCore").Status);
        Assert.Equal(text["contract.stage.state.unknown"], Stage(contract, "contract.stage.tlsTcp").Status);
    }

    [Fact]
    public void Build_RetiredPlanAndCarrier_StayNeutralWithoutExposingRetiredNames()
    {
        foreach (AppLanguage language in Enum.GetValues<AppLanguage>())
        {
            AppLocalizer text = new(language);
            DesktopRuntimeCarrierPlan legacy = Plan(new ClientQuicStreamConfig
            {
                Profile = QuicStreamProfile.Http3Exit,
                LookProfile = QuicStreamLookProfile.U2Look,
            });
            CarrierContractViewModel contract = CarrierContractPresentation.Build(text, legacy, Active("http3-exit"));

            Assert.All(contract.Stages, stage =>
            {
                Assert.True(stage.IsNeutral);
                Assert.False(stage.IsActive || stage.IsConfigured || stage.IsSkipped);
                Assert.Equal(text["contract.stage.state.unknown"], stage.Status);
            });
            string visible = string.Join(" ", new[]
            {
                contract.Eyebrow, contract.Title, contract.Note, contract.OrderLabel, contract.OrderValue, contract.StagesTitle,
                contract.GlobalTun.Title, contract.GlobalTun.Status, contract.GlobalTun.TargetLabel, contract.GlobalTun.TargetText,
                contract.GlobalTun.Detail, contract.GlobalTun.SourceLabel, contract.GlobalTun.SourceText,
            }.Concat(contract.Stages.SelectMany(stage => new[] { stage.Name, stage.Identifier, stage.Status, stage.TrafficLabel, stage.TrafficSummary })));
            Assert.DoesNotContain("http3", visible, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("HTTP/3", visible, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("u2Look", visible, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("lookProfile", visible, StringComparison.OrdinalIgnoreCase);
            Assert.True(contract.GlobalTun.IsUnknown);
        }
    }
}
