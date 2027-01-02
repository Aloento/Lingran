using Lingran.Config;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>One stage of the v1 three-carrier chain. Traffic items are the contract target, not a runtime capability claim.</summary>
public sealed record CarrierStageItem(
    string AutomationId,
    string Index,
    string Name,
    string Identifier,
    string Status,
    string TrafficLabel,
    string TrafficSummary,
    IReadOnlyList<string> TrafficItems,
    bool IsActive,
    bool IsConfigured,
    bool IsSkipped,
    bool IsNeutral);

/// <summary>Read-only global TUN projection. The runtime has no typed status field yet, so the state is always explicit Unknown.</summary>
public sealed record GlobalTunStatus(
    string Title,
    string Status,
    string TargetLabel,
    string TargetText,
    string Detail,
    string SourceLabel,
    string SourceText,
    bool IsUnknown);

/// <summary>Read-only v1 carrier contract projection bound to Dashboard, Network and Tools.</summary>
public sealed record CarrierContractViewModel(
    string Eyebrow,
    string Title,
    string Note,
    string OrderLabel,
    string OrderValue,
    string StagesTitle,
    IReadOnlyList<CarrierStageItem> Stages,
    GlobalTunStatus GlobalTun);

/// <summary>Builds the carrier contract only from the loaded runtime plan, the reported active carrier and the typed runtime models.</summary>
public static class CarrierContractPresentation

{
    private static readonly string[] TargetTraffic = ["TCP", "UDP", "PING"];

    /// <summary>Projects the three-carrier target and the current runtime state without inventing missing telemetry.</summary>
    public static CarrierContractViewModel Build(
        AppLocalizer text,
        DesktopRuntimeCarrierPlan? plan,
        DesktopRuntimeCarrier? active)
    {
        string activeName = active?.Name?.ToLowerInvariant() ?? string.Empty;
        bool planSupported = plan is not null && plan.Profile is QuicStreamProfile.StreamCore or QuicStreamProfile.TlsTcp;
        bool streamCoreActive = activeName == "streamcore";
        bool fastTcpActive = activeName == "fasttcp-raw";
        bool tlsTcpActive = activeName == "tls-tcp";

        bool streamCoreConfigured = planSupported && plan!.Profile == QuicStreamProfile.StreamCore;
        bool fastTcpConfigured = planSupported && plan!.FastTcpRawConfigured && !plan.FastTcpRawKillSwitch;
        bool fastTcpSkipped = planSupported && plan!.FastTcpRawConfigured && plan.FastTcpRawKillSwitch;
        bool tlsTcpConfigured = planSupported && (plan!.Profile == QuicStreamProfile.TlsTcp
            || (plan.Profile == QuicStreamProfile.StreamCore && plan.TcpFallbackEnabled));

        string trafficLabel = text["contract.stage.trafficLabel"];
        CarrierStageItem Stage(
            string automationId, string index, string name, string identifier,
            bool activeStage, bool configured, bool skipped)
        {
            (string key, bool isActive, bool isConfigured, bool isSkipped, bool isNeutral) state = activeStage
                ? ("contract.stage.state.active", true, false, false, false)
                : plan is null || !planSupported
                    ? ("contract.stage.state.unknown", false, false, false, true)
                    : skipped
                        ? ("contract.stage.state.skipped", false, false, true, false)
                        : configured
                            ? ("contract.stage.state.configured", false, true, false, false)
                            : ("contract.stage.state.notConfigured", false, false, false, true);

            return new CarrierStageItem(
                automationId,
                index,
                name,
                identifier,
                text[state.key],
                trafficLabel,
                string.Join(" · ", TargetTraffic),
                TargetTraffic,
                state.isActive,
                state.isConfigured,
                state.isSkipped,
                state.isNeutral);
        }

        // TODO(ui-3c): Replace this explicit Unknown placeholder with the real global TUN state once Desktop.Runtime exposes a typed status field.
        // This UI layer must not infer Running from the FastTCP raw capture path or from a tun configuration section.
        var globalTun = new GlobalTunStatus(
            text["contract.tun.title"],
            text["common.unknown"],
            text["contract.tun.targetLabel"],
            text["contract.tun.target"],
            text["contract.tun.detail"],
            text["contract.tun.sourceLabel"],
            text["contract.tun.source"],
            true);

        return new CarrierContractViewModel(
            text["contract.eyebrow"],
            text["contract.title"],
            text["contract.note"],
            text["contract.orderLabel"],
            "StreamCore → FastTCP → TLS-TCP",
            text["contract.stagesTitle"],
            [
                Stage("contract.stage.streamCore", "01", "StreamCore", "streamcore", streamCoreActive, streamCoreConfigured, false),
                Stage("contract.stage.fastTcp", "02", "FastTCP", "fasttcp-raw", fastTcpActive, fastTcpConfigured, fastTcpSkipped),
                Stage("contract.stage.tlsTcp", "03", "TLS-TCP", "tls-tcp", tlsTcpActive, tlsTcpConfigured, false),
            ],
            globalTun);
    }
}
