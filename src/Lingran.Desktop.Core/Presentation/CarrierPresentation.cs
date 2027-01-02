using System.Globalization;
using Lingran.Config;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>One localized choice in a carrier settings selector.</summary>
public sealed record CarrierOption(string Key, string Label);

/// <summary>Shared, non-secret carrier formatting used by the shell pages and the runtime session.</summary>
public static class CarrierPresentation
{
    /// <summary>Formats a runtime carrier kind name for display.</summary>
    public static string FormatName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return "—";
        }

        return name.ToLowerInvariant() switch
        {
            "streamcore" => "StreamCore",
            "tls-tcp" => "TLS-TCP",
            "fasttcp-raw" => "FastTCP raw",
            _ => name,
        };
    }

    /// <summary>Formats a runtime TLS version label.</summary>
    public static string FormatTls(string? version) =>
        string.Equals(version, "tls1.3", StringComparison.OrdinalIgnoreCase) ? "TLS 1.3" : version ?? string.Empty;

    /// <summary>Formats the actual connected carrier, or an em dash when none is reported.</summary>
    public static string FormatActive(DesktopRuntimeCarrier? carrier) => carrier is null
        ? "—"
        : FormatName(carrier.Name) + " · " + FormatTls(carrier.TlsVersion);

    /// <summary>Localized name of an effective carrier mode.</summary>
    public static string ModeName(AppLocalizer text, DesktopRuntimeCarrierMode mode) => text[mode switch
    {
        DesktopRuntimeCarrierMode.TlsTcpOnly => "carrier.mode.tlsTcp",
        DesktopRuntimeCarrierMode.ThreeTier => "carrier.mode.threeTier",
        _ => "carrier.mode.streamCoreTlsTcp",
    }];

    /// <summary>Both current profiles transport flows over TLS-TCP, so the flow window applies to every valid plan.</summary>
    public static bool UsesTlsTcpFlowWindow(DesktopRuntimeCarrierPlan plan) => true;

    /// <summary>Localized state of the current fastTcpFallback switch.</summary>
    public static string FastTcpFallbackState(AppLocalizer text, DesktopRuntimeCarrierPlan plan)
    {
        if (plan.Profile != QuicStreamProfile.StreamCore)
        {
            return text["carrier.fastTcp.notApplicable"];
        }

        return plan.FastTcpFallback switch
        {
            null => text["carrier.fastTcp.default"],
            true => text["carrier.fastTcp.enabled"],
            false => text["carrier.fastTcp.killSwitch"],
        };
    }

    /// <summary>One-line carrier mode with the TLS backend when relevant.</summary>
    public static string Compact(AppLocalizer text, DesktopRuntimeCarrierPlan plan)
    {
        string mode = ModeName(text, plan.Mode);
        if (plan.Profile == QuicStreamProfile.StreamCore)
        {
            return text.Format("carrier.plan.compactTls", mode, EnumText.ForTlsBackend(text, plan.TlsBackend));
        }

        return mode;
    }

    /// <summary>All non-secret plan lines for cards: mode, profile, FastTCP kill switch, window and raw FastTCP status.</summary>
    public static IReadOnlyList<string> PlanLines(AppLocalizer text, DesktopRuntimeCarrierPlan plan)
    {
        var lines = new List<string>
        {
            text.Format("carrier.plan.mode", ModeName(text, plan.Mode)),
            text.Format("carrier.plan.profile", EnumText.ForCarrierProfile(text, plan.Profile), EnumText.ForTlsBackend(text, plan.TlsBackend)),
            text.Format("carrier.plan.fastTcpFallback", FastTcpFallbackState(text, plan)),
            text.Format("carrier.plan.window", plan.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture)),
        };

        if (!plan.FastTcpRawConfigured)
        {
            lines.Add(text["carrier.plan.fastTcpAbsent"]);
        }
        else
        {
            string port = plan.FastTcpRawServerPort is { } value
                ? value.ToString(CultureInfo.InvariantCulture)
                : text["carrier.plan.serverPortDefaultThreeTier"];
            lines.Add(text.Format("carrier.plan.fastTcpConfigured",
                EnumText.ForFastTcpProtocolProfile(text, plan.FastTcpRawProtocolProfile ?? FastTcpRawProtocolProfile.Default),
                port, plan.AdmissionKeyEnvironment ?? "—"));
            lines.Add(text["carrier.plan.admissionKeyNote"]);
            if (plan.FastTcpRawKillSwitch)
            {
                lines.Add(text["carrier.plan.killSwitch"]);
            }
        }

        return lines;
    }

    /// <summary>Renders the full carrier plan for binding to a text card.</summary>
    public static string PlanText(AppLocalizer text, DesktopRuntimeCarrierPlan plan) =>
        string.Join("\n", PlanLines(text, plan));

    /// <summary>Describes whether the observed carrier is the plan's primary path, a fallback tier or unexpected.</summary>
    public static string ObservedTier(AppLocalizer text, DesktopRuntimeCarrierPlan? plan, DesktopRuntimeCarrier? active)
    {
        if (active is null)
        {
            return text["carrier.active.awaiting"];
        }

        string display = FormatName(active.Name);
        if (plan is null)
        {
            return text.Format("carrier.active.unverified", display);
        }

        CarrierKind kind = Kind(active.Name);
        bool? primary = plan.Mode switch
        {
            DesktopRuntimeCarrierMode.StreamCoreWithTlsTcpFallback => kind switch
            {
                CarrierKind.StreamCore => true,
                CarrierKind.TlsTcp => false,
                _ => null,
            },
            DesktopRuntimeCarrierMode.TlsTcpOnly => kind == CarrierKind.TlsTcp ? true : null,
            DesktopRuntimeCarrierMode.ThreeTier => kind switch
            {
                CarrierKind.StreamCore => true,
                CarrierKind.FastTcpRaw or CarrierKind.TlsTcp => false,
                _ => null,
            },
            _ => null,
        };

        return primary switch
        {
            true => text["carrier.active.primary"],
            false => text.Format("carrier.active.fallback", display),
            null => text.Format("carrier.active.unverified", display),
        };
    }

    private enum CarrierKind
    {
        Unknown,
        StreamCore,
        TlsTcp,
        FastTcpRaw,
    }

    private static CarrierKind Kind(string? name) => name?.ToLowerInvariant() switch
    {
        "streamcore" => CarrierKind.StreamCore,
        "tls-tcp" => CarrierKind.TlsTcp,
        "fasttcp-raw" => CarrierKind.FastTcpRaw,
        _ => CarrierKind.Unknown,
    };
}
