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
    /// <summary>Formats a runtime carrier kind name for display, preserving the legacy QUIC-STREAM/1 name.</summary>
    public static string FormatName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return "—";
        }

        return name.ToLowerInvariant() switch
        {
            "quic-stream" => "QUIC-STREAM/1",
            "streamcore-v1" => "StreamCoreV1",
            "tls-tcp-t1" => "T1/TLS-TCP",
            "fasttcp-raw" => "FastTCP raw",
            "http3-exit" => "HTTP/3 exit",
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
        DesktopRuntimeCarrierMode.StreamCoreOnly => "carrier.mode.streamCoreOnly",
        DesktopRuntimeCarrierMode.TlsTcpOnly => "carrier.mode.tlsTcp",
        DesktopRuntimeCarrierMode.Http3Exit => "carrier.mode.http3Exit",
        DesktopRuntimeCarrierMode.ThreeTier => "carrier.mode.threeTier",
        DesktopRuntimeCarrierMode.FastTcpRawOnly => "carrier.mode.fastTcpRawOnly",
        _ => "carrier.mode.streamCoreT1",
    }];

    /// <summary>Whether the configured plan applies a T1/TLS-TCP flow window.</summary>
    public static bool UsesTlsTcpFlowWindow(DesktopRuntimeCarrierPlan plan) =>
        plan.Profile == QuicStreamProfile.TlsTcpV1 || plan.TcpFallbackEnabled;

    /// <summary>Localized state of the configured tcpFallback value.</summary>
    public static string TcpFallbackState(AppLocalizer text, DesktopRuntimeCarrierPlan plan)
    {
        if (plan.Profile != QuicStreamProfile.StreamCoreV1)
        {
            return text["carrier.fallback.notApplicable"];
        }

        return plan.TcpFallback switch
        {
            null => text["carrier.fallback.defaultEnabled"],
            true => text["carrier.fallback.enabled"],
            false => text["carrier.fallback.disabled"],
        };
    }

    /// <summary>One-line carrier mode with the TLS backend or look profile when relevant.</summary>
    public static string Compact(AppLocalizer text, DesktopRuntimeCarrierPlan plan)
    {
        string mode = ModeName(text, plan.Mode);
        if (plan.Profile == QuicStreamProfile.StreamCoreV1)
        {
            return text.Format("carrier.plan.compactTls", mode, EnumText.ForTlsBackend(text, plan.TlsBackend));
        }

        return plan.Profile == QuicStreamProfile.Http3Exit && plan.LookProfile != QuicStreamLookProfile.Default
            ? text.Format("carrier.plan.compactLook", mode, EnumText.ForLookProfile(text, plan.LookProfile))
            : mode;
    }

    /// <summary>All non-secret plan lines for cards: mode, profile, TCP fallback, window and raw FastTCP status.</summary>
    public static IReadOnlyList<string> PlanLines(AppLocalizer text, DesktopRuntimeCarrierPlan plan)
    {
        var lines = new List<string>
        {
            text.Format("carrier.plan.mode", ModeName(text, plan.Mode)),
            text.Format("carrier.plan.profile", EnumText.ForCarrierProfile(text, plan.Profile), EnumText.ForTlsBackend(text, plan.TlsBackend)),
        };
        if (plan.Profile == QuicStreamProfile.Http3Exit)
        {
            lines.Add(text.Format("carrier.plan.lookProfile", EnumText.ForLookProfile(text, plan.LookProfile)));
        }

        lines.Add(text.Format("carrier.plan.tcpFallback", TcpFallbackState(text, plan)));
        if (UsesTlsTcpFlowWindow(plan))
        {
            lines.Add(text.Format("carrier.plan.window", plan.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture)));
        }

        if (!plan.FastTcpRawConfigured)
        {
            lines.Add(text["carrier.plan.fastTcpAbsent"]);
        }
        else
        {
            string port = plan.FastTcpRawServerPort is { } value
                ? value.ToString(CultureInfo.InvariantCulture)
                : text["carrier.plan.serverPortDefault"];
            lines.Add(text.Format("carrier.plan.fastTcpConfigured",
                EnumText.ForFastTcpProtocolProfile(text, plan.FastTcpRawProtocolProfile ?? FastTcpRawProtocolProfile.Default),
                port, plan.AdmissionKeyEnvironment ?? "—"));
            lines.Add(text["carrier.plan.admissionKeyNote"]);
            if (plan.FastTcpRawKillSwitch)
            {
                lines.Add(text.Format("carrier.plan.killSwitch", ModeName(text, plan.Mode)));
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
            DesktopRuntimeCarrierMode.StreamCoreWithT1Fallback => kind switch
            {
                CarrierKind.StreamCore => true,
                CarrierKind.TlsTcp => false,
                _ => null,
            },
            DesktopRuntimeCarrierMode.StreamCoreOnly => kind == CarrierKind.StreamCore ? true : null,
            DesktopRuntimeCarrierMode.TlsTcpOnly => kind == CarrierKind.TlsTcp ? true : null,
            DesktopRuntimeCarrierMode.Http3Exit => kind == CarrierKind.Http3 ? true : null,
            DesktopRuntimeCarrierMode.FastTcpRawOnly => kind == CarrierKind.FastTcpRaw ? true : null,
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
        Http3,
    }

    private static CarrierKind Kind(string? name) => name?.ToLowerInvariant() switch
    {
        "quic-stream" or "streamcore-v1" => CarrierKind.StreamCore,
        "tls-tcp-t1" => CarrierKind.TlsTcp,
        "fasttcp-raw" => CarrierKind.FastTcpRaw,
        "http3-exit" => CarrierKind.Http3,
        _ => CarrierKind.Unknown,
    };
}