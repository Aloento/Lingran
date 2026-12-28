using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Desktop.Core.Localization;

/// <summary>Localized names for enum values and small formatting helpers.</summary>
public static class EnumText
{
    /// <summary>Localized enabled/disabled text.</summary>
    public static string Enabled(AppLocalizer text, bool value) =>
        text[value ? "common.enabled" : "common.disabled"];

    /// <summary>Localized selector name.</summary>
    public static string ForSelector(AppLocalizer text, ExitSelectorKind selector) => selector switch
    {
        ExitSelectorKind.Auto => text["enum.selector.auto"],
        ExitSelectorKind.Smart => text["enum.selector.smart"],
        ExitSelectorKind.Manual => text["enum.selector.manual"],
        ExitSelectorKind.Failover => text["enum.selector.failover"],
        ExitSelectorKind.LoadBalance => text["enum.selector.loadBalance"],
        _ => selector.ToString(),
    };

    /// <summary>Localized TUN mode name.</summary>
    public static string ForTunMode(AppLocalizer text, TunMode mode) => mode switch
    {
        TunMode.Disabled => text["enum.tun.disabled"],
        TunMode.Split => text["enum.tun.split"],
        TunMode.Full => text["enum.tun.full"],
        _ => mode.ToString(),
    };

    /// <summary>Localized DNS mode name.</summary>
    public static string ForDnsMode(AppLocalizer text, DnsMode mode) => mode switch
    {
        DnsMode.System => text["enum.dns.system"],
        DnsMode.Custom => text["enum.dns.custom"],
        _ => mode.ToString(),
    };

    /// <summary>Localized LAN-share authentication name.</summary>
    public static string ForLanAuthentication(AppLocalizer text, LanShareAuthentication mode) => mode switch
    {
        LanShareAuthentication.Required => text["enum.lan.required"],
        LanShareAuthentication.None => text["enum.lan.none"],
        _ => mode.ToString(),
    };

    /// <summary>Joins identifiers for compact display, or returns an em dash when empty.</summary>
    public static string JoinOrDash(IEnumerable<string> values)
    {
        string joined = string.Join(", ", values);
        return joined.Length == 0 ? "—" : joined;
    }
}
