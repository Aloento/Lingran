using Lingran.Config;

namespace Lingran.Desktop.Core.Localization;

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

    /// <summary>Localized carrier profile name.</summary>
    public static string ForCarrierProfile(AppLocalizer text, QuicStreamProfile profile) => profile switch
    {
        QuicStreamProfile.StreamCoreV1 => text["enum.carrier.profile.streamCoreV1"],
        QuicStreamProfile.TlsTcpV1 => text["enum.carrier.profile.tlsTcpV1"],
        QuicStreamProfile.Http3Exit => text["enum.carrier.profile.http3Exit"],
        _ => profile.ToString(),
    };

    /// <summary>Localized StreamCoreV1 TLS backend name.</summary>
    public static string ForTlsBackend(AppLocalizer text, QuicStreamTlsBackend backend) => backend switch
    {
        QuicStreamTlsBackend.Auto => text["enum.carrier.tlsBackend.auto"],
        QuicStreamTlsBackend.Platform => text["enum.carrier.tlsBackend.platform"],
        QuicStreamTlsBackend.Portable => text["enum.carrier.tlsBackend.portable"],
        _ => backend.ToString(),
    };

    /// <summary>Localized HTTP/3 look profile name.</summary>
    public static string ForLookProfile(AppLocalizer text, QuicStreamLookProfile profile) => profile switch
    {
        QuicStreamLookProfile.Default => text["enum.carrier.lookProfile.default"],
        QuicStreamLookProfile.U2Look => text["enum.carrier.lookProfile.u2Look"],
        _ => profile.ToString(),
    };

    /// <summary>Localized FastTCP raw protocol profile name.</summary>
    public static string ForFastTcpProtocolProfile(AppLocalizer text, FastTcpRawProtocolProfile profile) => profile switch
    {
        FastTcpRawProtocolProfile.Default => text["enum.fastTcp.protocolProfile.default"],
        FastTcpRawProtocolProfile.LossyWan => text["enum.fastTcp.protocolProfile.lossyWan"],
        _ => profile.ToString(),
    };

    /// <summary>Joins identifiers for compact display, or returns an em dash when empty.</summary>
    public static string JoinOrDash(IEnumerable<string> values)
    {
        string joined = string.Join(", ", values);
        return joined.Length == 0 ? "—" : joined;
    }
}
