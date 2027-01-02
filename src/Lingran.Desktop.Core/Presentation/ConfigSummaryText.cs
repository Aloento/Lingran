using System.Globalization;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>Formats only fields of the non-secret configuration summary into localized text.</summary>
public static class ConfigSummaryText
{
    /// <summary>Formats the configured carrier plan (profile, TLS backend, fallback and opt-in raw status).</summary>
    public static string Carrier(AppLocalizer text, ClientConfigSummary summary) =>
        CarrierPresentation.PlanText(text, summary.Carrier);

    /// <summary>Formats the node and pool counts.</summary>
    public static string Nodes(AppLocalizer text, ClientConfigSummary summary) =>
        text.Format("settings.summary.nodes", summary.NodeCount, summary.PoolCount);

    /// <summary>Formats the default pool and declared rule-set identifiers.</summary>
    public static string Policy(AppLocalizer text, ClientConfigSummary summary) =>
        text.Format("settings.summary.policy", summary.DefaultPool, EnumText.JoinOrDash(summary.RuleSetIds));

    /// <summary>Formats the configured local-proxy endpoint.</summary>
    public static string LocalProxy(AppLocalizer text, ClientConfigSummary summary) =>
        text.Format("settings.summary.localProxy", summary.LocalProxyBind, summary.LocalProxyPort);

    /// <summary>Formats the configured TUN intent.</summary>
    public static string Tun(AppLocalizer text, ClientConfigSummary summary) =>
        text.Format("settings.summary.tun", EnumText.ForTunMode(text, summary.TunMode),
            EnumText.Enabled(text, summary.TunIncludeIpv6), EnumText.JoinOrDash(summary.TunRoutes));

    /// <summary>Formats the configured DNS intent.</summary>
    public static string Dns(AppLocalizer text, ClientConfigSummary summary) =>
        text.Format("settings.summary.dns", EnumText.ForDnsMode(text, summary.DnsMode),
            summary.DnsPoolCount, EnumText.Enabled(text, summary.FakeIpEnabled));

    /// <summary>Formats the configured system-proxy intent.</summary>
    public static string SystemProxy(AppLocalizer text, ClientConfigSummary summary) =>
        text.Format("settings.summary.systemProxy", EnumText.Enabled(text, summary.SystemProxyEnabled));

    /// <summary>Formats the configured LAN-sharing intent and limits.</summary>
    public static string Lan(AppLocalizer text, ClientConfigSummary summary)
    {
        string first = text.Format("settings.summary.lanSharing", EnumText.Enabled(text, summary.LanShareEnabled),
            summary.LanShareBind, summary.LanSharePort, EnumText.ForLanAuthentication(text, summary.LanAuthentication));
        string limit = summary.LanMaxBytesPerSecond is { } value
            ? value.ToString(CultureInfo.InvariantCulture)
            : text["common.unlimited"];
        string second = text.Format("settings.summary.lan2", EnumText.JoinOrDash(summary.LanAllowedSources),
            summary.LanMaxConnections, limit);
        return first + "\n" + second;
    }

    /// <summary>One line for every declared pool, including its members and optional manual node.</summary>
    public static IReadOnlyList<string> PoolLines(AppLocalizer text, ClientConfigSummary summary)
    {
        List<string> lines = new(summary.Pools.Count);
        foreach (ClientPoolSummary pool in summary.Pools)
        {
            string line = text.Format("settings.summary.pool", pool.Id,
                EnumText.ForSelector(text, pool.Selector), EnumText.JoinOrDash(pool.Members));
            if (pool.ManualNodeId is not null)
            {
                line = text.Format("settings.summary.poolManual", line, pool.ManualNodeId);
            }

            lines.Add(line);
        }

        return lines;
    }

    /// <summary>The body of the settings summary card, one line per fact.</summary>
    public static string SettingsSummaryBody(AppLocalizer text, ClientConfigSummary summary)
    {
        List<string> lines =
        [
            Carrier(text, summary),
            Nodes(text, summary),
            Policy(text, summary),
            LocalProxy(text, summary),
            Tun(text, summary),
            Dns(text, summary),
            SystemProxy(text, summary),
            Lan(text, summary),
        ];
        lines.AddRange(PoolLines(text, summary));
        return string.Join("\n", lines);
    }

    /// <summary>Network cards for configured endpoints and non-runtime intent.</summary>
    public static IReadOnlyList<TextSection> NetworkSections(AppLocalizer text, ClientConfigSummary summary) =>
    [
        new TextSection(text["network.carrier.title"], Carrier(text, summary)),
        new TextSection(text["network.localProxy.title"],
            text.Format("network.localProxy.line", summary.LocalProxyBind, summary.LocalProxyPort)),
        new TextSection(text["network.lan.title"], Lan(text, summary)),
        new TextSection(text["network.tun.title"],
            text.Format("network.tun.line", EnumText.ForTunMode(text, summary.TunMode),
                EnumText.Enabled(text, summary.TunIncludeIpv6), EnumText.JoinOrDash(summary.TunRoutes))),
        new TextSection(text["network.dns.title"],
            text.Format("network.dns.line", EnumText.ForDnsMode(text, summary.DnsMode),
                summary.DnsPoolCount, EnumText.Enabled(text, summary.FakeIpEnabled))),
        new TextSection(text["network.systemProxy.title"],
            text.Format("network.systemProxy.line", EnumText.Enabled(text, summary.SystemProxyEnabled))),
    ];

    /// <summary>One detailed card per declared exit pool.</summary>
    public static IReadOnlyList<TextSection> PoolSections(AppLocalizer text, ClientConfigSummary summary) =>
        summary.Pools.Select(pool => new TextSection(pool.Id, PoolBody(text, pool))).ToArray();

    private static string PoolBody(AppLocalizer text, ClientPoolSummary pool)
    {
        List<string> lines =
        [
            text.Format("network.pool.selector", EnumText.ForSelector(text, pool.Selector)),
            text.Format("network.pool.members", EnumText.JoinOrDash(pool.Members)),
        ];
        if (pool.ManualNodeId is not null)
        {
            lines.Add(text.Format("network.pool.manual", pool.ManualNodeId));
        }

        return string.Join("\n", lines);
    }
}
