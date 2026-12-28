using TsubasaSharp.V1.Desktop.Core.Localization;
using TsubasaSharp.V1.Desktop.Core.Services;
using TsubasaSharp.V1.Diagnostics;

namespace TsubasaSharp.V1.Desktop.Core.ViewModels;

/// <summary>One diagnostic definition with its probe-registration indicator and localized text.</summary>
public sealed record ToolCheckViewModel(string Id, string Title, string Claim, string ProbeText, bool HasProbe);

/// <summary>A configuration or network group from the real diagnostic catalog.</summary>
public sealed record ToolGroupViewModel(string Title, string CountText, IReadOnlyList<ToolCheckViewModel> Checks);

/// <summary>Inspection-only diagnostic page. It lists the catalog and never runs a probe or engine.</summary>
public sealed class ToolsPageViewModel : PageViewModel
{
    private readonly DiagnosticStatusSnapshot _status;
    private readonly DiagnosticMessageCatalog _messages;

    /// <summary>Creates the tools page from a status snapshot and the existing bilingual message catalog.</summary>
    public ToolsPageViewModel(
        AppLocalizer text,
        IDiagnosticStatusService statusService,
        DiagnosticMessageCatalog messages)
        : base(text)
    {
        ArgumentNullException.ThrowIfNull(statusService);
        _messages = messages ?? throw new ArgumentNullException(nameof(messages));
        _status = statusService.GetStatus();
    }

    /// <summary>Catalog card heading.</summary>
    public string CatalogTitle => Text["tools.catalog.title"];

    /// <summary>Catalog card note.</summary>
    public string CatalogNote => Text["tools.catalog.note"];

    /// <summary>Localized definition count.</summary>
    public string StatsDefinitionsText => Text.Format("tools.stats.definitions", _status.DefinitionCount);

    /// <summary>Localized probe-registration count.</summary>
    public string StatsProbesText => Text.Format("tools.stats.probes", _status.ProbeCount);

    /// <summary>The engine availability disclaimer.</summary>
    public string StatsEngineText => Text["tools.stats.engine"];

    /// <summary>Legend heading.</summary>
    public string LegendTitle => Text["tools.legend.title"];

    /// <summary>Legend body explaining that unknown is not a pass.</summary>
    public string LegendBody => Text["tools.legend.body"];

    /// <summary>Two groups — configuration and network — from the real catalog.</summary>
    public IReadOnlyList<ToolGroupViewModel> Groups =>
    [
        BuildGroup("tools.group.configuration", DiagnosticCheckGroup.Configuration),
        BuildGroup("tools.group.network", DiagnosticCheckGroup.Network),
    ];

    private ToolGroupViewModel BuildGroup(string titleKey, DiagnosticCheckGroup group)
    {
        ToolCheckViewModel[] checks = _status.Checks
            .Where(check => check.Group == group)
            .Select(check => new ToolCheckViewModel(
                check.Id,
                LocalizeDefinitionText(check.TitleKey),
                LocalizeDefinitionText(check.ClaimKey),
                Text[check.HasProbe ? "tools.probe.present" : "tools.probe.none"],
                check.HasProbe))
            .ToArray();
        return new ToolGroupViewModel(Text[titleKey], Text.Format("tools.group.count", checks.Length), checks);
    }

    private string LocalizeDefinitionText(string key) => _messages.Get(Locale, key);

    private string Locale => Text.Language == AppLanguage.Chinese ? "zh-CN" : "en";
}
