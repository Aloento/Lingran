using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Presentation;

namespace TsubasaSharp.Desktop.Core.ViewModels;

/// <summary>Insights page: only the names of missing measurement sources, never fabricated measurements.</summary>
public sealed class InsightsPageViewModel : PageViewModel
{
    /// <summary>Creates the insights page.</summary>
    public InsightsPageViewModel(AppLocalizer text) : base(text)
    {
    }

    /// <summary>Intro explaining that no local measurement source is attached.</summary>
    public string Intro => Text["insights.intro"];

    /// <summary>Short badge stating that no measurement source is attached yet.</summary>
    public string AwaitingText => Text["insights.awaiting"];

    /// <summary>Heading of the required-sources card.</summary>
    public string SourcesTitle => Text["insights.sources.title"];

    /// <summary>Each missing measurement source with its honest description.</summary>
    public IReadOnlyList<TextSection> Sources =>
    [
        new TextSection(Text["insights.live.title"], Text["insights.live.body"]),
        new TextSection(Text["insights.top.title"], Text["insights.top.body"]),
        new TextSection(Text["insights.latency.title"], Text["insights.latency.body"]),
        new TextSection(Text["insights.availability.title"], Text["insights.availability.body"]),
        new TextSection(Text["insights.logs.title"], Text["insights.logs.body"]),
    ];

    /// <summary>Local-first privacy reminder.</summary>
    public string Privacy => Text["insights.privacy"];

    /// <summary>Explicit statement that the page contains no simulated data.</summary>
    public string NoFake => Text["insights.noFake"];
}
