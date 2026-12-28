using System.Globalization;
using TsubasaSharp.V1.Desktop.Core.Composition;
using TsubasaSharp.V1.Desktop.Core.Infrastructure;
using TsubasaSharp.V1.Desktop.Core.Localization;
using TsubasaSharp.V1.Desktop.Core.State;

namespace TsubasaSharp.V1.Desktop.Core.ViewModels;

/// <summary>The shell window: seven-module navigation, language toggle and shared page instances.</summary>
public sealed class MainWindowViewModel : ObservableObject
{
    private static readonly AppSection[] Sections =
    [
        AppSection.Dashboard,
        AppSection.Network,
        AppSection.Nodes,
        AppSection.Policy,
        AppSection.Insights,
        AppSection.Tools,
        AppSection.Settings,
    ];

    private readonly AppLocalizer _text;
    private readonly NavigationService _navigation;
    private NavigationItemViewModel? _selectedItem;
    private Task? _initialization;

    /// <summary>Builds the shell and all page view models from injected services.</summary>
    public MainWindowViewModel(DesktopShellServices services)
    {
        ArgumentNullException.ThrowIfNull(services);
        _text = services.Text;
        _navigation = services.Navigation;

        Dashboard = new DashboardPageViewModel(_text, services.Workspace, _navigation);
        Network = new NetworkPageViewModel(_text, services.Workspace);
        Nodes = new NodesPageViewModel(_text, services.Snapshots, services.ImportPreview);
        Policy = new PolicyPageViewModel(_text, services.Workspace);
        Insights = new InsightsPageViewModel(_text);
        Tools = new ToolsPageViewModel(_text, services.DiagnosticStatus, services.DiagnosticMessages);
        Settings = new SettingsPageViewModel(
            _text, services.ConfigValidation, services.ConfigFiles, services.Workspace);

        NavigationItems = Sections
            .Select((section, index) => new NavigationItemViewModel(
                section,
                (index + 1).ToString("00", CultureInfo.InvariantCulture),
                PageFor(section),
                _text))
            .ToArray();
        _selectedItem = NavigationItems.First(item => item.Section == _navigation.CurrentSection);

        ToggleLanguageCommand = new RelayCommand(() => _text.ToggleLanguage());
        _navigation.CurrentSectionChanged += (_, _) => SyncSelectionFromNavigation();
        _text.LanguageChanged += OnLanguageChanged;
    }

    /// <summary>The seven modules in display order.</summary>
    public IReadOnlyList<NavigationItemViewModel> NavigationItems { get; }

    /// <summary>Top-level language switch.</summary>
    public RelayCommand ToggleLanguageCommand { get; }

    /// <summary>Dashboard page view model.</summary>
    public DashboardPageViewModel Dashboard { get; }

    /// <summary>Network page view model.</summary>
    public NetworkPageViewModel Network { get; }

    /// <summary>Nodes and snapshots page view model.</summary>
    public NodesPageViewModel Nodes { get; }

    /// <summary>Policy page view model.</summary>
    public PolicyPageViewModel Policy { get; }

    /// <summary>Insights page view model.</summary>
    public InsightsPageViewModel Insights { get; }

    /// <summary>Tools page view model.</summary>
    public ToolsPageViewModel Tools { get; }

    /// <summary>Settings page view model.</summary>
    public SettingsPageViewModel Settings { get; }

    /// <summary>The selected navigation entry; changing it navigates the shared service.</summary>
    public NavigationItemViewModel? SelectedItem
    {
        get => _selectedItem;
        set
        {
            if (ReferenceEquals(_selectedItem, value))
            {
                return;
            }

            _selectedItem = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(CurrentPage));
            OnPropertyChanged(nameof(CurrentTitle));
            OnPropertyChanged(nameof(CurrentDescription));
            if (value is not null)
            {
                _navigation.Navigate(value.Section);
            }
        }
    }

    /// <summary>The page view model content for the selected section.</summary>
    public object? CurrentPage => SelectedItem?.Page;

    /// <summary>Localized title for the top bar.</summary>
    public string CurrentTitle => SelectedItem?.Title ?? string.Empty;

    /// <summary>Localized description for the top bar.</summary>
    public string CurrentDescription => SelectedItem?.Description ?? string.Empty;

    /// <summary>Window title.</summary>
    public string WindowTitle => _text["app.windowTitle"];

    /// <summary>Product name.</summary>
    public string AppName => _text["app.name"];

    /// <summary>Short product tagline.</summary>
    public string Tagline => _text["app.tagline"];

    /// <summary>Stage label.</summary>
    public string StageText => _text["app.stage"];

    /// <summary>Local-only promise.</summary>
    public string LocalOnlyText => _text["app.localOnly"];

    /// <summary>Slice honesty note.</summary>
    public string SliceNote => _text["app.sliceNote"];

    /// <summary>Host-runtime absence banner.</summary>
    public string HostBanner => _text["app.hostBanner"];

    /// <summary>Navigation eyebrow label.</summary>
    public string ModulesLabel => _text["app.modules"];

    /// <summary>Accessible name for the module navigation list.</summary>
    public string NavigationListName => _text["a11y.navigation"];

    /// <summary>Footer honesty note.</summary>
    public string Footer => _text["app.footer"];

    /// <summary>Label for the language switch.</summary>
    public string LanguageToggleText => _text["language.toggle"];

    /// <summary>Starts the initial read-only snapshot load at most once.</summary>
    public Task InitializeAsync() => _initialization ??= Nodes.InitializeAsync();

    private object PageFor(AppSection section) => section switch
    {
        AppSection.Dashboard => Dashboard,
        AppSection.Network => Network,
        AppSection.Nodes => Nodes,
        AppSection.Policy => Policy,
        AppSection.Insights => Insights,
        AppSection.Tools => Tools,
        AppSection.Settings => Settings,
        _ => throw new ArgumentOutOfRangeException(nameof(section)),
    };

    private void SyncSelectionFromNavigation()
    {
        NavigationItemViewModel item = NavigationItems.First(entry => entry.Section == _navigation.CurrentSection);
        if (ReferenceEquals(_selectedItem, item))
        {
            return;
        }

        _selectedItem = item;
        OnPropertyChanged(nameof(SelectedItem));
        OnPropertyChanged(nameof(CurrentPage));
        OnPropertyChanged(nameof(CurrentTitle));
        OnPropertyChanged(nameof(CurrentDescription));
    }

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        foreach (NavigationItemViewModel item in NavigationItems)
        {
            item.NotifyLanguageChanged();
        }

        OnAllPropertiesChanged();
    }
}
