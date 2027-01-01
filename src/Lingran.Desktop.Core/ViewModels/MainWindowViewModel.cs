using System.Globalization;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.State;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>The shell window: seven-module navigation, language and appearance controls and shared page instances.</summary>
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
    private bool _isNavCollapsed;
    private bool _navAutoCollapsed;
    private bool? _compactWindow;

    /// <summary>Builds the shell and all page view models from injected services.</summary>
    public MainWindowViewModel(DesktopShellServices services)
    {
        ArgumentNullException.ThrowIfNull(services);
        _text = services.Text;
        _navigation = services.Navigation;
        Runtime = services.Runtime ?? throw new ArgumentException("A desktop shell requires a runtime session.", nameof(services));

        Dashboard = new DashboardPageViewModel(_text, services.Workspace, _navigation, Runtime);
        Network = new NetworkPageViewModel(_text, services.Workspace, _navigation, Runtime);
        Nodes = new NodesPageViewModel(_text, services.Snapshots, services.ImportPreview, Runtime, services.Dispatcher);
        Policy = new PolicyPageViewModel(_text, services.Workspace, Runtime, services.Dispatcher);
        Insights = new InsightsPageViewModel(_text);
        Tools = new ToolsPageViewModel(_text, services.DiagnosticStatus, services.DiagnosticMessages, Runtime, services.Dispatcher);
        Settings = new SettingsPageViewModel(
            _text, services.ConfigValidation, services.ConfigFiles, services.Workspace, Runtime);

        NavigationItems = Sections
            .Select((section, index) => new NavigationItemViewModel(
                section,
                (index + 1).ToString("00", CultureInfo.InvariantCulture),
                PageFor(section),
                _text))
            .ToArray();
        _selectedItem = NavigationItems.First(item => item.Section == _navigation.CurrentSection);

        Appearance = new AppearanceState();
        Appearance.PreferenceChanged += (_, _) => OnAppearanceChanged();
        ToggleLanguageCommand = new RelayCommand(() => _text.ToggleLanguage());
        ToggleSidebarCommand = new RelayCommand(ToggleSidebar);
        UseSystemThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.System));
        UseLightThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.Light));
        UseDarkThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.Dark));
        NavigateCommand = new ParameterizedRelayCommand(ExecuteNavigation);
        RefreshRuntimeCommand = new RelayCommand(() => Runtime.Tick());
        _navigation.CurrentSectionChanged += (_, _) => SyncSelectionFromNavigation();
        _text.LanguageChanged += OnLanguageChanged;
        Runtime.PropertyChanged += (_, args) =>
        {
            if (string.IsNullOrEmpty(args.PropertyName)
                || args.PropertyName == nameof(RuntimeSessionViewModel.StateText)
                || args.PropertyName == nameof(RuntimeSessionViewModel.Snapshot))
            {
                OnPropertyChanged(nameof(ConnectionStateText));
                OnPropertyChanged(nameof(IsRuntimeConnected));
                OnPropertyChanged(nameof(IsRuntimeBusy));
                OnPropertyChanged(nameof(IsRuntimeFailed));
                OnPropertyChanged(nameof(IsRuntimeIdle));
                OnPropertyChanged(nameof(ShowShortcutsHint));
            }
        };
    }

    /// <summary>The shared desktop runtime session and its real lifecycle commands.</summary>
    public RuntimeSessionViewModel Runtime { get; }

    /// <summary>The seven modules in display order.</summary>
    public IReadOnlyList<NavigationItemViewModel> NavigationItems { get; }

    /// <summary>Top-level language switch.</summary>
    public RelayCommand ToggleLanguageCommand { get; }

    /// <summary>Collapses or expands the navigation pane.</summary>
    public RelayCommand ToggleSidebarCommand { get; }

    /// <summary>Follow the operating system appearance.</summary>
    public RelayCommand UseSystemThemeCommand { get; }

    /// <summary>Use the light appearance.</summary>
    public RelayCommand UseLightThemeCommand { get; }

    /// <summary>Use the dark appearance.</summary>
    public RelayCommand UseDarkThemeCommand { get; }

    /// <summary>Navigates to a module by section name or <see cref="AppSection"/> value; used by keyboard shortcuts.</summary>
    public ParameterizedRelayCommand NavigateCommand { get; }

    /// <summary>Reads the current host status once and refreshes uptime; bound to F5.</summary>
    public RelayCommand RefreshRuntimeCommand { get; }

    /// <summary>Session-scoped appearance preference; the desktop host applies it to the window.</summary>
    public AppearanceState Appearance { get; }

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
            OnPropertyChanged(nameof(CurrentPageDescription));
            if (value is not null)
            {
                _navigation.Navigate(value.Section);
            }
        }
    }

    /// <summary>The page view model content for the selected section.</summary>
    public object? CurrentPage => SelectedItem?.Page;

    /// <summary>Localized title for the page header.</summary>
    public string CurrentTitle => SelectedItem?.Title ?? string.Empty;

    /// <summary>Localized one-line description for the navigation entry.</summary>
    public string CurrentDescription => SelectedItem?.Description ?? string.Empty;

    /// <summary>Localized description for the page header.</summary>
    public string CurrentPageDescription => SelectedItem?.PageDescription ?? string.Empty;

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

    /// <summary>Honest scope note.</summary>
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

    /// <summary>Accessible description for the language switch.</summary>
    public string LanguageToggleHint => _text["a11y.switchLanguage"];

    /// <summary>Label above the connection state pill.</summary>
    public string ConnectionLabel => _text["shell.connection"];

    /// <summary>Connection state shown in the global status area.</summary>
    public string ConnectionStateText => Runtime.StateText;

    /// <summary>Whether the runtime is connected, used for the global status indicator.</summary>
    public bool IsRuntimeConnected => Runtime.IsConnected;

    /// <summary>Whether the runtime is loading, connecting or disconnecting.</summary>
    public bool IsRuntimeBusy => Runtime.IsBusy;

    /// <summary>Whether the runtime reports an error, used for the global status indicator.</summary>
    public bool IsRuntimeFailed => Runtime.IsFailed;

    /// <summary>Whether the runtime is idle without an error, used for the global status indicator.</summary>
    public bool IsRuntimeIdle => Runtime.IsIdle;

    /// <summary>Accessible name for the shell runtime command bar.</summary>
    public string RuntimeCommandsLabel => _text["shell.commands"];

    /// <summary>Keyboard shortcut reminder shown at the end of the command bar.</summary>
    public string ShortcutsHint => _text["shell.shortcuts"];

    /// <summary>Hides the shortcut reminder while a progress indicator needs the room.</summary>
    public bool ShowShortcutsHint => !Runtime.IsBusy;

    /// <summary>Group label for the appearance selector.</summary>
    public string AppearanceLabel => _text["appearance.label"];

    /// <summary>Follow-system appearance label.</summary>
    public string ThemeSystemText => _text["appearance.system"];

    /// <summary>Light appearance label.</summary>
    public string ThemeLightText => _text["appearance.light"];

    /// <summary>Dark appearance label.</summary>
    public string ThemeDarkText => _text["appearance.dark"];

    /// <summary>Whether appearance follows the operating system. Assigning true selects it.</summary>
    public bool IsSystemTheme
    {
        get => Appearance.Preference == AppThemePreference.System;
        set
        {
            if (value) Appearance.SetPreference(AppThemePreference.System);
        }
    }

    /// <summary>Whether the light appearance is selected. Assigning true selects it.</summary>
    public bool IsLightTheme
    {
        get => Appearance.Preference == AppThemePreference.Light;
        set
        {
            if (value) Appearance.SetPreference(AppThemePreference.Light);
        }
    }

    /// <summary>Whether the dark appearance is selected. Assigning true selects it.</summary>
    public bool IsDarkTheme
    {
        get => Appearance.Preference == AppThemePreference.Dark;
        set
        {
            if (value) Appearance.SetPreference(AppThemePreference.Dark);
        }
    }

    /// <summary>Whether the navigation pane is collapsed to icons.</summary>
    public bool IsNavCollapsed => _isNavCollapsed;

    /// <summary>Inverse of <see cref="IsNavCollapsed"/> for the full navigation template.</summary>
    public bool IsNavExpanded => !_isNavCollapsed;

    /// <summary>Width of the navigation pane in device-independent pixels.</summary>
    public double NavWidth => _isNavCollapsed ? 68 : 276;

    /// <summary>Accessible name and tooltip for the navigation toggle.</summary>
    public string NavToggleText => _text[_isNavCollapsed ? "shell.nav.expand" : "shell.nav.collapse"];

    /// <summary>Starts the initial read-only snapshot load at most once.</summary>
    public Task InitializeAsync() => _initialization ??= InitializePagesAsync();

    private async Task InitializePagesAsync()
    {
        await Nodes.InitializeAsync().ConfigureAwait(true);
        await Policy.InitializeAsync().ConfigureAwait(true);
    }

    /// <summary>Lets the window collapse the navigation pane automatically at narrow widths.</summary>
    public void UpdateWindowWidth(double width)
    {
        bool compact = width < 1120;
        if (_compactWindow == compact)
        {
            return;
        }

        _compactWindow = compact;
        if (compact)
        {
            if (!_isNavCollapsed)
            {
                _navAutoCollapsed = true;
                SetNavCollapsed(true);
            }
        }
        else if (_navAutoCollapsed)
        {
            _navAutoCollapsed = false;
            SetNavCollapsed(false);
        }
    }

    private void ToggleSidebar()
    {
        _navAutoCollapsed = false;
        SetNavCollapsed(!_isNavCollapsed);
    }

    private void SetNavCollapsed(bool collapsed)
    {
        if (_isNavCollapsed == collapsed)
        {
            return;
        }

        _isNavCollapsed = collapsed;
        OnPropertyChanged(nameof(IsNavCollapsed));
        OnPropertyChanged(nameof(IsNavExpanded));
        OnPropertyChanged(nameof(NavWidth));
        OnPropertyChanged(nameof(NavToggleText));
    }

    private void OnAppearanceChanged()
    {
        OnPropertyChanged(nameof(IsSystemTheme));
        OnPropertyChanged(nameof(IsLightTheme));
        OnPropertyChanged(nameof(IsDarkTheme));
    }

    private void ExecuteNavigation(object? parameter)
    {
        AppSection? target = parameter switch
        {
            AppSection section => section,
            string text when Enum.TryParse(text, ignoreCase: true, out AppSection section) => section,
            _ => null,
        };
        if (target is { } sectionTarget)
        {
            SelectedItem = NavigationItems.First(item => item.Section == sectionTarget);
        }
    }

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
        OnPropertyChanged(nameof(CurrentPageDescription));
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
