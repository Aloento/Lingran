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
        Appearance = new AppearanceState();

        Dashboard = new DashboardPageViewModel(_text, services.Workspace, _navigation, Runtime, Appearance);
        Network = new NetworkPageViewModel(_text, services.Workspace, _navigation, Runtime, Appearance);
        Nodes = new NodesPageViewModel(_text, services.Snapshots, services.ImportPreview, Runtime, services.Dispatcher);
        Policy = new PolicyPageViewModel(_text, services.Workspace, Runtime, services.Dispatcher);
        Insights = new InsightsPageViewModel(_text, Runtime);
        Tools = new ToolsPageViewModel(_text, services.DiagnosticStatus, services.DiagnosticMessages, Runtime, services.Dispatcher);
        Settings = new SettingsPageViewModel(
            _text, services.ConfigValidation, services.ConfigFiles, services.Workspace, Runtime, Appearance, services.ImportPlatform);

        NavigationItems = Sections
            .Select((section, index) => new NavigationItemViewModel(
                section,
                (index + 1).ToString("00", CultureInfo.InvariantCulture),
                PageFor(section),
                _text))
            .ToArray();
        _selectedItem = NavigationItems.First(item => item.Section == _navigation.CurrentSection);

        Appearance.PreferenceChanged += (_, _) => OnAppearanceChanged();
        Appearance.PropertyChanged += (_, args) =>
        {
            if (string.IsNullOrEmpty(args.PropertyName) || args.PropertyName == nameof(AppearanceState.ReduceMotion))
            {
                OnMotionChanged();
            }
        };
        ToggleLanguageCommand = new RelayCommand(() => _text.ToggleLanguage());
        ToggleSidebarCommand = new RelayCommand(ToggleSidebar);
        UseSystemThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.System));
        UseLightThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.Light));
        UseDarkThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.Dark));
        UseHighContrastThemeCommand = new RelayCommand(() => Appearance.SetPreference(AppThemePreference.HighContrast));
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
                OnPropertyChanged(nameof(ConnectionStatusAccessibleText));
                OnPropertyChanged(nameof(IsRuntimeConnected));
                OnPropertyChanged(nameof(IsRuntimeBusy));
                OnPropertyChanged(nameof(IsRuntimeFailed));
                OnPropertyChanged(nameof(IsRuntimeIdle));
                OnPropertyChanged(nameof(ShowShortcutsHint));
                OnPropertyChanged(nameof(ShowBusyAnimation));
                OnPropertyChanged(nameof(ShowBusyStatic));
                OnPropertyChanged(nameof(TunSignalText));
                OnPropertyChanged(nameof(DnsSignalText));
                OnPropertyChanged(nameof(RuleSetSignalText));
                OnPropertyChanged(nameof(IsTunSignalActive));
                OnPropertyChanged(nameof(IsTunSignalWarning));
                OnPropertyChanged(nameof(IsTunSignalNeutral));
                OnPropertyChanged(nameof(IsDnsSignalProtected));
                OnPropertyChanged(nameof(IsDnsSignalWarning));
                OnPropertyChanged(nameof(IsDnsSignalNeutral));
                OnPropertyChanged(nameof(IsRuleSetSignalActive));
                OnPropertyChanged(nameof(IsRuleSetSignalWarning));
                OnPropertyChanged(nameof(IsRuleSetSignalNeutral));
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

    /// <summary>Use the high-contrast appearance.</summary>
    public RelayCommand UseHighContrastThemeCommand { get; }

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

    /// <summary>Scope note.</summary>
    public string SliceNote => _text["app.sliceNote"];

    /// <summary>Host-runtime absence banner.</summary>
    public string HostBanner => _text["app.hostBanner"];

    /// <summary>Navigation eyebrow label.</summary>
    public string ModulesLabel => _text["app.modules"];

    /// <summary>Accessible name for the module navigation list.</summary>
    public string NavigationListName => _text["a11y.navigation"];

    /// <summary>Footer note.</summary>
    public string Footer => _text["app.footer"];

    /// <summary>Label for the language switch.</summary>
    public string LanguageToggleText => _text["language.toggle"];

    /// <summary>Accessible description for the language switch.</summary>
    public string LanguageToggleHint => _text["a11y.switchLanguage"];

    /// <summary>Label above the connection state pill.</summary>
    public string ConnectionLabel => _text["shell.connection"];

    /// <summary>Connection state shown in the global status area.</summary>
    public string ConnectionStateText => Runtime.StateText;

    /// <summary>Combined accessible label for the global status pill.</summary>
    public string ConnectionStatusAccessibleText => ConnectionLabel + ": " + ConnectionStateText;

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
    public bool ShowShortcutsHint => !Runtime.IsBusy && _compactWindow != true;

    /// <summary>Whether the animated busy indicator should be shown.</summary>
    public bool ShowBusyAnimation => Runtime.IsBusy && !Appearance.ReduceMotion;

    /// <summary>Whether the static busy explanation should be shown instead of animation.</summary>
    public bool ShowBusyStatic => Runtime.IsBusy && Appearance.ReduceMotion;

    /// <summary>Whether the session-scoped reduced-motion preference is on.</summary>
    public bool ReduceMotion => Appearance.ReduceMotion;

    /// <summary>Explanation shown in the command bar when motion is reduced mid-operation.</summary>
    public string ReducedMotionNote => _text["shell.busyReduced"];

    /// <summary>Label for the always-available runtime refresh command.</summary>
    public string RefreshText => _text["shell.refresh"];

    /// <summary>Tooltip and accessible hint for the connect command.</summary>
    public string ConnectTooltip => _text["shell.connect.tooltip"];

    /// <summary>Tooltip and accessible hint for the disconnect command.</summary>
    public string DisconnectTooltip => _text["shell.disconnect.tooltip"];

    /// <summary>Tooltip and accessible hint for the cancel command.</summary>
    public string CancelTooltip => _text["shell.cancel.tooltip"];

    /// <summary>Tooltip and accessible hint for the refresh command.</summary>
    public string RefreshTooltip => _text["shell.refresh.tooltip"];

    /// <summary>Accessible name for the protection signal strip.</summary>
    public string SignalsLabel => _text["shell.signals"];

    /// <summary>Label of the TUN signal chip.</summary>
    public string TunSignalLabel => _text["shell.signal.tun.label"];

    /// <summary>Label of the DNS signal chip.</summary>
    public string DnsSignalLabel => _text["shell.signal.dns.label"];

    /// <summary>Label of the rule-set signal chip.</summary>
    public string RuleSetSignalLabel => _text["shell.signal.rules.label"];

    /// <summary>Compact live TUN state from the shared runtime.</summary>
    public string TunSignalText => Runtime.TunSignalText;

    /// <summary>Compact live DNS mode/Fake-IP state from the shared runtime.</summary>
    public string DnsSignalText => Runtime.DnsSignalText;

    /// <summary>Compact rule-set bundle/update state from the shared runtime.</summary>
    public string RuleSetSignalText => Runtime.RuleSetSignalText;

    /// <summary>Whether TUN is active for the current connection.</summary>
    public bool IsTunSignalActive => Runtime.IsTunSignalActive;

    /// <summary>Whether TUN is expected but not running.</summary>
    public bool IsTunSignalWarning => Runtime.IsTunSignalWarning;

    /// <summary>Whether TUN is off or not configured.</summary>
    public bool IsTunSignalNeutral => !IsTunSignalActive && !IsTunSignalWarning;

    /// <summary>Whether DNS protection is verified active.</summary>
    public bool IsDnsSignalProtected => Runtime.IsDnsSignalProtected;

    /// <summary>Whether DNS status reports a fault or inactive takeover.</summary>
    public bool IsDnsSignalWarning => Runtime.IsDnsSignalWarning;

    /// <summary>Whether DNS has no active takeover or fault signal.</summary>
    public bool IsDnsSignalNeutral => !IsDnsSignalProtected && !IsDnsSignalWarning;

    /// <summary>Whether an active rule-set bundle is loaded.</summary>
    public bool IsRuleSetSignalActive => Runtime.IsRuleSetSignalActive;

    /// <summary>Whether a rule-set update or hot switch reported an error.</summary>
    public bool IsRuleSetSignalWarning => Runtime.IsRuleSetSignalWarning;

    /// <summary>Whether rule sets use the built-in catalog or no configuration is loaded.</summary>
    public bool IsRuleSetSignalNeutral => !IsRuleSetSignalActive && !IsRuleSetSignalWarning;

    /// <summary>Group label for the appearance selector.</summary>
    public string AppearanceLabel => _text["appearance.label"];

    /// <summary>Follow-system appearance label.</summary>
    public string ThemeSystemText => _text["appearance.system"];

    /// <summary>Light appearance label.</summary>
    public string ThemeLightText => _text["appearance.light"];

    /// <summary>Dark appearance label.</summary>
    public string ThemeDarkText => _text["appearance.dark"];

    /// <summary>High-contrast appearance label.</summary>
    public string ThemeHighContrastText => _text["appearance.highContrast"];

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

    /// <summary>Whether the high-contrast appearance is selected. Assigning true selects it.</summary>
    public bool IsHighContrastTheme
    {
        get => Appearance.Preference == AppThemePreference.HighContrast;
        set
        {
            if (value) Appearance.SetPreference(AppThemePreference.HighContrast);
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
        OnPropertyChanged(nameof(ShowShortcutsHint));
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
        OnPropertyChanged(nameof(IsHighContrastTheme));
    }

    private void OnMotionChanged()
    {
        OnPropertyChanged(nameof(ReduceMotion));
        OnPropertyChanged(nameof(ShowBusyAnimation));
        OnPropertyChanged(nameof(ShowBusyStatic));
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
