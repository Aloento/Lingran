using System.ComponentModel;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;

namespace Lingran.Desktop.Tests;

public sealed class AppearanceStateTests
{
    [Fact]
    public void Defaults_to_system_and_raises_once_per_real_change()
    {
        AppearanceState state = new();
        Assert.Equal(AppThemePreference.System, state.Preference);

        List<AppThemePreference> seen = [];
        state.PreferenceChanged += (_, _) => seen.Add(state.Preference);

        state.SetPreference(AppThemePreference.Dark);
        state.SetPreference(AppThemePreference.Dark);
        state.Preference = AppThemePreference.Light;
        state.SetPreference(AppThemePreference.System);

        Assert.Equal([AppThemePreference.Dark, AppThemePreference.Light, AppThemePreference.System], seen);
        Assert.Equal(AppThemePreference.System, state.Preference);
    }

    [Fact]
    public void Reduced_motion_defaults_to_off_and_raises_only_when_the_value_changes()
    {
        AppearanceState state = new();
        Assert.False(state.ReduceMotion);

        List<bool> seen = [];
        state.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(AppearanceState.ReduceMotion)) seen.Add(state.ReduceMotion);
        };

        state.SetReduceMotion(true);
        state.ReduceMotion = true;
        state.SetReduceMotion(false);
        state.ReduceMotion = false;

        Assert.Equal([true, false], seen);
        Assert.False(state.ReduceMotion);
    }
}

public sealed class ShellAppearanceTests
{
    [Fact]
    public void Theme_commands_update_presentation_properties_in_place()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;

        Assert.True(viewModel.IsSystemTheme);
        Assert.False(viewModel.IsLightTheme);
        Assert.False(viewModel.IsDarkTheme);
        Assert.False(viewModel.IsHighContrastTheme);
        Assert.Equal(shell.Text["appearance.system"], viewModel.ThemeSystemText);
        Assert.Equal(shell.Text["appearance.light"], viewModel.ThemeLightText);
        Assert.Equal(shell.Text["appearance.dark"], viewModel.ThemeDarkText);
        Assert.Equal(shell.Text["appearance.highContrast"], viewModel.ThemeHighContrastText);

        List<string> changed = [];
        ((INotifyPropertyChanged)viewModel).PropertyChanged += (_, args) =>
        {
            if (args.PropertyName is not null) changed.Add(args.PropertyName);
        };

        viewModel.UseDarkThemeCommand.Execute(null);
        Assert.Equal(AppThemePreference.Dark, viewModel.Appearance.Preference);
        Assert.True(viewModel.IsDarkTheme);
        Assert.False(viewModel.IsSystemTheme);
        Assert.False(viewModel.IsLightTheme);
        Assert.False(viewModel.IsHighContrastTheme);
        Assert.Contains(nameof(MainWindowViewModel.IsDarkTheme), changed);
        Assert.Contains(nameof(MainWindowViewModel.IsSystemTheme), changed);
        Assert.Contains(nameof(MainWindowViewModel.IsLightTheme), changed);
        Assert.Contains(nameof(MainWindowViewModel.IsHighContrastTheme), changed);

        viewModel.UseLightThemeCommand.Execute(null);
        Assert.True(viewModel.IsLightTheme);
        Assert.False(viewModel.IsDarkTheme);

        viewModel.UseSystemThemeCommand.Execute(null);
        Assert.True(viewModel.IsSystemTheme);
        Assert.False(viewModel.IsLightTheme);

        viewModel.UseHighContrastThemeCommand.Execute(null);
        Assert.Equal(AppThemePreference.HighContrast, viewModel.Appearance.Preference);
        Assert.True(viewModel.IsHighContrastTheme);
        Assert.False(viewModel.IsSystemTheme);
        Assert.False(viewModel.IsLightTheme);
        Assert.False(viewModel.IsDarkTheme);
        Assert.Contains(nameof(MainWindowViewModel.IsHighContrastTheme), changed);

        viewModel.UseDarkThemeCommand.Execute(null);
        Assert.False(viewModel.IsHighContrastTheme);
        Assert.True(viewModel.IsDarkTheme);
    }

    [Fact]
    public void Radio_selection_properties_accept_accessibility_updates_without_changing_other_choices()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;
        List<string> changed = [];
        ((INotifyPropertyChanged)viewModel).PropertyChanged += (_, args) =>
        {
            if (args.PropertyName is not null) changed.Add(args.PropertyName);
        };

        viewModel.IsDarkTheme = true;
        Assert.Equal(AppThemePreference.Dark, viewModel.Appearance.Preference);
        Assert.True(viewModel.IsDarkTheme);
        Assert.False(viewModel.IsLightTheme);
        Assert.False(viewModel.IsSystemTheme);
        Assert.False(viewModel.IsHighContrastTheme);
        Assert.Contains(nameof(MainWindowViewModel.IsDarkTheme), changed);

        viewModel.IsDarkTheme = false;
        Assert.Equal(AppThemePreference.Dark, viewModel.Appearance.Preference);
        viewModel.IsLightTheme = true;
        Assert.Equal(AppThemePreference.Light, viewModel.Appearance.Preference);
        viewModel.IsSystemTheme = true;
        Assert.Equal(AppThemePreference.System, viewModel.Appearance.Preference);

        viewModel.IsHighContrastTheme = true;
        Assert.Equal(AppThemePreference.HighContrast, viewModel.Appearance.Preference);
        Assert.True(viewModel.IsHighContrastTheme);
        Assert.False(viewModel.IsSystemTheme);
        viewModel.IsHighContrastTheme = false;
        Assert.Equal(AppThemePreference.HighContrast, viewModel.Appearance.Preference);
    }

    [Fact]
    public void Theme_labels_follow_a_language_switch_in_place()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;

        viewModel.UseDarkThemeCommand.Execute(null);
        Assert.Equal("Dark", viewModel.ThemeDarkText);
        Assert.Equal("High contrast", viewModel.ThemeHighContrastText);
        Assert.Equal("Appearance", viewModel.AppearanceLabel);

        viewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal(AppLanguage.Chinese, shell.Text.Language);
        Assert.Equal(shell.Text["appearance.dark"], viewModel.ThemeDarkText);
        Assert.Equal(shell.Text["appearance.highContrast"], viewModel.ThemeHighContrastText);
        Assert.Equal(shell.Text["appearance.label"], viewModel.AppearanceLabel);
        Assert.Equal(shell.Text["shell.connection"], viewModel.ConnectionLabel);
        Assert.Equal(AppThemePreference.Dark, viewModel.Appearance.Preference);
    }

    [Fact]
    public void Page_header_description_is_the_long_form_and_tracks_language_and_selection()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;
        string[] roots = ["dashboard", "network", "nodes", "policy", "insights", "tools", "settings"];

        for (int index = 0; index < roots.Length; index++)
        {
            viewModel.SelectedItem = viewModel.NavigationItems[index];
            Assert.Equal(shell.Text["page." + roots[index] + ".description"], viewModel.CurrentPageDescription);
            Assert.Equal(shell.Text["nav." + roots[index] + ".description"], viewModel.CurrentDescription);
            Assert.Equal(viewModel.CurrentTitle, viewModel.SelectedItem?.Title);
        }

        viewModel.SelectedItem = viewModel.NavigationItems[3];
        viewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal(shell.Text["page.policy.description"], viewModel.CurrentPageDescription);
        Assert.Equal(shell.Text["nav.policy.description"], viewModel.CurrentDescription);
        Assert.Equal(shell.Text["nav.policy.description"], viewModel.SelectedItem?.Description);
    }

    [Fact]
    public void Narrow_windows_auto_collapse_navigation_and_manual_choices_are_respected()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;

        Assert.False(viewModel.IsNavCollapsed);
        Assert.True(viewModel.IsNavExpanded);
        Assert.Equal(276, viewModel.NavWidth);
        Assert.Equal(shell.Text["shell.nav.collapse"], viewModel.NavToggleText);

        viewModel.UpdateWindowWidth(1360);
        Assert.False(viewModel.IsNavCollapsed);

        viewModel.UpdateWindowWidth(980);
        Assert.True(viewModel.IsNavCollapsed);
        Assert.False(viewModel.IsNavExpanded);
        Assert.Equal(68, viewModel.NavWidth);
        Assert.Equal(shell.Text["shell.nav.expand"], viewModel.NavToggleText);

        viewModel.UpdateWindowWidth(1000);
        Assert.True(viewModel.IsNavCollapsed);

        viewModel.ToggleSidebarCommand.Execute(null);
        Assert.False(viewModel.IsNavCollapsed);
        Assert.Equal(276, viewModel.NavWidth);
        Assert.Equal(shell.Text["shell.nav.collapse"], viewModel.NavToggleText);

        viewModel.UpdateWindowWidth(1360);
        Assert.False(viewModel.IsNavCollapsed, "A manual expansion should survive widening the window.");

        viewModel.ToggleSidebarCommand.Execute(null);
        Assert.True(viewModel.IsNavCollapsed);
        viewModel.UpdateWindowWidth(980);
        viewModel.UpdateWindowWidth(1360);
        Assert.True(viewModel.IsNavCollapsed, "A manual collapse should survive resizing.");

        viewModel.ToggleSidebarCommand.Execute(null);
        viewModel.UpdateWindowWidth(980);
        Assert.True(viewModel.IsNavCollapsed, "Crossing below the compact threshold should collapse the navigation.");
        viewModel.UpdateWindowWidth(1360);
        Assert.False(viewModel.IsNavCollapsed, "An automatic collapse should be restored on widening.");

        viewModel.UpdateWindowWidth(980);
        viewModel.ToggleLanguageCommand.Execute(null);
        Assert.Equal(shell.Text["shell.nav.expand"], viewModel.NavToggleText);
    }

    [Fact]
    public void Settings_summary_empty_state_copy_is_localized()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        Assert.Equal(shell.Text["settings.summary.empty"], shell.ViewModel.Settings.SummaryEmpty);

        shell.ViewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal(shell.Text["settings.summary.empty"], shell.ViewModel.Settings.SummaryEmpty);
        Assert.False(string.IsNullOrWhiteSpace(shell.ViewModel.Settings.SummaryEmpty));
    }
}
