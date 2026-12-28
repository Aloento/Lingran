using TsubasaSharp.Desktop.Core.Infrastructure;

namespace TsubasaSharp.Desktop.Core.State;

/// <summary>The user's appearance preference. System follows the operating system theme.</summary>
public enum AppThemePreference
{
    System,
    Light,
    Dark,
}

/// <summary>Session-scoped appearance state shared by the shell and the window chrome.</summary>
public sealed class AppearanceState : ObservableObject
{
    private AppThemePreference _preference = AppThemePreference.System;

    /// <summary>Raised after the preference changes so the desktop host can apply the theme variant.</summary>
    public event EventHandler? PreferenceChanged;

    /// <summary>The selected appearance preference.</summary>
    public AppThemePreference Preference
    {
        get => _preference;
        set
        {
            if (!SetProperty(ref _preference, value))
            {
                return;
            }

            PreferenceChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    /// <summary>Selects the appearance preference.</summary>
    public void SetPreference(AppThemePreference preference) => Preference = preference;
}
