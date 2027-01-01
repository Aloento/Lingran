using Lingran.Desktop.Core.Infrastructure;

namespace Lingran.Desktop.Core.State;

/// <summary>The user's appearance preference. System follows the operating system theme.</summary>
public enum AppThemePreference
{
    System,
    Light,
    Dark,
    HighContrast,
}

/// <summary>Session-scoped appearance and motion state shared by the shell and the window chrome.</summary>
public sealed class AppearanceState : ObservableObject
{
    private AppThemePreference _preference = AppThemePreference.System;
    private bool _reduceMotion;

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

    /// <summary>
    /// When true, animated busy indicators are replaced by static status text. The switch is
    /// session-scoped and changes only presentation; runtime work continues unchanged.
    /// </summary>
    public bool ReduceMotion
    {
        get => _reduceMotion;
        set => SetProperty(ref _reduceMotion, value);
    }

    /// <summary>Sets the reduced-motion preference.</summary>
    public void SetReduceMotion(bool value) => ReduceMotion = value;
}
