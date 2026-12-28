namespace TsubasaSharp.V1.Desktop.Core.State;

/// <summary>The seven top-level modules of the desktop shell's navigation skeleton.</summary>
public enum AppSection
{
    Dashboard,
    Network,
    Nodes,
    Policy,
    Insights,
    Tools,
    Settings,
}

/// <summary>Holds the selected top-level module so any page can request navigation.</summary>
public sealed class NavigationService
{
    private AppSection _currentSection = AppSection.Dashboard;

    /// <summary>The currently selected section.</summary>
    public AppSection CurrentSection => _currentSection;

    /// <summary>Raised after the section changed.</summary>
    public event EventHandler? CurrentSectionChanged;

    /// <summary>Selects a section and notifies the shell view model.</summary>
    public void Navigate(AppSection section)
    {
        if (_currentSection == section)
        {
            return;
        }

        _currentSection = section;
        CurrentSectionChanged?.Invoke(this, EventArgs.Empty);
    }
}
