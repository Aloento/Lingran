using TsubasaSharp.V1.Desktop.Core.Infrastructure;
using TsubasaSharp.V1.Desktop.Core.Services;

namespace TsubasaSharp.V1.Desktop.Core.State;

/// <summary>The last successfully validated configuration summary, shared by the shell pages for this session.</summary>
public sealed class WorkspaceState : ObservableObject
{
    private ClientConfigSummary? _validatedSummary;
    private string? _redactedJson;

    /// <summary>The non-secret summary last accepted from the validation service.</summary>
    public ClientConfigSummary? ValidatedSummary => _validatedSummary;

    /// <summary>The core-redacted document belonging to <see cref="ValidatedSummary"/>.</summary>
    public string? RedactedJson => _redactedJson;

    /// <summary>Whether any configuration has passed validation in this session.</summary>
    public bool HasValidatedConfiguration => _validatedSummary is not null;

    /// <summary>Stores the outcome of a successful validation only.</summary>
    public void AcceptValidated(ClientConfigSummary summary, string redactedJson)
    {
        ArgumentNullException.ThrowIfNull(summary);
        ArgumentNullException.ThrowIfNull(redactedJson);
        _validatedSummary = summary;
        _redactedJson = redactedJson;
        OnPropertyChanged(nameof(ValidatedSummary));
        OnPropertyChanged(nameof(RedactedJson));
        OnPropertyChanged(nameof(HasValidatedConfiguration));
    }
}
