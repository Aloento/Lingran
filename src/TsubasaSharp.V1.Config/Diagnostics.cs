namespace TsubasaSharp.V1.Config;

/// <summary>
/// One validation diagnostic. <see cref="Code"/> is a stable machine code from
/// <see cref="ConfigErrorCodes"/> and also a localization key, <see cref="Path"/>
/// is a JSON-style path rooted at "$" (for example "$.listeners[0].port"), and
/// <see cref="Message"/> is a generic English fallback. None of these fields
/// ever contain a config value, an exception message, or a secret.
/// </summary>
public sealed record ConfigDiagnostic(string Code, string Path, string Message)
{
    public override string ToString() => $"{Code} at {Path}: {Message}";
}

/// <summary>
/// Result of parsing or validating a configuration document. A document is
/// available only when the document is valid; any diagnostic means failure.
/// </summary>
public sealed class ConfigResult<T> where T : class
{
    private ConfigResult(T? document, IReadOnlyList<ConfigDiagnostic> diagnostics)
    {
        Document = document;
        Diagnostics = diagnostics;
    }

    /// <summary>The validated document, or null when invalid.</summary>
    public T? Document { get; }

    /// <summary>All diagnostics, in deterministic document order. Empty when valid.</summary>
    public IReadOnlyList<ConfigDiagnostic> Diagnostics { get; }

    /// <summary>True only when there are no diagnostics and a document is available.</summary>
    public bool IsValid => Document is not null;

    /// <summary>Returns the document, or throws <see cref="ConfigValidationException"/>.</summary>
    public T GetDocumentOrThrow() =>
        Document ?? throw new ConfigValidationException(Diagnostics);

    internal static ConfigResult<T> Valid(T document) => new(document, Array.Empty<ConfigDiagnostic>());

    internal static ConfigResult<T> Invalid(IReadOnlyList<ConfigDiagnostic> diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        if (diagnostics.Count == 0)
        {
            throw new ArgumentException("An invalid result requires at least one diagnostic.", nameof(diagnostics));
        }

        return new ConfigResult<T>(null, diagnostics.ToArray());
    }
}

/// <summary>
/// Thrown by the serializer when a configuration object is invalid. Diagnostic
/// text is generated only from schema data and never includes input values.
/// </summary>
public sealed class ConfigValidationException : Exception
{
    public ConfigValidationException(IReadOnlyList<ConfigDiagnostic> diagnostics)
        : base(BuildMessage(diagnostics))
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        Diagnostics = diagnostics.ToArray();
    }

    public IReadOnlyList<ConfigDiagnostic> Diagnostics { get; }

    private static string BuildMessage(IReadOnlyList<ConfigDiagnostic> diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        if (diagnostics.Count == 0)
        {
            return "The configuration is invalid.";
        }

        return "The configuration is invalid: " + string.Join("; ", diagnostics.Select(static d => d.ToString()));
    }
}
