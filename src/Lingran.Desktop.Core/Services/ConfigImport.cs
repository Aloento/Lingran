using System.Text;
using Lingran.Config;

namespace Lingran.Desktop.Core.Services;

/// <summary>Stable, local-only failures from an import source or import input check.</summary>
public enum ConfigImportSourceError
{
    None,
    Cancelled,
    Unavailable,
    EmptyClipboard,
    EmptyInput,
    TooLarge,
    NotUtf8,
    NotFound,
    AccessDenied,
    IoError,
    Generic,
}

/// <summary>Bounded text read from a file picker or the clipboard; never persists or applies anything.</summary>
public sealed record ConfigImportDocument(
    bool IsSuccess,
    string? Text,
    string? FileName,
    ConfigImportSourceError Error)
{
    /// <summary>Creates a successful import read.</summary>
    public static ConfigImportDocument Ok(string text, string? fileName) =>
        new(true, text, fileName, ConfigImportSourceError.None);

    /// <summary>Creates a failed import read.</summary>
    public static ConfigImportDocument Fail(ConfigImportSourceError error) =>
        new(false, null, null, error);

    /// <summary>Represents a user-cancelled picker or clipboard request.</summary>
    public static ConfigImportDocument Cancelled { get; } = Fail(ConfigImportSourceError.Cancelled);
}

/// <summary>Platform port for choosing a JSON document and reading clipboard text.</summary>
public interface IConfigImportPlatform
{
    /// <summary>Opens the system file picker for one JSON file and reads it with the configuration size and UTF-8 limits.</summary>
    Task<ConfigImportDocument> PickJsonFileAsync(string dialogTitle, string filterName, CancellationToken cancellationToken = default);

    /// <summary>Reads text from the system clipboard without changing the editor.</summary>
    Task<ConfigImportDocument> ReadClipboardTextAsync(CancellationToken cancellationToken = default);
}

/// <summary>Import platform used when the host has no window or platform service available.</summary>
public sealed class UnavailableConfigImportPlatform : IConfigImportPlatform
{
    /// <summary>The shared unavailable platform instance.</summary>
    public static UnavailableConfigImportPlatform Instance { get; } = new();

    /// <inheritdoc />
    public Task<ConfigImportDocument> PickJsonFileAsync(string dialogTitle, string filterName, CancellationToken cancellationToken = default) =>
        Task.FromResult(ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable));

    /// <inheritdoc />
    public Task<ConfigImportDocument> ReadClipboardTextAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable));
}

/// <summary>Bounded strict-UTF-8 normalization shared by every desktop import source.</summary>
public static class ConfigImportText
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Strips a leading BOM, enforces the configuration size and strict UTF-8, and rejects blank input.</summary>
    public static ConfigImportSourceError Prepare(string? text, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
        {
            return ConfigImportSourceError.EmptyInput;
        }

        string candidate = text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return ConfigImportSourceError.EmptyInput;
        }

        try
        {
            if (StrictUtf8.GetByteCount(candidate) > ConfigLimits.MaxDocumentBytes)
            {
                return ConfigImportSourceError.TooLarge;
            }
        }
        catch (EncoderFallbackException)
        {
            return ConfigImportSourceError.NotUtf8;
        }

        normalized = candidate;
        return ConfigImportSourceError.None;
    }
}
