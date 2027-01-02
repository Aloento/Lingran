using System.Text;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using Lingran.Config;
using Lingran.Desktop.Core.Services;

namespace Lingran.Desktop.Services;

/// <summary>Avalonia TopLevel file-picker and clipboard adapter used by the settings import card.</summary>
public sealed class AvaloniaConfigImportPlatform : IConfigImportPlatform
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly Func<TopLevel?> _topLevel;
    private readonly IConfigFileSource _files = new LocalConfigFileSource();

    /// <summary>Creates the adapter over a lazily resolved desktop TopLevel.</summary>
    public AvaloniaConfigImportPlatform(Func<TopLevel?> topLevel)
    {
        _topLevel = topLevel ?? throw new ArgumentNullException(nameof(topLevel));
    }

    /// <inheritdoc />
    public async Task<ConfigImportDocument> PickJsonFileAsync(string dialogTitle, string filterName, CancellationToken cancellationToken = default)
    {
        TopLevel? topLevel = _topLevel();
        if (topLevel is null)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable);
        }

        IReadOnlyList<IStorageFile> files;
        try
        {
            files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = dialogTitle,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(filterName)
                    {
                        Patterns = new[] { "*.json" },
                        MimeTypes = new[] { "application/json" },
                    },
                },
            });
        }
        catch (OperationCanceledException)
        {
            return ConfigImportDocument.Cancelled;
        }
        catch (Exception)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable);
        }

        if (files.Count == 0)
        {
            return ConfigImportDocument.Cancelled;
        }

        IStorageFile file = files[0];
        string? localPath = file.TryGetLocalPath();
        if (!string.IsNullOrWhiteSpace(localPath))
        {
            ConfigFileReadResult read = await _files.ReadAsync(localPath, cancellationToken);
            if (read.IsSuccess)
            {
                return ConfigImportDocument.Ok(read.Text ?? string.Empty, read.FileName ?? file.Name);
            }

            if (read.Error != ConfigFileError.Unavailable)
            {
                return ConfigImportDocument.Fail(Map(read.Error));
            }
        }

        return await ReadStorageFileAsync(file, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<ConfigImportDocument> ReadClipboardTextAsync(CancellationToken cancellationToken = default)
    {
        TopLevel? topLevel = _topLevel();
        if (topLevel?.Clipboard is not { } clipboard)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable);
        }

        try
        {
            string? text = await clipboard.TryGetTextAsync();
            if (string.IsNullOrEmpty(text))
            {
                return ConfigImportDocument.Fail(ConfigImportSourceError.EmptyClipboard);
            }

            return ConfigImportDocument.Ok(text, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable);
        }
    }

    private static async Task<ConfigImportDocument> ReadStorageFileAsync(IStorageFile file, CancellationToken cancellationToken)
    {
        try
        {
            Stream? stream = await file.OpenReadAsync();
            if (stream is null)
            {
                return ConfigImportDocument.Fail(ConfigImportSourceError.NotFound);
            }

            await using (stream)
            {
                byte[] buffer = new byte[ConfigLimits.MaxDocumentBytes + 1];
                int read = 0;
                while (read < buffer.Length)
                {
                    int amount = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read), cancellationToken);
                    if (amount == 0)
                    {
                        break;
                    }

                    read += amount;
                }

                if (read > ConfigLimits.MaxDocumentBytes)
                {
                    return ConfigImportDocument.Fail(ConfigImportSourceError.TooLarge);
                }

                string text;
                try
                {
                    text = StrictUtf8.GetString(buffer, 0, read);
                }
                catch (DecoderFallbackException)
                {
                    return ConfigImportDocument.Fail(ConfigImportSourceError.NotUtf8);
                }

                if (text.Length > 0 && text[0] == '\uFEFF')
                {
                    text = text[1..];
                }

                return ConfigImportDocument.Ok(text, file.Name);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (UnauthorizedAccessException)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.AccessDenied);
        }
        catch (IOException)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.IoError);
        }
        catch (Exception)
        {
            return ConfigImportDocument.Fail(ConfigImportSourceError.Generic);
        }
    }

    private static ConfigImportSourceError Map(ConfigFileError error) => error switch
    {
        ConfigFileError.NotFound => ConfigImportSourceError.NotFound,
        ConfigFileError.AccessDenied => ConfigImportSourceError.AccessDenied,
        ConfigFileError.IoError => ConfigImportSourceError.IoError,
        ConfigFileError.TooLarge => ConfigImportSourceError.TooLarge,
        ConfigFileError.NotUtf8 => ConfigImportSourceError.NotUtf8,
        ConfigFileError.Unavailable => ConfigImportSourceError.Unavailable,
        _ => ConfigImportSourceError.Generic,
    };
}
