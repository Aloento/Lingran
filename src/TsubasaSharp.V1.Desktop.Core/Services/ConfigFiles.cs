using System.Security;
using System.Text;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Desktop.Core.Services;

/// <summary>Stable, local-only file read failures. The UI maps these to its own localized text.</summary>
public enum ConfigFileError
{
    None,
    EmptyPath,
    InvalidPath,
    NotFound,
    AccessDenied,
    IoError,
    TooLarge,
    NotUtf8,
    Unavailable,
    Generic,
}

/// <summary>A file read result carrying only text, a file name and a fixed error classification.</summary>
public sealed record ConfigFileReadResult(
    bool IsSuccess,
    string? Text,
    string? FileName,
    ConfigFileError Error)
{
    /// <summary>Creates a successful read result.</summary>
    public static ConfigFileReadResult Ok(string text, string fileName) =>
        new(true, text, fileName, ConfigFileError.None);

    /// <summary>Creates a failed read result.</summary>
    public static ConfigFileReadResult Fail(ConfigFileError error) =>
        new(false, null, null, error);
}

/// <summary>Port for reading a local configuration document selected by the user.</summary>
public interface IConfigFileSource
{
    /// <summary>Reads a bounded UTF-8 document without saving or applying it.</summary>
    Task<ConfigFileReadResult> ReadAsync(string? path, CancellationToken cancellationToken = default);
}

/// <summary>Reads at most one configuration-sized local file, with stable error classification.</summary>
public sealed class LocalConfigFileSource : IConfigFileSource
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <inheritdoc />
    public async Task<ConfigFileReadResult> ReadAsync(string? path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(path))
        {
            return ConfigFileReadResult.Fail(ConfigFileError.EmptyPath);
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.InvalidPath);
        }

        try
        {
            FileInfo info = new(fullPath);
            if (!info.Exists)
            {
                return ConfigFileReadResult.Fail(ConfigFileError.NotFound);
            }

            if (info.Length > ConfigLimits.MaxDocumentBytes)
            {
                return ConfigFileReadResult.Fail(ConfigFileError.TooLarge);
            }

            await using FileStream stream = new(
                fullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (stream.Length > ConfigLimits.MaxDocumentBytes)
            {
                return ConfigFileReadResult.Fail(ConfigFileError.TooLarge);
            }

            byte[] buffer = new byte[ConfigLimits.MaxDocumentBytes + 1];
            int read = 0;
            while (read < buffer.Length)
            {
                int amount = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read), cancellationToken)
                    .ConfigureAwait(false);
                if (amount == 0)
                {
                    break;
                }

                read += amount;
            }

            if (read > ConfigLimits.MaxDocumentBytes)
            {
                return ConfigFileReadResult.Fail(ConfigFileError.TooLarge);
            }

            string text;
            try
            {
                text = StrictUtf8.GetString(buffer, 0, read);
            }
            catch (DecoderFallbackException)
            {
                return ConfigFileReadResult.Fail(ConfigFileError.NotUtf8);
            }

            if (text.Length > 0 && text[0] == '\uFEFF')
            {
                text = text[1..];
            }

            return ConfigFileReadResult.Ok(text, info.Name);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (FileNotFoundException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.NotFound);
        }
        catch (DirectoryNotFoundException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.NotFound);
        }
        catch (UnauthorizedAccessException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.AccessDenied);
        }
        catch (SecurityException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.AccessDenied);
        }
        catch (PathTooLongException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.InvalidPath);
        }
        catch (ArgumentException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.InvalidPath);
        }
        catch (NotSupportedException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.InvalidPath);
        }
        catch (IOException)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.IoError);
        }
        catch (Exception)
        {
            return ConfigFileReadResult.Fail(ConfigFileError.Generic);
        }
    }
}

