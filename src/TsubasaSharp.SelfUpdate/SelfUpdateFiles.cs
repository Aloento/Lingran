using System.Security.Cryptography;

namespace TsubasaSharp.SelfUpdate;

/// <summary>File primitives used by the self-update core: hashing, regular-file checks, fsync'd atomic writes.</summary>
internal static class SelfUpdateFiles
{
    public static readonly UnixFileMode PrivateFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    public static readonly UnixFileMode ExecutableFileMode =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
        UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    public static string Sha256Hex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static string Sha256Hex(Stream stream) => Convert.ToHexStringLower(SHA256.HashData(stream));

    /// <summary>Hash of a regular file, or null when it does not exist, is a link/directory, or cannot be read.</summary>
    public static string? TryHashFile(string path)
    {
        try
        {
            if (!IsRegularFile(path)) return null;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81_920, FileOptions.SequentialScan);
            return Sha256Hex(stream);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>True only for an existing regular file, not a directory, symbolic link or other reparse point.</summary>
    public static bool IsRegularFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            FileAttributes attributes = File.GetAttributes(path);
            const FileAttributes forbidden = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
            return (attributes & forbidden) == 0;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static bool DirectoryEntryExists(string path)
    {
        try
        {
            if (File.Exists(path) || Directory.Exists(path)) return true;
            FileAttributes attributes = File.GetAttributes(path);
            return attributes != (FileAttributes)(-1);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }

    public static void WriteBytesAtomic(string destinationPath, ReadOnlySpan<byte> content, UnixFileMode? nonWindowsMode = null)
    {
        string directory = Path.GetDirectoryName(destinationPath) ?? throw new InvalidOperationException("The destination has no parent directory.");
        Directory.CreateDirectory(directory);
        string tempPath = destinationPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
            if (nonWindowsMode.HasValue && !OperatingSystem.IsWindows()) File.SetUnixFileMode(tempPath, nonWindowsMode.Value);
            File.Move(tempPath, destinationPath, overwrite: true);
        }
        finally
        {
            TryDeleteFile(tempPath);
        }
    }

    public static void CopyFileAtomic(string sourcePath, string destinationPath, UnixFileMode? nonWindowsMode = null)
    {
        string directory = Path.GetDirectoryName(destinationPath) ?? throw new InvalidOperationException("The destination has no parent directory.");
        Directory.CreateDirectory(directory);
        string tempPath = destinationPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81_920, FileOptions.SequentialScan))
            using (var destination = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81_920, FileOptions.WriteThrough))
            {
                source.CopyTo(destination);
                destination.Flush(flushToDisk: true);
            }
            if (nonWindowsMode.HasValue && !OperatingSystem.IsWindows()) File.SetUnixFileMode(tempPath, nonWindowsMode.Value);
            File.Move(tempPath, destinationPath, overwrite: true);
        }
        finally
        {
            TryDeleteFile(tempPath);
        }
    }

    public static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public static void SetExecutable(string path)
    {
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, ExecutableFileMode);
    }
}
