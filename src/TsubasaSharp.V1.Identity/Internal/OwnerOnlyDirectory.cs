using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace TsubasaSharp.V1.Identity;

/// <summary>Shares the owner-only directory preparation and atomic snapshot mechanics of the identity file stores.</summary>
internal sealed class OwnerOnlyDirectory
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> ProcessGates = new(
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(30);
    private readonly SemaphoreSlim _processGate;
    private readonly string _lockPath;

    public OwnerOnlyDirectory(string directoryPath, string lockFileName)
    {
        ArgumentNullException.ThrowIfNull(directoryPath);
        if (string.IsNullOrWhiteSpace(directoryPath) || string.IsNullOrWhiteSpace(lockFileName) || Path.GetFileName(lockFileName) != lockFileName)
        {
            throw new ArgumentException("A dedicated store directory and simple lock file name are required.", nameof(directoryPath));
        }

        string fullPath;
        try
        {
            fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("The store directory path is invalid.", nameof(directoryPath), exception);
        }

        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(fullPath) || (root is not null && string.Equals(
            Path.TrimEndingDirectorySeparator(root),
            fullPath,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)))
        {
            throw new ArgumentException("The store directory must be dedicated and must not be a filesystem root.", nameof(directoryPath));
        }

        DirectoryPath = fullPath;
        _lockPath = Path.Combine(fullPath, lockFileName);
        _processGate = ProcessGates.GetOrAdd(fullPath, static _ => new SemaphoreSlim(1, 1));
        PrepareDirectory();
        RestrictExistingFile(_lockPath);
    }

    public string DirectoryPath { get; }

    public byte[] ReadOrEmpty(string path)
    {
        try
        {
            return File.ReadAllBytes(path);
        }
        catch (FileNotFoundException)
        {
            return [];
        }
    }

    public void WriteAtomic(string destinationPath, ReadOnlySpan<byte> content, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string tempPath = Path.Combine(
            DirectoryPath,
            "." + Path.GetFileName(destinationPath) + "-" + Guid.NewGuid().ToString("N") + ".tmp");
        bool committed = false;
        try
        {
            FileStreamOptions options = new()
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
                Options = FileOptions.None,
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (FileStream stream = new(tempPath, options))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }

            if (OperatingSystem.IsWindows())
            {
                RestrictWindowsFile(tempPath);
            }
            else
            {
                RestrictUnixFile(tempPath);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(tempPath, destinationPath, overwrite: true);
            committed = true;
        }
        finally
        {
            if (!committed)
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    public void RestrictExistingFile(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            RestrictWindowsFile(path);
        }
        else
        {
            RestrictUnixFile(path);
        }
    }

    public async ValueTask<Lease> AcquireAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _processGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            FileStream lockStream = await OpenExclusiveLockAsync(cancellationToken).ConfigureAwait(false);
            return new Lease(_processGate, lockStream);
        }
        catch
        {
            _processGate.Release();
            throw;
        }
    }

    private async ValueTask<FileStream> OpenExclusiveLockAsync(CancellationToken cancellationToken)
    {
        long started = Stopwatch.GetTimestamp();
        TimeSpan retryDelay = TimeSpan.FromMilliseconds(10);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                FileStream stream = CreateLockStream();
                try
                {
                    if (!OperatingSystem.IsMacOS())
                    {
                        stream.Lock(0, 1);
                    }

                    if (!OperatingSystem.IsWindows())
                    {
                        RestrictUnixFile(_lockPath);
                    }

                    return stream;
                }
                catch
                {
                    stream.Dispose();
                    throw;
                }
            }
            catch (IOException exception)
            {
                TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
                if (elapsed >= LockTimeout)
                {
                    throw new TimeoutException("Timed out waiting for exclusive access to an identity store.", exception);
                }

                TimeSpan remaining = LockTimeout - elapsed;
                TimeSpan delay = retryDelay < remaining ? retryDelay : remaining;
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                }

                retryDelay = TimeSpan.FromMilliseconds(Math.Min(retryDelay.TotalMilliseconds * 2, 100));
            }
        }
    }

    private FileStream CreateLockStream()
    {
        FileStreamOptions options = new()
        {
            Mode = FileMode.OpenOrCreate,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = 1,
            Options = FileOptions.None,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(_lockPath, options);
    }

    private void PrepareDirectory()
    {
        if (File.Exists(DirectoryPath))
        {
            throw new IOException("The store path exists as a file; a dedicated directory is required.");
        }

        if (OperatingSystem.IsWindows())
        {
            PrepareWindowsDirectory();
        }
        else
        {
            PrepareUnixDirectory();
        }
    }

    [SupportedOSPlatform("windows")]
    private void PrepareWindowsDirectory()
    {
        DirectoryInfo info = new(DirectoryPath);
        if (!info.Exists)
        {
            FileSystemAclExtensions.Create(info, CreateWindowsDirectorySecurity());
        }
        else
        {
            FileSystemAclExtensions.SetAccessControl(info, CreateWindowsDirectorySecurity());
        }
    }

    [UnsupportedOSPlatform("windows")]
    private void PrepareUnixDirectory()
    {
        UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        if (!Directory.Exists(DirectoryPath))
        {
            Directory.CreateDirectory(DirectoryPath, mode);
        }

        File.SetUnixFileMode(DirectoryPath, mode);
        UnixFileMode actual = File.GetUnixFileMode(DirectoryPath);
        const UnixFileMode forbidden = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((actual & forbidden) != 0)
        {
            throw new IOException("The identity store directory permissions could not be restricted to the current user.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RestrictWindowsFile(string path)
        => FileSystemAclExtensions.SetAccessControl(new FileInfo(path), CreateWindowsFileSecurity());

    [UnsupportedOSPlatform("windows")]
    private static void RestrictUnixFile(string path)
        => File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity CreateWindowsDirectorySecurity()
    {
        DirectorySecurity security = new();
        ApplyWindowsSecurity(security, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        return security;
    }

    [SupportedOSPlatform("windows")]
    private static FileSecurity CreateWindowsFileSecurity()
    {
        FileSecurity security = new();
        ApplyWindowsSecurity(security, InheritanceFlags.None);
        return security;
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyWindowsSecurity(FileSystemSecurity security, InheritanceFlags inheritance)
    {
        SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("The current Windows user has no security identifier.");
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(currentUser);
        security.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
    }

    internal sealed class Lease(SemaphoreSlim gate, FileStream lockStream) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                lockStream.Dispose();
            }
            finally
            {
                gate.Release();
            }
        }
    }
}
