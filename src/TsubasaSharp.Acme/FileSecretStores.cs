using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace TsubasaSharp.Acme;

/// <summary>
/// Current-user-only file primitives shared by the file stores. Directories are created as 0700
/// (POSIX) or with a protected current-user-only DACL (Windows); state files are created as 0600
/// (POSIX) or inherit the protected directory DACL. Every read re-validates permissions and fails
/// closed with <see cref="AcmeStateSecurityException"/> when group/other users can access state.
/// Writes go to a same-directory temporary file that is flushed to disk and then renamed over the
/// destination, so an interrupted write leaves the previous state intact. Directory fsync is not
/// performed (a power loss may still lose the most recent rename); this is documented in the README.
/// </summary>
internal static class AcmeSecureFile
{
    private const UnixFileMode ForbiddenUnixBits =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private const UnixFileMode PrivateFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    public static void EnsurePrivateDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (Directory.Exists(directory))
        {
            ValidatePrivateDirectory(directory);
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            CreateProtectedWindowsDirectory(directory);
        }
        else
        {
            Directory.CreateDirectory(directory, PrivateDirectoryMode);
            ValidatePrivateDirectory(directory);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CreateProtectedWindowsDirectory(string directory)
    {
        // A newly created directory inherits its parent's DACL until it is protected, so another
        // process could observe a half-created state directory. Build the directory under a
        // temporary sibling name, lock its DACL down there, then move it into place atomically.
        // Readers either see no directory at all or a fully protected one.
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        string? parent = Path.GetDirectoryName(full);
        string name = Path.GetFileName(full);
        if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(name))
        {
            Directory.CreateDirectory(full);
            ProtectWindowsDirectory(full);
            return;
        }

        string staging = Path.Combine(parent, "." + name + ".init-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            ProtectWindowsDirectory(staging);
            try
            {
                Directory.Move(staging, full);
                return;
            }
            catch (IOException) when (Directory.Exists(full))
            {
                // Another caller won the race and installed its own protected directory.
            }
        }
        finally
        {
            if (Directory.Exists(staging))
            {
                try
                {
                    Directory.Delete(staging, recursive: false);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        ValidatePrivateDirectory(full);
    }

    public static async ValueTask<byte[]?> ReadAsync(string directory, string fileName, int maxBytes, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(directory))
        {
            return null;
        }

        ValidatePrivateDirectory(directory);
        string path = Path.Combine(directory, fileName);
        if (!File.Exists(path))
        {
            return null;
        }

        ValidatePrivateFile(path);
        await using FileStream stream = new(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read | FileShare.Delete,
            8192,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        if (stream.Length > maxBytes)
        {
            throw AcmeSecretJson.Invalid(fileName, $"the file exceeds {maxBytes} bytes");
        }

        using MemoryStream buffer = new(capacity: (int)Math.Min(stream.Length, maxBytes));
        byte[] chunk = new byte[8192];
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                if (buffer.Length + read > maxBytes)
                {
                    throw AcmeSecretJson.Invalid(fileName, $"the file exceeds {maxBytes} bytes");
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
            if (buffer.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
            {
                CryptographicOperations.ZeroMemory(segment.AsSpan());
            }
        }
    }

    public static async ValueTask WriteAtomicAsync(string directory, string fileName, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
    {
        EnsurePrivateDirectory(directory);
        string target = Path.Combine(directory, fileName);
        string temporary = Path.Combine(directory, "." + fileName + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            FileStreamOptions options = new()
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 8192,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = PrivateFileMode;
            }

            await using (FileStream stream = new(temporary, options))
            {
                await stream.WriteAsync(content, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temporary, PrivateFileMode);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, target, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }
            }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
            {
                // Best effort: the destination was not touched and the temporary file contains no less protected data than the destination.
            }

            throw;
        }
    }

    public static ValueTask DeleteAsync(string directory, string fileName)
    {
        if (!Directory.Exists(directory))
        {
            return ValueTask.CompletedTask;
        }

        ValidatePrivateDirectory(directory);
        File.Delete(Path.Combine(directory, fileName));
        return ValueTask.CompletedTask;
    }

    internal static void ValidateUnixDirectoryMode(UnixFileMode mode)
    {
        if ((mode & ForbiddenUnixBits) != 0)
        {
            throw new AcmeStateSecurityException("The ACME state directory is accessible to group or other users; restrict it to its owner with chmod 700.");
        }

        if ((mode & PrivateDirectoryMode) != PrivateDirectoryMode)
        {
            throw new AcmeStateSecurityException("The ACME state directory must be readable, writable and searchable by its owner (chmod 700).");
        }
    }

    internal static void ValidateUnixFileMode(UnixFileMode mode)
    {
        if ((mode & ForbiddenUnixBits) != 0)
        {
            throw new AcmeStateSecurityException("An ACME state file is accessible to group or other users; restrict it to its owner with chmod 600.");
        }

        if ((mode & UnixFileMode.UserRead) == 0)
        {
            throw new AcmeStateSecurityException("An ACME state file is not readable by its owner.");
        }
    }

    private static void ValidatePrivateDirectory(string directory)
    {
        if (!Directory.Exists(directory))
        {
            throw new AcmeStateException("The ACME state directory no longer exists.");
        }

        if (OperatingSystem.IsWindows())
        {
            ValidateWindowsDirectory(directory);
            return;
        }

        ValidateUnixDirectoryMode(File.GetUnixFileMode(directory));
    }

    private static void ValidatePrivateFile(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            ValidateWindowsFile(path);
            return;
        }

        ValidateUnixFileMode(File.GetUnixFileMode(path));
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier GetCurrentWindowsUser()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new AcmeStateSecurityException("The current Windows user could not be determined for ACME state protection.");
    }

    [SupportedOSPlatform("windows")]
    private static void ProtectWindowsDirectory(string directory)
    {
        SecurityIdentifier user = GetCurrentWindowsUser();
        DirectoryInfo info = new(directory);
        DirectorySecurity security = new();
        // The creating user is already the owner. Setting the owner explicitly needs WRITE_OWNER, which
        // restricted service accounts may not hold, so only the protected DACL is written here.
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            user,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(security);
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateWindowsDirectory(string directory)
    {
        SecurityIdentifier user = GetCurrentWindowsUser();
        DirectoryInfo info = new(directory);
        DirectorySecurity security = info.GetAccessControl(AccessControlSections.Access);
        if (!security.AreAccessRulesProtected)
        {
            throw new AcmeStateSecurityException("The ACME state directory inherits permissions; disable inheritance and grant access only to the current user.");
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is not SecurityIdentifier sid || !sid.Equals(user))
            {
                throw new AcmeStateSecurityException("The ACME state directory grants access to a principal other than the current user; restrict its ACL to the current user only.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateWindowsFile(string path)
    {
        SecurityIdentifier user = GetCurrentWindowsUser();
        FileInfo info = new(path);
        FileSecurity security = info.GetAccessControl(AccessControlSections.Access);
        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is not SecurityIdentifier sid || !sid.Equals(user))
            {
                throw new AcmeStateSecurityException("An ACME state file grants access to a principal other than the current user; restrict its ACL to the current user only.");
            }
        }
    }
}

/// <summary>
/// File-backed ACME account key store. The state directory must be dedicated to the current user
/// (0700/POSIX or a protected current-user-only DACL on Windows); files are 0600/current-user-only.
/// GetOrCreateAsync serializes generation in-process and across processes with an exclusive lock
/// file, re-reads after taking the lock and never overwrites an existing or corrupt key file.
/// </summary>
public sealed class FileAccountKeyStore : IAccountKeyStore, IDisposable
{
    public const string FileName = "account-key.json";
    public const string LockFileName = "account-key.lock";
    private const int MaxFileBytes = 64 * 1024;
    private readonly string _directory;
    private readonly TimeSpan _lockTimeout;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public FileAccountKeyStore(string stateDirectory, TimeSpan? lockTimeout = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        _directory = Path.GetFullPath(stateDirectory);
        _lockTimeout = lockTimeout ?? TimeSpan.FromSeconds(10);
        if (_lockTimeout <= TimeSpan.Zero || _lockTimeout == Timeout.InfiniteTimeSpan || _lockTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(lockTimeout), "Lock timeout must be positive, finite and at most five minutes.");
        }
    }

    public string StateDirectory => _directory;

    public string KeyFilePath => Path.Combine(_directory, FileName);

    public ValueTask<bool> ExistsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(File.Exists(KeyFilePath));
    }

    public async ValueTask<AcmeAccountKey?> LoadAsync(CancellationToken cancellationToken = default)
    {
        byte[]? bytes = await AcmeSecureFile.ReadAsync(_directory, FileName, MaxFileBytes, cancellationToken).ConfigureAwait(false);
        if (bytes is null)
        {
            return null;
        }

        try
        {
            if (bytes.Length == 0)
            {
                throw AcmeSecretJson.Invalid(FileName, "the file is empty");
            }

            AcmeAccountKeyDocument document = AcmeSecretJson.Deserialize<AcmeAccountKeyDocument>(bytes, FileName);
            AcmeSecretStateValidation.ValidateAccountKeyDocument(document);
            byte[] pkcs8 = AcmeSecretStateValidation.DecodePkcs8(document.PrivateKeyPkcs8Base64, FileName, "account private key");
            AcmeAccountKey? key = null;
            try
            {
                try
                {
                    key = AcmeAccountKey.ImportPkcs8(pkcs8);
                }
                catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException or InvalidOperationException)
                {
                    throw AcmeSecretJson.Invalid(FileName, "the private key could not be imported as an ES256 account key", ex);
                }

                if (!string.Equals(key.Thumbprint, document.Thumbprint, StringComparison.Ordinal))
                {
                    key.Dispose();
                    throw AcmeSecretJson.Invalid(FileName, "the stored thumbprint does not match the private key");
                }

                AcmeAccountKey loaded = key;
                key = null;
                return loaded;
            }
            finally
            {
                key?.Dispose();
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public async ValueTask<AcmeAccountKey> GetOrCreateAsync(Func<AcmeAccountKey> keyFactory, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyFactory);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            AcmeAccountKey? existing = await LoadAsync(cancellationToken).ConfigureAwait(false);
            if (existing is not null)
            {
                return existing;
            }

            AcmeSecureFile.EnsurePrivateDirectory(_directory);
            string lockPath = Path.Combine(_directory, LockFileName);
            FileStream lockStream = await AcquireLockAsync(lockPath, cancellationToken).ConfigureAwait(false);
            try
            {
                // Another process may have generated the key while this one waited for the lock.
                existing = await LoadAsync(cancellationToken).ConfigureAwait(false);
                if (existing is not null)
                {
                    return existing;
                }

                AcmeAccountKey created = keyFactory() ?? throw new InvalidOperationException("The account key factory returned null.");
                byte[]? pkcs8 = null;
                try
                {
                    pkcs8 = created.ExportPkcs8();
                    AcmeAccountKeyDocument document = new()
                    {
                        Version = 1,
                        Algorithm = "ES256",
                        PrivateKeyPkcs8Base64 = Convert.ToBase64String(pkcs8),
                        Thumbprint = created.Thumbprint,
                        CreatedAt = DateTimeOffset.UtcNow,
                    };
                    byte[] bytes = AcmeSecretJson.SerializeToUtf8Bytes(document);
                    try
                    {
                        await AcmeSecureFile.WriteAtomicAsync(_directory, FileName, bytes, cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(bytes);
                    }

                    return created;
                }
                catch
                {
                    created.Dispose();
                    throw;
                }
                finally
                {
                    if (pkcs8 is not null)
                    {
                        CryptographicOperations.ZeroMemory(pkcs8);
                    }
                }
            }
            finally
            {
                lockStream.Dispose();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();

    private async ValueTask<FileStream> AcquireLockAsync(string lockPath, CancellationToken cancellationToken)
    {
        long started = Stopwatch.GetTimestamp();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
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

                FileStream stream = new(lockPath, options);
                try
                {
                    if (!OperatingSystem.IsWindows())
                    {
                        File.SetUnixFileMode(lockPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    }

                    return stream;
                }
                catch
                {
                    stream.Dispose();
                    throw;
                }
            }
            catch (IOException ex)
            {
                if (Stopwatch.GetElapsedTime(started) >= _lockTimeout)
                {
                    throw new AcmeStateLockTimeoutException($"Timed out after {_lockTimeout.TotalSeconds:0.###}s waiting for the account key lock; another process may be generating or loading the ACME account key.", ex);
                }

                await Task.Delay(TimeSpan.FromMilliseconds(25), cancellationToken).ConfigureAwait(false);
            }
        }
    }
}

/// <summary>File-backed store for the single pending ACME order. Saves are atomic; a corrupt file is reported, never discarded or overwritten.</summary>
public sealed class FilePendingOrderStore : IOrderStore
{
    public const string FileName = AcmeSecretStateValidation.OrderFileName;
    private const int MaxFileBytes = 256 * 1024;
    private readonly string _directory;

    public FilePendingOrderStore(string stateDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        _directory = Path.GetFullPath(stateDirectory);
    }

    public string StateDirectory => _directory;

    public string FilePath => Path.Combine(_directory, FileName);

    public async ValueTask<AcmePendingOrder?> LoadAsync(CancellationToken cancellationToken = default)
    {
        byte[]? bytes = await AcmeSecureFile.ReadAsync(_directory, FileName, MaxFileBytes, cancellationToken).ConfigureAwait(false);
        if (bytes is null)
        {
            return null;
        }

        try
        {
            if (bytes.Length == 0)
            {
                throw AcmeSecretJson.Invalid(FileName, "the file is empty");
            }

            AcmePendingOrder order = AcmeSecretJson.Deserialize<AcmePendingOrder>(bytes, FileName);
            AcmeSecretStateValidation.ValidatePendingOrder(order);
            return order;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public async ValueTask SaveAsync(AcmePendingOrder order, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        // Fail closed: an existing corrupt or insecurely stored order is reported, never silently replaced.
        _ = await LoadAsync(cancellationToken).ConfigureAwait(false);
        AcmeSecretStateValidation.ValidatePendingOrder(order);
        byte[] bytes = AcmeSecretJson.SerializeToUtf8Bytes(order);
        try
        {
            await AcmeSecureFile.WriteAtomicAsync(_directory, FileName, bytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public ValueTask DeleteAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return AcmeSecureFile.DeleteAsync(_directory, FileName);
    }
}

/// <summary>File-backed store for the last good certificate. Saves are atomic; a corrupt or insecure file is reported and never silently replaced.</summary>
public sealed class FileCertificateStore : ICertificateStore
{
    public const string FileName = AcmeSecretStateValidation.CertificateFileName;
    private const int MaxFileBytes = 1024 * 1024;
    private readonly string _directory;

    public FileCertificateStore(string stateDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        _directory = Path.GetFullPath(stateDirectory);
    }

    public string StateDirectory => _directory;

    public string FilePath => Path.Combine(_directory, FileName);

    public async ValueTask<AcmeStoredCertificate?> LoadAsync(CancellationToken cancellationToken = default)
    {
        byte[]? bytes = await AcmeSecureFile.ReadAsync(_directory, FileName, MaxFileBytes, cancellationToken).ConfigureAwait(false);
        if (bytes is null)
        {
            return null;
        }

        try
        {
            if (bytes.Length == 0)
            {
                throw AcmeSecretJson.Invalid(FileName, "the file is empty");
            }

            AcmeStoredCertificate certificate = AcmeSecretJson.Deserialize<AcmeStoredCertificate>(bytes, FileName);
            AcmeSecretStateValidation.ValidateStoredCertificate(certificate);
            return certificate;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public async ValueTask SaveAsync(AcmeStoredCertificate certificate, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        // Fail closed: the last good certificate (or a corrupt/insecure file) is reported, never silently replaced.
        _ = await LoadAsync(cancellationToken).ConfigureAwait(false);
        AcmeSecretStateValidation.ValidateStoredCertificate(certificate);
        byte[] bytes = AcmeSecretJson.SerializeToUtf8Bytes(certificate);
        try
        {
            await AcmeSecureFile.WriteAtomicAsync(_directory, FileName, bytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public ValueTask DeleteAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return AcmeSecureFile.DeleteAsync(_directory, FileName);
    }
}
