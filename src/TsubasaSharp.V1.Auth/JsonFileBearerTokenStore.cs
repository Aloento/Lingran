using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Durable, single-host <see cref="IBearerTokenStore"/> that keeps the complete token snapshot in an atomically
/// replaced JSON file inside a dedicated directory. Every operation takes an in-process gate and an exclusive
/// OS file lock, reloads the snapshot from disk, and (for mutations) writes a temporary file, flushes it to disk,
/// and renames it over the previous snapshot. Separate store instances and processes on the same host see each
/// other's committed changes immediately. A malformed, unsupported or invariant-violating snapshot throws
/// <see cref="BearerTokenStoreCorruptException"/> and is never silently cleared or overwritten.
/// </summary>
/// <remarks>
/// This store is intended for one host and a local filesystem. Multi-host active/active access, shared or network
/// filesystems, and cross-platform file locking are not supported. The directory must be dedicated to this store:
/// it is created or tightened to owner-only access (0700 on Unix; current user, Administrators and LocalSystem on
/// Windows). Managed files are restricted to 0600 on Unix or an equivalent protected ACL on Windows. The
/// temporary file is flushed with <see cref="FileStream.Flush(bool)"/> before the atomic rename; no separate
/// directory fsync is issued, so filesystem and storage-device durability guarantees remain the host's responsibility.
/// </remarks>
public sealed class JsonFileBearerTokenStore : IBearerTokenStore, IBearerTokenInvalidationSource
{
    /// <summary>Name of the JSON snapshot file inside the dedicated directory.</summary>
    public const string SnapshotFileName = "bearer-tokens.json";

    /// <summary>Name of the empty advisory lock file inside the dedicated directory.</summary>
    public const string LockFileName = "bearer-tokens.lock";

    private const string TempFilePrefix = ".bearer-tokens-";
    private const string TempFileSuffix = ".tmp";
    private const int SnapshotSchemaVersion = 1;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        WriteIndented = true,
    };

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> ProcessGates = new(
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly string _directoryPath;
    private readonly string _snapshotPath;
    private readonly string _lockPath;
    private readonly JsonFileBearerTokenStoreOptions _options;
    private readonly SemaphoreSlim _processGate;
    private readonly JsonFileBearerTokenStoreTestHooks? _testHooks;

    /// <inheritdoc />
    public event Action<BearerTokenInvalidation>? Invalidated;

    /// <summary>
    /// Creates a store backed by <c>bearer-tokens.json</c> and <c>bearer-tokens.lock</c> inside
    /// <paramref name="directoryPath"/>. The directory is created if missing or tightened to owner-only
    /// permissions if it already exists; it must be dedicated to this store. A filesystem root is rejected.
    /// No snapshot is written until the first successful mutation, and an existing corrupt snapshot is not
    /// touched by construction.
    /// </summary>
    /// <param name="directoryPath">Absolute or relative path of the dedicated store directory.</param>
    /// <param name="options">Lock timeout options; defaults are used when null.</param>
    /// <exception cref="ArgumentException">The path is empty, invalid, or a filesystem root.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><see cref="JsonFileBearerTokenStoreOptions.LockTimeout"/> is not positive.</exception>
    /// <exception cref="IOException">The path exists as a file or the directory could not be prepared.</exception>
    /// <exception cref="UnauthorizedAccessException">Permissions could not be restricted or the directory is not accessible.</exception>
    public JsonFileBearerTokenStore(string directoryPath, JsonFileBearerTokenStoreOptions? options = null)
        : this(directoryPath, options, testHooks: null)
    {
    }

    internal JsonFileBearerTokenStore(string directoryPath, JsonFileBearerTokenStoreOptions? options, JsonFileBearerTokenStoreTestHooks? testHooks)
    {
        ArgumentNullException.ThrowIfNull(directoryPath);
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            throw new ArgumentException("The store directory path must not be empty or whitespace.", nameof(directoryPath));
        }

        _options = options ?? new JsonFileBearerTokenStoreOptions();
        if (_options.LockTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "LockTimeout must be greater than zero.");
        }

        string fullPath;
        try
        {
            fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("The store directory path is invalid.", nameof(directoryPath), ex);
        }

        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(fullPath) || (root is not null && string.Equals(
            Path.TrimEndingDirectorySeparator(root),
            fullPath,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)))
        {
            throw new ArgumentException("The store directory must be a dedicated directory and must not be a filesystem root.", nameof(directoryPath));
        }

        _directoryPath = fullPath;
        _snapshotPath = Path.Combine(fullPath, SnapshotFileName);
        _lockPath = Path.Combine(fullPath, LockFileName);
        _testHooks = testHooks;
        _processGate = ProcessGates.GetOrAdd(fullPath, static _ => new SemaphoreSlim(1, 1));
        PrepareDirectory();
        PrepareExistingSnapshotFile();
    }

    /// <summary>Gets the canonical absolute path of the dedicated store directory.</summary>
    public string DirectoryPath => _directoryPath;

    /// <summary>Gets the absolute path of the JSON snapshot file.</summary>
    public string SnapshotPath => _snapshotPath;

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        using StoreLease lease = await AcquireAsync(cancellationToken).ConfigureAwait(false);
        List<BearerTokenRecord> records = LoadSnapshot();
        return records.ToArray();
    }

    /// <inheritdoc />
    public async ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
    {
        BearerTokenStoreRules.EnsureValidRecord(record);
        using StoreLease lease = await AcquireAsync(cancellationToken).ConfigureAwait(false);
        List<BearerTokenRecord> records = LoadSnapshot();
        foreach (BearerTokenRecord existing in records)
        {
            if (existing.TokenId == record.TokenId
                || existing.Digest.FixedTimeEquals(record.Digest)
                || (existing.DeviceId == record.DeviceId && existing.RevokedAt is null))
            {
                return false;
            }
        }

        records.Add(record);
        CommitSnapshot(records, cancellationToken);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        BearerTokenInvalidation? invalidation = null;
        using (StoreLease lease = await AcquireAsync(cancellationToken).ConfigureAwait(false))
        {
            List<BearerTokenRecord> records = LoadSnapshot();
            for (int index = 0; index < records.Count; index++)
            {
                BearerTokenRecord current = records[index];
                if (current.TokenId != tokenId)
                {
                    continue;
                }

                if (current.RevokedAt is not null)
                {
                    return false;
                }

                records[index] = current with { RevokedAt = revokedAt };
                CommitSnapshot(records, cancellationToken);
                invalidation = new BearerTokenInvalidation(tokenId, current.DeviceId, BearerTokenInvalidationReason.Revoked, revokedAt);
                break;
            }
        }

        if (invalidation is not { } change)
        {
            return false;
        }

        BearerTokenInvalidationPublisher.Publish(Invalidated, in change);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        List<BearerTokenInvalidation> invalidations = [];
        using (StoreLease lease = await AcquireAsync(cancellationToken).ConfigureAwait(false))
        {
            List<BearerTokenRecord> records = LoadSnapshot();
            for (int index = 0; index < records.Count; index++)
            {
                BearerTokenRecord current = records[index];
                if (current.DeviceId == deviceId && current.RevokedAt is null)
                {
                    records[index] = current with { RevokedAt = revokedAt };
                    invalidations.Add(new BearerTokenInvalidation(current.TokenId, deviceId, BearerTokenInvalidationReason.DeviceRevoked, revokedAt));
                }
            }

            if (invalidations.Count > 0)
            {
                CommitSnapshot(records, cancellationToken);
            }
        }

        BearerTokenInvalidationPublisher.Publish(Invalidated, invalidations);
        return invalidations.Count;
    }

    /// <inheritdoc />
    public async ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
    {
        BearerTokenStoreRules.EnsureValidRecord(replacement);
        BearerTokenInvalidation? invalidation = null;
        using (StoreLease lease = await AcquireAsync(cancellationToken).ConfigureAwait(false))
        {
            List<BearerTokenRecord> records = LoadSnapshot();
            int currentIndex = -1;
            for (int index = 0; index < records.Count; index++)
            {
                if (records[index].TokenId == tokenId)
                {
                    currentIndex = index;
                    break;
                }
            }

            if (currentIndex < 0)
            {
                return false;
            }

            BearerTokenRecord current = records[currentIndex];
            if (current.RevokedAt is not null
                || rotatedAt >= current.ExpiresAt
                || rotatedAt >= replacement.ExpiresAt
                || replacement.TokenId == tokenId
                || replacement.DeviceId != current.DeviceId)
            {
                return false;
            }

            foreach (BearerTokenRecord existing in records)
            {
                if (existing.TokenId == replacement.TokenId || existing.Digest.FixedTimeEquals(replacement.Digest))
                {
                    return false;
                }
            }

            records[currentIndex] = current with { RevokedAt = rotatedAt, ReplacedByTokenId = replacement.TokenId };
            records.Add(replacement);
            CommitSnapshot(records, cancellationToken);
            invalidation = new BearerTokenInvalidation(tokenId, current.DeviceId, BearerTokenInvalidationReason.Rotated, rotatedAt);
        }

        BearerTokenInvalidationPublisher.Publish(Invalidated, invalidation.Value);
        return true;
    }

    private void PrepareDirectory()
    {
        if (File.Exists(_directoryPath))
        {
            throw new IOException("The bearer token store path exists as a file; a dedicated directory is required.");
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
        DirectoryInfo info = new(_directoryPath);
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
        if (!Directory.Exists(_directoryPath))
        {
            Directory.CreateDirectory(_directoryPath, mode);
        }

        File.SetUnixFileMode(_directoryPath, mode);
        UnixFileMode actual = File.GetUnixFileMode(_directoryPath);
        const UnixFileMode forbidden = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((actual & forbidden) != 0)
        {
            throw new IOException("The bearer token store directory permissions could not be restricted to the current user.");
        }
    }

    private void PrepareExistingSnapshotFile()
    {
        if (!File.Exists(_snapshotPath))
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            RestrictWindowsFile(_snapshotPath);
        }
        else
        {
            RestrictUnixFile(_snapshotPath);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RestrictWindowsFile(string path)
    {
        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), CreateWindowsFileSecurity());
    }

    [UnsupportedOSPlatform("windows")]
    private static void RestrictUnixFile(string path)
    {
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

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

    private async ValueTask<StoreLease> AcquireAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _processGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            FileStream lockStream = await OpenExclusiveLockAsync(cancellationToken).ConfigureAwait(false);
            return new StoreLease(_processGate, lockStream);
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
                    if (OperatingSystem.IsMacOS())
                    {
                        // FileStream.Lock is not supported on macOS; FileShare.None is the exclusive-lock mechanism there.
                    }
                    else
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
            catch (IOException ex)
            {
                TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
                if (elapsed >= _options.LockTimeout)
                {
                    throw new TimeoutException("Timed out waiting for exclusive access to the bearer token store.", ex);
                }

                TimeSpan remaining = _options.LockTimeout - elapsed;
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

    private List<BearerTokenRecord> LoadSnapshot()
    {
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(_snapshotPath);
        }
        catch (FileNotFoundException)
        {
            return [];
        }

        SnapshotEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SnapshotEnvelope>(bytes, SerializerOptions);
        }
        catch (JsonException ex)
        {
            throw new BearerTokenStoreCorruptException("The bearer token snapshot is not valid JSON for schema version 1.", ex);
        }

        if (envelope is null || envelope.Version != SnapshotSchemaVersion)
        {
            throw new BearerTokenStoreCorruptException("The bearer token snapshot has a missing or unsupported schema version.");
        }

        if (envelope.Tokens is null)
        {
            throw new BearerTokenStoreCorruptException("The bearer token snapshot has no token list.");
        }

        ValidateSnapshot(envelope.Tokens);
        return envelope.Tokens;
    }

    private static void ValidateSnapshot(List<BearerTokenRecord> records)
    {
        HashSet<Guid> tokenIds = [];
        HashSet<Guid> activeDevices = [];
        for (int index = 0; index < records.Count; index++)
        {
            BearerTokenRecord? record = records[index];
            if (!BearerTokenStoreRules.IsValidRecord(record))
            {
                throw new BearerTokenStoreCorruptException($"The bearer token snapshot contains an invalid record at index {index}.");
            }

            if (!tokenIds.Add(record.TokenId))
            {
                throw new BearerTokenStoreCorruptException("The bearer token snapshot contains duplicate token identifiers.");
            }

            if (record.RevokedAt is null && !activeDevices.Add(record.DeviceId))
            {
                throw new BearerTokenStoreCorruptException("The bearer token snapshot contains multiple active tokens for one device.");
            }

            for (int previous = 0; previous < index; previous++)
            {
                if (records[previous].Digest.FixedTimeEquals(record.Digest))
                {
                    throw new BearerTokenStoreCorruptException("The bearer token snapshot contains duplicate token digests.");
                }
            }
        }
    }

    private void CommitSnapshot(List<BearerTokenRecord> records, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string tempPath = Path.Combine(_directoryPath, TempFilePrefix + Guid.NewGuid().ToString("N") + TempFileSuffix);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(
            new SnapshotEnvelope { Version = SnapshotSchemaVersion, Tokens = records },
            SerializerOptions);
        bool committed = false;
        try
        {
            using (FileStream stream = CreateTempFile(tempPath))
            {
                if (!OperatingSystem.IsWindows())
                {
                    RestrictUnixFile(tempPath);
                }

                stream.Write(json, 0, json.Length);
                stream.Flush(flushToDisk: true);
            }

            if (OperatingSystem.IsWindows())
            {
                RestrictWindowsFile(tempPath);
            }

            cancellationToken.ThrowIfCancellationRequested();
            _testHooks?.BeforeAtomicReplace?.Invoke(tempPath);
            File.Move(tempPath, _snapshotPath, overwrite: true);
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

    private FileStream CreateTempFile(string tempPath)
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

        return new FileStream(tempPath, options);
    }

    private sealed class SnapshotEnvelope
    {
        public int Version { get; set; }

        public List<BearerTokenRecord>? Tokens { get; set; }
    }

    private sealed class StoreLease(SemaphoreSlim gate, FileStream lockStream) : IDisposable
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
