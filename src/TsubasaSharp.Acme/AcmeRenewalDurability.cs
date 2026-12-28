using System.Security.Cryptography;

namespace TsubasaSharp.Acme;

/// <summary>
/// Durable renewal bookkeeping. It contains scheduling metadata only: no account key, order key,
/// certificate key, DNS credential, token, challenge value or raw CA error text is stored here.
/// </summary>
public sealed record AcmeRenewalState
{
    public const int CurrentVersion = 1;

    public int Version { get; init; } = CurrentVersion;

    /// <summary>Normalized certificate domain set, in the order supplied to the renewal runner.</summary>
    public required string[] Domains { get; init; }

    public int ConsecutiveFailures { get; init; }

    /// <summary>Earliest time the next automatic renewal or retry may run. Null means no backoff gate.</summary>
    public DateTimeOffset? NextAttemptAt { get; init; }

    public DateTimeOffset? LastAttemptAt { get; init; }

    public DateTimeOffset? LastSuccessAt { get; init; }

    public DateTimeOffset? LastFailureAt { get; init; }

    public AcmePersistentRenewalAction? LastOutcome { get; init; }

    public AcmeOperationStage? LastErrorStage { get; init; }

    /// <summary>Bounded machine error code (for example an RFC 8555 problem type), never the raw error message.</summary>
    public string? LastErrorCode { get; init; }
}

/// <summary>Durable store for one certificate renewal schedule. Implementations are single-writer when paired with a lease.</summary>
public interface IAcmeRenewalStateStore
{
    ValueTask<AcmeRenewalState?> LoadAsync(CancellationToken cancellationToken = default);

    ValueTask SaveAsync(AcmeRenewalState state, CancellationToken cancellationToken = default);

    ValueTask DeleteAsync(CancellationToken cancellationToken = default);
}

/// <summary>Exclusive, non-blocking renewal lease. Disposing it must release the lease; it is never awaited.</summary>
public interface IAcmeRenewalLease : IDisposable
{
}

/// <summary>Attempts to take the exclusive renewal lease without waiting. Returns null when another holder owns it.</summary>
public interface IAcmeRenewalLeaseProvider
{
    IAcmeRenewalLease? TryAcquire();
}

/// <summary>
/// File-backed renewal state in a private state directory. Writes are atomic and fail closed: corrupt
/// or access-widened files are reported as <see cref="AcmeStateException"/>/<see cref="AcmeStateSecurityException"/>
/// and are never silently overwritten. A separate renewal lease is required to serialize processes.
/// </summary>
public sealed class FileRenewalStateStore : IAcmeRenewalStateStore
{
    public const string FileName = "renewal-state.json";
    private const int MaxFileBytes = 64 * 1024;
    private const int MaxErrorCodeLength = 256;
    private readonly string _directory;

    public FileRenewalStateStore(string stateDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        _directory = Path.GetFullPath(stateDirectory);
    }

    public string StateDirectory => _directory;

    public string FilePath => Path.Combine(_directory, FileName);

    public async ValueTask<AcmeRenewalState?> LoadAsync(CancellationToken cancellationToken = default)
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

            AcmeRenewalState state = AcmeSecretJson.Deserialize<AcmeRenewalState>(bytes, FileName);
            Validate(state);
            return state;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public async ValueTask SaveAsync(AcmeRenewalState state, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        // Fail closed before replacing anything: an existing corrupt or insecure file is never silently repaired.
        _ = await LoadAsync(cancellationToken).ConfigureAwait(false);
        Validate(state);
        byte[] bytes = AcmeSecretJson.SerializeToUtf8Bytes(state);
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

    internal static void Validate(AcmeRenewalState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.Version != AcmeRenewalState.CurrentVersion)
        {
            throw AcmeSecretJson.Invalid(FileName, $"unsupported version {state.Version}");
        }

        if (state.Domains is null)
        {
            throw AcmeSecretJson.Invalid(FileName, "the domains array is missing");
        }

        IReadOnlyList<string> normalized = AcmeDnsNames.NormalizeDistinct(state.Domains);
        if (!normalized.SequenceEqual(state.Domains, StringComparer.Ordinal))
        {
            throw AcmeSecretJson.Invalid(FileName, "the domains are not normalized or contain duplicates");
        }

        if (state.ConsecutiveFailures is < 0 or > 1_000_000)
        {
            throw AcmeSecretJson.Invalid(FileName, "the consecutive failure count is out of range");
        }

        if (state.LastErrorCode is { } code && (code.Length is 0 or > MaxErrorCodeLength || code.Any(char.IsControl)))
        {
            throw AcmeSecretJson.Invalid(FileName, "the last error code is invalid");
        }

        if (state.LastErrorStage is { } stage && !Enum.IsDefined(stage))
        {
            throw AcmeSecretJson.Invalid(FileName, "the last error stage is unknown");
        }

        if (state.LastOutcome is { } outcome && !Enum.IsDefined(outcome))
        {
            throw AcmeSecretJson.Invalid(FileName, "the last outcome is unknown");
        }
    }
}

/// <summary>
/// OS-enforced, non-blocking exclusive lease backed by a FileStream opened with FileShare.None.
/// The (empty) lock file is intentionally left in place after release: unlinking a lock file can
/// let a waiter and a newcomer hold two different inodes at once. The lock file is not secret;
/// it is always inside the private state directory. Windows sharing semantics are tested here;
/// POSIX advisory locking is provided by .NET but is not exercised by this Windows test run.
/// </summary>
public sealed class FileRenewalLeaseProvider : IAcmeRenewalLeaseProvider
{
    public const string DefaultLockFileName = "renewal.lock";
    private readonly string _directory;
    private readonly string _lockFilePath;

    public FileRenewalLeaseProvider(string stateDirectory, string lockFileName = DefaultLockFileName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(lockFileName);
        if (!string.Equals(Path.GetFileName(lockFileName), lockFileName, StringComparison.Ordinal) || lockFileName is "." or "..")
        {
            throw new ArgumentException("The lock file name must be a plain file name without directory components.", nameof(lockFileName));
        }

        _directory = Path.GetFullPath(stateDirectory);
        _lockFilePath = Path.Combine(_directory, lockFileName);
    }

    public string StateDirectory => _directory;

    public string LockFilePath => _lockFilePath;

    public IAcmeRenewalLease? TryAcquire()
    {
        AcmeSecureFile.EnsurePrivateDirectory(_directory);
        FileStream stream;
        try
        {
            stream = new FileStream(_lockFilePath, new FileStreamOptions
            {
                Mode = FileMode.OpenOrCreate,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None,
                BufferSize = 1,
                Options = FileOptions.None,
            });
        }
        catch (IOException)
        {
            // Sharing violation / lock contention: the caller reports AlreadyRunning and leaves the
            // certificate, renewal state and pending order untouched.
            return null;
        }

        return new Lease(stream);
    }

    private sealed class Lease : IAcmeRenewalLease
    {
        private FileStream? _stream;

        public Lease(FileStream stream)
        {
            _stream = stream;
        }

        public void Dispose()
        {
            Interlocked.Exchange(ref _stream, null)?.Dispose();
        }
    }
}