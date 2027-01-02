using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;

namespace Lingran.Nodes;

/// <summary>
/// Append-only local store for immutable Lingran snapshots. Each confirmed version is one checksummed file written
/// through a same-directory temporary file and an atomic no-overwrite move, guarded by an in-process gate and
/// an exclusive cross-process lock file. It never persists credentials, authorization headers, policy bodies or
/// runtime health.
/// </summary>
public sealed class LingranSnapshotStore
{
    private const string SnapshotPrefix = "snapshot-";
    private const string SnapshotSuffix = ".json";
    private const string LockFileName = ".snapshot-store.lock";
    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(10);
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Gates = new(
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly string _directoryPath;
    private readonly TimeProvider _timeProvider;
    private readonly Guid _identity = Guid.NewGuid();

    /// <summary>Creates a store for a directory, creating it when missing. No snapshot is written by construction.</summary>
    public LingranSnapshotStore(string directoryPath, TimeProvider? timeProvider = null)
    {
        if (string.IsNullOrWhiteSpace(directoryPath)) throw new ArgumentException("A snapshot directory is required.", nameof(directoryPath));
        _directoryPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath));
        Directory.CreateDirectory(_directoryPath);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>The normalized absolute directory that holds immutable snapshot files.</summary>
    public string DirectoryPath => _directoryPath;

    /// <summary>Returns the highest-sequence snapshot after checking sequence continuity, or null for an empty store.</summary>
    public async Task<LingranSnapshot?> GetCurrentAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        int[] sequences = ListSequenceNumbers();
        ValidateContiguous(sequences);
        if (sequences.Length == 0) return null;
        return await ReadRequiredAsync(sequences[^1], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns a snapshot by sequence, or null when it does not exist.</summary>
    public Task<LingranSnapshot?> GetAsync(int sequence, CancellationToken cancellationToken = default)
    {
        if (sequence < 1) throw new ArgumentOutOfRangeException(nameof(sequence));
        return ReadSnapshotIfExistsAsync(sequence, cancellationToken);
    }

    /// <summary>Returns every stored snapshot in ascending sequence order; fails with <c>corrupt</c> on a gap or bad file.</summary>
    public async Task<IReadOnlyList<LingranSnapshot>> ListAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        int[] sequences = ListSequenceNumbers();
        ValidateContiguous(sequences);
        var snapshots = new List<LingranSnapshot>(sequences.Length);
        foreach (int sequence in sequences)
        {
            snapshots.Add(await ReadRequiredAsync(sequence, cancellationToken).ConfigureAwait(false));
        }

        return Array.AsReadOnly(snapshots.ToArray());
    }

    /// <summary>
    /// Builds a complete candidate snapshot and its content comparison without writing anything.
    /// The caller must obtain explicit confirmation before passing the preview to <see cref="ConfirmAsync"/>.
    /// </summary>
    public async Task<LingranSnapshotPreview> ProposeAsync(
        LingranNodeManifest manifest,
        LingranPolicyBinding? policyBinding = null,
        string? note = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        string? normalizedNote = NormalizeNote(note);
        LingranSnapshot? current = await GetCurrentAsync(cancellationToken).ConfigureAwait(false);
        int nextSequence = NextSequence(current);
        var candidate = new LingranSnapshot(
            nextSequence, current?.Sequence, _timeProvider.GetUtcNow(), manifest, policyBinding, normalizedNote, null);
        EnsureFitsSnapshot(candidate);
        return new LingranSnapshotPreview(current, candidate, _identity);
    }

    /// <summary>
    /// Builds, without writing, a candidate that copies the manifest and policy binding of an older snapshot.
    /// The new snapshot gets the next sequence and records <see cref="LingranSnapshot.RollbackTarget"/>.
    /// </summary>
    public async Task<LingranSnapshotPreview> ProposeRollbackAsync(
        int targetSequence,
        string? note = null,
        CancellationToken cancellationToken = default)
    {
        if (targetSequence < 1) throw new ArgumentOutOfRangeException(nameof(targetSequence));
        string? normalizedNote = NormalizeNote(note);
        LingranSnapshot? current = await GetCurrentAsync(cancellationToken).ConfigureAwait(false);
        if (current is null) throw new LingranSnapshotException("not_found");
        if (targetSequence == current.Sequence) throw new LingranSnapshotException("rollback_target_current");
        if (targetSequence > current.Sequence) throw new LingranSnapshotException("not_found");
        LingranSnapshot target = await ReadRequiredAsync(targetSequence, cancellationToken).ConfigureAwait(false);
        int nextSequence = NextSequence(current);
        var candidate = new LingranSnapshot(
            nextSequence,
            current.Sequence,
            _timeProvider.GetUtcNow(),
            target.Manifest,
            target.PolicyBinding,
            normalizedNote,
            targetSequence);
        EnsureFitsSnapshot(candidate);
        return new LingranSnapshotPreview(current, candidate, _identity);
    }

    /// <summary>
    /// Persists a preview exactly once. Confirmation is rejected with <c>sequence_conflict</c> if the current
    /// snapshot changed since the preview, and with <c>preview_mismatch</c> for a preview from another store instance.
    /// Nothing is changed before the atomic file move; either the complete snapshot is visible or none is.
    /// </summary>
    public async Task<LingranSnapshot> ConfirmAsync(LingranSnapshotPreview preview, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(preview);
        if (preview.StoreIdentity != _identity) throw new LingranSnapshotException("preview_mismatch");

        using StoreLock held = await AcquireLockAsync(cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        LingranSnapshot? current = await GetCurrentAsync(cancellationToken).ConfigureAwait(false);
        if (current?.Sequence != preview.BaseSequence)
        {
            throw new LingranSnapshotException("sequence_conflict");
        }

        if (preview.BaseSnapshot is not null
            && (current is null || !string.Equals(current.ChecksumSha256, preview.BaseSnapshot.ChecksumSha256, StringComparison.Ordinal)))
        {
            throw new LingranSnapshotException("sequence_conflict");
        }

        LingranSnapshot candidate = preview.Candidate;
        if (candidate.Sequence != (current?.Sequence ?? 0) + 1 || candidate.PreviousSequence != current?.Sequence)
        {
            throw new LingranSnapshotException("sequence_conflict");
        }

        EnsureFitsSnapshot(candidate);
        string finalPath = SnapshotPath(candidate.Sequence);
        if (File.Exists(finalPath)) throw new LingranSnapshotException("sequence_conflict");
        byte[] bytes = LingranSnapshotCodec.SerializeUtf8(candidate);
        await WriteAtomicallyAsync(finalPath, bytes, cancellationToken).ConfigureAwait(false);
        return candidate;
    }

    /// <summary>Compares two existing snapshots by sequence without applying either of them.</summary>
    public async Task<LingranSnapshotComparison> CompareAsync(int fromSequence, int toSequence, CancellationToken cancellationToken = default)
    {
        if (fromSequence < 1) throw new ArgumentOutOfRangeException(nameof(fromSequence));
        if (toSequence < 1) throw new ArgumentOutOfRangeException(nameof(toSequence));
        LingranSnapshot before = await ReadRequiredAsync(fromSequence, cancellationToken).ConfigureAwait(false);
        LingranSnapshot after = await ReadRequiredAsync(toSequence, cancellationToken).ConfigureAwait(false);
        return LingranSnapshotComparison.Compare(before, after);
    }

    /// <summary>Compares an existing snapshot with the empty baseline (every node is reported as added).</summary>
    public async Task<LingranSnapshotComparison> CompareWithEmptyAsync(int toSequence, CancellationToken cancellationToken = default)
    {
        if (toSequence < 1) throw new ArgumentOutOfRangeException(nameof(toSequence));
        LingranSnapshot after = await ReadRequiredAsync(toSequence, cancellationToken).ConfigureAwait(false);
        return LingranSnapshotComparison.Compare(null, after);
    }

    private int[] ListSequenceNumbers()
    {
        string[] paths = Directory.GetFiles(_directoryPath, SnapshotPrefix + "*" + SnapshotSuffix, SearchOption.TopDirectoryOnly);
        var sequences = new List<int>(paths.Length);
        foreach (string path in paths)
        {
            if (TryParseSequence(path, out int sequence)) sequences.Add(sequence);
        }

        sequences.Sort();
        return sequences.ToArray();
    }

    private static void ValidateContiguous(int[] sequences)
    {
        for (int index = 0; index < sequences.Length; index++)
        {
            if (sequences[index] != index + 1) throw new LingranSnapshotException("corrupt");
        }
    }

    private bool TryParseSequence(string path, out int sequence)
    {
        sequence = 0;
        string name = Path.GetFileName(path);
        if (!name.StartsWith(SnapshotPrefix, StringComparison.Ordinal) || !name.EndsWith(SnapshotSuffix, StringComparison.Ordinal))
        {
            return false;
        }

        int digitCount = name.Length - SnapshotPrefix.Length - SnapshotSuffix.Length;
        if (digitCount < 8) return false;
        ReadOnlySpan<char> digits = name.AsSpan(SnapshotPrefix.Length, digitCount);
        if (!int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) || parsed < 1) return false;
        if (!string.Equals(name, FileNameFor(parsed), StringComparison.Ordinal)) return false;
        sequence = parsed;
        return true;
    }

    private static string FileNameFor(int sequence) =>
        "snapshot-" + sequence.ToString("D8", CultureInfo.InvariantCulture) + ".json";

    private string SnapshotPath(int sequence) => Path.Combine(_directoryPath, FileNameFor(sequence));

    private async Task<LingranSnapshot> ReadRequiredAsync(int sequence, CancellationToken cancellationToken)
    {
        LingranSnapshot? snapshot = await ReadSnapshotIfExistsAsync(sequence, cancellationToken).ConfigureAwait(false);
        return snapshot ?? throw new LingranSnapshotException("not_found");
    }

    private async Task<LingranSnapshot?> ReadSnapshotIfExistsAsync(int sequence, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string path = SnapshotPath(sequence);
        var info = new FileInfo(path);
        if (!info.Exists) return null;
        if (info.Length > LingranLimits.MaxDocumentBytes) throw new LingranSnapshotException("corrupt");
        byte[] bytes;
        try
        {
            bytes = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }

        if (bytes.Length > LingranLimits.MaxDocumentBytes) throw new LingranSnapshotException("corrupt");
        try
        {
            LingranSnapshot snapshot = LingranSnapshotCodec.ParseUtf8(bytes);
            if (snapshot.Sequence != sequence) throw new LingranFormatException("snapshot_sequence_mismatch", "$.sequence");
            return snapshot;
        }
        catch (LingranFormatException exception)
        {
            throw new LingranSnapshotException("corrupt", exception);
        }
    }

    private static string? NormalizeNote(string? note) => note is null
        ? null
        : LingranValidation.NormalizeOptionalShortText(note, LingranLimits.MaxNoteLength, "$.note");

    private static int NextSequence(LingranSnapshot? current)
    {
        if (current is null) return 1;
        if (current.Sequence == int.MaxValue) throw new LingranSnapshotException("sequence_exhausted");
        return current.Sequence + 1;
    }

    private static void EnsureFitsSnapshot(LingranSnapshot snapshot)
    {
        try
        {
            _ = LingranSnapshotCodec.SerializeUtf8(snapshot);
        }
        catch (LingranFormatException exception) when (exception.Code == "document_too_large")
        {
            throw new LingranSnapshotException("snapshot_too_large", exception);
        }
    }

    private async Task WriteAtomicallyAsync(string finalPath, byte[] bytes, CancellationToken cancellationToken)
    {
        string tempPath = Path.Combine(
            _directoryPath, "." + Path.GetFileName(finalPath) + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            await using (var stream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                File.Move(tempPath, finalPath, overwrite: false);
            }
            catch (IOException) when (File.Exists(finalPath))
            {
                throw new LingranSnapshotException("sequence_conflict");
            }
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath)) File.Delete(tempPath);
            }
            catch (IOException)
            {
                // A leftover temporary file is ignored by the store because its name is not a snapshot name.
            }
            catch (UnauthorizedAccessException)
            {
                // Same as above; never replace the original failure with a cleanup failure.
            }
        }
    }

    private async Task<StoreLock> AcquireLockAsync(CancellationToken cancellationToken)
    {
        SemaphoreSlim gate = Gates.GetOrAdd(_directoryPath, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        FileStream? stream = null;
        try
        {
            string lockPath = Path.Combine(_directoryPath, LockFileName);
            long started = Stopwatch.GetTimestamp();
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    stream = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                    break;
                }
                catch (IOException) when (Stopwatch.GetElapsedTime(started) < LockTimeout)
                {
                    await Task.Delay(25, cancellationToken).ConfigureAwait(false);
                }
                catch (IOException exception)
                {
                    throw new LingranSnapshotException("lock_timeout", exception);
                }
                catch (UnauthorizedAccessException exception)
                {
                    throw new LingranSnapshotException("io_error", exception);
                }
            }
        }
        catch
        {
            gate.Release();
            throw;
        }

        return new StoreLock(gate, stream);
    }

    private sealed class StoreLock : IDisposable
    {
        private readonly SemaphoreSlim _gate;
        private readonly FileStream _stream;
        private int _disposed;

        public StoreLock(SemaphoreSlim gate, FileStream stream)
        {
            _gate = gate;
            _stream = stream;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try
            {
                _stream.Dispose();
            }
            finally
            {
                _gate.Release();
            }
        }
    }
}
