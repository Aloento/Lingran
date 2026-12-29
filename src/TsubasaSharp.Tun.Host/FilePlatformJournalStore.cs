using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using TsubasaSharp.SplitTun.Platform;

namespace TsubasaSharp.Tun.Host;

/// <summary>Optional inventory over a journal store that can list terminal and active journals for stale-owner recovery.</summary>
public interface ITunJournalInventory
{
    /// <summary>Returns every readable journal for this store, newest first when the store can determine it.</summary>
    ValueTask<IReadOnlyList<PlatformTransactionJournal>> LoadAllAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Durable file-backed journal store for one Windows TUN state directory. It holds an exclusive lock on
/// &lt;directory&gt;/tun-host.lock for its lifetime, so a second process cannot prepare or recover routes
/// concurrently; every save writes and flushes a temporary file in the same directory before an atomic replace.
/// A rolled-back journal is retained as audit, never silently replayed. Corrupt journal files fail closed.
/// </summary>
public sealed class FilePlatformJournalStore : IPlatformJournalStore, ITunJournalInventory, IDisposable
{
    private const int MaxJournalBytes = 8 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter(), new PlatformResourceKeyJsonConverter() },
    };

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly string _journalDirectory;
    private readonly FileStream _lock;
    private int _disposed;

    private FilePlatformJournalStore(string journalDirectory, FileStream lockStream)
    {
        _journalDirectory = journalDirectory;
        _lock = lockStream;
    }

    /// <summary>
    /// Opens or creates a state directory, acquires its exclusive process lock, and prepares its journal
    /// subdirectory. The path must be absolute, non-empty and must not be a filesystem root, a reparse point,
    /// or contain control characters. The directory may contain sensitive route state and must be access-limited.
    /// </summary>
    public static FilePlatformJournalStore Open(string directory)
    {
        ValidateDirectoryArgument(directory);
        string full;
        try
        {
            full = Path.GetFullPath(directory);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("The TUN state directory path is invalid.", nameof(directory), exception);
        }
        string rootWithoutSeparator = Path.TrimEndingDirectorySeparator(full);
        string? pathRoot = Path.GetPathRoot(full) is { } root ? Path.TrimEndingDirectorySeparator(root) : null;
        if (string.IsNullOrEmpty(rootWithoutSeparator) || string.Equals(rootWithoutSeparator, pathRoot, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The TUN state directory cannot be a filesystem root.", nameof(directory));

        try
        {
            if (File.Exists(full))
                throw new IOException("The TUN state path is an existing file.");
            if (Directory.Exists(full))
            {
                FileAttributes existing = File.GetAttributes(full);
                if ((existing & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("The TUN state directory cannot be a reparse point.");
            }
            else
            {
                Directory.CreateDirectory(full);
            }
            if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The TUN state directory cannot be a reparse point.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new WindowsTunHostException("tun.state_directory_invalid", "The TUN state directory could not be opened.", exception);
        }

        string journalDirectory = Path.Combine(full, "journals");
        string lockPath = Path.Combine(full, "tun-host.lock");
        FileStream? lockStream = null;
        try
        {
            if (File.Exists(journalDirectory))
                throw new IOException("The TUN journal path is an existing file.");
            if (!Directory.Exists(journalDirectory))
                Directory.CreateDirectory(journalDirectory);
            if ((File.GetAttributes(journalDirectory) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The TUN journal directory cannot be a reparse point.");
            if (File.Exists(lockPath) && (File.GetAttributes(lockPath) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The TUN lock file cannot be a reparse point.");
            lockStream = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.WriteThrough);
            return new FilePlatformJournalStore(journalDirectory, lockStream);
        }
        catch (IOException exception)
        {
            lockStream?.Dispose();
            throw new WindowsTunHostException("tun.state_locked", "The TUN state directory is locked by another host or could not be opened.", exception);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or NotSupportedException)
        {
            lockStream?.Dispose();
            throw new WindowsTunHostException("tun.state_directory_invalid", "The TUN state directory could not be initialized.", exception);
        }
    }

    public async ValueTask SaveAsync(PlatformTransactionJournal journal, CancellationToken cancellationToken = default)
    {
        ValidateJournal(journal, nameof(journal));
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        string target = JournalPath(journal.TransactionId);
        string temporary = Path.Combine(_journalDirectory, Path.GetFileName(target) + "." + Guid.NewGuid().ToString("N") + ".tmp");
        bool temporaryCreated = false;
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(journal, JsonOptions);
            if (bytes.Length > MaxJournalBytes)
                throw new InvalidOperationException("The TUN transaction journal exceeds the maximum stored size.");
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
                Options = FileOptions.WriteThrough,
            };
            await using (FileStream stream = new(temporary, options))
            {
                temporaryCreated = true;
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, target, overwrite: true);
            temporaryCreated = false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new WindowsTunHostException("tun.journal_write_failed", "The TUN transaction journal could not be durably saved.", exception);
        }
        finally
        {
            if (temporaryCreated)
            {
                try { File.Delete(temporary); } catch (Exception) { }
            }
            _gate.Release();
        }
    }

    public async ValueTask<PlatformTransactionJournal?> LoadAsync(string transactionId, CancellationToken cancellationToken = default)
    {
        ValidateTransactionId(transactionId, nameof(transactionId));
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string path = JournalPath(transactionId);
            if (!File.Exists(path))
                return null;
            PlatformTransactionJournal journal = await ReadJournalAsync(path, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(journal.TransactionId, transactionId, StringComparison.Ordinal))
                throw new InvalidDataException("A stored TUN journal filename does not match its transaction id.");
            return journal;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask<IReadOnlyList<PlatformTransactionJournal>> LoadIncompleteAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<PlatformTransactionJournal> all = await LoadAllAsync(cancellationToken).ConfigureAwait(false);
        return all.Where(static journal => journal.NeedsRecovery).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<PlatformTransactionJournal>> LoadAllAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string[] files;
            try
            {
                files = Directory.GetFiles(_journalDirectory, "*.json", SearchOption.TopDirectoryOnly);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                throw new WindowsTunHostException("tun.journal_read_failed", "The TUN journal directory could not be read.", exception);
            }
            var ordered = files
                .Select(path => (Path: path, Written: File.GetLastWriteTimeUtc(path)))
                .OrderByDescending(static item => item.Written)
                .ThenByDescending(static item => item.Path, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            var result = new List<PlatformTransactionJournal>(ordered.Length);
            foreach ((string path, _) in ordered)
            {
                cancellationToken.ThrowIfCancellationRequested();
                PlatformTransactionJournal journal = await ReadJournalAsync(path, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(Path.GetFileName(path), Path.GetFileName(JournalPath(journal.TransactionId)), StringComparison.Ordinal))
                {
                    throw new WindowsTunHostException("tun.journal_corrupt", "A stored TUN transaction journal filename does not match its transaction id.",
                        new InvalidDataException("A stored TUN journal filename does not match its transaction id."));
                }
                result.Add(journal);
            }
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lock.Dispose();
        _gate.Dispose();
    }

    /// <summary>PlatformResourceKey has get-only properties, so journal JSON uses an explicit area/name object shape.</summary>
    private sealed class PlatformResourceKeyJsonConverter : JsonConverter<PlatformResourceKey>
    {
        public override PlatformResourceKey Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.StartObject)
                throw new JsonException("A TUN journal resource key must be an object.");
            string? area = null;
            string? name = null;
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                    break;
                if (reader.TokenType != JsonTokenType.PropertyName)
                    throw new JsonException("A TUN journal resource key contains an unexpected token.");
                string propertyName = reader.GetString() ?? string.Empty;
                if (!reader.Read())
                    throw new JsonException("A TUN journal resource key property is missing a value.");
                if (string.Equals(propertyName, nameof(PlatformResourceKey.Area), StringComparison.OrdinalIgnoreCase))
                    area = reader.TokenType == JsonTokenType.String ? reader.GetString() : throw new JsonException("A TUN journal resource key area must be a string.");
                else if (string.Equals(propertyName, nameof(PlatformResourceKey.Name), StringComparison.OrdinalIgnoreCase))
                    name = reader.TokenType == JsonTokenType.String ? reader.GetString() : throw new JsonException("A TUN journal resource key name must be a string.");
                else
                    reader.Skip();
            }
            if (reader.TokenType != JsonTokenType.EndObject || string.IsNullOrWhiteSpace(area) || string.IsNullOrWhiteSpace(name))
                throw new JsonException("A TUN journal resource key requires non-empty area and name values.");
            return new PlatformResourceKey(area, name);
        }

        public override void Write(Utf8JsonWriter writer, PlatformResourceKey value, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            writer.WriteString(nameof(PlatformResourceKey.Area), value.Area);
            writer.WriteString(nameof(PlatformResourceKey.Name), value.Name);
            writer.WriteEndObject();
        }
    }

    private async ValueTask<PlatformTransactionJournal> ReadJournalAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Length > MaxJournalBytes)
                throw new InvalidDataException("A stored TUN transaction journal exceeds the maximum accepted size.");
            byte[] bytes = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
            PlatformTransactionJournal? journal = JsonSerializer.Deserialize<PlatformTransactionJournal>(bytes, JsonOptions);
            if (journal is null)
                throw new InvalidDataException("A stored TUN transaction journal is empty.");
            ValidateJournal(journal, nameof(path));
            return journal;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or ArgumentException)
        {
            throw new WindowsTunHostException("tun.journal_corrupt", "A stored TUN transaction journal could not be read or is malformed.", exception);
        }
    }

    private string JournalPath(string transactionId)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(transactionId));
        return Path.Combine(_journalDirectory, Convert.ToHexStringLower(hash) + ".json");
    }

    private static void ValidateJournal(PlatformTransactionJournal journal, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(journal, parameterName);
        ValidateTransactionId(journal.TransactionId, parameterName);
        if (string.IsNullOrWhiteSpace(journal.PlatformId) || journal.PlatformId.Any(char.IsControl))
            throw new ArgumentException("A TUN journal requires a non-empty platform id without control characters.", parameterName);
        if (journal.Description is null || journal.Entries.IsDefault)
            throw new ArgumentException("A TUN journal requires a description and an entry array.", parameterName);
        if (!Enum.IsDefined(journal.Status))
            throw new ArgumentException("A TUN journal has an unknown transaction status.", parameterName);
        var keys = new HashSet<PlatformResourceKey>();
        foreach (PlatformJournalEntry? entry in journal.Entries)
        {
            if (entry is null)
                throw new ArgumentException("A TUN journal entry cannot be null.", parameterName);
            if (string.IsNullOrWhiteSpace(entry.Key.Area) || string.IsNullOrWhiteSpace(entry.Key.Name))
                throw new ArgumentException("A TUN journal entry has an incomplete resource key.", parameterName);
            if (!keys.Add(entry.Key))
                throw new ArgumentException("A TUN journal contains duplicate resource keys.", parameterName);
            if (entry.NewValue is null)
                throw new ArgumentException("A TUN journal entry requires a desired value.", parameterName);
        }
    }

    private static void ValidateTransactionId(string transactionId, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(transactionId) || transactionId.Length > 512 || transactionId.Any(char.IsControl))
            throw new ArgumentException("A TUN journal requires a bounded transaction id without control characters.", parameterName);
    }

    private static void ValidateDirectoryArgument(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory) || directory.Length > 1024 || directory.Any(char.IsControl))
            throw new ArgumentException("The TUN state directory must be a non-empty absolute directory path of at most 1024 characters without control characters.", nameof(directory));
        if (!Path.IsPathFullyQualified(directory))
            throw new ArgumentException("The TUN state directory must be an absolute path.", nameof(directory));
    }
}
