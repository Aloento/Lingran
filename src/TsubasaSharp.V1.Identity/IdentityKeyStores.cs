using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// Process-local identity key store protected by an optional <see cref="IKeyProtector"/>. When no protector
/// is supplied the PKCS#8 bytes are held only inside this process's managed memory. It is intended for tests,
/// ephemeral keys and synthetic test data, not as an OS secret store.
/// </summary>
public sealed class InMemoryIdentityKeyStore : IIdentityKeyStore
{
    private readonly object _sync = new();
    private readonly IKeyProtector? _protector;
    private readonly string _scheme;
    private readonly Dictionary<IdentityId, StoredKey> _keys = [];

    /// <summary>Creates an empty in-memory store with an optional protector.</summary>
    /// <param name="protector">An authenticating protector, or null to store raw PKCS#8 bytes in process memory.</param>
    public InMemoryIdentityKeyStore(IKeyProtector? protector = null)
    {
        _protector = protector;
        _scheme = IdentityKeyRecordContext.ResolveScheme(protector);
    }

    /// <inheritdoc />
    public async ValueTask SaveAsync(IdentityKeyPair keyPair, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] pkcs8 = keyPair.ExportPkcs8();
        try
        {
            byte[] stored = await ProtectAsync(keyPair.Id, pkcs8, cancellationToken).ConfigureAwait(false);
            lock (_sync)
            {
                _keys[keyPair.Id] = new StoredKey(_scheme, stored);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    /// <inheritdoc />
    public async ValueTask<IdentityKeyPair?> FindAsync(IdentityId id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        StoredKey? stored;
        lock (_sync)
        {
            if (!_keys.TryGetValue(id, out stored))
            {
                return null;
            }
        }

        if (stored.Scheme != _scheme)
        {
            throw new InvalidDataException("The stored key uses a different protection scheme than this store.");
        }

        byte[] bytes = await UnprotectAsync(id, stored.Payload, cancellationToken).ConfigureAwait(false);
        try
        {
            return ImportAndVerify(id, bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> DeleteAsync(IdentityId id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            if (!_keys.Remove(id, out StoredKey? stored))
            {
                return ValueTask.FromResult(false);
            }

            CryptographicOperations.ZeroMemory(stored.Payload);
            return ValueTask.FromResult(true);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<IdentityId>> ListAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            IReadOnlyList<IdentityId> ids = _keys.Keys.OrderBy(id => id.Value, StringComparer.Ordinal).ToArray();
            return ValueTask.FromResult(ids);
        }
    }

    private async ValueTask<byte[]> ProtectAsync(IdentityId id, byte[] pkcs8, CancellationToken cancellationToken)
    {
        if (_protector is null)
        {
            return pkcs8.ToArray();
        }

        byte[] aad = IdentityKeyRecordContext.AssociatedData(id, _scheme);
        return await _protector.ProtectAsync(pkcs8, aad, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<byte[]> UnprotectAsync(IdentityId id, byte[] payload, CancellationToken cancellationToken)
    {
        if (_protector is null)
        {
            return payload.ToArray();
        }

        byte[] aad = IdentityKeyRecordContext.AssociatedData(id, _scheme);
        try
        {
            return await _protector.UnprotectAsync(payload, aad, cancellationToken).ConfigureAwait(false);
        }
        catch (CryptographicException exception)
        {
            throw new InvalidDataException("The stored identity key failed protection authentication.", exception);
        }
    }

    internal static IdentityKeyPair ImportAndVerify(IdentityId expectedId, byte[] pkcs8)
    {
        IdentityKeyPair keyPair;
        try
        {
            keyPair = IdentityKeyPair.ImportPkcs8(pkcs8);
        }
        catch (IdentityFormatException exception)
        {
            throw new InvalidDataException("The stored identity key is not a valid P-256 PKCS#8 private key.", exception);
        }

        if (keyPair.Id != expectedId)
        {
            keyPair.Dispose();
            throw new InvalidDataException("The stored identity key does not match the requested identifier.");
        }

        return keyPair;
    }

    private sealed class StoredKey(string scheme, byte[] payload)
    {
        public string Scheme { get; } = scheme;

        public byte[] Payload { get; } = payload;
    }
}

/// <summary>
/// Durable single-host identity key store with one JSON record per key in a dedicated owner-only directory.
/// Every operation takes an in-process gate and an exclusive OS file lock; writes use a flushed temporary file
/// followed by an atomic replace. Files are 0600 on Unix or have an ACL granting only the current user,
/// Administrators and LocalSystem on Windows. A file contains PKCS#8 bytes unprotected beyond that ACL when
/// the store has no protector, and otherwise contains only the authenticated protected payload whose scheme is
/// bound into the associated data. Corrupt, mismatched or downgraded records throw <see cref="InvalidDataException"/>
/// and are never repaired. The same single-host, local-filesystem assumptions as the invitation file store apply.
/// </summary>
public sealed class FileIdentityKeyStore : IIdentityKeyStore
{
    /// <summary>Name of the advisory lock file in the dedicated directory.</summary>
    public const string LockFileName = "keys.lock";

    private const int RecordSchemaVersion = 1;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        WriteIndented = true,
    };

    private readonly OwnerOnlyDirectory _directory;
    private readonly IKeyProtector? _protector;
    private readonly string _scheme;

    /// <summary>Creates or opens the store, creating or tightening the dedicated directory to owner-only permissions.</summary>
    /// <param name="directoryPath">Dedicated directory for key record files.</param>
    /// <param name="protector">An authenticating protector, or null to rely on the owner-only file ACL.</param>
    public FileIdentityKeyStore(string directoryPath, IKeyProtector? protector = null)
    {
        _protector = protector;
        _scheme = IdentityKeyRecordContext.ResolveScheme(protector);
        _directory = new OwnerOnlyDirectory(directoryPath, LockFileName);
        foreach (string path in Directory.EnumerateFiles(_directory.DirectoryPath, "*.json"))
        {
            if (IdentityId.TryParse(Path.GetFileNameWithoutExtension(path), out _))
            {
                _directory.RestrictExistingFile(path);
            }
        }
    }

    /// <summary>The canonical absolute path of the dedicated store directory.</summary>
    public string DirectoryPath => _directory.DirectoryPath;

    /// <summary>The protection scheme this store reads and writes.</summary>
    public string Scheme => _scheme;

    /// <inheritdoc />
    public async ValueTask SaveAsync(IdentityKeyPair keyPair, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] pkcs8 = keyPair.ExportPkcs8();
        try
        {
            byte[] stored = await ProtectAsync(keyPair.Id, pkcs8, cancellationToken).ConfigureAwait(false);
            try
            {
                byte[] json = SerializeRecord(keyPair.Id, stored);
                using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
                _directory.WriteAtomic(GetKeyPath(keyPair.Id), json, cancellationToken);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(stored);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    /// <inheritdoc />
    public async ValueTask<IdentityKeyPair?> FindAsync(IdentityId id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (id.IsEmpty)
        {
            throw new ArgumentException("A non-empty identity identifier is required.", nameof(id));
        }

        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        string path = GetKeyPath(id);
        if (!File.Exists(path))
        {
            return null;
        }

        byte[] bytes = File.ReadAllBytes(path);
        byte[] payload = ReadRecord(id, bytes);
        try
        {
            byte[] pkcs8 = await UnprotectAsync(id, payload, cancellationToken).ConfigureAwait(false);
            try
            {
                return InMemoryIdentityKeyStore.ImportAndVerify(id, pkcs8);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> DeleteAsync(IdentityId id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (id.IsEmpty)
        {
            throw new ArgumentException("A non-empty identity identifier is required.", nameof(id));
        }

        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        string path = GetKeyPath(id);
        if (!File.Exists(path))
        {
            return false;
        }

        File.Delete(path);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<IdentityId>> ListAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        var ids = new List<IdentityId>();
        foreach (string path in Directory.EnumerateFiles(_directory.DirectoryPath, "*.json"))
        {
            if (IdentityId.TryParse(Path.GetFileNameWithoutExtension(path), out IdentityId id))
            {
                ids.Add(id);
            }
        }

        ids.Sort(static (left, right) => string.CompareOrdinal(left.Value, right.Value));
        return ids;
    }

    private string GetKeyPath(IdentityId id) => Path.Combine(_directory.DirectoryPath, id.Value + ".json");

    private async ValueTask<byte[]> ProtectAsync(IdentityId id, byte[] pkcs8, CancellationToken cancellationToken)
    {
        if (_protector is null)
        {
            return pkcs8.ToArray();
        }

        byte[] aad = IdentityKeyRecordContext.AssociatedData(id, _scheme);
        return await _protector.ProtectAsync(pkcs8, aad, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<byte[]> UnprotectAsync(IdentityId id, byte[] payload, CancellationToken cancellationToken)
    {
        if (_protector is null)
        {
            return payload.ToArray();
        }

        byte[] aad = IdentityKeyRecordContext.AssociatedData(id, _scheme);
        try
        {
            return await _protector.UnprotectAsync(payload, aad, cancellationToken).ConfigureAwait(false);
        }
        catch (CryptographicException exception)
        {
            throw new InvalidDataException("The stored identity key failed protection authentication.", exception);
        }
    }

    private byte[] SerializeRecord(IdentityId id, byte[] payload)
    {
        var dto = new KeyRecordDto
        {
            Version = RecordSchemaVersion,
            Id = id.Value,
            Scheme = _scheme,
            Payload = Convert.ToBase64String(payload),
        };
        return JsonSerializer.SerializeToUtf8Bytes(dto, SerializerOptions);
    }

    private byte[] ReadRecord(IdentityId expectedId, byte[] json)
    {
        KeyRecordDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<KeyRecordDto>(json, SerializerOptions);
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("The identity key record is not valid JSON for schema version 1.", exception);
        }

        if (dto is null || dto.Version != RecordSchemaVersion || dto.Id is null || dto.Scheme is null || dto.Payload is null)
        {
            throw new InvalidDataException("The identity key record has a missing or unsupported field.");
        }

        if (!IdentityId.TryParse(dto.Id, out IdentityId recordId) || recordId != expectedId)
        {
            throw new InvalidDataException("The identity key record identifier does not match its file name.");
        }

        if (dto.Scheme != _scheme)
        {
            throw new InvalidDataException("The identity key record scheme does not match this store; scheme downgrade is refused.");
        }

        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(dto.Payload);
        }
        catch (FormatException exception)
        {
            throw new InvalidDataException("The identity key record payload is not valid base64.", exception);
        }

        if (payload.Length == 0)
        {
            throw new InvalidDataException("The identity key record payload is empty.");
        }

        return payload;
    }

    private sealed class KeyRecordDto
    {
        public int? Version { get; set; }

        public string? Id { get; set; }

        public string? Scheme { get; set; }

        public string? Payload { get; set; }
    }
}
