using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.Auth.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _utcTicks;

    public ManualTimeProvider(DateTimeOffset start) => _utcTicks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _utcTicks), TimeSpan.Zero);

    public void Advance(TimeSpan delta) => Interlocked.Add(ref _utcTicks, delta.Ticks);
}

internal sealed class CapturingLoggerProvider : ILoggerProvider
{
    private readonly ConcurrentQueue<string> _messages = new();

    public IReadOnlyList<string> Messages => _messages.ToArray();

    public ILogger CreateLogger(string categoryName) => new CapturingLogger(_messages, categoryName);

    public void Dispose()
    {
    }

    private sealed class CapturingLogger(ConcurrentQueue<string> messages, string categoryName) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull
        {
            return null;
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            string message = $"{logLevel}:{categoryName}:{formatter(state, exception)}";
            if (exception is not null)
            {
                message += Environment.NewLine + exception;
            }

            messages.Enqueue(message);
        }
    }
}

/// <summary>Wraps a store and records every record handed to it so tests can verify no plaintext is present.</summary>
internal sealed class RecordingStore(IBearerTokenStore inner) : IBearerTokenStore
{
    private readonly ConcurrentQueue<BearerTokenRecord> _observed = new();

    public IReadOnlyList<BearerTokenRecord> ObservedRecords => _observed.ToArray();

    public async ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<BearerTokenRecord> records = await inner.ListAsync(cancellationToken);
        foreach (BearerTokenRecord record in records)
        {
            _observed.Enqueue(record);
        }

        return records;
    }

    public async ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
    {
        _observed.Enqueue(record);
        return await inner.TryIssueAsync(record, cancellationToken);
    }

    public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        return inner.TryRevokeAsync(tokenId, revokedAt, cancellationToken);
    }

    public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        return inner.TryRevokeDeviceAsync(deviceId, revokedAt, cancellationToken);
    }

    public async ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
    {
        _observed.Enqueue(replacement);
        return await inner.TryRotateAsync(tokenId, replacement, rotatedAt, cancellationToken);
    }
}

/// <summary>
/// Test-only persistence double that serializes the store snapshot to JSON after every successful mutation and
/// can be restored from that JSON. It exercises the store contract and proves that token secrets never appear
/// in persisted records; it is not shipped as a production store and makes no durability claim.
/// </summary>
internal sealed class JsonBackedStore : IBearerTokenStore
{
    private readonly InMemoryBearerTokenStore _inner;

    private JsonBackedStore(InMemoryBearerTokenStore inner, string json)
    {
        _inner = inner;
        Json = json;
    }

    public string Json { get; private set; }

    public static JsonBackedStore Create() => new(new InMemoryBearerTokenStore(), "[]");

    public static async Task<JsonBackedStore> RestoreAsync(string json)
    {
        List<BearerTokenRecord>? records = JsonSerializer.Deserialize<List<BearerTokenRecord>>(json);
        if (records is null)
        {
            throw new InvalidOperationException("The persisted snapshot is null.");
        }

        InMemoryBearerTokenStore inner = new();
        foreach (BearerTokenRecord record in records.OrderBy(static record => record.RevokedAt is null ? 1 : 0))
        {
            if (!await inner.TryIssueAsync(record))
            {
                throw new InvalidOperationException("The persisted snapshot could not be restored.");
            }
        }

        return new JsonBackedStore(inner, json);
    }

    public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        return _inner.ListAsync(cancellationToken);
    }

    public async ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
    {
        bool changed = await _inner.TryIssueAsync(record, cancellationToken);
        if (changed)
        {
            await SaveAsync(cancellationToken);
        }

        return changed;
    }

    public async ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        bool changed = await _inner.TryRevokeAsync(tokenId, revokedAt, cancellationToken);
        if (changed)
        {
            await SaveAsync(cancellationToken);
        }

        return changed;
    }

    public async ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        int changed = await _inner.TryRevokeDeviceAsync(deviceId, revokedAt, cancellationToken);
        if (changed > 0)
        {
            await SaveAsync(cancellationToken);
        }

        return changed;
    }

    public async ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
    {
        bool changed = await _inner.TryRotateAsync(tokenId, replacement, rotatedAt, cancellationToken);
        if (changed)
        {
            await SaveAsync(cancellationToken);
        }

        return changed;
    }

    private async ValueTask SaveAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<BearerTokenRecord> records = await _inner.ListAsync(cancellationToken);
        Json = JsonSerializer.Serialize(records);
    }
}
