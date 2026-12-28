using TsubasaSharp.V1.Auth;

namespace TsubasaSharp.V1.HttpLane;

/// <summary>
/// Binds an admitted lane to its token record. Successful in-process store mutations signal invalidation
/// synchronously through <see cref="IBearerTokenInvalidationSource"/>; a bounded periodic revalidation covers
/// stores without that optional interface and out-of-process changes. The periodic loop also rechecks no later
/// than the token's expiry. Any read failure, loss of the record, revocation, rotation or expiry invalidates.
/// </summary>
internal sealed class HttpLaneServerCredentialLease : IAsyncDisposable
{
    private readonly BearerTokenService _tokens;
    private readonly Guid _tokenId;
    private readonly TimeSpan _revalidationInterval;
    private readonly TimeProvider _timeProvider;
    private readonly IBearerTokenInvalidationSource? _source;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly object _bindGate = new();
    private Action? _onInvalidated;
    private Task? _watchTask;
    private long _expiresAtUtcTicks;
    private int _invalidated;
    private int _disposed;

    public HttpLaneServerCredentialLease(
        BearerTokenService tokens,
        Guid tokenId,
        TimeSpan revalidationInterval,
        TimeProvider timeProvider,
        IBearerTokenInvalidationSource? source)
    {
        _tokens = tokens;
        _tokenId = tokenId;
        _revalidationInterval = revalidationInterval;
        _timeProvider = timeProvider;
        _source = source;
    }

    public bool IsInvalidated => Volatile.Read(ref _invalidated) != 0;

    /// <summary>Subscribes, reads the first active-record snapshot and starts bounded revalidation.</summary>
    public async ValueTask<bool> StartAsync(CancellationToken cancellationToken)
    {
        if (_source is not null)
        {
            _source.Invalidated += OnStoreInvalidated;
        }

        BearerTokenDescriptor? active;
        try
        {
            active = await _tokens.GetActiveAsync(_tokenId, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            Unsubscribe();
            throw;
        }

        if (active is null || IsInvalidated)
        {
            Invalidate();
            return false;
        }

        Volatile.Write(ref _expiresAtUtcTicks, active.ExpiresAt.UtcDateTime.Ticks);
        _watchTask = WatchAsync();
        return !IsInvalidated;
    }

    /// <summary>Attaches the lane invalidation action, invoking it immediately if revocation won the race.</summary>
    public void Bind(Action onInvalidated)
    {
        ArgumentNullException.ThrowIfNull(onInvalidated);
        bool invokeNow;
        lock (_bindGate)
        {
            invokeNow = IsInvalidated;
            if (!invokeNow)
            {
                _onInvalidated = onInvalidated;
            }
        }

        if (invokeNow)
        {
            InvokeSafely(onInvalidated);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Unsubscribe();
        _lifetime.Cancel();
        Task? watch = Interlocked.Exchange(ref _watchTask, null);
        if (watch is not null)
        {
            try
            {
                await watch.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        _lifetime.Dispose();
    }

    private async Task WatchAsync()
    {
        CancellationToken cancellationToken = _lifetime.Token;
        while (!cancellationToken.IsCancellationRequested)
        {
            TimeSpan delay = _revalidationInterval;
            long expiresAtTicks = Volatile.Read(ref _expiresAtUtcTicks);
            if (expiresAtTicks != 0)
            {
                TimeSpan remaining = new DateTime(expiresAtTicks, DateTimeKind.Utc) - _timeProvider.GetUtcNow().UtcDateTime;
                if (remaining <= TimeSpan.Zero)
                {
                    Invalidate();
                    return;
                }

                if (remaining < delay)
                {
                    delay = remaining;
                }
            }

            try
            {
                await Task.Delay(delay, _timeProvider, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }

            BearerTokenDescriptor? active;
            try
            {
                active = await _tokens.GetActiveAsync(_tokenId, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch
            {
                // A lease that cannot prove the credential is still active must fail closed.
                Invalidate();
                return;
            }

            if (active is null)
            {
                Invalidate();
                return;
            }

            Volatile.Write(ref _expiresAtUtcTicks, active.ExpiresAt.UtcDateTime.Ticks);
        }
    }

    private void OnStoreInvalidated(BearerTokenInvalidation invalidation)
    {
        if (invalidation.TokenId == _tokenId)
        {
            Invalidate();
        }
    }

    private void Invalidate()
    {
        if (Interlocked.Exchange(ref _invalidated, 1) != 0)
        {
            return;
        }

        try
        {
            _lifetime.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        Action? callback;
        lock (_bindGate)
        {
            callback = _onInvalidated;
        }

        if (callback is not null)
        {
            InvokeSafely(callback);
        }
    }

    private static void InvokeSafely(Action callback)
    {
        try
        {
            callback();
        }
        catch
        {
            // Invalidation is already recorded. Transport cleanup is idempotent and must not fail a revoke call.
        }
    }

    private void Unsubscribe()
    {
        if (_source is not null)
        {
            _source.Invalidated -= OnStoreInvalidated;
        }
    }
}
