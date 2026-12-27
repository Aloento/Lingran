namespace TsubasaSharp.V1.Dns;

/// <summary>Lifecycle state derived from a pool's own consecutive upstream failures and circuit timer.</summary>
public enum DnsPoolState
{
    Healthy,
    Degraded,
    Unavailable,
}

/// <summary>Per-pool limits and lifecycle. A pool never shares its cache, timeout, or health with another pool.</summary>
public sealed class DnsPoolOptions
{
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    public int MaxConcurrentQueries { get; init; } = 256;

    /// <summary>Consecutive upstream failures needed to open this pool's circuit. Its default is intentionally finite.</summary>
    public int FailureThreshold { get; init; } = 5;

    public TimeSpan CircuitBreakDuration { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>An explicit cache for this pool. Mutually exclusive with <see cref="CacheOptions"/>.</summary>
    public DnsResponseCache? Cache { get; init; }

    public DnsResponseCacheOptions? CacheOptions { get; init; }

    public TimeProvider? TimeProvider { get; init; }

    internal void Validate()
    {
        if (Timeout <= TimeSpan.Zero || Timeout.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(Timeout), "Timeout must be positive and within the timer range.");
        }

        if (MaxConcurrentQueries is < 1 or > 1_000_000)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentQueries), "MaxConcurrentQueries must be between 1 and 1,000,000.");
        }

        if (FailureThreshold < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(FailureThreshold), "FailureThreshold must be at least 1.");
        }

        if (CircuitBreakDuration <= TimeSpan.Zero || CircuitBreakDuration.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(CircuitBreakDuration), "CircuitBreakDuration must be positive and within the timer range.");
        }

        if (Cache is not null && CacheOptions is not null)
        {
            throw new ArgumentException("Specify either Cache or CacheOptions for a pool, not both.");
        }

        CacheOptions?.Validate();
    }
}

/// <summary>An immutable, time-stamped view of one pool's own health and request counters.</summary>
public sealed record DnsPoolHealthSnapshot(
    string PoolId,
    DnsPoolState State,
    long TotalRequests,
    long UpstreamQueries,
    long Succeeded,
    long Failed,
    long Timeouts,
    long CacheHits,
    long CacheMisses,
    long RejectedOverloaded,
    long RejectedCircuitOpen,
    int ActiveQueries,
    int ConsecutiveFailures,
    DnsUpstreamFailure? LastFailureKind,
    string? LastFailureMessage,
    DateTimeOffset? LastFailureAt,
    DateTimeOffset? CircuitOpenUntil);

/// <summary>
/// Exactly one independently configured upstream per named pool. Upstream responses are transaction-validated
/// and filtered before they reach the caller; any failure produces SERVFAIL and never retries elsewhere.
/// </summary>
public sealed class DnsPool
{
    private readonly IDnsUpstream _upstream;
    private readonly DnsResponseCache _cache;
    private readonly DnsPoolOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _concurrency;
    private readonly object _gate = new();

    private long _totalRequests;
    private long _upstreamQueries;
    private long _succeeded;
    private long _failed;
    private long _timeouts;
    private long _cacheHits;
    private long _cacheMisses;
    private long _rejectedOverloaded;
    private long _rejectedCircuitOpen;
    private int _activeQueries;
    private int _consecutiveFailures;
    private int _probeInFlight;
    private DnsUpstreamFailure? _lastFailureKind;
    private string? _lastFailureMessage;
    private DateTimeOffset? _lastFailureAt;
    private DateTimeOffset? _circuitOpenUntil;

    public DnsPool(string id, IDnsUpstream upstream, bool isLocal = false, DnsPoolOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentNullException.ThrowIfNull(upstream);
        options ??= new DnsPoolOptions();
        options.Validate();
        Id = id;
        IsLocal = isLocal;
        _upstream = upstream;
        _options = options;
        _timeProvider = options.TimeProvider ?? TimeProvider.System;
        _cache = options.Cache ?? new DnsResponseCache(options.CacheOptions, _timeProvider);
        _concurrency = new SemaphoreSlim(options.MaxConcurrentQueries, options.MaxConcurrentQueries);
    }

    public string Id { get; }

    /// <summary>Marks a pool as explicitly local. Query selection, not address contents, decides whether a pool is local.</summary>
    public bool IsLocal { get; }

    public IDnsUpstream Upstream => _upstream;

    public DnsResponseCache Cache => _cache;

    public DnsPoolOptions Options => _options;

    public DnsPoolHealthSnapshot GetHealth()
    {
        lock (_gate)
        {
            DnsPoolState state = _circuitOpenUntil is not null
                ? DnsPoolState.Unavailable
                : _consecutiveFailures > 0 ? DnsPoolState.Degraded : DnsPoolState.Healthy;
            return new DnsPoolHealthSnapshot(
                Id, state,
                Interlocked.Read(ref _totalRequests),
                Interlocked.Read(ref _upstreamQueries),
                Interlocked.Read(ref _succeeded),
                Interlocked.Read(ref _failed),
                Interlocked.Read(ref _timeouts),
                Interlocked.Read(ref _cacheHits),
                Interlocked.Read(ref _cacheMisses),
                Interlocked.Read(ref _rejectedOverloaded),
                Interlocked.Read(ref _rejectedCircuitOpen),
                Volatile.Read(ref _activeQueries),
                _consecutiveFailures,
                _lastFailureKind,
                _lastFailureMessage,
                _lastFailureAt,
                _circuitOpenUntil);
        }
    }

    /// <summary>
    /// Answers one validated recursive query using only this pool's cache and upstream. The caller's
    /// cancellation token is honoured; upstream timeouts and protocol failures are reported as SERVFAIL.
    /// </summary>
    public async ValueTask<DnsMessage> ResolveAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.IsResponse || query.Questions.Count != 1)
        {
            throw new ArgumentException("A pool accepts one non-response DNS question.", nameof(query));
        }

        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _totalRequests);

        if (_cache.TryGet(query, out DnsMessage? cached) && cached is not null)
        {
            Interlocked.Increment(ref _cacheHits);
            return cached;
        }

        Interlocked.Increment(ref _cacheMisses);
        DateTimeOffset now = _timeProvider.GetUtcNow();
        bool probe;
        lock (_gate)
        {
            if (_circuitOpenUntil is not null)
            {
                if (now < _circuitOpenUntil.Value || _probeInFlight != 0)
                {
                    Interlocked.Increment(ref _rejectedCircuitOpen);
                    return DnsResponses.Error(query, DnsRcode.ServerFailure);
                }

                _probeInFlight = 1;
                probe = true;
            }
            else
            {
                probe = false;
            }
        }

        if (!await _concurrency.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            if (probe)
            {
                lock (_gate) { _probeInFlight = 0; }
            }

            Interlocked.Increment(ref _rejectedOverloaded);
            return DnsResponses.Error(query, DnsRcode.ServerFailure);
        }

        Interlocked.Increment(ref _activeQueries);
        bool outcomeRecorded = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            DnsMessage upstreamQuery = query.Clone();
            ushort transactionId = DnsQueryFactory.CreateTransactionId();
            if (transactionId == query.Id)
            {
                transactionId = unchecked((ushort)(transactionId + 1));
            }
            upstreamQuery.Id = transactionId;
            upstreamQuery.IsResponse = false;
            upstreamQuery.Opcode = 0;
            upstreamQuery.RecursionDesired = true;
            upstreamQuery.Truncated = false;
            Interlocked.Increment(ref _upstreamQueries);

            DnsMessage response;
            using (CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                timeoutCts.CancelAfter(_options.Timeout);
                try
                {
                    Task<DnsMessage> upstreamTask = _upstream.QueryAsync(upstreamQuery, timeoutCts.Token).AsTask();
                    response = await upstreamTask.WaitAsync(_options.Timeout, _timeProvider, cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    RecordFailure(probe, DnsUpstreamFailure.Timeout, "The upstream query exceeded the pool timeout.");
                    outcomeRecorded = true;
                    return DnsResponses.Error(query, DnsRcode.ServerFailure);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    RecordFailure(probe, DnsUpstreamFailure.Timeout, "The upstream query timed out or was cancelled by its transport.");
                    outcomeRecorded = true;
                    return DnsResponses.Error(query, DnsRcode.ServerFailure);
                }
            }

            DnsResponseValidator.Validate(upstreamQuery, response);
            DnsMessage filtered = DnsResponseFilter.Filter(upstreamQuery, response);
            DnsMessage result = filtered.Clone();
            result.Id = query.Id;
            result.Questions.Clear();
            DnsQuestion question = query.Questions[0];
            result.Questions.Add(new DnsQuestion(question.Name, question.Type, question.Class));
            result.RecursionDesired = query.RecursionDesired;
            result.CheckingDisabled = query.CheckingDisabled;

            _cache.Store(query, result);
            RecordSuccess(probe);
            outcomeRecorded = true;
            return result;
        }
        catch (DnsUpstreamException ex)
        {
            RecordFailure(probe, ex.Failure, ex.Message);
            outcomeRecorded = true;
            return DnsResponses.Error(query, DnsRcode.ServerFailure);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            RecordFailure(probe, DnsUpstreamFailure.Io, ex.Message);
            outcomeRecorded = true;
            return DnsResponses.Error(query, DnsRcode.ServerFailure);
        }
        finally
        {
            if (probe && !outcomeRecorded)
            {
                lock (_gate) { _probeInFlight = 0; }
            }
            Interlocked.Decrement(ref _activeQueries);
            _concurrency.Release();
        }
    }

    private void RecordSuccess(bool probe)
    {
        Interlocked.Increment(ref _succeeded);
        lock (_gate)
        {
            _consecutiveFailures = 0;
            _circuitOpenUntil = null;
            if (probe)
            {
                _probeInFlight = 0;
            }
        }
    }

    private void RecordFailure(bool probe, DnsUpstreamFailure kind, string message)
    {
        Interlocked.Increment(ref _failed);
        if (kind == DnsUpstreamFailure.Timeout)
        {
            Interlocked.Increment(ref _timeouts);
        }
        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            _lastFailureKind = kind;
            _lastFailureMessage = message;
            _lastFailureAt = now;
            _consecutiveFailures++;
            if (_consecutiveFailures >= _options.FailureThreshold || (probe && _circuitOpenUntil is not null))
            {
                _circuitOpenUntil = now + _options.CircuitBreakDuration;
                _consecutiveFailures = _options.FailureThreshold;
            }
            if (probe)
            {
                _probeInFlight = 0;
            }
        }
    }
}
