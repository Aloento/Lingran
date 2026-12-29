using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>Runs one TS1 server session for the lifetime of one authenticated HTTP lane.</summary>
/// <remarks>
/// The handler must return promptly on cancellation and must not assume the HTTP request body stays open after it
/// returns. Normal return, failure, cancellation or lane closure disposes the TS1 session and the carrier adapter.
/// </remarks>
public delegate ValueTask HttpLaneSessionHandler(
    Ts1Session session,
    HttpLaneServerLane lane,
    CancellationToken cancellationToken);

/// <summary>
/// Hosts authenticated HTTP lanes as TS1 server sessions. Pass <see cref="Lane"/> to Cover's Preprocessor (or handle
/// it in another Kestrel pipeline) and register the opaque bearer services in Cover's ConfigureServices hook.
/// A default instance requires TLS 1.3 at the lane guard before it constructs a production-admissible TLS carrier.
/// Setting RequireHttps=false yields conservative Unknown evidence, so the public TS1 factory fails closed; only
/// the integration-test assembly can opt into the internal loopback-functional gate.
/// </summary>
public sealed class HttpLaneSessionServer : IAsyncDisposable, IHttpLaneSessionHost
{
    private readonly HttpLaneServer _lane;
    private readonly HttpLaneSessionHandler _handler;
    private readonly Func<ITs1CarrierConnection, Ts1Session> _sessionFactory;
    private readonly object _gate = new();
    private readonly Dictionary<long, Run> _runs = new();
    private long _nextRunId;
    private bool _disposeStarted;
    private Task? _disposeTask;

    /// <summary>Creates a host using the production session factory, which accepts only authenticated TLS 1.3 carriers.</summary>
    /// <param name="options">HTTP lane admission settings. OnLaneStartedAsync is owned by this host and must be null.</param>
    /// <param name="handler">Application flow handler. Its lifetime is bounded by this session's lane.</param>
    public HttpLaneSessionServer(HttpLaneServerOptions options, HttpLaneSessionHandler handler)
        : this(options, handler, static connection => Ts1ServerSession.Create(connection))
    {
    }

    internal HttpLaneSessionServer(
        HttpLaneServerOptions options,
        HttpLaneSessionHandler handler,
        Func<ITs1CarrierConnection, Ts1Session> sessionFactory)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(sessionFactory);
        if (options.AllowGroupedLanes)
        {
            throw new ArgumentException("Grouped lanes require an explicitly grouped session host; this single-lane host does not aggregate them.", nameof(options));
        }
        if (options.OnLaneStartedAsync is not null)
        {
            throw new ArgumentException("OnLaneStartedAsync is managed by HttpLaneSessionServer; use the handler parameter instead.", nameof(options));
        }
        _handler = handler;
        _sessionFactory = sessionFactory;
        var laneOptions = new HttpLaneServerOptions
        {
            Path = options.Path,
            MaxPacketSize = options.MaxPacketSize,
            MaxConcurrentLanes = options.MaxConcurrentLanes,
            OutboundQueueCapacity = options.OutboundQueueCapacity,
            MaxWriteBatchBytes = options.MaxWriteBatchBytes,
            TokenRevalidationInterval = options.TokenRevalidationInterval,
            RequireHttps = options.RequireHttps,
            OnLaneStartedAsync = OnLaneStartedAsync,
        };
        _lane = new HttpLaneServer(laneOptions);
    }

    /// <summary>The underlying HTTP lane handler, suitable as Cover's Preprocessor or for an equivalent pipeline.</summary>
    public HttpLaneServer Lane => _lane;

    /// <summary>Number of sessions whose run task has not yet finished cleanup.</summary>
    public int ActiveSessions
    {
        get
        {
            lock (_gate) return _runs.Count;
        }
    }

    private ValueTask OnLaneStartedAsync(HttpLaneServerLane lane, CancellationToken cancellationToken)
    {
        // These constructors cannot fail for valid options above. The production path checks the evidence again in
        // Ts1ServerSession.Create; the internal path bypasses that gate only for the named integration-test assembly.
        ITs1CarrierConnection connection = _lane.Options.RequireHttps
            ? HttpLaneServerCarrierConnection.FromServerAdmittedVerifiedLane(lane)
            : HttpLaneServerCarrierConnection.FromAuthenticatedLane(lane);
        Ts1Session session;
        try
        {
            session = _sessionFactory(connection);
        }
        catch
        {
            try
            {
                connection.Abort();
            }
            catch
            {
            }
            _ = connection.DisposeAsync();
            throw;
        }

        Run run;
        lock (_gate)
        {
            run = new Run(++_nextRunId, session, connection, lane, cancellationToken);
            if (!_disposeStarted)
            {
                _runs.Add(run.Id, run);
                run.Task = RunAsync(run);
                return ValueTask.CompletedTask;
            }
        }

        // Raced with DisposeAsync: do not start the application handler for an orphaned session.
        run.Task = DisposeOrphanAsync(run).AsTask();
        throw new ObjectDisposedException(nameof(HttpLaneSessionServer));
    }

    private async Task RunAsync(Run run)
    {
        // Let OnLaneStartedAsync return to the lane reader so request frames can flow before application code runs.
        await Task.Yield();
        try
        {
            await _handler(run.Session, run.Lane, run.CancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (run.CancellationToken.IsCancellationRequested)
        {
        }
        catch
        {
            // Do not let an application handler exception leave a half-open carrier behind or escape unobserved.
            try
            {
                run.Lane.Abort();
            }
            catch
            {
            }
        }
        finally
        {
            await DisposeRunAsync(run).ConfigureAwait(false);
            lock (_gate) _runs.Remove(run.Id);
        }
    }

    private static async ValueTask DisposeOrphanAsync(Run run)
    {
        await DisposeRunAsync(run).ConfigureAwait(false);
    }

    private static async ValueTask DisposeRunAsync(Run run)
    {
        try
        {
            await run.Session.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }
        try
        {
            await run.Connection.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }
    }

    /// <summary>
    /// Stops all hosted TS1 sessions by aborting their carriers and awaiting handler cleanup (bounded by five
    /// seconds). Call this before stopping Kestrel if a handler can be blocked on an open application flow.
    /// </summary>
    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_disposeTask is null)
            {
                _disposeStarted = true;
                _disposeTask = DisposeCoreAsync();
            }
            return new ValueTask(_disposeTask);
        }
    }

    private async Task DisposeCoreAsync()
    {
        Run[] runs;
        lock (_gate) runs = _runs.Values.ToArray();
        await Task.WhenAll(runs.Select(static run => DisposeRunAsync(run).AsTask())).ConfigureAwait(false);
        Task[] tasks = runs.Select(static run => run.Task ?? Task.CompletedTask).ToArray();
        if (tasks.Length == 0) return;
        try
        {
            await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }
    }

    private sealed class Run
    {
        public Run(
            long id,
            Ts1Session session,
            ITs1CarrierConnection connection,
            HttpLaneServerLane lane,
            CancellationToken cancellationToken)
        {
            Id = id;
            Session = session;
            Connection = connection;
            Lane = lane;
            CancellationToken = cancellationToken;
        }

        public long Id { get; }
        public Ts1Session Session { get; }
        public ITs1CarrierConnection Connection { get; }
        public HttpLaneServerLane Lane { get; }
        public CancellationToken CancellationToken { get; }
        public Task? Task { get; set; }
    }
}
