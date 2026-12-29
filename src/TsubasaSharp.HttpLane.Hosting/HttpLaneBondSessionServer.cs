using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.HttpLane.Bond;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Experimental default-off host that aggregates exactly N authenticated HTTP lanes into one TS1 server session
/// through <see cref="BondCarrierConnection"/>. Every lane must belong to the same device and bearer token (jti),
/// present the same group id/capability, and carry a distinct index. By default (GapExpiryMs = 0,
/// RetireFailedLanes = false) failure, cancellation, or closure of any member closes the whole logical carrier.
/// The explicit P0 opt-ins may skip bounded missing packet sequences after GapExpiryMs and retire only a
/// transport-failed or timed-out child while a healthy lane remains; authentication, protocol and ordinary
/// peer/local closure still close the bond. There is no reconnect or per-block lane replacement.
/// </summary>
public sealed class HttpLaneBondSessionServer : IAsyncDisposable, IHttpLaneSessionHost
{
    private readonly HttpLaneServer _lane;
    private readonly HttpLaneSessionHandler _handler;
    private readonly Func<ITs1CarrierConnection, Ts1Session> _sessionFactory;
    private readonly BondCarrierOptions _bond;
    private readonly TimeSpan _formationTimeout;
    private readonly int _maxPendingGroups;
    private readonly object _gate = new();
    private readonly Dictionary<GroupKey, PendingGroup> _pending = new();
    private readonly Dictionary<long, Run> _runs = new();
    private long _nextRunId;
    private bool _disposeStarted;
    private Task? _disposeTask;

    /// <summary>Creates a grouped host with the production TLS 1.3 session factory.</summary>
    public HttpLaneBondSessionServer(HttpLaneServerOptions options, BondCarrierOptions bondOptions, HttpLaneSessionHandler handler, TimeSpan? groupFormationTimeout = null, int maxPendingGroups = 16)
        : this(options, bondOptions, handler, static connection => Ts1ServerSession.Create(connection), groupFormationTimeout, maxPendingGroups)
    {
    }

    internal HttpLaneBondSessionServer(
        HttpLaneServerOptions options,
        BondCarrierOptions bondOptions,
        HttpLaneSessionHandler handler,
        Func<ITs1CarrierConnection, Ts1Session> sessionFactory,
        TimeSpan? groupFormationTimeout = null,
        int maxPendingGroups = 16)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(bondOptions);
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(sessionFactory);
        if (options.OnLaneStartedAsync is not null)
        {
            throw new ArgumentException("OnLaneStartedAsync is managed by HttpLaneBondSessionServer; use the handler parameter instead.", nameof(options));
        }
        if (!options.AllowGroupedLanes)
        {
            throw new ArgumentException("AllowGroupedLanes must be explicitly enabled for a grouped session host.", nameof(options));
        }
        if (bondOptions.LaneCount is not (2 or 4 or 8))
        {
            throw new ArgumentOutOfRangeException(nameof(bondOptions), "A grouped host requires LaneCount 2, 4 or 8.");
        }
        // Validate and retain the caller's exact policy: no field is silently clamped and the same values
        // reach every BondCarrierConnection in PrepareGroupLocked.
        bondOptions.Validate();
        if (options.MaxConcurrentLanes < bondOptions.LaneCount)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentLanes must admit at least one complete group.");
        }
        _formationTimeout = groupFormationTimeout ?? TimeSpan.FromSeconds(5);
        if (_formationTimeout < TimeSpan.FromMilliseconds(100) || _formationTimeout > TimeSpan.FromSeconds(30))
        {
            throw new ArgumentOutOfRangeException(nameof(groupFormationTimeout), "Group formation timeout must be between 100 ms and 30 seconds.");
        }
        if (maxPendingGroups is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(maxPendingGroups), "maxPendingGroups must be in 1..1024.");
        }
        _bond = bondOptions;
        _handler = handler;
        _sessionFactory = sessionFactory;
        _maxPendingGroups = maxPendingGroups;
        var laneOptions = new HttpLaneServerOptions
        {
            Path = options.Path,
            MaxPacketSize = options.MaxPacketSize,
            MaxConcurrentLanes = options.MaxConcurrentLanes,
            OutboundQueueCapacity = options.OutboundQueueCapacity,
            MaxWriteBatchBytes = options.MaxWriteBatchBytes,
            TokenRevalidationInterval = options.TokenRevalidationInterval,
            RequireHttps = options.RequireHttps,
            AllowGroupedLanes = true,
            RequireGroupedLanes = true,
            OnLaneStartedAsync = OnLaneStartedAsync,
        };
        _lane = new HttpLaneServer(laneOptions);
    }

    /// <summary>The underlying lane handler, suitable for Cover's Preprocessor or an equivalent Kestrel pipeline.</summary>
    public HttpLaneServer Lane => _lane;

    /// <summary>The exact validated P0 policy forwarded to every formed bond (immutable init-only values).</summary>
    public BondCarrierOptions BondOptions => _bond;

    /// <summary>Number of fully formed grouped sessions whose run task has not yet finished cleanup.</summary>
    public int ActiveSessions
    {
        get { lock (_gate) return _runs.Count; }
    }

    /// <summary>Number of incomplete groups awaiting their remaining lanes; bounded by maxPendingGroups.</summary>
    public int PendingGroups
    {
        get { lock (_gate) return _pending.Count; }
    }

    /// <summary>Value-free snapshots for currently active bonds; empty when no grouped session is active.</summary>
    public IReadOnlyList<BondCarrierStatus> ActiveBondStatuses
    {
        get
        {
            lock (_gate)
            {
                return _runs.Values.Select(static run => run.Connection.GetStatus()).ToArray();
            }
        }
    }

    private async ValueTask OnLaneStartedAsync(HttpLaneServerLane lane, CancellationToken cancellationToken)
    {
        HttpLaneGroupAdmission group = lane.Group ?? throw new InvalidOperationException("A grouped host requires a group presentation on every lane.");
        if (group.LaneCount != _bond.LaneCount)
        {
            throw new InvalidOperationException("The lane group count does not match this host's bond lane count.");
        }
        if (!Guid.TryParse(lane.TokenId, out Guid tokenId) || tokenId == Guid.Empty
            || !Guid.TryParse(lane.DeviceId, out Guid deviceId) || deviceId == Guid.Empty)
        {
            throw new InvalidOperationException("The authenticated principal does not carry a device and token binding.");
        }

        ITs1CarrierConnection child = _lane.Options.RequireHttps
            ? HttpLaneServerCarrierConnection.FromServerAdmittedVerifiedLane(lane)
            : HttpLaneServerCarrierConnection.FromAuthenticatedLane(lane);
        var key = new GroupKey(deviceId, tokenId, group.GroupId);
        PendingGroup? pending = null;
        Exception? failure = null;
        List<ITs1CarrierConnection>? childrenToDispose = null;
        List<HttpLaneServerLane>? lanesToAbort = null;
        lock (_gate)
        {
            if (_disposeStarted)
            {
                failure = new ObjectDisposedException(nameof(HttpLaneBondSessionServer));
            }
            else if (!_pending.TryGetValue(key, out pending))
            {
                if (_pending.Count >= _maxPendingGroups)
                {
                    failure = new InvalidOperationException("Too many incomplete lane groups are pending.");
                }
                else
                {
                    pending = new PendingGroup(key, group, group.LaneCount, _formationTimeout, this);
                    _pending.Add(key, pending);
                    AddLaneLocked(pending, group.LaneIndex, lane, child, cancellationToken);
                }
            }
            else if (pending.Failed || pending.Prepared || pending.Lanes.ContainsKey(group.LaneIndex)
                || !pending.Capability.MatchesCapability(group))
            {
                // A colliding or forged member invalidates the whole incomplete group, not only this request.
                lanesToAbort = pending.Lanes.Values.Select(static item => item.Lane).ToList();
                childrenToDispose = FailPendingLocked(pending, new InvalidOperationException("The lane group presentation does not match an existing pending group."));
                failure = new InvalidOperationException("The lane group presentation does not match an existing pending group.");
                pending = null;
            }
            else
            {
                AddLaneLocked(pending, group.LaneIndex, lane, child, cancellationToken);
            }

            if (failure is null && pending is not null && !pending.Failed && !pending.Prepared && pending.Lanes.Count == pending.LaneCount)
            {
                try
                {
                    try { pending.Timeout.CancelAfter(Timeout.InfiniteTimeSpan); } catch { }
                    PreparedGroup prepared = PrepareGroupLocked(pending);
                    pending.Prepared = true;
                    _pending.Remove(key);
                    pending.Completion.TrySetResult(prepared);
                }
                catch (Exception exception)
                {
                    lanesToAbort = pending.Lanes.Values.Select(static item => item.Lane).ToList();
                    childrenToDispose = FailPendingLocked(pending, exception);
                    failure = exception;
                    pending = null;
                }
            }
        }

        if (failure is not null)
        {
            if (lanesToAbort is not null)
            {
                foreach (HttpLaneServerLane failedLane in lanesToAbort) TryAbort(failedLane);
            }
            if (childrenToDispose is not null)
            {
                foreach (ITs1CarrierConnection failedChild in childrenToDispose) _ = DisposeChildAsync(failedChild);
            }
            _ = DisposeChildAsync(child);
            ExceptionDispatchInfo.Throw(failure);
        }

        PendingGroup formed = pending ?? throw new InvalidOperationException("The lane group was not formed.");
        try
        {
            await formed.Completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            FailPendingGroup(formed, new OperationCanceledException("A member lane was cancelled before the group formed.", cancellationToken));
            throw;
        }
    }

    private static void AddLaneLocked(PendingGroup pending, int index, HttpLaneServerLane lane, ITs1CarrierConnection child, CancellationToken cancellationToken)
    {
        pending.Lanes.Add(index, new PendingLane(lane, child, cancellationToken));
    }

    private PreparedGroup PrepareGroupLocked(PendingGroup pending)
    {
        PendingLane[] ordered = pending.Lanes.OrderBy(static pair => pair.Key).Select(static pair => pair.Value).ToArray();
        CancellationToken[] laneTokens = ordered.Select(static item => item.CancellationToken).ToArray();
        ITs1CarrierConnection[] children = ordered.Select(static item => item.Connection).ToArray();
        var bond = new BondCarrierConnection(children, _bond);
        Ts1Session session;
        try
        {
            session = _sessionFactory(bond);
        }
        catch
        {
            _ = DisposeChildAsync(bond);
            throw;
        }
        var lifetime = CancellationTokenSource.CreateLinkedTokenSource(laneTokens);
        HttpLaneServerLane primary = ordered[0].Lane;
        var run = new Run(++_nextRunId, session, bond, primary, lifetime, pending);
        pending.ActiveRun = run;
        _runs.Add(run.Id, run);
        run.Task = RunAsync(run);
        return new PreparedGroup(run);
    }

    private async Task RunAsync(Run run)
    {
        await Task.Yield();
        try
        {
            await _handler(run.Session, run.PrimaryLane, run.Lifetime.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (run.Lifetime.IsCancellationRequested)
        {
        }
        catch
        {
            // One logical carrier: a handler failure closes every member lane, never leaving orphans.
            try { run.Lifetime.Cancel(); } catch { }
            try { run.Connection.Abort(); } catch { }
        }
        finally
        {
            await DisposeRunAsync(run).ConfigureAwait(false);
            lock (_gate) _runs.Remove(run.Id);
            run.Lifetime.Dispose();
            DisposeTimerSafely(run.Group);
        }
    }

    private static void DisposeTimerSafely(PendingGroup group)
    {
        try { group.Timeout.CancelAfter(Timeout.InfiniteTimeSpan); } catch { }
        try { group.Timeout.Dispose(); } catch { }
    }

    private static async ValueTask DisposeRunAsync(Run run)
    {
        try { await run.Session.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await run.Connection.DisposeAsync().ConfigureAwait(false); } catch { }
    }

    private List<ITs1CarrierConnection> FailPendingLocked(PendingGroup pending, Exception exception)
    {
        pending.Failed = true;
        try { pending.Timeout.CancelAfter(Timeout.InfiniteTimeSpan); } catch { }
        _pending.Remove(pending.Key);
        pending.Completion.TrySetException(exception);
        return pending.Lanes.Values.Select(static item => item.Connection).ToList();
    }

    private void FailPendingGroup(PendingGroup pending, Exception exception)
    {
        List<ITs1CarrierConnection>? children = null;
        HttpLaneServerLane[]? lanes = null;
        lock (_gate)
        {
            if (!pending.Failed && !pending.Prepared && !pending.Completion.Task.IsCompletedSuccessfully)
            {
                lanes = pending.Lanes.Values.Select(static item => item.Lane).ToArray();
                children = FailPendingLocked(pending, exception);
            }
        }
        if (children is null) return;
        if (lanes is not null) foreach (HttpLaneServerLane lane in lanes) TryAbort(lane);
        foreach (ITs1CarrierConnection child in children) _ = DisposeChildAsync(child);
    }

    private void OnGroupTimeout(PendingGroup pending)
    {
        FailPendingGroup(pending, new TimeoutException("The lane group did not receive all member lanes before the formation timeout."));
    }

    private static void TryAbort(HttpLaneServerLane lane)
    {
        try { lane.Abort(); } catch { }
    }

    private static async ValueTask DisposeChildAsync(ITs1CarrierConnection child)
    {
        try { child.Abort(); } catch { }
        try { await child.DisposeAsync().ConfigureAwait(false); } catch { }
    }

    /// <summary>Stops all pending and active groups, aborts child lanes, and waits for handler cleanup (at most five seconds).</summary>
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
        List<ITs1CarrierConnection> pendingChildren = new();
        List<HttpLaneServerLane> pendingLanes = new();
        Run[] runs;
        lock (_gate)
        {
            foreach (PendingGroup group in _pending.Values)
            {
                pendingLanes.AddRange(group.Lanes.Values.Select(static item => item.Lane));
                pendingChildren.AddRange(FailPendingLocked(group, new ObjectDisposedException(nameof(HttpLaneBondSessionServer))));
            }
            _pending.Clear();
            runs = _runs.Values.ToArray();
        }
        foreach (HttpLaneServerLane lane in pendingLanes) TryAbort(lane);
        foreach (ITs1CarrierConnection child in pendingChildren) _ = DisposeChildAsync(child);
        foreach (Run run in runs)
        {
            try { run.Lifetime.Cancel(); } catch { }
            try { run.Connection.Abort(); } catch { }
            await DisposeRunAsync(run).ConfigureAwait(false);
        }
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

    private readonly record struct GroupKey(Guid DeviceId, Guid TokenId, string GroupId);

    private sealed class PendingGroup
    {
        public PendingGroup(GroupKey key, HttpLaneGroupAdmission capability, int laneCount, TimeSpan timeout, HttpLaneBondSessionServer owner)
        {
            Key = key;
            Capability = capability;
            LaneCount = laneCount;
            Timeout = new CancellationTokenSource(timeout);
            Timeout.Token.Register(static state =>
            {
                var pair = ((HttpLaneBondSessionServer Owner, PendingGroup Group))state!;
                pair.Owner.OnGroupTimeout(pair.Group);
            }, (owner, this));
        }

        public GroupKey Key { get; }
        public HttpLaneGroupAdmission Capability { get; }
        public int LaneCount { get; }
        public CancellationTokenSource Timeout { get; }
        public Dictionary<int, PendingLane> Lanes { get; } = new();
        public TaskCompletionSource<PreparedGroup> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Prepared { get; set; }
        public bool Failed { get; set; }
        public Run? ActiveRun { get; set; }
    }

    private sealed class PendingLane
    {
        public PendingLane(HttpLaneServerLane lane, ITs1CarrierConnection connection, CancellationToken cancellationToken)
        {
            Lane = lane;
            Connection = connection;
            CancellationToken = cancellationToken;
        }
        public HttpLaneServerLane Lane { get; }
        public ITs1CarrierConnection Connection { get; }
        public CancellationToken CancellationToken { get; }
    }

    private sealed class PreparedGroup
    {
        public PreparedGroup(Run run) => Run = run;
        public Run Run { get; }
    }

    private sealed class Run
    {
        public Run(long id, Ts1Session session, BondCarrierConnection connection, HttpLaneServerLane primaryLane, CancellationTokenSource lifetime, PendingGroup group)
        {
            Id = id;
            Session = session;
            Connection = connection;
            PrimaryLane = primaryLane;
            Lifetime = lifetime;
            Group = group;
        }
        public long Id { get; }
        public Ts1Session Session { get; }
        public BondCarrierConnection Connection { get; }
        public HttpLaneServerLane PrimaryLane { get; }
        public CancellationTokenSource Lifetime { get; }
        public PendingGroup Group { get; }
        public Task? Task { get; set; }
    }
}
