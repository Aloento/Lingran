using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Bond;

/// <summary>
/// Experimental client-side factory that opens exactly <see cref="BondCarrierOptions.LaneCount"/> independent
/// T1 lanes through supplied child factories. It never retries or opens additional connections.
/// </summary>
public sealed class BondCarrierFactory : ITs1CarrierFactory
{
    private readonly ITs1CarrierFactory[] _factories;
    private readonly BondCarrierOptions _options;
    private readonly bool _allowUnverifiedCarrierTest;

    /// <summary>Creates a factory over exactly one child factory per configured lane.</summary>
    public BondCarrierFactory(IReadOnlyList<ITs1CarrierFactory> factories, BondCarrierOptions options)
        : this(factories, options, allowUnverifiedCarrierTest: false)
    {
    }

    /// <summary>Test-only overload. The flag is internal and never part of configuration or production entry points.</summary>
    internal BondCarrierFactory(IReadOnlyList<ITs1CarrierFactory> factories, BondCarrierOptions options, bool allowUnverifiedCarrierTest)
    {
        ArgumentNullException.ThrowIfNull(factories);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (factories.Count != options.LaneCount)
        {
            throw new ArgumentException(
                $"The factory list must contain exactly {options.LaneCount} child factories.", nameof(factories));
        }

        ITs1CarrierFactory[] copy = new ITs1CarrierFactory[factories.Count];
        for (int i = 0; i < factories.Count; i++)
        {
            ITs1CarrierFactory factory = factories[i] ??
                throw new ArgumentException("A child factory cannot be null.", nameof(factories));
            if (factory.Kind != Ts1CarrierKind.T1TlsHttp2)
            {
                throw new ArgumentException("Every bonded child factory must be a T1 TLS HTTP/2 factory.", nameof(factories));
            }

            copy[i] = factory;
        }

        _factories = copy;
        _options = options;
        _allowUnverifiedCarrierTest = allowUnverifiedCarrierTest;
    }

    /// <inheritdoc />
    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;

    /// <summary>The validated immutable bond policy applied to every connection this factory creates.</summary>
    public BondCarrierOptions Options => _options;

    /// <summary>Returns true only when every lane factory reports healthy; child exceptions fail closed as unhealthy.</summary>
    public async ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            Task<bool>[] tasks = new Task<bool>[_factories.Length];
            for (int i = 0; i < tasks.Length; i++)
            {
                tasks[i] = _factories[i].IsHealthyAsync(cancellationToken).AsTask();
            }

            bool[] results = await Task.WhenAll(tasks).ConfigureAwait(false);
            foreach (bool healthy in results)
            {
                if (!healthy) return false;
            }

            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Opens every configured child concurrently. On any failure or cancellation, cancels the remaining attempts,
    /// disposes every lane connection that was created, and throws without returning a partial bond.
    /// </summary>
    public async ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<ITs1CarrierConnection>[] tasks = new Task<ITs1CarrierConnection>[_factories.Length];
        for (int i = 0; i < tasks.Length; i++)
        {
            int lane = i;
            tasks[i] = ConnectLaneAsync(lane, context, linked.Token);
        }

        List<Task<ITs1CarrierConnection>> pending = new(tasks);
        while (pending.Count > 0)
        {
            Task<ITs1CarrierConnection> finished = await Task.WhenAny(pending).ConfigureAwait(false);
            pending.Remove(finished);
            if (finished.IsCompletedSuccessfully) continue;
            linked.Cancel();
            break;
        }

        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch
        {
            // The individual task outcomes are inspected below; Task.WhenAll keeps us here until every lane settles.
        }

        List<ITs1CarrierConnection> connected = new(tasks.Length);
        foreach (Task<ITs1CarrierConnection> task in tasks)
        {
            if (task.IsCompletedSuccessfully) connected.Add(task.Result);
        }

        if (connected.Count != tasks.Length || cancellationToken.IsCancellationRequested)
        {
            await DisposeBestEffortAsync(connected).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            ThrowConnectFailure(tasks);
        }

        try
        {
            return new BondCarrierConnection(connected, _options);
        }
        catch
        {
            await DisposeBestEffortAsync(connected).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<ITs1CarrierConnection> ConnectLaneAsync(
        int lane, Ts1CarrierConnectContext context, CancellationToken cancellationToken)
    {
        ITs1CarrierConnection? connection = await _factories[lane]
            .ConnectAsync(context, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.Unavailable, $"Bond lane {lane} returned no connection.");
        }

        if (connection.Kind != Ts1CarrierKind.T1TlsHttp2)
        {
            await DisposeConnectionAsync(connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.SecurityPolicy, $"Bond lane {lane} is not a T1 TLS HTTP/2 carrier.");
        }

        if (!_allowUnverifiedCarrierTest && !connection.Security.IsProductionReady)
        {
            await DisposeConnectionAsync(connection).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.SecurityPolicy,
                $"Bond lane {lane} did not prove authenticated TLS 1.3 without 0-RTT.");
        }

        return connection;
    }

    private static async Task DisposeBestEffortAsync(IEnumerable<ITs1CarrierConnection> connections)
    {
        foreach (ITs1CarrierConnection connection in connections)
        {
            await DisposeConnectionAsync(connection).ConfigureAwait(false);
        }
    }

    private static async Task DisposeConnectionAsync(ITs1CarrierConnection connection)
    {
        try
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // Cleanup must not hide the primary connection failure or cancellation.
        }
    }

    [DoesNotReturn]
    private static void ThrowConnectFailure(Task<ITs1CarrierConnection>[] tasks)
    {
        Exception? first = null;
        Exception? fatal = null;
        foreach (Task<ITs1CarrierConnection> task in tasks)
        {
            if (task.IsFaulted)
            {
                Exception failure = task.Exception!.GetBaseException();
                first ??= failure;
                if (failure is Ts1CarrierConnectException) fatal ??= failure;
            }
            else if (task.IsCanceled)
            {
                first ??= new OperationCanceledException("A bonded lane connection was canceled.");
            }
        }

        if (fatal is not null) ExceptionDispatchInfo.Capture(fatal).Throw();
        throw new Ts1CarrierConnectException(
            Ts1CarrierConnectFailure.Unavailable, "One or more bonded lanes failed to connect.", first);
    }
}
