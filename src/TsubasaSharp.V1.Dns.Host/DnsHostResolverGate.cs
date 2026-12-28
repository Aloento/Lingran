namespace TsubasaSharp.V1.Dns.Host;

/// <summary>Tracks in-flight resolution so disposal can wait until no request can still mutate caches or leases.</summary>
internal sealed class DnsHostResolverGate : IDnsResolver
{
    private readonly IDnsResolver _inner;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TaskCompletionSource _drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _active;

    public DnsHostResolverGate(IDnsResolver inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
    }

    public async ValueTask<DnsMessage?> ResolveAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _active);
        try
        {
            if (_shutdown.IsCancellationRequested)
            {
                throw new OperationCanceledException(_shutdown.Token);
            }

            using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                _shutdown.Token);
            return await _inner.ResolveAsync(query, linked.Token).ConfigureAwait(false);
        }
        finally
        {
            if (Interlocked.Decrement(ref _active) == 0 && _shutdown.IsCancellationRequested)
            {
                _drained.TrySetResult();
            }
        }
    }

    public void BeginShutdown()
    {
        _shutdown.Cancel();
        if (Volatile.Read(ref _active) == 0)
        {
            _drained.TrySetResult();
        }
    }

    public Task WaitForDrainAsync() => _drained.Task;
}
