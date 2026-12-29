namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>Runs one initialization exactly once and makes all callers share its outcome.</summary>
internal sealed class MsQuicSharedInitialization<TState, TValue>
    where TValue : class
{
    private readonly object _gate = new();
    private readonly Func<TState, TValue?> _factory;
    private Task<TValue?>? _operation;

    internal MsQuicSharedInitialization(Func<TState, TValue?> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _factory = factory;
    }

    /// <summary>Returns the shared result or exception, waiting for the first caller's initialization to finish.</summary>
    internal TValue? GetValue(TState state)
    {
        Task<TValue?> operation;
        TaskCompletionSource<TValue?>? owner = null;
        lock (_gate)
        {
            if (_operation is null)
            {
                owner = new TaskCompletionSource<TValue?>(TaskCreationOptions.RunContinuationsAsynchronously);
                _operation = owner.Task;
            }
            operation = _operation;
        }

        if (owner is not null)
        {
            try
            {
                owner.TrySetResult(_factory(state));
            }
            catch (Exception exception)
            {
                owner.TrySetException(exception);
            }
        }

        return operation.GetAwaiter().GetResult();
    }
}
