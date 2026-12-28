namespace TsubasaSharp.Desktop.Core.Infrastructure;

/// <summary>Posts runtime notifications back to the interface thread without coupling Core to a UI toolkit.</summary>
public interface IUiDispatcher
{
    /// <summary>Runs the supplied action on the interface thread, immediately when already there.</summary>
    void Post(Action action);
}

/// <summary>Dispatcher used by headless tests and other single-threaded callers.</summary>
public sealed class ImmediateUiDispatcher : IUiDispatcher
{
    /// <inheritdoc />
    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        action();
    }
}
