using Avalonia.Threading;
using Lingran.Desktop.Core.Infrastructure;

namespace Lingran.Desktop;

/// <summary>Posts runtime notifications to Avalonia's interface thread.</summary>
public sealed class AvaloniaUiDispatcher : IUiDispatcher
{
    /// <inheritdoc />
    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Post(action);
        }
    }
}
