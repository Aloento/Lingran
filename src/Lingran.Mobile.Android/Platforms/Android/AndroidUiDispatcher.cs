using Avalonia.Threading;
using Lingran.Desktop.Core.Infrastructure;

namespace Lingran.Mobile.Android.Platforms.Android;

/// <summary>Posts shared view-model notifications to the Avalonia Android UI thread.</summary>
public sealed class AndroidUiDispatcher : IUiDispatcher
{
    /// <inheritdoc />
    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Dispatcher.UIThread.CheckAccess()) action();
        else Dispatcher.UIThread.Post(action);
    }
}
