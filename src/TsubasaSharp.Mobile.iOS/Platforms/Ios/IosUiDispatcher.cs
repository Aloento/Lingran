using Avalonia.Threading;
using TsubasaSharp.Desktop.Core.Infrastructure;

namespace TsubasaSharp.Mobile.iOS.Platforms.Ios;

/// <summary>Posts shared view-model notifications to the Avalonia iOS UI thread.</summary>
public sealed class IosUiDispatcher : IUiDispatcher
{
    /// <inheritdoc />
    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Dispatcher.UIThread.CheckAccess()) action();
        else Dispatcher.UIThread.Post(action);
    }
}