using Android.App;
using Android.Runtime;
using Avalonia;
using Avalonia.Android;

namespace TsubasaSharp.Mobile.Android;

/// <summary>Android process entry point; Avalonia owns the application lifetime and UI thread.</summary>
[Application]
public class AndroidApp : AvaloniaAndroidApplication<App>
{
    protected AndroidApp(IntPtr handle, JniHandleOwnership transfer) : base(handle, transfer)
    {
    }

    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder) =>
        base.CustomizeAppBuilder(builder).WithInterFont();
}
