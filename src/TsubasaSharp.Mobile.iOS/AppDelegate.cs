using Avalonia;
using Avalonia.iOS;
using Foundation;
using UIKit;

namespace TsubasaSharp.Mobile.iOS;

/// <summary>iOS process entry point: Avalonia owns the UIApplication lifetime and single-view shell.</summary>
[Register("AppDelegate")]
public partial class AppDelegate : AvaloniaAppDelegate<App>
{
    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder) =>
        base.CustomizeAppBuilder(builder).WithInterFont();
}

public static class Program
{
    public static void Main(string[] args) => UIApplication.Main(args, null, typeof(AppDelegate));
}