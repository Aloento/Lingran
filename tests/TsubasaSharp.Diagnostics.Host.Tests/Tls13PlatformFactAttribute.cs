namespace TsubasaSharp.Diagnostics.Host.Tests;

/// <summary>
/// The positive TLS 1.3 loopback probe is exercised on a platform/provider combination where that
/// handshake has been validated. Windows hosts have not demonstrated a successful positive handshake
/// in this project, so the test is skipped there. .NET 11 macOS defaults to SecureTransport (TLS 1.2
/// maximum, explicit TLS 1.3 throws PlatformNotSupportedException), so it is skipped on macOS unless
/// Network.framework is opted in via System.Net.Security.UseNetworkFramework or
/// DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1. With that opt-in on .NET 11, an in-process
/// SslStream server and client TLS 1.3 handshake can stall because the Network.framework adapter drops
/// the peer's first flight before its framer starts (dotnet/runtime#138774); the fix landed only in
/// .NET 12 (dotnet/runtime#134260) and is not in release/11.0. The positive probe stays enabled on
/// Linux and on macOS Network.framework when the runtime major version is 12 or later.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "A positive TLS 1.3 handshake has not been validated on Windows test hosts for this project, so this real local SslStream probe test is skipped there. It remains enabled on Linux (Ubuntu CI), where the positive handshake is exercised.";

    public const string MacOsNetworkFrameworkOptInMessage =
        "The .NET 11 default macOS SecureTransport SslStream supports up to TLS 1.2 and rejects explicit TLS 1.3. This test is exercised by the macOS Network.framework TLS 1.3 lane (DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1 / System.Net.Security.UseNetworkFramework=true).";

    public const string MacOsNetworkFrameworkNet11LimitationMessage =
        "The .NET 11 Network.framework SslStream adapter can stall an in-process TLS 1.3 loopback handshake: its transport read loop discards the peer's first flight when it arrives before the framer starts, so the probe reaches its 5s handshake budget and reports outcome=timed-out, stage=handshake (Unavailable). This is dotnet/runtime#138774, fixed by dotnet/runtime#134260 in .NET 12 and not present in release/11.0. The positive TLS 1.3 probe is skipped for macOS Network.framework on runtime major < 12; it remains enabled on Linux and on macOS Network.framework with .NET 12+.";

    public Tls13PlatformFactAttribute()
    {
        if (OperatingSystem.IsWindows())
            Skip = UnsupportedPlatformMessage;
        else if (OperatingSystem.IsMacOS())
        {
            if (!IsMacOsNetworkFrameworkEnabled())
                Skip = MacOsNetworkFrameworkOptInMessage;
            else if (Environment.Version.Major < 12)
                Skip = MacOsNetworkFrameworkNet11LimitationMessage;
        }
    }

    private static bool IsMacOsNetworkFrameworkEnabled()
    {
        if (AppContext.TryGetSwitch("System.Net.Security.UseNetworkFramework", out bool enabled) && enabled)
            return true;
        string? value = Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK");
        return string.Equals(value, "1", StringComparison.Ordinal) ||
            string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
    }
}
