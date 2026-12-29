namespace TsubasaSharp.Diagnostics.Host.Tests;

/// <summary>
/// The positive TLS 1.3 loopback probe is exercised on a platform/provider combination where that
/// handshake has been validated. Windows hosts have not demonstrated a successful positive handshake
/// in this project, so the test is skipped there. .NET 11 macOS defaults to SecureTransport (TLS 1.2
/// maximum, explicit TLS 1.3 throws PlatformNotSupportedException), so it is skipped on macOS unless
/// Network.framework is opted in via System.Net.Security.UseNetworkFramework or
/// DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1 (the macOS TLS 1.3 CI lane). Linux (Ubuntu CI)
/// exercises the handshake with its native TLS 1.3 provider.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "A positive TLS 1.3 handshake has not been validated on Windows test hosts for this project, so this real local SslStream probe test is skipped there. It remains enabled on Linux (Ubuntu CI), where the positive handshake is exercised.";

    public const string MacOsNetworkFrameworkOptInMessage =
        "The .NET 11 default macOS SecureTransport SslStream supports up to TLS 1.2 and rejects explicit TLS 1.3. This test is exercised by the macOS Network.framework TLS 1.3 lane (DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1 / System.Net.Security.UseNetworkFramework=true).";

    public Tls13PlatformFactAttribute()
    {
        if (OperatingSystem.IsWindows())
            Skip = UnsupportedPlatformMessage;
        else if (OperatingSystem.IsMacOS() && !IsMacOsNetworkFrameworkEnabled())
            Skip = MacOsNetworkFrameworkOptInMessage;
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
