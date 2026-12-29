namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Runs only on platforms/providers that can negotiate TLS 1.3. Windows 10 Schannel lacks TLS 1.3;
/// .NET 11 macOS defaults to SecureTransport (TLS 1.2 maximum, explicit TLS 1.3 throws
/// PlatformNotSupportedException) unless Network.framework is opted in. Those runners report this
/// as a platform skip rather than weakening the lane handshake to TLS 1.2. The test remains enabled
/// on TLS 1.3-capable platforms such as Ubuntu CI and the macOS Network.framework TLS 1.3 lane.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "Windows 10 Schannel cannot negotiate TLS 1.3, so the real-host TLS 1.3 HTTP lane handshake is skipped on this platform. It remains enabled for TLS 1.3-capable platforms such as Ubuntu CI.";

    public const string MacOsNetworkFrameworkOptInMessage =
        "The .NET 11 default macOS SecureTransport SslStream supports up to TLS 1.2 and rejects explicit TLS 1.3. This test is exercised by the macOS Network.framework TLS 1.3 lane (DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1 / System.Net.Security.UseNetworkFramework=true).";

    public Tls13PlatformFactAttribute()
    {
        // Windows Server 2022 (10.0.20348) and Windows 11 are the first Windows releases whose Schannel supports TLS 1.3.
        if (OperatingSystem.IsWindows() && !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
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
