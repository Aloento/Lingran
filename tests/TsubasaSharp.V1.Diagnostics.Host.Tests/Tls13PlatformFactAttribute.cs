namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

/// <summary>
/// The TLS 1.3 loopback probe test runs only when the platform TLS stack can negotiate TLS 1.3.
/// Windows 10 Schannel cannot, so it is reported as a platform skip rather than weakening the test.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "Windows 10 Schannel cannot negotiate TLS 1.3, so this real local SslStream TLS 1.3 probe test is skipped on this platform. It remains enabled for TLS 1.3-capable platforms such as Ubuntu CI.";

    public Tls13PlatformFactAttribute()
    {
        if (OperatingSystem.IsWindows() && !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
            Skip = UnsupportedPlatformMessage;
    }
}
