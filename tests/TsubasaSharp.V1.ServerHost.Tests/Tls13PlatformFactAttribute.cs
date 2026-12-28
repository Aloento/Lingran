namespace TsubasaSharp.V1.ServerHost.Tests;

/// <summary>
/// Runs only on platforms whose Schannel/OpenSSL stack can negotiate TLS 1.3. Windows 10 Schannel lacks
/// TLS 1.3; those runners report this as a platform skip rather than weakening the lane handshake to TLS 1.2.
/// The test remains compiled and enabled on TLS 1.3-capable platforms such as Ubuntu CI.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "Windows 10 Schannel cannot negotiate TLS 1.3, so the real-host TLS 1.3 HTTP lane handshake is skipped on this platform. It remains enabled for TLS 1.3-capable platforms such as Ubuntu CI.";

    public Tls13PlatformFactAttribute()
    {
        // Windows Server 2022 (10.0.20348) and Windows 11 are the first Windows releases whose Schannel supports TLS 1.3.
        if (OperatingSystem.IsWindows() && !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
            Skip = UnsupportedPlatformMessage;
    }
}
