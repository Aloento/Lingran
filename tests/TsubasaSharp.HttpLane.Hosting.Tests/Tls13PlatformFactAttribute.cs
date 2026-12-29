namespace TsubasaSharp.HttpLane.Hosting.Tests;

/// <summary>
/// Runs only on platforms whose Schannel/OpenSSL stack can negotiate TLS 1.3. Windows 10 Schannel lacks
/// TLS 1.3; those runners report a platform skip instead of weakening the grouped lane handshake to TLS 1.2.
/// The real TLS 1.3 tests remain compiled and enabled on TLS 1.3-capable platforms such as Ubuntu CI.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "Windows 10 Schannel cannot negotiate TLS 1.3, so real TLS 1.3 grouped HTTP/2 lane tests are skipped on this platform. They remain enabled for TLS 1.3-capable platforms such as Ubuntu CI.";

    public Tls13PlatformFactAttribute()
    {
        if (OperatingSystem.IsWindows() && !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
            Skip = UnsupportedPlatformMessage;
    }
}
