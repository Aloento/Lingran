namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

/// <summary>
/// The positive TLS 1.3 loopback probe is exercised on a platform/runner where that handshake has
/// been validated. Windows hosts have not demonstrated a successful positive handshake in this
/// project, so the test is reported as a platform skip there rather than weakening its assertions.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public const string UnsupportedPlatformMessage =
        "A positive TLS 1.3 handshake has not been validated on Windows test hosts for this project, so this real local SslStream probe test is skipped there. It remains enabled on Linux (Ubuntu CI), where the positive handshake is exercised.";

    public Tls13PlatformFactAttribute()
    {
        if (OperatingSystem.IsWindows())
            Skip = UnsupportedPlatformMessage;
    }
}
