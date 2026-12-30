namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Whether a positive client-side <see cref="System.Net.Security.SslStream"/> TLS 1.3 handshake is
/// expected to succeed on this OS/runtime. Windows 10 Schannel lacks TLS 1.3. macOS .NET 11 defaults to
/// SecureTransport (TLS 1.2 maximum) and its optional Network.framework provider has the in-process
/// TLS 1.3 handshake bug tracked by dotnet/runtime#138774 (fixed only for .NET 12 by dotnet/runtime#134260),
/// so tests keep asserting shared certificate state and MsQuic TLS 1.3 evidence on those platforms and gate
/// only the positive SslStream TLS 1.3 cover probe.
/// </summary>
internal static class Tls13Platform
{
    public static bool CanAssertSslStreamTls13Client =>
        (!OperatingSystem.IsWindows() || OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
        && !(OperatingSystem.IsMacOS() && Environment.Version.Major < 12);
}
