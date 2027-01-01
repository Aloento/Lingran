namespace Lingran.StreamCore.Security;

internal static class StreamCoreTlsBackendResolver
{
    internal static StreamCoreTlsBackend Resolve(StreamCoreTlsBackend requested)
    {
        if (!Enum.IsDefined(requested))
            throw new ArgumentOutOfRangeException(nameof(requested), requested, "TlsBackend must be Auto, Platform or Portable.");
        if (requested != StreamCoreTlsBackend.Auto)
            return requested;
        // Windows 10 (and earlier) Schannel has no TLS 1.3. Auto selects the portable TLS 1.3-only backend
        // before any handshake is attempted; it never downgrades to TLS 1.2 and never retries a failed
        // platform handshake with another backend.
        return Tls13Platform.IsWindowsWithoutTls13 ? StreamCoreTlsBackend.Portable : StreamCoreTlsBackend.Platform;
    }
}
