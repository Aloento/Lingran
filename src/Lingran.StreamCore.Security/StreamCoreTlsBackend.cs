namespace Lingran.StreamCore.Security;

/// <summary>Selects the TLS 1.3 record-layer implementation used by a StreamCore session.</summary>
public enum StreamCoreTlsBackend
{
    /// <summary>Native platform SslStream when the OS can negotiate TLS 1.3; otherwise the pure C# portable backend (Windows 10). Never negotiates anything below TLS 1.3.</summary>
    Auto = 0,
    /// <summary>Require the platform SslStream provider. Fails closed with Tls13Unavailable when the platform has no TLS 1.3.</summary>
    Platform = 1,
    /// <summary>Require the portable pure C# TLS 1.3 backend (Lingran.TlsPortable, BouncyCastle). No platform TLS or network trust lookups are used.</summary>
    Portable = 2,
}
