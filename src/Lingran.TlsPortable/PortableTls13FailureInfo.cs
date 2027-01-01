using System.Security.Authentication;

namespace Lingran.TlsPortable;

/// <summary>Machine-readable classification attached to portable TLS client authentication failures.</summary>
public enum PortableTls13FailureKind
{
    None = 0,
    CertificateInvalid = 1,
    CertificateUntrusted = 2,
    HostnameMismatch = 3,
    AlpnMismatch = 4,
    Tls13Required = 5,
}

/// <summary>
/// Reads the classification attached (via <see cref="Exception.Data"/>) by the portable backend. The exception
/// runtime type stays <see cref="AuthenticationException"/>; callers that need finer failure categories can use this.
/// </summary>
public static class PortableTls13FailureInfo
{
    public const string FailureKindDataKey = "Lingran.TlsPortable.FailureKind";

    public static bool TryGetFailureKind(Exception exception, out PortableTls13FailureKind failureKind)
    {
        if (exception is not null
            && exception.Data[FailureKindDataKey] is int value
            && Enum.IsDefined(typeof(PortableTls13FailureKind), value)
            && value != (int)PortableTls13FailureKind.None)
        {
            failureKind = (PortableTls13FailureKind)value;
            return true;
        }
        failureKind = PortableTls13FailureKind.None;
        return false;
    }

    internal static AuthenticationException CreateAuthenticationException(
        PortableTls13FailureKind kind, string message, Exception? innerException = null)
    {
        var exception = innerException is null
            ? new AuthenticationException(message)
            : new AuthenticationException(message, innerException);
        exception.Data[FailureKindDataKey] = (int)kind;
        return exception;
    }
}
