using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>Machine-readable failure classification for StreamCore TLS establishment, StreamCore admission and session use.</summary>
public enum StreamCoreTlsFailureKind
{
    /// <summary>The StreamCore cookie handshake or duplex-session construction failed.</summary>
    StreamCoreError,

    /// <summary>A StreamCore, TLS or StreamCore admission deadline elapsed.</summary>
    Timeout,

    /// <summary>TLS 1.3 is unavailable or the peer/OS provider does not support it; no older TLS version is attempted.</summary>
    Tls13Unavailable,

    /// <summary>The peer did not negotiate the required standard ALPN token h3.</summary>
    AlpnMismatch,

    /// <summary>The server certificate chain is not anchored in the caller-supplied explicit trust roots.</summary>
    CertificateUntrusted,

    /// <summary>The server certificate is missing, expired/not yet valid, lacks serverAuth usage, or is otherwise invalid.</summary>
    CertificateInvalid,

    /// <summary>The server certificate does not match the configured target host name.</summary>
    HostnameMismatch,

    /// <summary>The TLS 1.3 handshake failed for a reason other than the more specific classifications above.</summary>
    TlsHandshakeFailed,

    /// <summary>The StreamCore admission frame declared an empty token (zero-length credential).</summary>
    AdmissionMissingToken,

    /// <summary>The StreamCore admission frame declared a token longer than the 43-byte protocol maximum.</summary>
    AdmissionOversized,

    /// <summary>The StreamCore admission frame, credential or response ended before it was complete.</summary>
    AdmissionTruncated,

    /// <summary>The StreamCore admission frame or response is malformed, non-canonical or otherwise invalid.</summary>
    AdmissionMalformed,

    /// <summary>The StreamCore bearer credential was rejected by the peer. The peer only learns a generic rejection.</summary>
    AdmissionRejected,

    /// <summary>The post-TLS, post-admission control-plane authentication nonce exchange failed or was malformed/truncated.</summary>
    ControlAuthenticationFailed,

    /// <summary>The session has been disposed.</summary>
    Disposed,
}

/// <summary>Exception raised for classified StreamCore TLS, StreamCore admission and session lifecycle failures.</summary>
public sealed class StreamCoreTlsException : Exception
{
    /// <summary>Creates a classified failure.</summary>
    /// <param name="kind">Machine-readable failure classification.</param>
    /// <param name="message">Diagnostic message that never contains a bearer credential.</param>
    /// <param name="innerException">Optional underlying exception.</param>
    /// <param name="admissionFailureReason">Local-only bearer failure classification; remote peers never receive it.</param>
    public StreamCoreTlsException(
        StreamCoreTlsFailureKind kind,
        string message,
        Exception? innerException = null,
        BearerTokenFailureReason? admissionFailureReason = null)
        : base(message, innerException)
    {
        Kind = kind;
        AdmissionFailureReason = admissionFailureReason;
    }

    /// <summary>Machine-readable failure classification.</summary>
    public StreamCoreTlsFailureKind Kind { get; }

    /// <summary>
    /// Local diagnostic classification from <see cref="BearerTokenService"/> when admission was rejected.
    /// It is never encoded into the wire response, which is always the single generic Rejected byte.
    /// </summary>
    public BearerTokenFailureReason? AdmissionFailureReason { get; }
}
