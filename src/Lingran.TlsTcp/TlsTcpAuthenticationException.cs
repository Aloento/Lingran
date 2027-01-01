namespace Lingran.TlsTcp;

/// <summary>Thrown when a TLS 1.3 / ALPN handshake or certificate check fails in a configured stream backend.</summary>
public sealed class TlsTcpAuthenticationException : Exception
{
    public TlsTcpAuthenticationException(string code, string message, Exception? innerException = null)
        : base(message, innerException) => Code = code;

    /// <summary>Stable, value-free failure code.</summary>
    public string Code { get; }
}
