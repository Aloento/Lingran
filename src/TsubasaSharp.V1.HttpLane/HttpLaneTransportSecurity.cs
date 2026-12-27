namespace TsubasaSharp.V1.HttpLane;

/// <summary>
/// Client-side transport assurance for routing a lane into a production session. This describes how
/// <see cref="HttpLaneClient"/> was constructed; it is not an observation of the negotiated TLS protocol.
/// The server independently enforces HTTPS and TLS 1.3 when its default guard is enabled.
/// </summary>
public enum HttpLaneTransportSecurity
{
    /// <summary>
    /// The lane constructed and owns its HttpClient. HTTPS uses HTTP/2 exactly, TLS 1.3 only on the platform
    /// validator, and no redirects, cookies, decompression, or overall timeout. SocketsHttpHandler does not use
    /// TLS 0-RTT. An owned plaintext loopback request is reported as <see cref="PlaintextLoopbackTest"/> instead.
    /// </summary>
    OwnedTls13Enforced,

    /// <summary>
    /// The caller supplied the HttpClient. The lane cannot attest HTTP/2, the negotiated TLS version, certificate
    /// validation, 0-RTT policy, redirects, or timeouts. Do not treat this value as verified TLS 1.3.
    /// </summary>
    CallerSuppliedUnknown,

    /// <summary>Explicit h2c loopback test transport. It is never production-qualified security evidence.</summary>
    PlaintextLoopbackTest,
}
