using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsPortable;

/// <summary>Explicit client configuration for a portable pure-C# TLS 1.3 connection.</summary>
public sealed class PortableTls13ClientOptions
{
    /// <summary>Expected server DNS name or IP literal. Used for SNI (DNS names only) and certificate host-name validation. Required.</summary>
    public string TargetHost { get; init; } = string.Empty;

    /// <summary>Explicit trust anchors. Operating-system trust is never consulted; at least one root is required.</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = Array.Empty<X509Certificate2>();

    /// <summary>Required ALPN protocol identifier; the negotiated protocol must match it byte for byte.</summary>
    public string AlpnProtocol { get; init; } = string.Empty;

    /// <summary>
    /// Optional ordered list of ALPN protocol identifiers offered in the ClientHello. When non-empty it supersedes
    /// <see cref="AlpnProtocol"/>; the server must select one of them (or, when <see cref="OmitApplicationProtocol"/>
    /// is not set, the handshake fails). May be combined with <see cref="OmitApplicationProtocol"/> only when empty.
    /// </summary>
    public IReadOnlyList<string> AlpnProtocols { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Offer no ALPN extension at all (for example a plain browser-style probe) and accept a server that does not
    /// select an ALPN protocol. A server that selects an unsolicited protocol still fails the handshake.
    /// </summary>
    public bool OmitApplicationProtocol { get; init; }

    /// <summary>Bounded deadline for the TLS 1.3 handshake. Default 10 seconds; maximum 5 minutes.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = PortableTls13.DefaultHandshakeTimeout;

    /// <summary>Clock used for certificate validity and chain-time checks. Defaults to <see cref="TimeProvider.System"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// When true (the default), disposing an idle returned stream sends close_notify but leaves the transport open.
    /// When false, the transport is also disposed by a successful stream Dispose. A failed handshake always disposes the transport.
    /// Disposing while a read or write is in flight aborts the connection and disposes the transport in either mode.
    /// </summary>
    public bool LeaveTransportOpen { get; init; } = true;
}

/// <summary>Explicit server configuration for a portable pure-C# TLS 1.3 connection.</summary>
public sealed class PortableTls13ServerOptions
{
    /// <summary>Server leaf certificate with an exportable RSA (>=2048-bit) or ECDSA (P-256/P-384/P-521) private key.</summary>
    public X509Certificate2? ServerCertificate { get; init; }

    /// <summary>Optional intermediate certificates, ordered from the leaf issuer upward. The leaf itself is sent automatically.</summary>
    public IReadOnlyList<X509Certificate2> IntermediateCertificates { get; init; } = Array.Empty<X509Certificate2>();

    /// <summary>Required ALPN protocol identifier; clients must offer this exact protocol.</summary>
    public string AlpnProtocol { get; init; } = string.Empty;

    /// <summary>
    /// Optional ordered list (server preference order) of ALPN protocol identifiers the server accepts. When
    /// non-empty it supersedes <see cref="AlpnProtocol"/>. Clients offering an overlapping protocol negotiate the
    /// first server-preferred match; clients offering no ALPN are rejected unless <see cref="AllowNoApplicationProtocol"/>
    /// is set. Clients offering an ALPN list with no overlap always receive the standard no_application_protocol alert.
    /// </summary>
    public IReadOnlyList<string> AlpnProtocols { get; init; } = Array.Empty<string>();

    /// <summary>Allow clients that omit ALPN entirely to complete the handshake without a selected protocol.</summary>
    public bool AllowNoApplicationProtocol { get; init; }

    /// <summary>Bounded deadline for the TLS 1.3 handshake. Default 10 seconds; maximum 5 minutes.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = PortableTls13.DefaultHandshakeTimeout;

    /// <summary>
    /// When true (the default), disposing an idle returned stream sends close_notify but leaves the transport open.
    /// When false, the transport is also disposed by a successful stream Dispose. A failed handshake always disposes the transport.
    /// Disposing while a read or write is in flight aborts the connection and disposes the transport in either mode.
    /// </summary>
    public bool LeaveTransportOpen { get; init; } = true;
}
