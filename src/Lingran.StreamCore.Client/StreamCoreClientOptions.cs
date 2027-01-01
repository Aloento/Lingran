using System.Security.Cryptography.X509Certificates;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>
/// Explicit options for the StreamCoreV1 client (ALPN <c>ts1-streamcore/1</c>, TLS 1.3 only with
/// explicit trust roots, SNI from the configured node server name, TS1Q bearer admission inside TLS).
/// Each proxied TCP flow gets its own connected UDP socket and its own StreamCore+TLS session; there
/// is no mux, no UDP exit, no DATAGRAM and no QUIC-FEC/1 or QUIC-UDP-FEC/1. System trust is never
/// used implicitly and no fallback carrier exists.
/// </summary>
public sealed class StreamCoreClientOptions
{
    /// <summary>Maximum number of caller-supplied trust-root certificates in one bundle.</summary>
    public const int MaxTrustRoots = 64;

    /// <summary>Required caller-owned trust roots for the strict certificate validator (1..64 anchors).</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <summary>Deadline for the StreamCore cookie handshake and, separately, for the TLS 1.3 handshake. Default 10 seconds.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Deadline for the TS1Q request/response admission exchange inside TLS. Default 10 seconds.</summary>
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Clock used for credential expiry checks and certificate validity checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Optional StreamCore pacing/congestion strategy for every flow opened by this client. Null keeps the
    /// protocol defaults (Fate). Set <see cref="ProtocolConfig.RateControlMode"/> explicitly to opt in to Brutal or BBR.</summary>
    public ProtocolConfig? ProtocolConfig { get; init; }

    /// <summary>
    /// TLS 1.3 backend for every StreamCoreV1 flow. Default <see cref="StreamCoreTlsBackend.Auto"/>: native SslStream
    /// where the platform supports TLS 1.3, portable pure C# TLS 1.3 on Windows 10. No backend ever negotiates TLS 1.2.
    /// </summary>
    public StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;

    /// <summary>Requested UDP receive buffer per flow socket in bytes; 0 leaves the OS default. Defaults to 4 MiB so
    /// paced bursts are not dropped by a small platform default before the managed receive loop drains them.</summary>
    public int SocketReceiveBufferBytes { get; init; } = 4 << 20;

    /// <summary>Requested UDP send buffer per flow socket in bytes; 0 leaves the OS default. Defaults to 4 MiB.</summary>
    public int SocketSendBufferBytes { get; init; } = 4 << 20;

    /// <summary>Validates trust roots, timeouts, the clock and the TLS backend.</summary>
    public void Validate()
    {
        if (TrustRoots is null || TrustRoots.Count is < 1 or > MaxTrustRoots || TrustRoots.Any(static root => root is null))
            throw new ArgumentException("At least one and at most 64 caller-supplied trust root certificates are required for the StreamCoreV1 client.", nameof(TrustRoots));
        if (HandshakeTimeout <= TimeSpan.Zero || HandshakeTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout), HandshakeTimeout, "HandshakeTimeout must be positive and at most five minutes.");
        if (AdmissionTimeout <= TimeSpan.Zero || AdmissionTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(AdmissionTimeout), AdmissionTimeout, "AdmissionTimeout must be positive and at most five minutes.");
        if (TimeProvider is null)
            throw new ArgumentException("A time provider is required.", nameof(TimeProvider));
        if (!Enum.IsDefined(TlsBackend))
            throw new ArgumentOutOfRangeException(nameof(TlsBackend), TlsBackend, "TlsBackend must be Auto, Platform or Portable.");
        if (SocketReceiveBufferBytes < 0 || SocketReceiveBufferBytes > 1 << 30)
            throw new ArgumentOutOfRangeException(nameof(SocketReceiveBufferBytes), SocketReceiveBufferBytes, "SocketReceiveBufferBytes must be in 0..1073741824.");
        if (SocketSendBufferBytes < 0 || SocketSendBufferBytes > 1 << 30)
            throw new ArgumentOutOfRangeException(nameof(SocketSendBufferBytes), SocketSendBufferBytes, "SocketSendBufferBytes must be in 0..1073741824.");
        ProtocolConfig?.Validate();
    }
}
