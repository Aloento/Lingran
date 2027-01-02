using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>Explicit client configuration for a TLS 1.3-only StreamCore session with StreamCore admission.</summary>
public sealed class StreamCoreTlsClientOptions
{
    /// <summary>Expected server DNS name or IP literal. Used as SNI (TargetHost) and for certificate host-name validation. Required.</summary>
    public string TargetHost { get; init; } = string.Empty;

    /// <summary>Explicit trust anchors. System trust is not used implicitly; at least one root is required.</summary>
    public X509Certificate2Collection TrustRoots { get; init; } = [];

    /// <summary>Canonical 43-character Base64url bearer credential sent only inside the TLS 1.3 stream using StreamCore admission.</summary>
    public string BearerToken { get; init; } = string.Empty;

    /// <summary>Optional StreamCore protocol configuration passed to the duplex session.</summary>
    public ProtocolConfig? ProtocolConfig { get; init; }

    /// <summary>Optional StreamCore cookie-handshake options passed to <see cref="StreamCoreHandshake.ConnectAsync"/>.
    /// When null, the cookie-handshake deadline is derived from <see cref="HandshakeTimeout"/> (bounded to the
    /// 10 ms..120 s range accepted by <see cref="StreamCoreHandshakeOptions"/> and finishing just inside the outer
    /// deadline) with a 5..50 ms retransmission cadence; set this property to override that derivation explicitly.</summary>
    public StreamCoreHandshakeOptions? HandshakeOptions { get; init; }

    /// <summary>Deadline for the StreamCore cookie handshake and, separately, for the TLS 1.3 handshake. Default 10 seconds.
    /// When <see cref="HandshakeOptions"/> is null, the cookie handshake retransmits for the derived deadline (at most
    /// 120 seconds, the maximum accepted by <see cref="StreamCoreHandshakeOptions"/>) instead of a fixed 2 second window.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Deadline for the StreamCore admission request/response admission exchange inside TLS. Default 10 seconds.</summary>
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Clock used for certificate validity checks. Defaults to <see cref="TimeProvider.System"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// TLS 1.3 backend selection. <see cref="StreamCoreTlsBackend.Auto"/> (the default) uses native SslStream where the
    /// platform supports TLS 1.3 and automatically uses the portable pure C# TLS 1.3 backend on Windows 10 (build &lt; 22000),
    /// where Schannel has no TLS 1.3. Every backend requires TLS 1.3, the exact ALPN and explicit trust roots; no backend
    /// or peer can downgrade to TLS 1.2. For the portable backend, handshake deadlines above five minutes are capped at five minutes.
    /// </summary>
    public StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;

    internal void Validate()
    {
        if (!Enum.IsDefined(TlsBackend))
            throw new ArgumentOutOfRangeException(nameof(TlsBackend), TlsBackend, "TlsBackend must be Auto, Platform or Portable.");
        if (string.IsNullOrWhiteSpace(TargetHost))
            throw new ArgumentException("TargetHost must be a non-empty DNS name or IP address.", nameof(TargetHost));
        foreach (char value in TargetHost)
        {
            if (char.IsControl(value) || char.IsWhiteSpace(value))
                throw new ArgumentException("TargetHost must not contain whitespace or control characters.", nameof(TargetHost));
        }

        if (TrustRoots is null || TrustRoots.Count == 0)
            throw new ArgumentException("At least one explicit trust root is required; system trust is never used implicitly.", nameof(TrustRoots));
        foreach (X509Certificate2? root in TrustRoots)
        {
            if (root is null)
                throw new ArgumentException("TrustRoots must not contain null entries.", nameof(TrustRoots));
        }

        if (string.IsNullOrEmpty(BearerToken)
            || BearerToken.Length != BearerTokenFormat.EncodedSecretLength
            || !BearerTokenFormat.IsWellFormed(BearerToken.AsSpan()))
        {
            throw new ArgumentException("BearerToken must be a canonical 256-bit Base64url credential (43 characters).", nameof(BearerToken));
        }

        TlsOptionsValidation.ValidateTimeout(HandshakeTimeout, nameof(HandshakeTimeout));
        TlsOptionsValidation.ValidateTimeout(AdmissionTimeout, nameof(AdmissionTimeout));
        if (TimeProvider is null)
            throw new ArgumentException("TimeProvider must not be null.", nameof(TimeProvider));
    }
}
