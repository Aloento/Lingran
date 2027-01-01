# Lingran.TlsPortable

Pure C# TLS 1.3-only, full-duplex stream backend for transports such as a connected TCP
`NetworkStream`. It exists so the TCP/TLS fallback works on platforms whose native TLS stack
(for example Schannel on Windows 10 19045) does not implement TLS 1.3. It uses
`BouncyCastle.Cryptography` 2.7.0 (`Org.BouncyCastle.Tls`) and has no native or script helper.

## Public API

```csharp
namespace Lingran.TlsPortable;

public static class PortableTls13
{
    public static readonly TimeSpan DefaultHandshakeTimeout; // 10 s
    public static readonly TimeSpan MaxHandshakeTimeout;     // 5 min

    public static Task<Stream> ConnectAsync(Stream transport, string targetHost,
        IReadOnlyList<X509Certificate2> trustRoots, string alpnProtocol,
        CancellationToken cancellationToken = default);
    public static Task<Stream> ConnectAsync(Stream transport, string targetHost,
        IReadOnlyList<X509Certificate2> trustRoots, string alpnProtocol,
        TimeSpan handshakeTimeout, TimeProvider? timeProvider,
        CancellationToken cancellationToken = default);
    public static Task<Stream> ConnectAsync(Stream transport,
        PortableTls13ClientOptions options, CancellationToken cancellationToken = default);

    public static Task<Stream> AcceptAsync(Stream transport, X509Certificate2 serverCertificate,
        string alpnProtocol, CancellationToken cancellationToken = default);
    public static Task<Stream> AcceptAsync(Stream transport, X509Certificate2 serverCertificate,
        IReadOnlyList<X509Certificate2>? intermediateCertificates, string alpnProtocol,
        CancellationToken cancellationToken = default);
    public static Task<Stream> AcceptAsync(Stream transport,
        PortableTls13ServerOptions options, CancellationToken cancellationToken = default);
}
```

`PortableTls13ClientOptions` (init properties): `TargetHost`, `TrustRoots`, `AlpnProtocol`,
`HandshakeTimeout` (default 10 s), `TimeProvider` (default `TimeProvider.System`),
`LeaveTransportOpen` (default `true`).

`PortableTls13ServerOptions` (init properties): `ServerCertificate` (leaf with an exportable
private key), `IntermediateCertificates` (leaf issuer first), `AlpnProtocol`, `HandshakeTimeout`
(default 10 s), `LeaveTransportOpen` (default `true`).

Successful calls return a `PortableTls13Stream` exposing `NegotiatedTlsVersion` (always 1.3),
`NegotiatedApplicationProtocol`, `NegotiatedCipherSuite` and `LeavesTransportOpen`.

## Semantics

- The transport must be an already-connected, readable and writable `Stream`; `NetworkStream`
  is the intended input. BouncyCastle's blocking protocol runs on the thread pool, with all
  handshake I/O going through cancellable `ReadAsync`/`WriteAsync` calls.
- Handshake cancellation surfaces as `OperationCanceledException`, exceeding the bounded
  deadline as `TimeoutException`, and protocol or certificate rejection as
  `AuthenticationException`. Invalid options are rejected before the transport is touched.
- A failed, canceled or timed-out handshake disposes the transport. A successful stream
  owns the TLS session, not the transport: `Dispose` sends `close_notify` (best effort) and
  leaves the transport open unless `LeaveTransportOpen` is `false`.
- `Read`, `Write`, `Flush` support sync/async/span overloads. One concurrent reader and one
  concurrent writer are supported; extra calls in the same direction are serialized.
- Canceling an in-flight async read/write aborts the TLS connection and disposes the
  transport. Disposing while a read/write is in flight does the same so pending I/O unblocks.
  The transport's `Dispose` must unblock pending I/O (true for sockets/`NetworkStream`);
  otherwise a handshake or operation may not return promptly.

## Security properties

- TLS 1.3 only: only `TLSv13` is offered/accepted on both sides, the TLS 1.3 AEAD cipher
  suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256`) are the only ones enabled, and the actually negotiated
  `SecurityParameters` version, cipher suite, ALPN, resumption/PSK state and server
  certificate presence are re-checked before a stream is returned.
- ALPN is mandatory and must equal the configured protocol byte-for-byte on both client and
  server. The client offers exactly one protocol; the server rejects missing or non-matching
  ALPN with `no_application_protocol`.
- No 0-RTT, early data, PSK, session tickets or resumption, renegotiation or client
  certificates are exposed or negotiated. The server rejects `early_data` and
  `pre_shared_key` client extensions and never issues tickets; the client removes those
  extensions and rejects them in server extensions.
- Client trust is explicit only: `TrustRoots` is passed to an `X509Chain` configured with
  `CustomRootTrust`; OS trust anchors and online downloads/revocation checks are disabled.
  The leaf must be within its validity period at the supplied `TimeProvider` clock, contain
  the `serverAuth` EKU and the `digitalSignature` key usage, and match `TargetHost` via
  SAN/CN rules with wildcard support and without CN fallback. Host names are IDN-normalized
  to ASCII; IP literals are compared against IP SANs and omit SNI.
- The server requires a leaf certificate with a private key and sends the leaf followed by
  the caller-supplied intermediates. Supported keys: RSA (>= 2048 bits) with PSS signatures,
  ECDSA P-256/P-384/P-521. Key material and trust anchors are never logged.

## Known limitations

- Pure managed record layer: expect lower throughput and higher CPU cost than native TLS.
  `BouncyCastle` blocking calls are wrapped in `Task.Run` for async operations.
- No online revocation (CRL/OCSP), certificate transparency checks or automatic server-side
  chain building; pass intermediates explicitly in issuer order. No client-certificate
  authentication, raw public keys, external PSK, 0-RTT or session resumption.
- Server keys must be exportable to BouncyCastle (Windows ephemeral CNG keys may need
  exporting/importing via PFX).
- Certificate expiry is checked against the caller's `TimeProvider`, while `HandshakeTimeout`
  uses the system timer through `CancellationTokenSource.CancelAfter`.

## Integrating with Lingran T1

T1's `ITlsTcpStreamFactory` adapter only needs to forward options and the connected TCP stream:

```csharp
public ValueTask<Stream> AuthenticateAsClientAsync(Stream transport,
    TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken)
    => new(PortableTls13.ConnectAsync(transport, new PortableTls13ClientOptions
    {
        TargetHost = options.TargetHost,
        TrustRoots = options.TrustRoots,
        AlpnProtocol = "ts1-tls-tcp/1",
        TimeProvider = options.TimeProvider,
    }, cancellationToken));

public ValueTask<Stream> AuthenticateAsServerAsync(Stream transport,
    TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken)
    => new(PortableTls13.AcceptAsync(transport, new PortableTls13ServerOptions
    {
        ServerCertificate = options.ServerCertificate,
        IntermediateCertificates = options.IntermediateCertificates,
        AlpnProtocol = "ts1-tls-tcp/1",
    }, cancellationToken));
```

ALPN must match the protocol identifier T1 sends on both ends. A `SslStreamCertificateContext`
passed by T1 is not needed; provide the leaf certificate (with private key) and intermediates
separately. `PortableTls13Stream` leaves the TCP transport open on normal disposal, so T1 can
reuse or close the socket itself.
