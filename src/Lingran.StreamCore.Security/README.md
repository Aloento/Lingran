# Lingran.StreamCore.Security

Product security layer for the StreamCore transport: a TLS 1.3-only session with the fixed
`ts1-streamcore/1` ALPN and in-TLS TS1Q v1 bearer admission. It has two interchangeable backends:

- **Platform (default on Linux/Windows 11+/macOS with TLS 1.3):** the OS `SslStream` implementation,
  kept for native performance and platform integration.
- **Portable (automatic on Windows 10 build < 22000, or explicitly requested):** the pure C#
  `Lingran.TlsPortable` TLS 1.3-only stream over the same carrier (`TlsPortable.ConnectAsync` /
  `AcceptAsync`), so the full StreamCoreV1 product path works where Schannel has no TLS 1.3.

`StreamCoreTlsBackend auto|platform|portable` selects the backend before the handshake. `auto` is
the default: it resolves to `portable` on Windows 10 and `platform` everywhere else. There is no
silent fallback, downgrade or retry between backends and never a TLS 1.2 fallback. The backend is
wired through `Lingran.StreamCore.Client`, `Lingran.ServerHost` and the CLI/config `quicStream.tlsBackend`
option (see “Backend selection and configuration” below).

## Trust model

- **TLS version:** the platform backend sets `EnabledSslProtocols = SslProtocols.Tls13`; the portable
  backend offers/accepts only `TLSv13` and only TLS 1.3 AEAD cipher suites. There is no fallback to
  TLS 1.2/1.1 or plaintext. After authentication `EnsureNegotiated` re-checks the negotiated protocol
  (both backends report `Tls13` only on success), otherwise establishment fails with `Tls13Unavailable`.
- **ALPN:** client offers only `ts1-streamcore/1`; server accepts only `ts1-streamcore/1`; the negotiated
  protocol is re-checked after the handshake and a mismatch fails with `AlpnMismatch`. The portable
  backend additionally rejects missing ALPN and checks the exact byte string.
- **Server certificate:** required with its private key (`StreamCoreTlsServerOptions.ServerCertificate`).
  An optional `ServerCertificateContext` can carry intermediates for `SslStream`. The portable backend
  ignores the context and uses `ServerIntermediateCertificates` (ordered leaf issuer upward). The
  portable leaf key must be an exportable RSA (>= 2048 bits, PSS signatures) or ECDSA P-256/P-384/P-521
  key; unsupported, undersized or non-exportable keys (for example CNG ephemeral keys that cannot be
  exported) fail closed with an explicit `ArgumentException` from `ValidateServerOptions` / startup.
- **Trust roots:** the client must pass at least one explicit `X509Certificate2` in
  `StreamCoreTlsClientOptions.TrustRoots`. Validation uses `X509ChainTrustMode.CustomRootTrust` plus
  `ApplicationPolicy = 1.3.6.1.5.5.7.3.1` (serverAuth); system trust is never used implicitly. The same
  policy is supplied to `SslStream` and the final decision is made by `ServerCertificateValidator`.
  Only certificates anchored in the supplied roots are accepted (`CertificateUntrusted` otherwise).
  The portable backend performs its own strict validation with the same explicit
  `TrustRoots`, `TargetHost`, `TimeProvider`, serverAuth `ApplicationPolicy`, no system roots and no
  network access; it additionally requires the EKU extension to be present and the leaf KeyUsage to
  include `digitalSignature` (TLS 1.3 signature capability), so a leaf missing those is
  `CertificateInvalid` on portable. Portable certificate failures keep the exact
  `AuthenticationException` type and messages and expose a machine-readable category through
  `PortableTls13FailureInfo`; StreamCore maps them to the same `HostnameMismatch` /
  `CertificateUntrusted` / `CertificateInvalid` / `AlpnMismatch` / `Tls13Unavailable` kinds.
- **Usage and lifetime:** the leaf must match the configured `TargetHost` (SAN DNS/IP, also passed as
  the SNI/TargetHost; DNS names are sent as SNI, IP literals are checked against IP SANs) and must have serverAuth usage. An explicit EKU extension without serverAuth is
  rejected (`CertificateInvalid`); per RFC 5280 an absent EKU extension does not restrict usage on the
  platform backend, but the serverAuth `ApplicationPolicy` is still required to build the chain.
  Expired and not-yet-valid leaves fail as `CertificateInvalid`; validity uses the injectable
  `TimeProvider` (default UTC system clock).
- **Revocation and downloads:** `RevocationMode = NoCheck` and `DisableCertificateDownloads = true`
  (same offline policy as `MsQuicStrictCertificateValidator`). There is no CRL/OCSP/AIA fetch; the
  portable backend never accesses the network beyond the supplied transport.
- **No renegotiation or resumption:** `AllowRenegotiation = false` and `AllowTlsResume = false` on both
  platform sides. The portable backend offers no PSK, early_data, session tickets, resumption or
  renegotiation; it rejects those extensions/negotiated states, and every session performs a full
  TLS 1.3 handshake with fresh server certificate validation.
- **Failure classification:** `StreamCoreTlsException.Kind` distinguishes `StreamCoreError`, `Timeout`,
  `Tls13Unavailable`, `AlpnMismatch`, `CertificateUntrusted`, `CertificateInvalid`, `HostnameMismatch`,
  `TlsHandshakeFailed`, the `Admission*` kinds, `ControlAuthenticationFailed` (post-TLS nonce exchange failed,
  timed out, was truncated or was malformed), and `Disposed`. A bounded passive TLS record observer
  (`TlsFlightObserver`) inspects the initial plaintext ClientHello/ServerHello supported_versions, ALPN
  and plaintext alerts to improve classification; it never changes bytes and its buffers are bounded.
  On Windows 10 Schannel (build < 22000) the platform backend's TLS 1.3 is unavailable: with
  `TlsBackend = Platform` (explicit) the client fails immediately with `SEC_E_ALGORITHM_MISMATCH`
  (-2146893007), reported as `Tls13Unavailable` with an explicit Windows 10 Schannel reason. It is
  never downgraded. With the default `Auto` on Windows 10 the portable backend is used instead;
  a peer that only supports TLS 1.2 then fails the handshake as `TlsHandshakeFailed` or
  `Tls13Unavailable` without sending any plaintext admission.
- **Control-plane REPORT authentication:** after TLS 1.3 authentication and TS1Q admission succeed, both sides run a
  sequential nonce exchange inside the same TLS stream (the platform `SslStream` or the portable
  `PortableTls13Stream`, both behind the internal transport abstraction): the client writes a fresh 32-byte nonce C and reads the
  server's fresh 32-byte nonce S; the server reads C then writes S. The 32-byte REPORT HMAC-SHA256 key is
  `SHA-256("ts1-streamcore/report-auth/v1" || C || S || sessionId)`. Both sides enable HMAC verification on the
  attached `StreamCoreDuplexSession` and zero nonces/key after enable; failure disposes the session/carrier once and
  throws `ControlAuthenticationFailed` (or `Timeout`/`OperationCanceledException` as applicable), never returning a
  half-authenticated session. This authenticates StreamCore REPORT frames after enable and resets all report-derived
  bootstrap sender state. TLS itself encrypts only DATA application payloads; StreamCore wire headers and parity/FEC
  metadata are not encrypted. Before the key is enabled, untagged bootstrap reports remain accepted for weak-network
  recovery, but END acknowledgement requires exact local end block/byte totals and a single sequence jump above
  1,048,576 is rejected without advancing the baseline. This is an engine-level control-plane protection, not a
  replacement for TLS confidentiality/integrity of the protected payload.

## TS1Q bearer admission (inside TLS only)

Wire format is aligned byte-for-byte with the current product TS1Q implementation in
`src/Lingran.MsQuic.Hosting/MsQuicHostProtocol.cs` (bearer admission inside TLS for current carriers including StreamCoreV1 and T1/TLS-TCP):

| Field | Size | Value |
| --- | --- | --- |
| magic | 4 | ASCII `TS1Q` (`54 53 31 51`) |
| version | 1 | `1` |
| reserved | 1 | `0` |
| tokenLength | 2 | unsigned 16-bit big-endian; valid range `1..43` |
| token | 1..43 | ASCII canonical 43-character Base64url bearer secret (`BearerTokenFormat`) |

The maximum request is 51 bytes (8-byte header + 43-byte token). The response is **one byte**: `0` =
Accepted, `1` = Rejected. The earlier task discussion loosely mentioned two-byte status, but the existing
QUIC TS1Q code, constants and tests use the single-byte response, so this implementation intentionally
matches that existing format. Additional bytes after acceptance are simply TLS application data (the
admission frame is a bounded in-band prefix, unlike a separate QUIC stream); only the bounded prefix is
interpreted as admission.

- Admission runs only on the already-authenticated TLS stream after `EnsureNegotiated`; there is no
  plaintext or pre-TLS credential path in this project. The client sends the token only through that
  TLS stream and the server presents it only to the injected authorizer.
- Server authentication uses the existing `Lingran.Auth.BearerTokenService.AuthenticateAsync`
  contract via `StreamCoreTlsServerOptions.Authenticator`, or a custom
  `TokenAuthenticator: Func<string, CancellationToken, ValueTask<BearerTokenAuthenticationResult>>`
  seam (takes precedence); future ServerHost can plug in an existing authorizer without changing this layer.
- Success writes `0` and returns the existing `BearerTokenIdentity`; the server session exposes it via
  `Identity` (the client session has `Identity == null`). Rejection writes the single generic `1`, throws
  `AdmissionRejected`, and the wrapper disposes the carrier. `AdmissionFailureReason` is local diagnostic
  detail only (including `Expired`, `Revoked`, `NotFound`, `None` for authenticator failure); the client
  never receives it. Exception messages never include the token.
- Missing token (length 0) -> `AdmissionMissingToken`; length > 43 -> `AdmissionOversized` (rejected before
  reading any body); incomplete header/body/response -> `AdmissionTruncated`; bad magic/version/reserved,
  non-canonical/non-Base64url token or invalid response byte -> `AdmissionMalformed`. Malformed, missing,
  oversized and truncated frames fail closed before invoking the authenticator and never write an acceptance.
  Authenticator exceptions other than cancellation fail closed as a rejection.
- `StreamCoreTlsAdmission.EncodeRequest`/`WriteRequestAsync`/`ReadRequestAsync`/`WriteResponseAsync`/
  `ReadResponseAsync`/`ClientAdmitAsync`/`AcceptAsync` are public so hosts/tests can reuse the exact codec;
  they carry no transport security themselves and must only be used on the TLS stream. Request/body/frame
  buffers are zeroed where practical (`CryptographicOperations.ZeroMemory`), and no token is logged.

## Public API

Namespace `Lingran.StreamCore.Security` (project references `Lingran.StreamCore`, `Lingran.Auth` and
`Lingran.TlsPortable`):

- `StreamCoreTlsBackend`: `Auto` (default), `Platform`, `Portable`.
- `StreamCoreTlsProtocol`: `AlpnText = "ts1-streamcore/1"`, `Alpn`, `RequiredTlsProtocol = SslProtocols.Tls13`,
  `ServerAuthOid = "1.3.6.1.5.5.7.3.1"`.
- `StreamCoreTlsClientOptions`: `TargetHost`, `TrustRoots`, `BearerToken`, optional `ProtocolConfig`,
  `HandshakeOptions`, `HandshakeTimeout` (10 s, covers the StreamCore cookie handshake and separately the TLS
  handshake; the portable TLS handshake deadline is capped at 5 minutes), `AdmissionTimeout` (10 s),
  `TimeProvider`, `TlsBackend` (default `Auto`).
- `StreamCoreTlsServerOptions`: `ServerCertificate`, optional `ServerCertificateContext`, optional
  `ServerIntermediateCertificates` (portable; ordered leaf issuer upward), `Authenticator` or
  `TokenAuthenticator`, optional `ProtocolConfig`, `HandshakeTimeout`, `AdmissionTimeout`, `TlsBackend`
  (default `Auto`).
- `StreamCoreTlsSecurity`:
  - `Task<StreamCoreTlsSession> CreateClientAsync(Socket connectedUdpSocket, StreamCoreTlsClientOptions options, CancellationToken ct = default)`
    — validates options, runs `StreamCoreHandshake.ConnectAsync` with the handshake deadline, constructs
    `StreamCoreDuplexSession`, then authenticates TLS and TS1Q.
  - `Task<StreamCoreTlsSession> CreateServerAsync(IStreamCoreDatagramTransport transport, StreamCoreSessionContext context, StreamCoreTlsServerOptions options, CancellationToken ct = default)`
    — takes a shared-socket demultiplexed transport + accepted context, constructs `StreamCoreDuplexSession`,
    then authenticates TLS and TS1Q.
  - `AuthenticateAsClientAsync` / `AuthenticateAsServerAsync` overloads for `Stream`, `IStreamCoreTlsCarrier`,
    and `StreamCoreDuplexSession` (test/integration seam without going through the StreamCore handshake).
  - `void ValidateServerOptions(StreamCoreTlsServerOptions options)` — validates options and, when the
    resolved backend is portable, validates the leaf/intermediate credentials (exportable supported key)
    without starting a listener. `ServerHost` calls this at startup so an unsupported certificate fails
    closed before binding.
- `IStreamCoreTlsCarrier : IAsyncDisposable`: `Stream Stream`, `Task CompleteWritingAsync(CancellationToken)`.
- `StreamCoreTlsSession : IAsyncDisposable, IDisposable`: `SslStream`, `Stream`, `SslProtocol`,
  `NegotiatedApplicationProtocol`, `Identity`, `ReportAuthenticationEnabled` (true when the attached StreamCore
  session has the control-plane key enabled), `IsAuthenticated`, `IsWriteCompleted`, `ReadAsync`, `WriteAsync`,
  `FlushAsync`, `CompleteWriting`, `CompleteWritingAsync`, `DisposeAsync`, `Dispose`. `SslStream` is preserved
  for platform-backend callers; on the portable backend it throws `NotSupportedException` (there is no
  `SslStream`); use `Stream` or the session read/write methods instead. All in-repo callers use the session
  methods or `Stream`.
- `StreamCoreTlsAdmission` (constants + codec/exchange helpers), `StreamCoreTlsException`, `StreamCoreTlsFailureKind`.

## Resource boundaries and lifecycle

- **Ownership:** for the connected-socket `CreateClientAsync` and server-transport `CreateServerAsync` factories,
  invalid arguments/options (and invalid server context) throw before ownership transfer; once validated, the
  factory owns that socket/transport. The carrier/`Stream` overloads first wrap the caller-supplied carrier/stream
  and then validate/run options inside the owning `try/finally`, so invalid options, pre-cancellation or any other
  failure in those overloads disposes the supplied carrier/stream exactly once (the existing
  `Already_cancelled_or_invalid_requests...` test asserts `DisposeCalls=1` / `STREAM_DISPOSED=True`). Once ownership
  is taken, any failure (including pre-cancellation inside the operation, timeout, TLS/TS1Q failure or post-TLS
  report-auth nonce exchange failure) disposes the socket/transport/session/carrier exactly once. `StreamCoreTlsSession` owns the
  TLS transport (`SslStream` on platform, `PortableTls13Stream` on portable) and carrier (and therefore the
  `StreamCoreDuplexSession`, socket or transport); callers dispose the session only. Disposal is idempotent.
  On the portable backend an aborted/canceled/timed-out handshake or read disposes the inner carrier stream
  (`TlsCarrierStream` is created with `disposeInnerOnDispose: true` for portable) because that is what unblocks
  PortableTls13's blocking record-layer read; the platform backend keeps the old wrapper-only dispose. Successful
  portable streams have `LeaveTransportOpen: true`, so the carrier stream is owned and disposed by the session,
  not by PortableTls13.
- **Raw Stream carrier:** a plain `Stream` has no half-close API, so `CompleteWritingAsync` on that carrier only
  flushes it. For `StreamCoreDuplexSession` (and the socket/transport factories) it calls the session
  `CompleteWritingAsync`, which announces the StreamCore write end after the TLS close_notify.
- **Half-close:** `StreamCoreTlsSession.CompleteWritingAsync` acquires the write gate, sends TLS close_notify via
  `SslStream.ShutdownAsync()` on platform or `PortableTls13Stream.ShutdownAsync()` on portable, flushes, then
  completes the carrier write side. It is idempotent, does not close the read side, and further application
  writes throw `InvalidOperationException`. Reads keep returning peer data until the peer closes, then return 0.
  On portable the underlying BouncyCastle protocol is subclassed to keep a received close_notify directional
  and to emit close_notify without tearing down the read direction. `CompleteWriting()` is the synchronous bridge.
- **Timeouts and cancellation:** StreamCore cookie handshake and TLS handshake each get their own
  `HandshakeTimeout` deadline (not one shared budget); TS1Q admission and the post-TS1Q report-auth nonce exchange
  each get `AdmissionTimeout`. Caller cancellation
  propagates `OperationCanceledException`; internally elapsed deadlines produce `StreamCoreTlsException(Timeout)`.
  Timeouts must be in `(0, 1 day]`. Synchronous `CompleteWriting()` blocks the calling thread.
- **Concurrency and EOF:** writes and flushes are serialized by a semaphore; a single reader may run concurrently
  with a writer; two concurrent reads are not supported (SslStream constraint; PortableTls13Stream also
  serializes reads and writes). `TlsCarrierStream` never turns a short read or short write into EOF; it does not
  dispose its carrier-owned inner stream by default, and disposes it on abort only for the portable backend as
  described above. Reads with no data wait
  (honoring cancellation) rather than returning 0; only peer write completion/EOF yields 0. `TlsCarrierStream`
  links async read/write/flush to the session lifetime token so `DisposeAsync` cancels pending operations.
- **Carrier ownership in tests:** `InMemoryDuplexStream` uses bounded per-write chunks to exercise 1-byte
  fragmentation of ClientHello/admission without mistaking short reads for EOF.

## Backend selection and configuration

- **Library:** `StreamCoreTlsBackend` is `Auto` (default), `Platform` or `Portable` on both option types.
  Undefined enum values are rejected by `Validate` / `CreateClientAsync` / `CreateServerAsync`.
  `Auto` resolves before any handshake: Windows build < 22000 -> `Portable`; every other platform ->
  `Platform`. There is no fallback, downgrade or backend retry.
- **Config documents:** `quicStream.tlsBackend` accepts `"auto"`, `"platform"` or `"portable"` for both
  server and client. `auto` is the default and is omitted when serializing. The schema parser reports
  `InvalidType` for non-string values and `InvalidEnum` for unknown names at `$.quicStream.tlsBackend`;
  validation rejects undefined values and rejects `platform`/`portable` on any profile other than
  `streamCoreV1` (`OptionNotAllowed`). `auto` stays valid for every profile and is a no-op there.
- **CLI:** `ComposeStreamCoreHostAsync` maps the configured value into `StreamCoreClientOptions.TlsBackend`,
  which `StreamCoreExitSession` forwards to each per-flow `StreamCoreTlsClientOptions`. Explicit trust
  roots, server name, `TimeProvider` and deadlines are already forwarded unchanged.
- **ServerHost:** `StreamCoreServerConfiguration` maps `quicStream.tlsBackend` into
  `StreamCoreServerSettings.TlsBackend`. `StreamCoreServerHost` builds `StreamCoreTlsServerOptions` with the
  leaf, intermediates (the held cover chain excluding the leaf), authenticator and deadlines, and calls
  `StreamCoreTlsSecurity.ValidateServerOptions` on the startup certificate before accepting sessions.
  `check-config` and `serve` append `tlsBackend=auto|platform|portable` to the `streamcore:` line.
- **ServerHost certificate loading:** manual PEM/PFX and certificate-material providers already load the
  leaf through `ServerCertificatePreparation` (PFX round-trip with `X509KeyStorageFlags.Exportable` on
  Windows); `CoverServer.TryCopyCurrentServerCertificate` clones that exportable leaf plus intermediates and
  serves as the single source for both backends, so the standard `manualPem`/`manualPfx` StreamCore config
  works with portable without format changes. A CNG/ephemeral non-exportable key or an unsupported key type is
  not silently accepted: startup fails closed with the explicit `ArgumentException` (the CLI surfaces it on
  the `listener options were rejected` diagnostic). The platform path still uses
  `ServerCertificateContext` exactly as before.
- **No config needed for the Windows 10 case:** leaving `tlsBackend` unset (`auto`) selects portable
  automatically on Windows 10 and platform on Linux/Windows 11+. Set `portable` explicitly to exercise the
  portable backend everywhere, or `platform` to assert the native provider is used (and fail closed on Win10).

## Platform support, tests and known gaps

Requirements: .NET 11 (`net11.0`, LangVersion 15, nullable, warnings as errors). The platform backend needs
an OS TLS 1.3 provider (`SslStream` with TLS 1.3: Linux/OpenSSL, Windows 11+ build >= 22000, or a macOS/.NET
combination whose SslStream supports TLS 1.3). The portable backend needs no platform TLS stack: it is pure
C# over the supplied stream and works on any supported .NET platform. Windows 10 Schannel has no TLS 1.3
implementation.

Local verification on the Windows 10 10.0.19045 host (Schannel without TLS 1.3), Release:

```
tests/Lingran.StreamCore.Security.Tests  -> 90 passed, 0 skipped, 0 failed (90 total)
tests/Lingran.TlsPortable.Tests          -> 52 passed, 0 skipped, 0 failed (52 total)
tests/Lingran.Config.Tests               -> 347 passed, 0 skipped, 0 failed (347 total)
tests/Lingran.ServerHost.Tests --filter StreamCoreServerHostTests -> 13 passed, 0 skipped, 0 failed
tests/Lingran.Cli.Tests --filter StreamCoreCliEndToEndTests        -> 2 passed, 0 skipped, 0 failed
```

What now runs on Windows 10 (previously skipped):
- All real TLS 1.3 handshake tests through `Auto` -> portable: ALPN `ts1-streamcore/1` and TS1Q admission,
  post-TS1Q REPORT nonce exchange/HMAC enablement, exact small/large bidirectional payloads, serialized
  concurrent writes, close_notify half-close semantics and idempotent disposal.
- Certificate and protocol negatives: wrong hostname (`HostnameMismatch`), unlisted root
  (`CertificateUntrusted`), wrong/missing ALPN (raw portable peer), a TLS 1.2-only `SslStream` server
  (fails without downgrade or plaintext admission), handshake and admission timeouts on both sides, caller
  cancellation, wrong/expired/revoked bearer tokens, and truncated/forged/malformed admission frames.
  Expired and missing-EKU leaves are rejected as `CertificateInvalid` through the StreamCore portable
  handshake itself; not-yet-valid, wrong EKU, wrong KeyUsage, CN-only, wildcard and intermediate-chain
  cases are additionally covered by `Lingran.TlsPortable.Tests` and the certificate validator unit tests.
- The real UDP engine loopback (`StreamCoreEngineLoopbackTests`) through portable TLS 1.3.
- `ServerHost` real loopback certification for both `auto` and `portable` (`StreamCoreServerHostTests` Theory):
  manual PEM leaf+chain loading, TLS 1.3 + TS1Q, TcpExit relay over a real echo socket, half-close and
  invalid-token rejection.
- A real socket full product-stack integration test (`StreamCoreCliEndToEndTests`, `auto` and `portable`):
  `ServerHostCommandLine serve` + `CliCommandLine run` -> SOCKS5 proxy -> StreamCoreV1 TLS 1.3/ALPN -> TS1Q ->
  UDP StreamCore engine -> server TcpExit -> echo, with exact 8193-byte echo and clean shutdown, no token or
  token-store path in output.
- The Windows 10 Schannel-only test now sets `TlsBackend = Platform` explicitly and still passes as the
  fail-closed `Tls13Unavailable` / `SEC_E_ALGORITHM_MISMATCH` regression. No test is skipped on Windows 10 in
  the projects above. The raw TLS 1.3 peers in handshake tests use `PortableTls13`, so the same tests also run
  against the native platform client on Linux/Windows 11; the TLS 1.2-only peer stays a real `SslStream`.
- Engine loopback still honors `LINGRAN_STREAMCORE_ENGINE_LOOPBACK=0` as an explicit opt-out.

Not yet re-verified here: Linux and Windows 11 native `SslStream` paths. `Auto` selects `Platform` there, so
before shipping run the same test projects on Linux (and Windows 11 if available); the explicit `portable`
Theory cases and all raw portable-peer tests also execute there and exercise platform<->portable interop.

Scope and limits: ClientHost/ServerHost/Config/CLI wiring covers the StreamCoreV1 profile only; other
profiles reject non-auto `tlsBackend`. Portable does not support TLS resumption, PSK, 0-RTT, early data,
renegotiation, client certificates, raw public keys, online revocation or certificate transparency; the
platform backend likewise has no resumption/renegotiation/client certificates and no online revocation. The
portable handshake deadline is capped at `PortableTls13.MaxHandshakeTimeout` (5 minutes). Token is supplied as
an existing canonical 43-character bearer string; there is no secure-string/secret-store abstraction in this
layer.

## Alignment references

- TS1Q wire format/constants/one-byte response: `src/Lingran.MsQuic.Hosting/MsQuicHostProtocol.cs`.
- Bearer token format/service/identity/failure reasons: `src/Lingran.Auth/BearerTokenFormat.cs`,
  `BearerTokenService.cs`, `BearerTokenIdentity.cs` (reused directly, not reimplemented).
- Explicit-root certificate chain validation pattern: `src/Lingran.MsQuic.Hosting/MsQuicStrictCertificateValidator.cs`.
- StreamCore wire-v2 public API/skeleton: `src/Lingran.StreamCore/StreamCorePublicTypes.cs`, `HandshakePublicTypes.cs`.
- No upstream Tsubasa source code was copied; this project is original C# code.
