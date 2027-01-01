# Lingran.StreamCore.Security

Product security layer for the StreamCore transport: a TLS 1.3-only `SslStream` session with the fixed
`ts1-streamcore/1` ALPN and in-TLS TS1Q v1 bearer admission. It is a standalone library and test project;
ClientHost/ServerHost/Config/CLI integration and default-protocol selection are intentionally out of scope
for this phase and remain unchanged.

## Trust model

- **TLS version:** both client and server set `EnabledSslProtocols = SslProtocols.Tls13`. There is no
  fallback to TLS 1.2/1.1 or plaintext. After authentication `EnsureNegotiated` re-checks that
  `SslProtocol == Tls13`, otherwise establishment fails with `Tls13Unavailable`.
- **ALPN:** client offers only `ts1-streamcore/1`; server accepts only `ts1-streamcore/1`; the negotiated
  protocol is re-checked after the handshake and a mismatch fails with `AlpnMismatch`.
- **Server certificate:** required with its private key (`StreamCoreTlsServerOptions.ServerCertificate`).
  An optional `ServerCertificateContext` can carry intermediates.
- **Trust roots:** the client must pass at least one explicit `X509Certificate2` in
  `StreamCoreTlsClientOptions.TrustRoots`. Validation uses `X509ChainTrustMode.CustomRootTrust` plus
  `ApplicationPolicy = 1.3.6.1.5.5.7.3.1` (serverAuth); system trust is never used implicitly. The same
  policy is supplied to `SslStream` and the final decision is made by `ServerCertificateValidator`.
  Only certificates anchored in the supplied roots are accepted (`CertificateUntrusted` otherwise).
- **Usage and lifetime:** the leaf must match the configured `TargetHost` (SAN DNS/IP, also passed as
  the SNI/TargetHost; DNS names are sent as SNI, IP literals are checked against IP SANs) and must have serverAuth usage. An explicit EKU extension without serverAuth is
  rejected (`CertificateInvalid`); per RFC 5280 an absent EKU extension does not restrict usage, but the
  serverAuth `ApplicationPolicy` is still required to build the chain. Expired and not-yet-valid leaves
  fail as `CertificateInvalid`; validity uses the injectable `TimeProvider` (default UTC system clock).
- **Revocation and downloads:** `RevocationMode = NoCheck` and `DisableCertificateDownloads = true`
  (same offline policy as `MsQuicStrictCertificateValidator`). There is no CRL/OCSP/AIA fetch.
- **No renegotiation or resumption:** `AllowRenegotiation = false` and `AllowTlsResume = false` on both
  sides, so every session performs a full TLS 1.3 handshake with a fresh server certificate validation.
- **Failure classification:** `StreamCoreTlsException.Kind` distinguishes `StreamCoreError`, `Timeout`,
  `Tls13Unavailable`, `AlpnMismatch`, `CertificateUntrusted`, `CertificateInvalid`, `HostnameMismatch`,
  `TlsHandshakeFailed`, the `Admission*` kinds, `ControlAuthenticationFailed` (post-TLS nonce exchange failed,
  timed out, was truncated or was malformed), and `Disposed`. A bounded passive TLS record observer
  (`TlsFlightObserver`) inspects the initial plaintext ClientHello/ServerHello supported_versions, ALPN
  and plaintext alerts to improve classification; it never changes bytes and its buffers are bounded.
  On Windows 10 Schannel (build < 22000) TLS 1.3 is unavailable and the client fails immediately with
  `SEC_E_ALGORITHM_MISMATCH` (-2146893007); this is reported as `Tls13Unavailable` with an explicit
  Windows 10 Schannel reason. It is never downgraded.
- **Control-plane REPORT authentication:** after TLS 1.3 authentication and TS1Q admission succeed, both sides run a
  sequential nonce exchange inside the same `SslStream`: the client writes a fresh 32-byte nonce C and reads the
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

Wire format is aligned byte-for-byte with the existing product TS1Q implementation in
`src/Lingran.MsQuic.Hosting/MsQuicHostProtocol.cs` (QUIC-STREAM/1 admission):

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

- Admission runs only on the already-authenticated `SslStream` after `EnsureNegotiated`; there is no
  plaintext or pre-TLS credential path in this project. The client sends the token only through that
  `SslStream` and the server presents it only to the injected authorizer.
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

Namespace `Lingran.StreamCore.Security` (project references `Lingran.StreamCore` and `Lingran.Auth`):

- `StreamCoreTlsProtocol`: `AlpnText = "ts1-streamcore/1"`, `Alpn`, `RequiredTlsProtocol = SslProtocols.Tls13`,
  `ServerAuthOid = "1.3.6.1.5.5.7.3.1"`.
- `StreamCoreTlsClientOptions`: `TargetHost`, `TrustRoots`, `BearerToken`, optional `ProtocolConfig`,
  `HandshakeOptions`, `HandshakeTimeout` (10 s, covers the StreamCore cookie handshake and separately the TLS
  handshake), `AdmissionTimeout` (10 s), `TimeProvider`.
- `StreamCoreTlsServerOptions`: `ServerCertificate`, optional `ServerCertificateContext`, `Authenticator` or
  `TokenAuthenticator`, optional `ProtocolConfig`, `HandshakeTimeout`, `AdmissionTimeout`.
- `StreamCoreTlsSecurity`:
  - `Task<StreamCoreTlsSession> CreateClientAsync(Socket connectedUdpSocket, StreamCoreTlsClientOptions options, CancellationToken ct = default)`
    — validates options, runs `StreamCoreHandshake.ConnectAsync` with the handshake deadline, constructs
    `StreamCoreDuplexSession`, then authenticates TLS and TS1Q.
  - `Task<StreamCoreTlsSession> CreateServerAsync(IStreamCoreDatagramTransport transport, StreamCoreSessionContext context, StreamCoreTlsServerOptions options, CancellationToken ct = default)`
    — takes a shared-socket demultiplexed transport + accepted context, constructs `StreamCoreDuplexSession`,
    then authenticates TLS and TS1Q.
  - `AuthenticateAsClientAsync` / `AuthenticateAsServerAsync` overloads for `Stream`, `IStreamCoreTlsCarrier`,
    and `StreamCoreDuplexSession` (test/integration seam without going through the StreamCore handshake).
- `IStreamCoreTlsCarrier : IAsyncDisposable`: `Stream Stream`, `Task CompleteWritingAsync(CancellationToken)`.
- `StreamCoreTlsSession : IAsyncDisposable, IDisposable`: `SslStream`, `Stream`, `SslProtocol`,
  `NegotiatedApplicationProtocol`, `Identity`, `ReportAuthenticationEnabled` (true when the attached StreamCore
  session has the control-plane key enabled), `IsAuthenticated`, `IsWriteCompleted`, `ReadAsync`, `WriteAsync`,
  `FlushAsync`, `CompleteWriting`, `CompleteWritingAsync`, `DisposeAsync`, `Dispose`.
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
  `SslStream` and carrier (and therefore the `StreamCoreDuplexSession`, socket or transport); callers dispose the
  session only. Disposal is idempotent.
- **Raw Stream carrier:** a plain `Stream` has no half-close API, so `CompleteWritingAsync` on that carrier only
  flushes it. For `StreamCoreDuplexSession` (and the socket/transport factories) it calls the session
  `CompleteWritingAsync`, which announces the StreamCore write end after the TLS close_notify.
- **Half-close:** `StreamCoreTlsSession.CompleteWritingAsync` acquires the write gate, sends TLS close_notify via
  `SslStream.ShutdownAsync()`, flushes, then completes the carrier write side. It is idempotent, does not close
  the read side, and further application writes throw `InvalidOperationException`. Reads keep returning peer
  data until the peer closes, then return 0. `CompleteWriting()` is the synchronous bridge.
- **Timeouts and cancellation:** StreamCore cookie handshake and TLS handshake each get their own
  `HandshakeTimeout` deadline (not one shared budget); TS1Q admission and the post-TS1Q report-auth nonce exchange
  each get `AdmissionTimeout`. Caller cancellation
  propagates `OperationCanceledException`; internally elapsed deadlines produce `StreamCoreTlsException(Timeout)`.
  Timeouts must be in `(0, 1 day]`. Synchronous `CompleteWriting()` blocks the calling thread.
- **Concurrency and EOF:** writes and flushes are serialized by a semaphore; a single reader may run concurrently
  with a writer; two concurrent reads are not supported (SslStream constraint). `TlsCarrierStream` never turns a
  short read or short write into EOF and does not dispose its carrier-owned inner stream. Reads with no data wait
  (honoring cancellation) rather than returning 0; only peer write completion/EOF yields 0. `TlsCarrierStream`
  links async read/write/flush to the session lifetime token so `DisposeAsync` cancels pending operations.
- **Carrier ownership in tests:** `InMemoryDuplexStream` uses bounded per-write chunks to exercise 1-byte
  fragmentation of ClientHello/admission without mistaking short reads for EOF.

## Platform support, tests and known gaps

Requirements: .NET 11 (`net11.0`, LangVersion 15, nullable, warnings as errors) and an OS TLS 1.3 provider
(`SslStream` with TLS 1.3: Linux/OpenSSL, Windows 11+ build >= 22000, or a macOS/.NET combination whose
SslStream supports TLS 1.3). Windows 10 Schannel has no TLS 1.3 implementation.

Local verification on the Windows 10 10.0.19045 host (no TLS 1.3 provider, current Lingran product worktree):

```
dotnet test tests/Lingran.StreamCore.Security.Tests/Lingran.StreamCore.Security.Tests.csproj --nologo -v:m
-> 71 passed, 13 skipped, 0 failed (84 total)
```

Run on this host (not skipped):
- TS1Q codec/framing, 1-byte fragmentation, success, wrong/expired/revoked token, missing/oversized/truncated/
  malformed/forged frames, invalid/truncated responses, authenticator exception, cancellation.
- Certificate validator unit tests on Windows chain engine: explicit-root trust/untrusted, hostname mismatch,
  expired/not-yet-valid (including injected `TimeProvider`), serverAuth EKU present/absent/wrong, chain policy.
- Observer/record parsing and carrier short-read/cancellation/disposal tests.
- Client/server options validation and socket/transport ownership on pre-cancellation.
- Strict client rejects a TLS 1.2-only peer without downgrade, server-side TLS handshake timeout and caller
  cancellation (`SslStream.AuthenticateAsServerAsync` waits for ClientHello and honors these here), plus the
  Windows 10 fail-closed `Tls13Unavailable` test.

Integration status (engine + QA/server merged locally, commit notes in product report):
- Linux x64 VM (.NET SDK 11.0.101, OpenSSL 3.0.13, 1 vCPU, non-A1): **83 passed, 1 skipped, 0 failed** (84 total). The
  single skip is the Windows 10 Schannel-only test. All 12 positive TLS 1.3 tests and the real-engine
  `StreamCoreEngineLoopbackTests` test pass, including TLS 1.3 + ALPN `ts1-streamcore/1`, in-TLS TS1Q admission,
  post-TS1Q REPORT nonce exchange/HMAC enablement, bidirectional exact payloads, half-close and shared-socket cookie
  handshake/demux.
- Windows 10 (Schannel without TLS 1.3): 71 passed, 13 skipped, 0 failed: 12 positive TLS 1.3 tests plus the
  real-engine loopback test skip by platform. Engine loopback now runs by default on TLS 1.3-capable hosts; set
  `LINGRAN_STREAMCORE_ENGINE_LOOPBACK=0` to opt out.
- The engine loopback test now starts the client before awaiting the shared socket and races the receive against
  `clientTask`, so a client-side handshake failure surfaces immediately instead of a 40 s server receive timeout.
- Still out of scope: ClientHost/ServerHost/Config/CLI integration and default protocol changes; no TLS session
  resumption, renegotiation, client certificates or external revocation checking; token is passed as the existing
  canonical 43-character bearer string (no secret-store abstraction).
- Token is supplied as a canonical 43-character string in options (existing `BearerTokenService` format);
  there is no secure-string/secret-store abstraction yet.

## Alignment references

- TS1Q wire format/constants/one-byte response: `src/Lingran.MsQuic.Hosting/MsQuicHostProtocol.cs`.
- Bearer token format/service/identity/failure reasons: `src/Lingran.Auth/BearerTokenFormat.cs`,
  `BearerTokenService.cs`, `BearerTokenIdentity.cs` (reused directly, not reimplemented).
- Explicit-root certificate chain validation pattern: `src/Lingran.MsQuic.Hosting/MsQuicStrictCertificateValidator.cs`.
- StreamCore wire-v2 public API/skeleton: `src/Lingran.StreamCore/StreamCorePublicTypes.cs`, `HandshakePublicTypes.cs`.
- No upstream Tsubasa source code was copied; this project is original C# code.
