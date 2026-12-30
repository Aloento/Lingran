# TsubasaSharp.ServerHost

**A config-driven Kestrel HTTPS cover server with an opt-in QUIC-STREAM/1 thin TCP-exit listener and optional UDP DATAGRAM exit.**

`TsubasaSharp.ServerHost` is a bounded development host and library. It composes `Cover`, `Auth`, `Acme.Hosting` and — only when requested by configuration — the QUIC-STREAM/1 thin listener from `TsubasaSharp.QuicStreams` and its managed MsQuic dependency. There is no legacy authenticated HTTP/2 lane, no `httpLane` configuration branch, no `ServerHostOptions.HttpLane`, and no direct-TS1 MsQuic host.

## At a glance

| Surface | Implementation |
| :--- | :--- |
| Public listener | Kestrel HTTPS; HTTP/1.1 and HTTP/2; TLS 1.3 by default |
| Cover | `TsubasaSharp.Cover` site/cover behaviour, warnings and listeners |
| Credentials | `TsubasaSharp.Auth` bearer-token issue, list, revoke and rotate over an atomic JSON token store |
| Optional exit listener | Separate native MsQuic listener for `ts1-quic-stream/1` (QUIC v1 + TLS 1.3); TCP exit always, optional RFC 9221 DATAGRAM UDP exit when `quicStream.udpExit` is configured |
| Certificates | Cover certificate shared by cover TCP and new QUIC handshakes with live reload; optional host-owned ACME lifecycle |
| State | Atomic JSON files for tokens and scalar state; keys unencrypted at rest in this pre-release |

## Running

Use the CLI `serve` or `check-config` commands with a strict version-1 server document. `check-config` validates the document without binding listeners; `serve` starts the cover host and, when configured, the thin listener. `--tls12-compatibility` adds TLS 1.2 to the public cover transport for legacy or test use, reports a warning, and is rejected together with `quicStream`.

Without a `quicStream` section the server is cover-only. The optional `quicStream` listener requires:

- `bind` — IP literal for the separate MsQuic listener;
- `port` — listener port;
- `tokenStoreDirectory` — existing host-local bearer token store (validated by the host, never created by Config);
- `allow` — 1–32 explicit numeric CIDR + TCP port rules, default-deny, no wildcard;
- `udpExit` — optional object with a required `allow` list of numeric CIDR + UDP port rules; when present it enables DATAGRAM and maps to `UdpExitAllowlistAuthorizer` and `SocketUdpExitConnector` (omitted means UDP disabled). UDP also requires the client to opt in with `quicStream.enableDatagrams: true` (default `false`);
- optional receive-window, stream/flow concurrency, timeout and tuning bounds validated by Config.

See the Config README for the exact fields and limits. Configuration changes require a restart;
certificate material can rotate live through `ReloadCertificateAsync` (see below).

## Thin QUIC-STREAM/1 listener

When `quicStream` is present, `QuicStreamServerHost` starts a **separate** MsQuic listener beside the real cover host:

- ALPN `ts1-quic-stream/1` over QUIC v1 and TLS 1.3; 0-RTT is disabled. RFC 9221 DATAGRAM is enabled only when `quicStream.udpExit` is configured.
- Client stream 0 carries the `TS1Q` bearer admission preamble and a one-byte reply; the server checks the bearer token against the configured token store before admitting exit flows.
- Every later client-initiated bidirectional stream carries either an untagged `TcpExitProtocol` TCP exit flow (numeric open header IPv4 9 / IPv6 21 bytes, two-byte `[1, TcpExitStatus]` reply, raw relay bytes) or, when the first byte is `0x02`, a tagged UDP control open (`0x02 | UdpExitProtocol.EncodeOpen`) with a three-byte `UdpExitProtocol.EncodeStatus` reply and sibling DATAGRAM payloads (`u32 flow_id | version=1 | kind=0x02 | payload`). TCP authorization uses the configured `allow` numeric rules and `SocketTcpExitConnector`; UDP authorization uses the independent `udpExit.allow` rules and `SocketUdpExitConnector`.
- Defaults and bounds are enforced by `QuicStreamServerHost` and Config: 66 inbound bidirectional streams by default (up to 258), 64 live flows per connection by default, 16 MiB stream and 64 MiB connection receive windows within a 256 MiB budget, 64 KiB buffers, 5 s header timeout and 10 s handshake/admission/connect timeouts.
- Each new listener handshake uses the cover host's current certificate snapshot, so a cover
  certificate reload is visible on UDP without restarting the listener. `ReloadCertificateAsync`
  reloads the cover certificate; `CurrentCertificateFingerprint` reports the certificate selected
  for new QUIC handshakes; existing connections keep their negotiated certificate; a failed reload
  keeps the previous certificate active. Cloned certificate material is owned by the host and
  disposed on stop. There is no SNI-based selection and no revocation check
  (`X509RevocationMode.NoCheck`).
- The operator must supply the MsQuic 2.6.5 OpenSSL x64 native runtime in the application directory; it is not committed and the shared .NET runtime's older 2.5.12 is not a substitute.
- On Linux, high-throughput deployments of the thin UDP DATAGRAM exit need the operator to set `net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself. The product only documents this requirement and never modifies `net.core.*` sysctls.

The TUN/L3 path and WebTransport are not implemented. `quicStream.profile` defaults to `legacyV0`; the opt-in `http3Exit` profile composes the public cover Kestrel listener/port with HTTP/3 and the authenticated H3 tunnel middleware (`quicStream.bind`/`port` must match one listener; `DirectServer` is null and `TunnelEndpoint` reports the bound cover endpoint) and rejects `udpExit`. LegacyV0 UDP exit/DATAGRAM is a best-effort optional extension, disabled unless `quicStream.udpExit` is configured; there is no reliable-UDP or legacy fallback. The old `HttpLane`, `HttpLane.Hosting`, `HttpLane.Bond` and `Exit.Hosting` projects and their host branches/tests were removed in v1; retained schema names and `TcpExitProtocol`/`UdpExitProtocol` contracts do not imply a legacy runtime. See [ADR-0001](../../docs/adr/ADR-0001-anti-detect-hardening.md) for the proposed HTTP/3 cover profile and the recorded anti-detection gaps.

## ACME and tokens

- Bearer tokens are checked on every admission; lifecycle operations issue, list, revoke and rotate records atomically. Keys are unencrypted at rest. Notifications and revalidation helpers remain in `TsubasaSharp.Auth` for long-lived resources.
- ACME operations and the host-owned certificate lifecycle remain available (`TsubasaSharp.Acme`, `TsubasaSharp.Acme.Hosting`). No public CA issuance, live DNS verification or ACME CLI is tested or claimed.
- Cover-only and LegacyV0 cover listeners use Kestrel TLS defaults (HTTP/1.1 and HTTP/2); legacy HTTP-lane stream tuning was removed. In `http3Exit`, the matching cover listener enables HTTP/3 over UDP on the same port as TCP HTTP/1.1+HTTP/2, shares the live-reloadable certificate snapshot with TCP, sends `Alt-Svc` on TCP, and uses Kestrel's regular QUIC transport defaults (no 0-RTT, WebTransport or HTTP/3 datagrams). Cover-only serving leaves Kestrel's receive windows in place.

## Boundaries

- Bounded development host: not an installer, service manager, admin UI or production-qualified server.
- Not an independent security audit, remote-node qualification or throughput/anti-detection claim.
- No TUN or system-proxy runtime is composed here.

## Tests

`tests/TsubasaSharp.ServerHost.Tests` covers configuration and plan validation, `quicStream` composition/conflict rules (including optional `udpExit` mapping to DATAGRAM and the independent UDP allowlist), listener binding and cleanup scenarios, token lifecycle and cover/ACME hosting with fakes and loopback sockets, live certificate rotation, and the repeatable local active-probe baseline. On the post-cleanup ungated Windows x64 Release run (2026-12-30): 111 passed, 23 skipped (the environment-gated native QUIC/HTTP/3 and real-Pebble checks are skipped). A pre-cleanup native-gated run on main `073d0081` recorded 133 passed, 1 skipped (the real-Pebble ACME test); it has not been re-run since the cleanup. The former HTTP-lane server tests were removed with the runtime.

## Related documentation

- [TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md) — QUIC-STREAM/1 profile and composer
- [TsubasaSharp.Cover](../TsubasaSharp.Cover/README.md) — HTTPS cover listener
- [TsubasaSharp.Auth](../TsubasaSharp.Auth/README.md) — bearer token store and lifecycle
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — strict server configuration schema
- [Documentation index](../../docs/en/index.md) · [Security model](../../docs/en/security.md)
