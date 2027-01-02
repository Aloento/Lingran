# Lingran.ServerHost

**A config-driven Kestrel HTTPS cover server with an opt-in QUIC-STREAM/1 thin TCP-exit listener and optional UDP DATAGRAM exit, plus an explicit opt-in QUIC-L3/1 gateway listener.**

`Lingran.ServerHost` is a bounded development host and library. It composes `Cover`, `Auth`, `Acme.Hosting` and — only when requested by configuration — the QUIC-STREAM/1 thin listener from `Lingran.QuicStreams` and its managed MsQuic dependency, or the QUIC-L3/1 gateway composition from `Lingran.L3.Hosts`. There is no legacy authenticated HTTP/2 lane, no `httpLane` configuration branch, no `ServerHostOptions.HttpLane`, and no direct-TS1 MsQuic host.


## FastTCP bootstrap front door

`--fasttcp-bootstrap-port <port> --fasttcp-bootstrap-key-env <name>` attaches the
`POST /api/fasttcp/bootstrap` route to the real Kestrel HTTPS cover listener. The authority key is read from the named
environment variable (base64, base64url or hex, at least 32 bytes) and is never printed. Optional
`--fasttcp-bootstrap-token-store <dir>` shares the durable Bearer token directory with the token command; it is
distinct from the short-lived bootstrap tokens, which stay in process memory. The option requires the default
TLS 1.3-only listener and is rejected together with `--tls12-compatibility`; the endpoint itself still rejects
TLS 1.2 and `Early-Data`. `ClientHost.FastTcpBootstrap` consumes the midpoint token over HTTPS Bearer through a
caller-supplied `IClientHostFastTcpCarrier`; see [FastTCP bootstrap wiring](../../docs/zh-CN/fasttcp-bootstrap-wiring.md).

## At a glance

| Surface | Implementation |
| :--- | :--- |
| Public listener | Kestrel HTTPS; HTTP/1.1 and HTTP/2; TLS 1.3 by default |
| Cover | `Lingran.Cover` site/cover behaviour, warnings and listeners |
| Credentials | `Lingran.Auth` bearer-token issue, list, revoke and rotate over an atomic JSON token store |
| Optional exit listener | Separate native MsQuic listener for `ts1-quic-stream/1` (QUIC v1 + TLS 1.3); TCP exit always, optional RFC 9221 DATAGRAM UDP exit when `quicStream.udpExit` is configured |
| Optional L3 listener (explicit opt-in) | Separate QUIC-L3/1 listener (`l3`, ALPN `ts1-quic-l3/1`, TLS 1.3) composed with the Linux/macOS 14+ kernel gateway or Windows WinDivert Model R2 gateway backend (operator-supplied WinDivert 2.2.2; not WFP kernel NAT); unsupported platforms fail closed |
| macOS L3 service helper (unsigned) | `service render`/`install`/`status`/`uninstall` for an ownership-recorded L3 LaunchDaemon plist on macOS; guarded CI runs the published ServerHost under launchd and verifies listeners, graceful SIGTERM stop and clean uninstall; not a general service manager or packaged installer |
| Certificates | Cover certificate shared by cover TCP and new QUIC handshakes with live reload; optional host-owned ACME lifecycle |
| State | Atomic JSON files for tokens and scalar state; keys unencrypted at rest in this pre-release |

## Running

Use the CLI `serve` or `check-config` commands with a strict version-1 server document. `check-config` validates the document without binding listeners; `serve` starts the cover host and, when configured, the thin listener. `--tls12-compatibility` adds TLS 1.2 to the public cover transport for legacy or test use, reports a warning, and is rejected together with `quicStream`.

An optional server `l3` section instead selects the explicit QUIC-L3/1 raw-IP path: `check-config` validates its strict fields and platform backend options, and `serve` starts the cover host, the owned gateway backend and the QUIC-L3/1 listener through `L3GatewayHost`. `l3` and `quicStream` are mutually exclusive in one document, and `--tls12-compatibility` is also rejected with `l3`. On Linux the gateway backend is `L3LinuxGatewayBackend`; on macOS 14+ it is the dual-stack `L3MacOsGatewayBackend` (macOS adds a scoped bounded C# IPv4 Fragmentation Needed fallback for XNU's dropped-error bug; real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB; not accepted M2-M); on Windows it is the WinDivert Model R2 `L3WindowsWinDivertGatewayBackend`, requiring an absolute non-trailing operator-supplied `winDivertDllDirectory` and an adapter-alias egress; external IPv4/IPv6 addresses are optional and auto-selected from the egress adapter when omitted. `check-config` checks option syntax only and does not verify the WinDivert directory or binaries. During `serve`, the cover host starts and the backend is constructed; backend start then verifies the WinDivert directory, pinned DLL/SYS SHA-256 and driver Authenticode before any TUN/WFP/route/forwarding mutation, so invalid supply fails closed there, after construction and before OS mutation (operator-supplied WinDivert 2.2.2, not WFP kernel NAT, LGPL/release approval pending). Other platforms fail closed with `host.l3_platform_unsupported`, unless an embedding caller supplies `ServerHostOptions.L3GatewayBackendFactory` or `L3MacOsGatewayBackendFactory` (test/embedding seams; `check-config` never constructs a backend). On macOS, `service render --config <server.json>` validates the L3 server document and emits a LaunchDaemon plist; `service install|status|uninstall` (root) manage an ownership-recorded plist under `/Library/LaunchDaemons` using `plutil`/`launchctl`/`chown`, refusing unmanaged or modified files and unverifiable rollback. Starting ServerHost under launchd and signed packaging remain unproven. See [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) for the full schema, CLI flags and honest evidence/gaps.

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

WebTransport and the legacy `tun` section are not implemented here. The QUIC-L3/1 path is the separate explicit `l3` opt-in documented above and in [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md). `quicStream.profile` defaults to `legacyV0`; the opt-in `http3Exit` profile composes the public cover Kestrel listener/port with HTTP/3 and the authenticated H3 tunnel middleware (`quicStream.bind`/`port` must match one listener; `DirectServer` is null and `TunnelEndpoint` reports the bound cover endpoint) and rejects `udpExit`. LegacyV0 UDP exit/DATAGRAM is a best-effort optional extension, disabled unless `quicStream.udpExit` is configured; there is no reliable-UDP or legacy fallback. The old `HttpLane`, `HttpLane.Hosting`, `HttpLane.Bond` and `Exit.Hosting` projects and their host branches/tests were removed in v1; retained schema names and `TcpExitProtocol`/`UdpExitProtocol` contracts do not imply a legacy runtime. See [ADR-0001](../../docs/adr/ADR-0001-anti-detect-hardening.md) for the proposed HTTP/3 cover profile and the recorded anti-detection gaps.

## macOS L3 LaunchDaemon helper

`ServerHost service render|install|status|uninstall` is an unsigned, focused helper for the macOS L3 gateway:

```text
Lingran.ServerHost service render    --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]
Lingran.ServerHost service install   --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]
Lingran.ServerHost service status    [--label <label>]
Lingran.ServerHost service uninstall [--label <label>]
```

`render` and `install` run the strict server document, certificate, token-store and macOS gateway option preflight
before writing anything; `render` writes only plist XML to stdout (warnings to stderr) and its `--server-executable`
override is render-only. `install` uses the running self-contained ServerHost executable. The default label is
`com.lingran.l3-gateway`, the plist is `/Library/LaunchDaemons/<label>.plist`, and the ownership record is
`/Library/Application Support/Lingran/launchd/<label>.json`. Existing unowned or modified files are never
overwritten, unloaded or deleted; a changed definition requires `service uninstall` first. Install writes the ownership
record before the plist, runs `plutil -lint`, `launchctl bootstrap system <plist>` and verifies with `launchctl print`;
failure boots out only what it loaded and removes only its owned pair, or retains ownership and fails with
`l3.macos_launchd_rollback_failed` if cleanup cannot be verified. Uninstall boots out a loaded service, verifies it is
unloaded, then deletes only the owned plist and record. A guarded macOS CI gate (run `53011403330`, tip `ab9f1072`) started
the published self-contained ServerHost under launchd and verified the root-owned process, bound loopback TCP cover and
UDP L3 sockets, protocol logs, graceful SIGTERM `serve: stopping`/`stopped` and clean uninstall. That gate does not
assert a TCP TLS 1.3 cover handshake: on macOS .NET 11 `SslStream` defaults to SecureTransport (TLS 1.2 maximum) and
the Network.framework TLS 1.3 opt-in has an in-process handshake stall fixed only in .NET 12 (dotnet/runtime#138774). See
[QUIC-L3/1 host opt-in](../../docs/en/l3-host.md#macos-launchdaemon-service-helper) for the complete contract and limits.

## ACME and tokens

- Bearer tokens are checked on every admission; lifecycle operations issue, list, revoke and rotate records atomically. Keys are unencrypted at rest. Notifications and revalidation helpers remain in `Lingran.Auth` for long-lived resources.
- ACME operations and the host-owned certificate lifecycle remain available (`Lingran.Acme`, `Lingran.Acme.Hosting`). No public CA issuance, live DNS verification or ACME CLI is tested or claimed.
- Cover-only and LegacyV0 cover listeners use Kestrel TLS defaults (HTTP/1.1 and HTTP/2); legacy HTTP-lane stream tuning was removed. In `http3Exit`, the matching cover listener enables HTTP/3 over UDP on the same port as TCP HTTP/1.1+HTTP/2, shares the live-reloadable certificate snapshot with TCP, sends `Alt-Svc` on TCP, and uses Kestrel's regular QUIC transport defaults (no 0-RTT, WebTransport or HTTP/3 datagrams). Cover-only serving leaves Kestrel's receive windows in place.

## Boundaries

- Bounded development host: not a general installer or service manager, admin UI or production-qualified server. The macOS `service` helper is unsigned and limited to the L3 LaunchDaemon lifecycle; its real launchd ServerHost CI gate proves process/listener lifecycle only, not routed L3 traffic or an HTTPS cover handshake on macOS .NET 11.
- Not an independent security audit, remote-node qualification or throughput/anti-detection claim.
- No legacy `tun` section or system-proxy runtime is composed here; the optional `l3` gateway runtime is composed only when configured.

## Tests

`tests/Lingran.ServerHost.Tests` covers configuration and plan validation, `quicStream` composition/conflict rules (including optional `udpExit` mapping to DATAGRAM and the independent UDP allowlist), listener binding and cleanup scenarios, token lifecycle and cover/ACME hosting with fakes and loopback sockets, live certificate rotation, the repeatable local active-probe baseline, and the explicit `l3` host path (Linux/macOS/Windows backend option mapping, platform/default selection, cross-platform override rejection, TLS 1.2/token-store fail-closed checks and native MsQuic loopback composition). On the branch's 2026-12-30 local Windows x64 Debug native-gated run (`LINGRAN_MSQUIC_INTEGRATION=1` with the staged MsQuic 2.6.5 DLL): **146 passed, 1 skipped** (the real-Pebble ACME test); `ServerHostL3Tests` recorded **12/12** passed. `ServerHostMacOsServiceTests` covers `service` usage/error paths, L3 config preflight, non-macOS fail-closed behavior and gated macOS render (set `LINGRAN_MACOS_L3_SERVICE_GATE=1` on macOS); `L3MacOsLaunchDaemon*Tests` cover plist/installer unit behavior and the gated real-launchctl install/status/refusal/uninstall gate in `.github/workflows/l3-macos-service.yml`. The macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M). The separate elevated Windows host run (CI `52821799186`) exercises a partial client-to-gateway composition and is not part of this unit snapshot. Earlier post-cleanup ungated and pre-cleanup native-gated baseline runs are historical snapshots, not this branch's result.

## Related documentation

- [Lingran.QuicStreams](../Lingran.QuicStreams/README.md) — QUIC-STREAM/1 profile and composer
- [Lingran.Cover](../Lingran.Cover/README.md) — HTTPS cover listener
- [Lingran.Auth](../Lingran.Auth/README.md) — bearer token store and lifecycle
- [Lingran.Config](../Lingran.Config/README.md) — strict server configuration schema
- [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) — `l3` schema, CLI flags, architecture and evidence gaps
- [Documentation index](../../docs/en/index.md) · [Security model](../../docs/en/security.md)
