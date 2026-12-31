# Protocols and features

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)

Tsubasa-Sharp has three explicit profiles in the QUIC-STREAM/1 family: LegacyV0 (default), QUIC-FEC/1 (opt-in TCP profile), and http3Exit (opt-in HTTP/3 cover profile). They do not negotiate with each other and there is no silent fallback: client and server must use the same profile. The only fallback is the explicit client-only QUIC-FEC/1 option `fec.allowPlainFallback`, which retries plain v1 only when the server refuses the FEC ALPN before any bearer bytes are sent. The table gives the delivery boundary first; the sections below add the wire and policy details.

| Capability | Status | Default? | Key condition |
| :--- | :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP exit** | Wired in CLI and ServerHost | Yes | TLS 1.3, bearer token, numeric server allowlist |
| **UDP DATAGRAM exit** | Wired in CLI and ServerHost | No | LegacyV0 only; both sides opt in; names, limits and loss behaviour below |
| **QUIC-FEC/1 TCP profile** | Wired in CLI and ServerHost (not wired into Desktop) | No | Opt-in on both ends; ALPN `ts1-quic-fec/1`; TCP exits only; client `enableDatagrams: true`; UDP CDF fails closed |
| **HTTP/3 cover profile** | Wired in CLI, ServerHost, and Desktop | No | Both sides set `http3Exit`; client-only `lookProfile: u2Look` optional; TCP exits only |
| **Windows TUN** | Wired as an explicit foreground CLI slice | No | Numeric IPv4 TCP only; injected-double tests, no live Wintun validation |
| **Desktop shell** | Developer preview, packaged in unsigned portable archives | n/a | LegacyV0 TCP default; explicit `http3Exit` (`lookProfile: u2Look` optional) |

## QUIC-STREAM/1 (LegacyV0 default)

The default profile runs QUIC v1 over TLS 1.3 with ALPN `ts1-quic-stream/1` on native MsQuic. The client opens one QUIC connection to the server. Stream 0 carries bearer admission; after admission, each client-initiated bidirectional stream carries one TCP exit flow. There are no server-initiated streams and no fallback from LegacyV0 itself; the separate opt-in QUIC-FEC/1 profile has only the explicit pre-bearer ALPN retry described below.

| Aspect | Behaviour |
| :--- | :--- |
| TLS | TLS 1.3 only. 0-RTT is never offered or accepted. The client validates the certificate against the supplied trust roots using the endpoint host or `serverName`. |
| Admission | Stream 0 sends a `TS1Q` bearer frame; the server checks the token store before admitting exit flows. |
| TCP flow | One client bidirectional stream per flow. The open header is 9 bytes for IPv4 or 21 bytes for IPv6, followed by a 2-byte `[1, TcpExitStatus]` reply and raw relay bytes. |
| Authorization | The server authorizes the numeric destination and port against `quicStream.allow` before dialing. No DNS lookup occurs at the exit. |
| Timeouts | Handshake/auth 10 s; flow open header 5 s; exit connect 10 s. |
| Flow limits | Server defaults: 4 sessions, 64 flows per connection, 64 flows total. The server advertises enough inbound bidirectional streams for its per-connection limit. |
| Flow control and congestion | Defaults: 16 MiB stream window, 64 KiB buffer, 64 MiB connection window, 256 MiB budget, CUBIC congestion control. Server values are configurable within the [server limits](server.md#profiles-and-tuning); client windows and buffer are configurable within the [client limits](client.md#quic-stream1-settings). |

Plain `run` always composes this QUIC-STREAM/1 path with the configured profile. There is no protocol selector and no legacy TS1/HTTP-lane fallback.

## QUIC-FEC/1 TCP profile (opt-in)

QUIC-FEC/1 is a separate ALPN (`ts1-quic-fec/1`) and profile inside the QUIC-STREAM/1 family. It is off by default and must be enabled on both ends: client `quicStream.fec.enabled: true` plus `quicStream.enableDatagrams: true`, and server `quicStream.fec.enabled: true`. An FEC-enabled server enables DATAGRAM for its listener itself; the server schema has no `enableDatagrams` field. `tcpFec` must stay `true` and `udpFec` must stay `false`: UDP CDF is not implemented and fails closed. The profile carries TCP exits only.

Each accepted TCP flow keeps a reliable QUIC control stream for admission and feedback while payload and repair symbols travel in RFC 9221 DATAGRAM frames. The codec is a systematic Cauchy Reed-Solomon code over GF(2^8); receive windows and per-connection credit are bounded so loss can pause a flow without corrupting bytes. The `quicStream.fec` section accepts the tuning fields listed in [QUIC-FEC/1](quic-fec.md). An optional client-only `allowPlainFallback` retries plain v1 only when the server refuses the FEC ALPN before any bearer bytes are sent; it is not a silent downgrade. No throughput or anti-detection superiority claim is made.

## UDP DATAGRAM opt-in

UDP is a best-effort extension of **LegacyV0 only**. It is off unless both sides opt in: the client sets `quicStream.enableDatagrams: true` and the server configures `quicStream.udpExit.allow`. The server UDP allowlist is independent of the TCP `allow` list. If negotiation does not happen, SOCKS5 UDP ASSOCIATE is unavailable and the client fails closed for UDP; TCP remains available. QUIC-FEC/1 does not add FEC to this UDP path or enable UDP exits.

A UDP association uses a reliable `0x02`-tagged bidirectional control stream carrying `UdpExitProtocol` open (10 bytes IPv4 / 22 bytes IPv6) and a 3-byte status reply. Data travels as sibling RFC 9221 DATAGRAM frames on the same QUIC connection with a 6-byte header: big-endian `u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload`. Datagrams that are malformed, unknown, closed, or not yet established are dropped. FIN or RESET on the control stream ends the association.

| Bound | Value |
| :--- | :--- |
| Maximum payload | `min(65507, MaxDatagramSendSize - 6)` bytes; payloads are never fragmented. |
| Pre-admission queue | 32 datagrams; drained and discarded, never relayed. |
| Pending datagrams per flow | 16; drop-oldest on overflow. |
| Connected UDP exit socket receive buffer | 4 MiB requested by default; configurable via `quicStream.udpExit.socketReceiveBufferBytes` from 64 KiB to 16 MiB. Linux may double the request and clamp it to `net.core.rmem_max`. |
| Server QUIC datagram send pool | Up to 2048 native slots per connection with 2 KiB buffers; product paths use the pool only for framed datagrams up to 2048 bytes and send larger ones through the awaiting path, so pooled memory stays bounded (~4 MiB per connection). When all slots are in use, best-effort sends are dropped and the server briefly pauses draining that exit socket. |
| Timeouts | Open/auth 5 s; connect 10 s; idle 60 s; maximum flow lifetime 5 min; cleanup 5 s. |
| Concurrency | Shares the TCP/UDP flow caps with the connection. |
| Delivery | Best effort: no ordering, retransmission, deduplication, FEC, fragmentation, or reliable-stream fallback. |

Client fragment:

```json
"quicStream": { "enableDatagrams": true }
```

Server fragment (inside `quicStream`):

```json
"udpExit": {
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [53] } ],
  "socketReceiveBufferBytes": 4194304
}
```

On Linux, high-throughput UDP DATAGRAM deployments need the operator to set `net.core.rmem_max >= 32 MiB`. MsQuic sets its socket receive buffer itself; Tsubasa-Sharp documents this requirement and never changes `net.core.*` sysctls. `network-tuning` manages only TCP memory settings.

`socketReceiveBufferBytes` only bounds the connected UDP exit socket's requested receive buffer; it never changes TCP sockets or kernel sysctls. The server `QuicStreamServerStatistics` snapshot also exposes `DatagramsReceived`, `DatagramIngressDropped`, `DatagramQueueDropped`, `DatagramPoolFullDropped`, `DatagramTooLargeDropped`, and `DatagramExitDropped` so operators can see where best-effort datagrams were shed.

`http3Exit` rejects both `udpExit` and `enableDatagrams`. There is no WebTransport or HTTP/3 datagram support.

## HTTP/3 cover profile (http3Exit)

`http3Exit` is an opt-in profile on both ends (`quicStream.profile: http3Exit`). The server must set `quicStream.bind` and `quicStream.port` equal to one `listeners` entry. That public cover listener then serves HTTP/1.1 and HTTP/2 over TCP and HTTP/3 over UDP on the same address and port. TCP responses advertise `Alt-Svc: h3=":<port>"; ma=86400`. There is no separate QUIC listener in this profile.

The cover and QUIC endpoint share the certificate snapshot. Certificate rotation affects new handshakes; established connections keep the certificate they negotiated. The client uses its explicit trust roots, validates the configured server name, negotiates TLS 1.3 and HTTP/3 only, and does not fall back to TCP, HTTP/1.1, or HTTP/2. It first sends an unauthenticated cover GET probe, then authenticated tunnel requests.

An authenticated exit request is an HTTP/3 POST with exact headers `Content-Type: application/x-ts1-exit`, `x-tsubasa-exit: 1`, and a bearer token. Its body begins with the same `TcpExitProtocol` open header (IPv4 9 / IPv6 21 bytes). A successful response has status 200, `Content-Type: application/octet-stream`, `Cache-Control: no-store`, and a body beginning with `[1, TcpExitStatus]` followed by raw relay bytes. Requests with missing or invalid authentication pass unchanged to the ordinary cover pipeline.

Server shape:

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

Client shape:

```json
"nodes": [
  {
    "id": "edge-a",
    "endpoint": "https://edge.example.com/",
    "credential": { "kind": "environment", "name": "TSUBASA_EDGE_A_TOKEN" }
  }
],
"quicStream": { "profile": "http3Exit" }
```

Limits: TCP exit only; `udpExit` and `enableDatagrams` are rejected; `--tls12-compatibility` is rejected; no WebTransport, 0-RTT, or HTTP/3 datagrams. Kestrel transport defaults are used and the thin LegacyV0 tuning does not override HTTP/3 transport settings. Production hardening and anti-detection qualification are not claimed. Native H3 ServerHost and Cover test groups run in CI on Windows and Ubuntu x64 only; the macOS-native job runs the QUIC-STREAM/1 groups listed in [Development](development.md).

Client look profile `u2Look` (QuicLook M4) is a separate explicit client-only opt-in layered on `http3Exit`: set `quicStream.lookProfile: u2Look` alongside `quicStream.profile: http3Exit`. Default or omitted `lookProfile` uses the platform MsQuic HTTP/3 stack; `u2Look` selects the managed U2 look stack in `TsubasaSharp.QuicLook` for CLI and Desktop. The server schema, cover/exit semantics, and tunnel authentication are unchanged; the server does not interpret `lookProfile`. `u2Look` requires `http3Exit`, fixes the U2 receive-window/flow-control values, accepts only CUBIC, and rejects explicit non-default receive-window/buffer tuning and DATAGRAM; there is no silent fallback to the platform stack. M4 hardening and viability benchmarks are merged. Measured loopback throughput remains about 2x slower than native MsQuic on large transfers; no speed-win or final anti-detection qualification is claimed, and the u2Look anti-detection evaluation has not passed.

## Windows TUN

Windows TUN is an explicit foreground mode of `run`, not a default client feature. It carries numeric IPv4 TCP only through the same policy and selected exit; IPv6, UDP (including DNS), ICMP, fragments, and protected destinations are dropped or rejected. It requires Windows, Wintun 0.14.1, an elevated terminal, a `tun` configuration, and explicit `--tun-adapter` / `--tun-state-dir` flags. Plain `run` and `check-config` reject a configured `tun` section. All automated TUN tests use injected doubles; no live Wintun or real route mutation is verified. See [Windows TUN opt-in](windows-tun.md).

## Desktop preview

`TsubasaSharp.Desktop` is an unsigned Avalonia developer preview (also included in the portable archives, without GUI launch in archive smoke) that shares `Desktop.Runtime`. It defaults to `legacyV0` with TCP exits only and DATAGRAM disabled; it also supports the explicit opt-in `quicStream.profile: http3Exit` (optionally client-only `lookProfile: u2Look`), still with TCP exits only and DATAGRAM disabled. QUIC-FEC/1 is not wired into Desktop. It does not provide TUN, system-proxy control, Fake-IP, LAN sharing, or persistence. Start it from a portable archive using the bundle README or from source with `dotnet run --project src/TsubasaSharp.Desktop`.

## Not included

WebTransport and an OS-level kill switch are not included. Legacy Gateway, KernelGateway, Firewall, and Relay projects and tests were removed; the new Linux/macOS 14+ kernel gateways and Windows WinDivert Model R2 gateway are reachable only through the explicit opt-in described in [QUIC-L3/1 host opt-in](l3-host.md); Relay and the phase-1 WFP/WinNAT Windows slice are not delivered.

## QUIC-L3/1 opt-in

QUIC-L3/1 is a separate explicit opt-in raw-IP host path, off by default; configuring `l3` requires `--l3 --l3-state-dir <dir>` on the client and never changes the existing proxy carriers. It uses TLS 1.3, ALPN `ts1-quic-l3/1`, TS1Q bearer admission, QUIC DATAGRAM raw-IP transport with leases, and kernel-handled IPv4/IPv6 forwarding; Linux/macOS kernel gateways handle NAT and ICMP/ICMPv6 errors, while the Windows WinDivert Model R2 gateway translates NAT/allowlist/state and kernel-emitted ICMP errors/PTBs in a bounded C# engine over the signed WinDivert driver (not a WFP kernel NAT; no synthetic ICMP replies). ServerHost composes Linux or macOS 14+ kernel gateways plus the Windows WinDivert Model R2 gateway (operator-supplied WinDivert 2.2.2; not a WFP kernel NAT; release/LGPL approval pending); the macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB) and is not accepted M2-M. The client route/address backend supports Linux, Windows and macOS. The Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (real client TUN + `L3TunHost` + QUIC -> kernel gateway -> TCP/UDP/ICMP target; clean `StopAsync` rollback, journal `RolledBack` with 265 entries). The Windows Wintun backend passed its elevated real-Wintun address/route transaction gate, and the macOS backend passed its privileged real-utun address/route gate (CI run `52734662828`: 157/157 unprivileged + 3/3 privileged tests; privacy run `52734662893`). the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; macOS adds no signing and DNS/proxy settings are never touched. Desktop is not wired. See [QUIC-L3/1 host opt-in](l3-host.md) for configuration and evidence gaps.

## Platform helpers (explicit opt-in)

### System proxy

Set `systemProxy.enabled: true` in the client configuration and pass per-run consent: `--system-proxy-consent <windows|linux-gnome|macos>` plus `--system-proxy-app-data <existing-absolute-directory>`. macOS also requires `--system-proxy-service <name>`. Consent flags with `systemProxy.enabled: false` are rejected. Normal exit restores the previous proxy settings. If a run is interrupted, the journal blocks a new start until you run `tsubasa system-proxy-recover` with the same consent and app-data arguments; `system-proxy-restore` performs an explicit restore. Changes are never implicit. Real OS proxy mutation is not verified in this tree.

### Linux network tuning

Linux-only and never invoked by `run` or `check-config`:

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

`apply` and `restore` require effective root and `--consent`. `apply` may raise only the maximum of `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem`, up to 32 MiB, preserving minimum and default values. It never reads or writes `net.core.*`. The change is host-global for the current Linux network namespace and affects all TCP sockets, not only Tsubasa-Sharp. `--persist` installs `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`; the journal lives at `/var/lib/tsubasa-sharp/tcp-autotune/journal.json`. There is no automatic restore. Tests use a fake filesystem only.

---

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)
