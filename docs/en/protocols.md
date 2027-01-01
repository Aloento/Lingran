# Protocols and modes

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)

Lingran offers three explicit profiles in the QUIC-STREAM/1 family — LegacyV0 (default), QUIC-FEC/1 (opt-in TCP profile), and http3Exit (opt-in HTTP/3 cover profile) — the separate opt-in StreamCoreV1 and T1/TLS-TCP carriers, plus two opt-in host modes: legacy Windows TUN and raw-IP QUIC-L3/1. T2 FastTCP is an experimental standalone C# research prototype with no product wiring; T1 remains the current preferred research candidate, and T2 evaluation may use administrator/system-service privileges and existing license-compatible drivers/kernel interfaces via C# P/Invoke (no new C/kernel drivers unless separately approved). A pure C# portable TLS 1.3 backend supports T1 on platforms such as Windows 10 without native TLS 1.3. The experimental LUC/1 UDP carrier under `src/Lingran.UdpCarrier` is a standalone prototype, not a product profile and not wired into any host. Profiles do not negotiate with each other and there is no silent fallback: client and server must use the same profile. The one explicit retry is client-only QUIC-FEC/1 `fec.allowPlainFallback`, which retries plain v1 only when the server refuses the FEC ALPN before any bearer bytes are sent. This page is an overview; complete flags are in the [CLI reference](cli.md).

| Capability | Status in this tree | Default? | Key condition |
| :--- | :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP exit** | Wired in CLI and ServerHost | Yes | TLS 1.3, bearer token, numeric server allowlist |
| **UDP DATAGRAM exit** | Wired in CLI and ServerHost | No | LegacyV0 only; both sides opt in; best effort |
| **QUIC-FEC/1 TCP profile** | Wired in CLI and ServerHost; not wired into Desktop | No | Opt-in on both ends; ALPN `ts1-quic-fec/1`; TCP only |
| **QUIC-UDP-FEC/1 repair** | Experimental: CLI/ServerHost schema and flags exist | No | LegacyV0 only; UDP opt-in; not qualified |
| **HTTP/3 cover profile** | Wired in CLI, ServerHost, and Desktop | No | Both sides `http3Exit`; optional client `u2Look`; TCP only |
| **StreamCoreV1 carrier** | Wired as explicit opt-in in ServerHost and CLI/ClientHost composition | No | Both sides `profile: streamCoreV1`; TLS 1.3 + ALPN `ts1-streamcore/1` + TS1Q inside TLS; TCP exit only; opt-in `RateControlMode {Fate, Brutal, Bbr}` |
| **T1/TLS-TCP carrier and portable TLS** | Wired as explicit opt-in in CLI and ServerHost; not wired into Desktop | No | Both sides `profile: tlsTcpV1` over real TCP + TLS 1.3 (ALPN `ts1-tls-tcp/1`, TS1Q inside TLS); LegacyV0 can opt into `tcpFallback` (QUIC primary, no migration); pure C# `Lingran.TlsPortable` backend; default off |
| **T2 FastTCP research prototype** | Experimental standalone project; no product wiring | No | C# TCP-like engine and bottleneck simulator; not a product profile, no fallback wiring or default change; current prototype is not a product default. T1 remains the current preferred candidate; T2 may use elevated/system-service privileges and existing license-compatible drivers/kernel interfaces via C# P/Invoke (no new C/kernel drivers unless separately approved). Transparent OS interception, real-network, fairness, tail-latency and anti-detection evidence is not yet measured. |
| **LUC/1 UDP carrier prototype** | Experimental standalone prototype; no product wiring | No | Separate `luc/1` protocol; not a `quicStream.profile`; C# only; 36 tests recorded; simulator and local loopback only; fair measurement plan unexecuted |
| **Windows TUN** | Explicit foreground CLI slice | No | Numeric IPv4 TCP only; injected-double tests only |
| **QUIC-L3/1 raw IP** | Explicit opt-in CLI/ServerHost path | No | Platform-dependent; see [L3 host opt-in](l3-host.md) |

## QUIC-STREAM/1 (LegacyV0 default)

The default profile runs QUIC v1 over TLS 1.3 with ALPN `ts1-quic-stream/1` on native MsQuic. The client opens one QUIC connection to the server. Stream 0 carries bearer admission; after admission, each client-initiated bidirectional stream carries one TCP exit flow. There are no server-initiated streams and no LegacyV0 fallback.

| Aspect | Behaviour |
| :--- | :--- |
| TLS | TLS 1.3 only. 0-RTT is never offered or accepted. The client validates the certificate against the supplied trust roots using the endpoint host or `serverName`. |
| Admission | Stream 0 sends a `TS1Q` bearer frame; the server checks the token store before admitting exit flows. |
| TCP flow | One client bidirectional stream per flow. The open header is 9 bytes for IPv4 or 21 bytes for IPv6, followed by a 2-byte `[1, TcpExitStatus]` reply and raw relay bytes. |
| Authorization | The server authorizes the numeric destination and port against `quicStream.allow` before dialing. No DNS lookup occurs at the exit. |
| Timeouts | Handshake/auth 10 s; flow open header 5 s; exit connect 10 s. |
| Flow limits | Server defaults: 4 sessions, 64 flows per connection, 64 flows total. |
| Flow control | Defaults: 16 MiB stream window, 64 KiB buffer, 64 MiB connection window, 256 MiB budget, BBR on LegacyV0 (explicit `cubic` opt-out; CUBIC is the default for `http3Exit` and `streamCoreV1`). Server limits are in [Server configuration](server.md#profiles-and-tuning); client limits are in [Client configuration](client.md#quic-stream1-settings). |

The vendored MsQuic binding pools 4–64 KiB receive segments and reuses one send-operation slot per stream; in recorded local Windows loopback, managed allocation fell from about 2.1 GiB to 49–111 MiB per GiB of echo payload while throughput/CPU differences stayed inside host noise. The later `speed-bbr-default` change only alters the LegacyV0 congestion-control default (BBR, explicit CUBIC opt-out); no wire change, remote or speed claim is made.

Plain `run` composes this path with the configured profile. There is no protocol selector and no legacy TS1/HTTP-lane fallback.

## QUIC-FEC/1 TCP opt-in

QUIC-FEC/1 is a separate ALPN (`ts1-quic-fec/1`) and profile inside the QUIC-STREAM/1 family. It is off by default and must be enabled on both ends: client `quicStream.fec.enabled: true` plus `quicStream.enableDatagrams: true`, and server `quicStream.fec.enabled: true`. An FEC-enabled server enables DATAGRAM for its listener itself; the server schema has no `enableDatagrams` field. `tcpFec` must stay `true` and `udpFec` must stay `false`: UDP CDF is not implemented and fails closed. The profile carries TCP exits only.

Each accepted TCP flow keeps a reliable QUIC control stream for admission and feedback while payload and repair symbols travel in RFC 9221 DATAGRAM frames. The codec is a systematic Cauchy Reed-Solomon code over GF(2^8); receive windows and per-connection credit are bounded so loss can pause a flow without corrupting bytes. Tuning fields are listed in [QUIC-FEC/1](quic-fec.md). An optional client-only `allowPlainFallback` retries plain v1 only when the server refuses the FEC ALPN before any bearer bytes are sent; it is not a silent downgrade. No throughput or anti-detection superiority claim is made.

## UDP DATAGRAM opt-in

UDP is a best-effort extension of **LegacyV0 only**. It is off unless both sides opt in: the client sets `quicStream.enableDatagrams: true` and the server configures `quicStream.udpExit.allow`. The server UDP allowlist is independent of the TCP `allow` list. If negotiation does not happen, SOCKS5 UDP ASSOCIATE is unavailable and the client fails closed for UDP; TCP remains available. QUIC-FEC/1 does not add FEC to this UDP path or enable UDP exits.

A UDP association uses a reliable `0x02`-tagged bidirectional control stream carrying `UdpExitProtocol` open (10 bytes IPv4 / 22 bytes IPv6) and a 3-byte status reply. Data travels as sibling RFC 9221 DATAGRAM frames on the same QUIC connection with a 6-byte header: big-endian `u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload`. Malformed, unknown, closed, or not-yet-established datagrams are dropped. FIN or RESET on the control stream ends the association.

| Bound | Value |
| :--- | :--- |
| Maximum payload | `min(65507, MaxDatagramSendSize - 6)` bytes; payloads are never fragmented. |
| Pre-admission queue | 32 datagrams; drained and discarded, never relayed. |
| Pending datagrams per flow | 16; drop-oldest on overflow. |
| Connected UDP exit socket receive buffer | 4 MiB requested by default; server `quicStream.udpExit.socketReceiveBufferBytes` allows 64 KiB to 16 MiB. Linux may double the request and clamp it to `net.core.rmem_max`. |
| Server QUIC datagram send pool | Up to 2048 native slots per connection with 2 KiB buffers; best-effort sends are dropped when full and the server briefly pauses draining that exit socket. |
| Timeouts | Open/auth 5 s; connect 10 s; idle 60 s; maximum flow lifetime 5 min; cleanup 5 s. |
| Concurrency | Shares TCP/UDP flow caps with the connection. |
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

On Linux, high-throughput UDP DATAGRAM deployments need the operator to set `net.core.rmem_max >= 32 MiB`. MsQuic sets its socket receive buffer itself; Lingran documents this requirement and never changes `net.core.*` sysctls. `network-tuning` manages only TCP memory settings.

`socketReceiveBufferBytes` only bounds the connected UDP exit socket's requested receive buffer; it never changes TCP sockets or kernel sysctls. The server `QuicStreamServerStatistics` snapshot exposes `DatagramsReceived`, `DatagramIngressDropped`, `DatagramQueueDropped`, `DatagramPoolFullDropped`, `DatagramTooLargeDropped`, and `DatagramExitDropped` so operators can see where best-effort datagrams were shed.

`http3Exit` rejects both `udpExit` and `enableDatagrams`. There is no WebTransport or HTTP/3 datagram support.

## QUIC-UDP-FEC/1 opt-in

QUIC-UDP-FEC/1 is an experimental, best-effort repair extension for the LegacyV0 UDP DATAGRAM path. It is off by default and cannot add reliability to UDP. The server enables `quicStream.udpFec.enabled: true` and must keep `quicStream.udpExit.allow` configured for the UDP destinations. The client sets `quicStream.udpFec.enabled: true` and `quicStream.enableDatagrams: true`. The server does not need a listener-wide `enableDatagrams` field, but `udpExit.allow` still gates every UDP destination.

Client fragment:

```json
"quicStream": {
  "enableDatagrams": true,
  "udpFec": { "enabled": true }
}
```

Server fragment (inside `quicStream`):

```json
"udpFec": { "enabled": true }
```

The CLI flag `--quic-udp-fec-mode` selects `tail` (default), `block`, or `both`. `udpFec` is rejected with `http3Exit` and with `fec.enabled`. Tuning, bounds, and current evidence limits are in [QUIC-UDP-FEC/1](quic-udp-fec.md). No speed-win or anti-detection superiority is claimed.

## HTTP/3 cover profile (http3Exit)

`http3Exit` is an opt-in profile on both ends (`quicStream.profile: http3Exit`). The server must set `quicStream.bind` and `quicStream.port` equal to one `listeners` entry. That public cover listener then serves HTTP/1.1 and HTTP/2 over TCP and HTTP/3 over UDP on the same address and port. TCP responses advertise `Alt-Svc: h3=":<port>"; ma=86400`. There is no separate QUIC listener in this profile.

The cover and QUIC endpoint share the certificate snapshot. Certificate rotation affects new handshakes; established connections keep the certificate they negotiated. The client validates the configured server name against its explicit trust roots, negotiates TLS 1.3 and HTTP/3 only, and does not fall back to TCP, HTTP/1.1, or HTTP/2. It first sends an unauthenticated cover GET probe, then authenticated tunnel requests.

An authenticated exit request is an HTTP/3 POST with exact headers `Content-Type: application/x-ts1-exit`, `x-lingran-exit: 1`, and a bearer token. Its body begins with the `TcpExitProtocol` open header (IPv4 9 bytes / IPv6 21 bytes). A successful response has status 200, `Content-Type: application/octet-stream`, `Cache-Control: no-store`, and a body beginning with `[1, TcpExitStatus]` followed by raw relay bytes. Requests with missing or invalid authentication pass unchanged to the ordinary cover pipeline.

Server shape (also set `profile: http3Exit` inside `quicStream`):

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

Client shape:

```json
"nodes": [
  {
    "id": "edge-a",
    "endpoint": "https://edge.example.com/",
    "credential": { "kind": "environment", "name": "LINGRAN_EDGE_A_TOKEN" }
  }
],
"quicStream": { "profile": "http3Exit" }
```

Limits: TCP exit only; `udpExit`, `enableDatagrams`, `fec`, and `udpFec` are rejected; `--tls12-compatibility` is rejected; no WebTransport, 0-RTT, or HTTP/3 datagrams. Kestrel transport defaults are used and the LegacyV0 tuning fields do not override HTTP/3 transport settings. Production hardening and anti-detection qualification are not claimed. Native H3 ServerHost and Cover test groups run in CI on Windows and Ubuntu x64 only; see [Development](development.md).

Client look profile `u2Look` is a separate explicit client-only opt-in layered on `http3Exit`: set `quicStream.lookProfile: u2Look` alongside `quicStream.profile: http3Exit`. Default or omitted `lookProfile` uses the platform MsQuic HTTP/3 stack; `u2Look` selects the managed U2 look stack in `Lingran.QuicLook` for CLI and Desktop. The server schema, cover/exit semantics, and tunnel authentication are unchanged. `u2Look` requires `http3Exit`, fixes the U2 receive-window, buffer, and flow-control values, accepts only CUBIC, and rejects explicit non-default receive-window/buffer tuning and DATAGRAM; there is no silent fallback to the platform stack. As of 2027-01-01 the managed client discards spoofed or unsupported long-header packets (Retry, 0-RTT-shaped, Version Negotiation, unknown versions, truncated headers) instead of failing the connection, and applies RFC 9114 §5.2 GOAWAY stream-ID bounds to new and in-flight requests (lower IDs continue, IDs at or above are rejected and reset). These behaviors are covered only by local synthetic loopback regression tests. Measured loopback throughput remains about 2× slower than native MsQuic on large transfers; no speed-win, H5/H6/C1 result or final anti-detection qualification is claimed, and the u2Look anti-detection evaluation has not passed.

## StreamCoreV1 opt-in carrier

`streamCoreV1` is a separate explicit opt-in carrier selected with `quicStream.profile: streamCoreV1` on both the server and the client; omission keeps LegacyV0 QUIC-STREAM/1 unchanged. The server runs one shared UDP listener (`quicStream.bind`/`port`, at most `maxConcurrentFlows` 1–1024) whose engine demultiplexes strictly by remote endpoint and session id. Each admitted flow maps to one StreamCore session protected by TLS 1.3 with ALPN `ts1-streamcore/1`, TS1Q bearer admission carried inside TLS, and the server's cover certificate; the decrypted stream then carries the existing TcpExit open header, numeric allow-list check and connector. There is no mux: one TLS/StreamCore session carries one proxied TCP flow. The profile rejects `udpExit`, non-default `fec`/`udpFec`, DATAGRAM, HTTP/3 cover co-binding, `lookProfile`, `--tls12-compatibility` and QUIC-FEC CLI overrides; it never falls back to another carrier. Clients require explicit `--trust-root` anchors and strict `serverName`/HTTPS endpoint validation. Runtime TLS 1.3 is platform-provided; the local Windows 10 verification covers configuration, composition and a loopback relay over the real StreamCore cookie handshake and shared-listener demux through a test-only session seam, while the real TLS 1.3 + TS1Q loopback test is platform-gated. Recorded local verification on the optimization branch (not re-run here): engine 60/60, carrier 41/41, blackbox 32/32, security 71 passed/13 skipped; bounded FEC block recycling (at most 32 sender and 8 receiver blocks per session) and an optional synchronous send fast path cut managed allocation on a 128 MiB one-way loopback from 3.293 GB/GiB to 0.215–0.244 GB/GiB (92.7–93.5% lower); alternating A/B throughput/CPU medians overlapped baseline, so no throughput or CPU win is claimed; the non-TLS shared-socket engine loopback passed while the real TLS 1.3 + TS1Q loopback remained skipped; there is no Linux re-run on this branch and no A1/WAN/Tsubasa/Hysteria2 result, and the StreamCore experiment plan (legacy document removed) is unexecuted. No throughput, A1, public-network or anti-detection claim is made for the optimization slice.

Main also exposes opt-in StreamCore rate control through `RateControlMode {Fate, Brutal, Bbr}`, `BrutalRateMbps`, and CLI/ServerHost flags `--streamcore-rate-control` / `--streamcore-rate-mbps` (the earlier `FixedRateMbps` prototype property was removed); `serve` and `check-config` accept those flags only with the streamCoreV1 profile. Fate repairs feedback-driven pacing and Startup overshoot; Brutal uses a lifetime fixed rate; BBR uses delay/loss-aware bounded probing; none has a formal fairness proof. Bounded per-session outbound queues replace the listener-wide send gate. Recorded local Windows weak-net/raw-wire results (steady goodput Mbps at 0%/5% loss: Fate 87.81–89.20/67.30–76.39, Brutal 96.97–96.40/81.20–81.05, BBR 93.65–93.35/85.03–81.43; shared-socket A/B 420.0→1004.8 Mbps, CPU −18.3%, allocation +30.5%) are engine/carrier-loopback observations only, not A1 or full TLS/SOCKS5 product-stack evidence; the A1 StreamCoreV1 product-stack run remains pending. FairBench phase-2 product-stack thin-QUIC vs Hysteria2 cross-checks and Xray/T1/tcp-netem runs are local loopback measurements, `tcp-netem` has not been executed on Linux/A1, and no performance gate passes. See [FairBench README](../../tests/Lingran.FairBench/README.md).

## T1/TLS-TCP opt-in carrier and portable TLS 1.3

T1/TLS-TCP is a separate explicit opt-in TCP-exit carrier, not a member of the QUIC-STREAM/1 family and not wired into Desktop. Select `quicStream.profile: tlsTcpV1` on both CLI/ServerHost sides; omission keeps LegacyV0 unchanged. It runs over real TCP and TLS 1.3 with ALPN `ts1-tls-tcp/1`, places TS1Q bearer admission inside TLS, and requires explicit PEM trust roots (`--trust-root`) with strict serverName/certificate verification. The stream multiplexer uses a 10-byte big-endian header (frame type, reserved flags = 0, flow ID, payload length), frame types Open=1, OpenResult=2, Data=3, WindowUpdate=4, Fin=5 and Reset=6, a 64 KiB maximum data payload, an initial per-flow window of 1 MiB and `streamReceiveBufferBytes` as the per-flow receive window. Flows are credit-windowed and half-close is preserved; kernel TCP owns reliability, retransmission and congestion control, and T1 adds no custom TCP header. It rejects QUIC-window/congestion tuning, FEC, DATAGRAM, UDP exit, `lookProfile` and UDP ASSOCIATE. LegacyV0 can opt into `tcpFallback=true` on both client and server (default false): the client keeps QUIC primary and starts T1/TLS-TCP only when the UDP carrier is unavailable or lost, with bounded exponential-backoff recovery probes and no migration of existing flows; target exit refusals and ordinary packet loss do not trigger fallback. The server starts a T1 dual-listener on the same IP literal and numeric TCP port with the same certificate, bearer token, allow-list and limits; UDP exits fail closed while TCP fallback is active. Non-legacy profiles reject `tcpFallback`. The pure C# `Lingran.TlsPortable` backend supplies TLS 1.3-only streams for platforms such as Windows 10 Schannel that cannot negotiate native TLS 1.3 (BouncyCastle.Cryptography 2.7.0; AES-128-GCM/AES-256-GCM/ChaCha20-Poly1305, mandatory exact ALPN, explicit `CustomRootTrust` only, no 0-RTT/PSK/tickets/resumption/client certificates/CRL/OCSP/CT, server keys must be exportable; expected lower throughput and higher CPU than native TLS). Recorded evidence: 25 focused T1 tests with a fake transport (protocol, session, fallback, SOCKS5 path), later portable-TLS/fallback integration tests, and an unshaped Windows loopback product smoke (8 MiB, 64 KiB chunks, seed 1) of **357.156 Mbps** goodput, p95 **96.81 ms**, total CPU **50.67 s/GiB** and exact 8,388,608-byte payload. That smoke includes no shaper process, is **not a gate result**, and cannot be compared with shaped Hysteria2/VLESS runs. No Linux shaped T1 run exists yet. See [TLS 1.3 stream backend](../../src/Lingran.TlsPortable/README.md) and [FairBench README](../../tests/Lingran.FairBench/README.md).

## T2 FastTCP research prototype

`Lingran.FastTcp` is an experimental, standalone, C#-only user-space TCP-like research prototype and bottleneck simulator; it is not referenced by product hosts, is not a `quicStream.profile`, has no UDP-to-TCP auto-fallback wiring and changes no product default. It implements IPv4/IPv6 headers and checksums, passive open, MSS/window-scale/SACK, bounded out-of-order reassembly, RTO backoff, fast retransmit/NewReno-style recovery, Reno/CUBIC and an explicitly gated Unbounded negative control. Recorded checks: a 66-test Release suite, deterministic bottleneck simulations (Cubic/Reno fair but leaving 62–64% of the link idle; Unbounded collapsing fairness), a loopback SslStream/curl shim using TLS 1.2 (not TLS 1.3-only) and negative controls, WinDivert supply/preflight, and C# Linux TUN transparent TCP takeover on two isolated test hosts (standard curl `/health` + `/bytes/N` probes and concurrent kernel-TCP HTTP/1.1 benchmarks against a loopback backend). It has not yet presented TLS/auth/cover or an own stream carrier on the captured path, nor measured real-network/public-Internet, impaired-path or contention-fairness, T1/VLESS side-by-side, long-run stability or anti-detection evidence. T2 may run with administrator/system-service privileges and use existing license-compatible drivers/kernel interfaces via C# P/Invoke (Windows WinDivert/Wintun/WFP, Linux TUN/tproxy/nftables, macOS Network Extension; WSL only as a test environment, not a product prerequisite; existing drivers require license/supply-chain review; no new C/kernel drivers or eBPF/XDP programs without separate approval). **The current prototype is not a product default**; T1 remains the current preferred candidate, and T2 must still be evaluated on elevated Windows/real-network interception, fair congestion control under controlled impairment, throughput, tail latency and stability. See [FastTCP experiment](fasttcp-experiment.md).

## LUC/1 experimental UDP carrier (not product-wired)

`src/Lingran.UdpCarrier` is a standalone C#-only experimental prototype for a separate `luc/1` wire protocol; it is not selected by `quicStream.profile`, is not a `TS1`/`ts1-*` profile, and no product project references it. It provides a simulator, a real-socket loopback harness and a small CLI (`sim`, `loopback`, `policy`). Current evidence is limited to a deterministic virtual-time model and unimpaired localhost kernel UDP loopback with one CPU-bound driver thread; there is no real-network, HTB/netem, A1 or Hysteria2 comparison, no performance or anti-detection claim, and no forward secrecy (all key-rotation epochs derive from a static PSK). Managed batch I/O now caches send/receive delegates and skips empty polls; recorded local loopback allocation fell from ~361 MB/GB to 15.7–20.3 MB/GB without an AEAD median goodput gain (so no throughput or CPU win is claimed), and the bilingual [LUC/1 fair measurement plan](luc1-fair-measurement.md) is planning only, not executed. See [UdpCarrier README](../../src/Lingran.UdpCarrier/README.md).

## Windows TUN

Legacy Windows TUN is an explicit foreground mode of `run`, not a default client feature. It carries numeric IPv4 TCP only through the same policy and selected exit; IPv6, UDP (including DNS), ICMP, fragments, and protected destinations are dropped or rejected. It requires Windows, Wintun 0.14.1, an elevated terminal, a `tun` configuration, and explicit `--tun-adapter` / `--tun-state-dir` flags (optional `--tun-create`, `--tun-wintun-dll`). Plain `run` and `check-config` reject a configured `tun` section. All automated TUN tests use injected doubles; no live Wintun or real route mutation is verified. This is separate from the QUIC-L3/1 path below. See [Windows TUN opt-in](windows-tun.md).

## QUIC-L3/1 opt-in

QUIC-L3/1 is a separate explicit opt-in raw-IP host path, off by default. Configuring `l3` requires `--l3 --l3-state-dir <dir>` on the client and never changes the existing proxy carriers. It uses TLS 1.3, ALPN `ts1-quic-l3/1`, TS1Q bearer admission, QUIC DATAGRAM raw-IP transport with leases, and kernel-handled IPv4/IPv6 forwarding. Linux and macOS 14+ kernel gateways handle NAT and ICMP/ICMPv6 errors. ServerHost also composes a Windows WinDivert Model R2 gateway: a bounded C# engine over the signed WinDivert driver (operator-supplied WinDivert 2.2.2; not WFP kernel NAT; the engine synthesizes no ICMP; release/LGPL approval pending). The shared QUIC-L3 server synthesizes sender-directed IPv4 Fragmentation Needed / IPv6 Packet Too Big signals for oversized downstream lease packets and injects them through the gateway TUN; the exact related PMTU error is admitted by Linux nftables, macOS PF and the WinDivert forward ICMP-error policy without opening other ICMP errors on TCP/UDP-only rules. The server `l3` and `quicStream` sections are mutually exclusive, and `--tls12-compatibility` is rejected with `l3`.

Client route/address backends exist for Linux, Windows, and macOS. Evidence is platform-specific: the Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (real TUN + `L3TunHost` + QUIC + kernel gateway + TCP/UDP/ICMP targets, including clean `StopAsync` rollback with journal `RolledBack` and 265 entries); the Windows Wintun and macOS utun backends passed real address/route gates; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4/IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14`; and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758`. The macOS gateway has dual-stack support and a scoped bounded C# IPv4 Fragmentation Needed fallback for an XNU dropped-error bug (real gate run `52879994546`; live macOS server-gateway plus MsQuic client-session raw-packet slice passed run `52956904443`). Routed `L3TunHost` client plus gateway E2E on one macOS host remains blocked by the single XNU FIB, and LaunchDaemon packaging/signing is unproven. The Windows client to Windows WinDivert server same-topology path and Windows/macOS full-tunnel routes remain unproven. Main `0744870c` adds bounded sender-directed downstream IPv4 Fragmentation Needed / IPv6 Packet Too Big synthesis for eligible oversized complete TUN packets (per-lease token bucket, bounded queue and exact PMTU-error admission on TCP/UDP-only policy; fragments, malformed/tunnel-foreign packets, unsupported protocols and spoofed sources drop without a signal). A1 privileged standard and PMTU E2E runs at `f0253823` on Ubuntu 26.04 aarch64 (main `0a98108c`) both exited 0 with gateway/client roles 1/1 and clean rollback/cleanup. Limits: the gateway TUN MTU remains server-configured; the A1 run does not prove target-socket EMSGSIZE handling, host route-PMTU reduction or TCP/UDP-only nft `related` isolation; Windows/macOS privileged L3 paths were not re-verified by these Linux runs. Full configuration and evidence: [QUIC-L3/1 host opt-in](l3-host.md).

## Desktop preview

`Lingran.Desktop` is an unsigned Avalonia developer preview (also included in portable archives, without GUI launch in archive smoke) that shares `Desktop.Runtime`. It defaults to `legacyV0` with TCP exits only and DATAGRAM disabled; it also supports the explicit opt-in `quicStream.profile: http3Exit` (optionally client-only `lookProfile: u2Look`), still with TCP exits only and DATAGRAM disabled. QUIC-FEC/1, StreamCoreV1, T1/TLS-TCP and T2 FastTCP are not wired into Desktop. It does not provide TUN, system-proxy control, Fake-IP, LAN sharing, L3, or persistence. The Fluent 2 revision adds a shared command bar, runtime activity log (last 200 sanitized entries), snapshot diagnostics, capability boundary and validated runtime loading options; round 2 adds a manual in-app High contrast theme (not automatic Windows high-contrast detection; 7:1 checked text/role/focus pairs), a session-scoped Reduce motion toggle default off (not persisted; does not change OS or FluentTheme animations), a Refresh action (F5) and one title/description per page. Recorded local checks are **98 passing Desktop.Tests** in Release and a Release Desktop build with 0 warnings/0 errors; headless Avalonia.Headless + Skia 1360×880 frames are not real-window, DPI/font-scaling, multi-monitor, IME or screen-reader evidence. The CUA native window walkthrough was blocked by approval timeout/unavailable approval in the delegated environment, native acceptance remains pending and earlier renders/walkthroughs are not evidence for these surfaces; the UI does not measure traffic or latency. See the [Desktop README](../../src/Lingran.Desktop/README.md). Start it from a portable archive using the bundle README, or from source with `dotnet run --project src/Lingran.Desktop`.

## System proxy

Set `systemProxy.enabled: true` in the client configuration and pass per-run consent: `--system-proxy-consent <windows|linux-gnome|macos>` plus `--system-proxy-app-data <existing-absolute-directory>`. macOS also requires `--system-proxy-service <name>`. Consent flags with `systemProxy.enabled: false` are rejected. Normal exit restores the previous proxy settings. If a run is interrupted, the journal blocks a new start until you run `lingran system-proxy-recover` with the same consent and app-data arguments; `lingran system-proxy-restore` performs an explicit restore. Changes are never implicit. Real OS proxy mutation is not verified in this tree. L3 conflicts with `systemProxy.enabled`.

## Linux network tuning

Linux-only and never invoked by `run` or `check-config`:

```bash
lingran network-tuning status
sudo lingran network-tuning apply --consent [--persist]
sudo lingran network-tuning restore --consent
```

`apply` and `restore` require effective root and `--consent`. `apply` may raise only the maximum of `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem`, up to 32 MiB, preserving minimum and default values. It never reads or writes `net.core.*`. The change is host-global for the current Linux network namespace and affects all TCP sockets, not only Lingran. `--persist` installs `/etc/sysctl.d/90-lingran-tcp-autotune.conf`; the journal lives at `/var/lib/lingran/tcp-autotune/journal.json`. There is no automatic restore. Tests use a fake filesystem only.

---

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)
