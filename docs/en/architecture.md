# Architecture

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)

Tsubasa-Sharp is split into small projects with explicit boundaries so each can be tested on its own. The user-facing path is a thin pipeline: a loopback proxy entry hands a flow to the client host, policy selects an exit, QUIC-STREAM/1 carries the flow to the server, and the exit authorizes and connects to the numeric destination.

```text
Application
  → Entry (loopback HTTP CONNECT · SOCKS5 CONNECT · opt-in SOCKS5 UDP ASSOCIATE)
  → ClientHost (policy snapshot · custom DNS for domains · live exit health)
  → QUIC-STREAM/1 family (LegacyV0 default; opt-in QUIC-FEC/1 TCP profile or http3Exit)
  → ServerHost (cover HTTPS + quicStream exit listener)
  → Exit (TcpExitProtocol, optional UdpExitProtocol; numeric allowlist)
  → TCP destination / UDP datagram

Windows TUN opt-in: Wintun IPv4 TCP packet → TunPipeline → TCP terminator
  → ClientHost.DispatchTunTcpAsync → same policy and selected exit
```

## Planes and ownership

| Plane | Main projects | Responsibility and boundary |
| :--- | :--- | :--- |
| **Client entry** | `Entry`, `Socks5` | Accept loopback HTTP CONNECT, SOCKS5 CONNECT, and negotiated SOCKS5 UDP ASSOCIATE; produce a typed flow request. No DNS, policy, or dialing. |
| **Client host and policy** | `ClientHost`, `Policy`, `Policy.RuleSets`, `RuleSets.*` | Compile and evaluate ordered policy, pools, exit selectors, and protection floor; supply runtime health, per-address DNS re-evaluation, and selected exits. Dispatch only an allowed `route`; no direct fallback. |
| **DNS** | `Dns`, `Dns.Host` | DoH/DoT/UDP/TCP upstreams, caches, and in-process resolution for CLI domain targets. The CLI starts no DNS listener. Fake-IP remains schema-only and is rejected by the CLI. |
| **Transport** | `QuicStreams`, `QuicFec`, `MsQuic`, `MsQuic.Hosting`, `QuicLook`, `Auth` | QUIC-STREAM/1 profiles `legacyV0` and `http3Exit`, plus the opt-in TCP-only QUIC-FEC/1 profile (ALPN `ts1-quic-fec/1`, default off, RFC 9221 DATAGRAM payload/repair symbols with a reliable control stream, systematic Cauchy Reed-Solomon coding, receiver credit; UDP CDF is not implemented). Bearer admission, TLS 1.3 validation, TCP flows, optional LegacyV0 UDP DATAGRAM, bounded streams and timeouts. `QuicLook` is the managed client-only U2 look stack for explicit `http3Exit` + `lookProfile: u2Look` (M4 hardening and benchmarks merged; measured loopback throughput remains about 2x slower than native MsQuic on large transfers, with no speed-win or final anti-detection qualification, and the u2Look anti-detection evaluation has not passed); the server schema and exit semantics are unchanged. No silent fallback profile or carrier; QUIC-FEC/1's explicit client-only `allowPlainFallback` can retry plain v1 only on ALPN `0x178` before bearer. |
| **Server** | `ServerHost`, `Cover`, `Auth`, `Config` | Strict config loading, HTTPS cover listeners, cover/QUIC certificate handling, bearer token lifecycle, optional exit service, and an opt-in host-owned ACME lifecycle (public CA/live DNS unqualified). |
| **Exit** | `Exit` | Version 1 numeric TCP/UDP wire codecs, authorizer/connector contracts, and socket connectors. Default-deny; no DNS, NAT, or firewall; UDP is best effort only. |
| **Platform opt-ins** | `Tun.Host`, `Tun`, `SplitTun`, `SystemProxy.Host`, `SystemTuning` | Foreground Windows TUN slice, system-proxy transaction helpers, Linux TCP tuning commands. All require explicit flags or consent; none is part of the default proxy path. |
| **Desktop** | `Desktop`, `Desktop.Runtime`, `Desktop.Core` | Avalonia developer preview sharing an in-process runtime. LegacyV0/TCP default plus explicit `http3Exit` (`lookProfile: u2Look` optional); DATAGRAM disabled; included as a developer preview in the unsigned v1.0.0 portable archives (archive smoke does not launch the GUI). |
| **Mobile client foundation** | `Mobile.Core`, `Mobile.Android`, `Mobile.iOS`, `Mobile.iOS.Core`, `Mobile.iOS.Tunnel` | Android: build-verified client with shared `L3QuicTunClient` adapter over `L3QuicClientSession`, shared client-v1 configuration loader (`files/l3/client.json`, trust roots, env/file credentials), capture-aware `VpnService.Builder`/POSIX fd TUN path, bounded-reconnect VPN lifecycle controller and Avalonia.Android shell (not runtime-verified on Android; missing/invalid configuration or a failed native preflight fails closed; an installed client is not reloaded until app process restart). iOS: Avalonia.iOS shell, production `NETunnelProviderManager` controller, and a real NetworkExtension packet-tunnel extension using `NEPacketTunnelFlow` (no raw TUN fd). Shared App Group L3 config/trust-root/owner-only secret loading feeds the real `L3QuicTunClient`/`L3QuicClientSession`; full or split capture plans are validated and lifecycle is ownership-safe, and the extension statically links CI-built pinned MsQuic/OpenSSL archives. The unsigned simulator app+extension builds in CI and 55 managed tests pass; iOS has not run on a device or simulator, is not signed/provisioned, and configuration must be provisioned manually (missing/invalid configuration fails closed). No OpenWrt app. See [iOS client foundation](ios-client.md). |
| **Configuration** | `Config` | Strict versioned JSON contracts, secret references, validation, and redacted serialization. Parsing does not read secrets or bind sockets. |
| **QUIC-L3/1 host (explicit opt-in)** | `L3`, `L3.Quic`, `L3.Hosts` | Deterministic QUIC-L3/1 core, MsQuic client/server sessions, `L3TunHost` with the Linux, Windows and macOS client route/address platforms, and Linux/macOS 14+ kernel gateway backends plus the Windows WinDivert Model R2 gateway backend. CLI and ServerHost compose them only with explicit `l3` configuration and `--l3 --l3-state-dir`; unsupported platforms fail closed. See [QUIC-L3/1 host opt-in](l3-host.md). |

The QUIC-L3/1 core, session libraries, and `TsubasaSharp.L3.Hosts` compose into an explicit opt-in raw-IP host path (IPv4/IPv6 forwarding; Linux/macOS kernel gateways handle NAT/ICMP while the Windows WinDivert Model R2 gateway translates NAT/allowlist/state and kernel-emitted ICMP errors/PTBs in a bounded C# engine over WinDivert); the merged host path wires the Linux, Windows and macOS client route/address backends and the Linux/macOS 14+ kernel gateways plus the Windows WinDivert Model R2 gateway (operator-supplied WinDivert 2.2.2; not a WFP kernel NAT; release/LGPL approval pending). The macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M). The Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (real TUN + `L3TunHost` + QUIC + kernel gateway + real TCP/UDP/ICMP targets, including clean `StopAsync` rollback). The Windows Wintun and macOS utun backends have real address/route transaction gates; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; (full-tunnel and IPv6 bypass routes are plan/fake-system coverage only on Windows/macOS; macOS adds no signing or DNS takeover). No Windows or macOS complete live client OS TUN/route traffic run over the L3 host stack is claimed. The Android client foundation adds `L3QuicTunClient`, shared client-v1 configuration loading, capture-aware TUN planning and a fd-backed POSIX TUN device in `TsubasaSharp.Mobile.Core`, wired into `TsubasaSharp.Mobile.Android`; it is build-verified (CI run `52746219529`, head `e7e0beae`) and not runtime-verified on Android, and fails closed on missing/invalid configuration or a failed native runtime gate. The iOS foundation lives in `TsubasaSharp.Mobile.iOS.Core`, `TsubasaSharp.Mobile.iOS.Tunnel` and `TsubasaSharp.Mobile.iOS`: its NetworkExtension provider exchanges packets through `NEPacketTunnelFlow` instead of a TUN fd. Its provider loads operator-supplied App Group configuration, trust roots and credentials into the shared `L3QuicTunClient`, and links pinned static MsQuic/OpenSSL archives through `__Internal` P/Invoke. Its unsigned simulator app and embedded `.appex` build in CI and its 55 managed tests pass; it has not run on a device or simulator, is not signed/provisioned, and configuration is neither provisioned nor importable in-app (missing or invalid configuration fails closed). The legacy unwired Gateway, KernelGateway, Firewall, and Relay projects and tests were removed; Relay is not delivered.

## Composition rules

- **One user-facing carrier family, three explicit profiles:** `legacyV0` (default) runs QUIC-STREAM/1 on a separate UDP listener/port; `QUIC-FEC/1` is an opt-in TCP-only profile with ALPN `ts1-quic-fec/1` (default off, DATAGRAM-negotiated, reliable control stream plus Cauchy Reed-Solomon repair, no UDP CDF); `http3Exit` uses the matching public cover listener/port for HTTP/1.1+HTTP/2 over TCP and HTTP/3 over UDP. Client and server must agree; there is no in-place negotiation. The only fallback is the explicit client-only `quicStream.fec.allowPlainFallback` retry to plain v1 on ALPN `0x178` before any bearer bytes.
- **Fail closed:** the server connects only to destinations matching its numeric allowlist; the client connects only when policy selects an allowed exit. Missing facts skip a rule, malformed input is rejected, and there is no direct or default fallback.
- **UDP is opt-in:** UDP DATAGRAM requires `legacyV0`, client `enableDatagrams: true`, and server `udpExit.allow`. The UDP allowlist is independent of TCP. `http3Exit` is TCP-exit only and rejects UDP options; QUIC-FEC/1 uses DATAGRAM to carry TCP CDRL and does not enable UDP exits.
- **TLS and secrets:** QUIC uses TLS 1.3 with 0-RTT disabled. Trust roots come from CLI flags (`--trust-root`, `--dns-trust-root`), not from config. Credentials are environment/file references; certificates and keys must be owner-only.
- **Explicit platform mutation:** TUN, system-proxy changes, and Linux TCP tuning run only through their dedicated commands/flags. `check-config` and normal `run` do not apply them.

## State on disk

| State | Location | Notes |
| :--- | :--- | :--- |
| Server bearer tokens | `quicStream.tokenStoreDirectory/bearer-tokens.json` | Digests only; private directory; lifecycle via `token` commands. |
| Rule-set store | Directory passed to `rule-sets-bootstrap` / `--rule-set-store` | Offline initialization from embedded catalog; read-only loading; feed updates adopted at next start. |
| TUN transaction journal and lock | `--tun-state-dir` (`tun-host.lock`, `journals/`) | Durable rollback/recovery; explicit foreground runs only. |
| System-proxy journal | `--system-proxy-app-data` directory | Supports explicit `system-proxy-recover`; OS mutation unverified. |
| Linux TCP tuning | `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`, `/var/lib/tsubasa-sharp/tcp-autotune/journal.json` | Only with `network-tuning apply --consent --persist`; no automatic restore. |

## Related pages

[Protocols and features](protocols.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md)

---

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)
