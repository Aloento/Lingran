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
| **Transport** | `QuicStreams`, `QuicFec`, `MsQuic`, `MsQuic.Hosting`, `QuicLook`, `Auth` | QUIC-STREAM/1 profiles `legacyV0` and `http3Exit`, plus the opt-in TCP-only QUIC-FEC/1 profile (ALPN `ts1-quic-fec/1`, default off, RFC 9221 DATAGRAM payload/repair symbols with a reliable control stream, systematic Cauchy Reed-Solomon coding, receiver credit; UDP CDF is not implemented). Bearer admission, TLS 1.3 validation, TCP flows, optional LegacyV0 UDP DATAGRAM, bounded streams and timeouts. `QuicLook` is the managed client-only U2 look stack for explicit `http3Exit` + `lookProfile: u2Look`; the server schema and exit semantics are unchanged. No silent fallback profile or carrier; QUIC-FEC/1's explicit client-only `allowPlainFallback` can retry plain v1 only on ALPN `0x178` before bearer. |
| **Server** | `ServerHost`, `Cover`, `Auth`, `Config` | Strict config loading, HTTPS cover listeners, cover/QUIC certificate handling, bearer token lifecycle, optional exit service, and an opt-in host-owned ACME lifecycle (public CA/live DNS unqualified). |
| **Exit** | `Exit` | Version 1 numeric TCP/UDP wire codecs, authorizer/connector contracts, and socket connectors. Default-deny; no DNS, NAT, or firewall; UDP is best effort only. |
| **Platform opt-ins** | `Tun.Host`, `Tun`, `SplitTun`, `SystemProxy.Host`, `SystemTuning` | Foreground Windows TUN slice, system-proxy transaction helpers, Linux TCP tuning commands. All require explicit flags or consent; none is part of the default proxy path. |
| **Desktop** | `Desktop`, `Desktop.Runtime`, `Desktop.Core` | Avalonia developer preview sharing an in-process runtime. LegacyV0/TCP default plus explicit `http3Exit` (`lookProfile: u2Look` optional); DATAGRAM disabled; not packaged. |
| **Mobile client foundation** | `Mobile.Core`, `Mobile.Android`, `Mobile.iOS`, `Mobile.iOS.Core`, `Mobile.iOS.Tunnel` | Android: build-verified scaffold with shared `L3QuicTunClient`, fd-backed POSIX TUN device, VPN lifecycle controller and Avalonia.Android shell (not runtime-verified; VPN Start fails closed). iOS: Avalonia.iOS shell plus a real NetworkExtension packet-tunnel extension using `NEPacketTunnelFlow` (no raw TUN fd), validated full default-route plan/lifecycle, and fail-closed provider/app configuration. The unsigned simulator app+extension builds in CI and 42 managed tests pass; iOS has not run on a device, is not signed/provisioned, and app Start fails closed. No OpenWrt app. See [iOS client foundation](ios-client.md). |
| **Configuration** | `Config` | Strict versioned JSON contracts, secret references, validation, and redacted serialization. Parsing does not read secrets or bind sockets. |
| **QUIC-L3/1 libraries and Linux gateway backend (not wired into proxy hosts)** | `L3`, `L3.Quic`, `L3.Hosts` | Deterministic QUIC-L3/1 protocol core and MsQuic M1 loopback client/server sessions. `L3.Hosts` adds the library-level Linux gateway host/backend (M2-L): owned TUN, nftables policy/NAT/MSS rules, journaled rollback/recovery, policy routing, and netlink conntrack cleanup, with a recorded real Linux netns gate. CLI, ServerHost, Windows TUN, and Desktop do not compose L3; there is no production L3 client host, Windows/macOS gateway backend, or complete cross-platform gateway/IPv6 host path. The Android foundation's `Mobile.Core` wraps sessions in an adapter with a fd-backed POSIX TUN device, but is not runtime-verified on Android and its VPN Start fails closed. |

The QUIC-L3/1 core and loopback session libraries (`TsubasaSharp.L3`, `TsubasaSharp.L3.Quic`) are in the tree as an M1 library/session slice; `TsubasaSharp.L3.Hosts` adds the Linux gateway backend/host as a library slice (M2-L) with a recorded real netns gate, but no CLI or strict JSON config wiring. The Android client foundation adds `L3QuicTunClient` plus a fd-backed POSIX TUN device in `TsubasaSharp.Mobile.Core`, but it is build-verified only, not runtime-verified on Android, and its VPN Start fails closed until shared L3 configuration lands. The iOS foundation lives in `TsubasaSharp.Mobile.iOS.Core`, `TsubasaSharp.Mobile.iOS.Tunnel` and `TsubasaSharp.Mobile.iOS`: its NetworkExtension provider exchanges packets through `NEPacketTunnelFlow` instead of a TUN fd. Its unsigned simulator app and embedded `.appex` build in CI and its 42 managed tests pass; it has not run on a device, is not signed/provisioned, and its provider/app configuration remains fail-closed pending shared L3 settings and the iOS native MsQuic runtime. L3 is not wired into the proxy hosts, Windows TUN, or a cross-platform host; Windows and macOS gateway backends and a production L3 client host remain open, and Relay is not delivered. The legacy unwired Gateway, KernelGateway, Firewall, and Relay projects and tests were removed.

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
