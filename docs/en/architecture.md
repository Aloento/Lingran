# Architecture

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)

Lingran is split into small C# projects with explicit boundaries so each can be tested on its own. The user-facing path is a thin pipeline: a loopback proxy entry hands a TCP flow to the client host, policy selects an exit, a carrier transports it to the server, and the exit authorizes and connects to the numeric destination. The default carrier path is the two-tier **StreamCoreV1 UDP → T1/TLS-TCP**; current main additionally wires an explicit opt-in three-tier chain **StreamCoreV1 UDP → FastTCP (fake-TCP) → T1/TLS-TCP** across ClientHost/CLI/Desktop/ServerHost (raw-only is also available with `tcpFallback=false`; `lossyWan` is a further both-end opt-in), but FastTCP is off by default and not qualified yet.

## Data path

```text
Application
  → Entry (loopback HTTP CONNECT · SOCKS5 CONNECT; UDP ASSOCIATE fails closed)
  → ClientHost (policy snapshot · custom DNS for domains · live exit health)
  → current: StreamCoreV1 UDP (TLS 1.3 + TS1Q per flow)
       ↳ same-port T1/TLS-TCP fallback for new flows when UDP is unavailable/lost
     explicit alternatives: tlsTcpV1 direct · http3Exit cover
  → ServerHost (HTTPS cover + StreamCore/T1/HTTP3 exit listener)
  → Exit (TcpExitProtocol; numeric allowlist)
  → TCP destination

Windows TUN opt-in: Wintun IPv4 TCP packet → TunPipeline → TCP terminator
  → ClientHost.DispatchTunTcpAsync → same policy and selected exit
```

## Final carrier fallback decision

The user-approved final architecture is the three-tier fallback:

```text
StreamCoreV1 (UDP)
  → FastTCP (fake-TCP)
    → T1 (kernel TCP + TLS 1.3)
```

All three carriers share one tunnel core and common optimizations: session/flow lifecycle, TS1Q admission, TcpExit policy, exit selection/backoff/return, metrics and logging, framing/buffer pools/zero-copy where possible, and scheduling/batch I/O. They fork only where transport semantics require it: StreamCoreV1-specific FEC/HARQ, Linux `sendmmsg`/`recvmmsg`, GSO/GRO and pacing; FastTCP-specific TCP wire protocol/state machine/retransmission/checksums/window scaling/SACK/RACK/TLP/fair congestion control; T1-specific kernel TCP/TLS record handling and kernel congestion control. Each carrier keeps one unique capacity authority; no upper layer may bypass its congestion control with a separate constant-rate pump. **The default configuration remains StreamCoreV1 → T1 (two tiers).** Current main wires FastTCP as an explicit opt-in middle tier (`fastTcpRaw`, raw-only or three-tier with `fastTcpFallback=true` and a dedicated raw port); FastTCP must pass the same-field elimination line before it becomes a default and is not qualified.

## Planes and ownership

| Plane | Main projects | Responsibility and boundary |
| :--- | :--- | :--- |
| **Client entry** | `Entry` | Loopback HTTP CONNECT and SOCKS5 CONNECT; typed flow request. No DNS, policy or dialing. UDP ASSOCIATE is accepted only for an exit advertising UDP, which no current profile does. |
| **Client host and policy** | `ClientHost`, `Policy`, `Policy.RuleSets`, `RuleSets.*` | Ordered policy, pools, exit selectors, protection floor, runtime health, per-address DNS re-evaluation and selected exits. Dispatch only an allowed `route`; no direct fallback; existing flows are never rerouted. |
| **DNS** | `Dns`, `Dns.Host` | DoH/DoT/UDP/TCP upstreams, caches and in-process resolution for CLI domain targets. No DNS listener; Fake-IP is schema-only and rejected. |
| **Default carrier** | `StreamCore`, `StreamCore.Carrier`, `StreamCore.Security`, `StreamCore.Client` | Clean-room C# StreamCoreV1 engine, shared-listener demux, TLS 1.3 + TS1Q security layer, and client composer. Default UDP profile; `StreamCoreTcpFallbackClientHostComposer` adds same-port T1 fallback, real readiness probe, bounded backoff and circuit breaker. One session per TCP flow. |
| **TCP fallback carrier** | `TlsTcp`, `TlsTcp.Portable`, `TlsPortable` | Real TCP + TLS 1.3 multiplexing with 10-byte frames, credit-windowed flows and kernel TCP congestion control. `TlsPortable` is the pure C# TLS 1.3-only backend for portable/Desktop paths. |
| **Cover and MsQuic** | `QuicStreams`, `MsQuic`, `MsQuic.Hosting`, `QuicLook`, `Cover`, `Auth` | Explicit `http3Exit` cover (HTTP/1.1+HTTP/2 on TCP, HTTP/3 on UDP) and client-only `u2Look`; MsQuic runtime/hosting for cover and L3; bearer admission and TLS validation. No default QUIC-STREAM/1, FEC or LUC carrier remains. |
| **Server** | `ServerHost`, `Config` | Strict config/schema, certificate preflight, HTTPS cover listeners, bearertoken lifecycle, `quicStream` (StreamCoreV1+T1/`tlsTcpV1`/`http3Exit`) or `l3`, optional host-owned ACME (public CA/live DNS unqualified). |
| **Exit** | `Exit` | Version-1 numeric TCP/UDP wire codecs, authorizer/connector contracts and socket connectors. Default-deny, no DNS/NAT/firewall in the core exit. Current product profiles deliver TCP exits only. |
| **Research and benchmarks** | `FastTcp`, `NetemBench`, `UdpIoBench`, `TcpStack` | C#-only FastTCP engine prototype/experiment plus the explicit opt-in raw packet carrier (`FastTcp.Raw`, off by default), engine/benchmark helpers and FairBench harnesses. T1 remains the final fallback; T2 can use existing license-compatible drivers via C# P/Invoke after approval, with no new kernel/C driver. |
| **Desktop** | `Desktop`, `Desktop.Runtime`, `Desktop.Core` | Avalonia developer preview sharing the real in-process runtime: StreamCoreV1 + T1 fallback (default), direct `tlsTcpV1`, explicit `http3Exit` with optional `u2Look`, and explicit opt-in FastTCP raw / three-tier (`fastTcpRaw`, `fastTcpFallback=true`). The UI shows the configured carrier plan and observed primary/fallback/awaiting/unverified status and offers a structured non-secret `quicStream` editor (admission-key environment name only). No TUN/system proxy/Fake-IP/LAN/UDP entry/persistence; archive smoke does not launch the GUI. |
| **Mobile client foundation** | `Mobile.Core`, `Mobile.Android`, `Mobile.iOS*` | Shared L3 configuration loader, `L3QuicTunClient` over `L3QuicClientSession`, capture planning and VPN lifecycle; Android debug-signed preview and unsigned iOS simulator app+extension. Neither is device runtime verified. |
| **L3 host (opt-in)** | `L3`, `L3.Quic`, `L3.Hosts` | Deterministic QUIC-L3/1 core, MsQuic sessions with TS1Q/DATAGRAM/leases/control, TUN client route backends and Linux/macOS kernel gateways plus Windows WinDivert Model R2 gateway. Composed only with an `l3` section and `--l3 --l3-state-dir`. |
| **Platform opt-ins** | `Tun.Host`, `Tun`, `SplitTun`, `SystemProxy.Host`, `SystemTuning`, `Diagnostics*`, `Acme` | Foreground Windows TUN, system-proxy transaction helpers, Linux TCP tuning, diagnostics and ACME. Explicit flags/consent only; none is in the default proxy path. |
| **Configuration** | `Config` | Strict versioned JSON contracts, secret references, validation and redacted serialization. Parsing does not read secrets or bind sockets. |

## Composition rules

- **One default data plane, two default tiers:** `streamCoreV1` is the default UDP profile with same-port T1 fallback (`tcpFallback` defaults to `true`); `tlsTcpV1` selects T1 directly; `http3Exit` is explicit cover. An explicit opt-in third FastTCP tier is available with `fastTcpFallback=true`, `tcpFallback` enabled and a dedicated `fastTcpRaw.serverPort`/`--fasttcp-raw-port`; it is off by default and not qualified. Client and server profiles must match. Removed `legacyV0`, QUIC-FEC/1, QUIC-UDP-FEC/1, LUC/1 and thin-QUIC are rejected, with no in-place negotiation or fallback to them.
- **Failover boundary:** a real StreamCoreV1 UDP readiness probe decides fallback. UDP failure/loss moves only new flows to T1 using bounded recovery probes and a circuit breaker; existing flows never migrate, Open failures are never replayed, and background probes affect only later flows. Both carriers down fails closed with no DIRECT path.
- **Fail closed:** the server connects only to destinations matching its numeric allowlist; the client connects only when policy selects an allowed exit. Missing facts skip a rule; malformed input, removed fields and unknown profiles are rejected. No open relay or exit-side DNS lookup.
- **TLS and secrets:** all carriers require TLS 1.3 with 0-RTT disabled. Trust roots come from CLI flags (`--trust-root`, `--dns-trust-root`), not config. Credentials are environment/file references; certificates/keys must be owner-only. StreamCoreV1/T1 require explicit PEM trust roots.
- **Explicit platform mutation:** TUN, system-proxy changes and Linux TCP tuning run only through dedicated commands/flags. `check-config` and normal `run` do not apply them. The core never uses a constant-rate pump above a carrier's congestion authority.

## State on disk

| State | Location | Notes |
| :--- | :--- | :--- |
| Server bearer tokens | `quicStream.tokenStoreDirectory/bearer-tokens.json` | SHA-256 digests only; private directory; `token` commands manage lifecycle. |
| Rule-set store | Directory passed to `rule-sets-bootstrap` / `--rule-set-store` | Offline initialization from embedded catalog; read-only load; feed updates apply at next start. |
| TUN transaction journal and lock | `--tun-state-dir` (`tun-host.lock`, `journals/`) | Durable rollback/recovery; explicit foreground runs only. |
| System-proxy journal | `--system-proxy-app-data` directory | Supports explicit `system-proxy-recover`; OS mutation unverified. |
| Linux TCP tuning | `/etc/sysctl.d/90-lingran-tcp-autotune.conf`, `/var/lib/lingran/tcp-autotune/journal.json` | Only with `network-tuning apply --consent --persist`; no automatic restore. |

## Related pages

[Protocols and modes](protocols.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md)

---

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)
