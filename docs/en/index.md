# Tsubasa-Sharp documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

> [!NOTE]
> **Project stage: pre-release foundation.** There is no v1.0.0 release, installable package or complete host. v1 has no legacy-carrier compatibility promise; the TS1 session/runtime and HTTP-lane carrier stack have been retired.

## Overview

Tsubasa-Sharp is a clean-room network transport and routing foundation. Its only wired carrier is **QUIC-STREAM/1** (`ts1-quic-stream/1`, QUIC v1 over TLS 1.3) on native MsQuic, carrying one reliable TCP exit flow per client bidirectional stream after bearer admission and an optional best-effort RFC 9221 DATAGRAM UDP exit when both peers explicitly enable it. Policy evaluation, loopback proxy entry, numeric TCP/UDP exit protocols and explicit connector/authorizer seams are defined in small, inspectable libraries. UDP DATAGRAM is disabled by default and fails closed as unavailable if either peer does not opt in.

## Start here

| If you want to… | Read |
| :--- | :--- |
| Understand how the pieces fit together | [Architecture](architecture.md) |
| Review the experimental coded-datagram TCP profile | [QUIC-FEC/1 specification](quic-fec.md) |
| Run the opt-in Windows TUN host slice | [Windows TUN host slice](windows-tun.md) |
| Find the project that owns a behaviour | [Module reference](modules.md) |
| Know what works and what is not available | [Project status](status.md) |
| Review trust boundaries and security behaviour | [Security model](security.md) |
| Build, test or contribute | [Development and testing](development.md) |
| See the project from the outside | [README](../../README.md) |

## At a glance

| Layer | What exists today |
| :--- | :--- |
| **QUIC-STREAM/1 carrier** | `TsubasaSharp.QuicStreams` runs `ts1-quic-stream/1` over QUIC v1 and TLS 1.3 as a separate listener and client exit. The profile disables 0-RTT, carries TCP reliably, and optionally enables RFC 9221 DATAGRAM for a best-effort UDP exit when both peers opt in (client `quicStream.enableDatagrams: true`, default `false`; server `quicStream.udpExit.allow`). UDP uses a `0x02`-tagged reliable control stream (`0x02 | UdpExitProtocol.EncodeOpen`), 3-byte status, and 6-byte-header sibling datagrams (`u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`); max UDP payload is `min(65507, MaxDatagramSendSize - 6)`, with a 32-datagram pre-admission queue, 16 pending datagrams per flow, shared flow caps, idle/lifetime bounds and no FEC/fragmentation/reliable fallback. Certificates are validated strictly against caller roots. |
| **QUIC-FEC/1 profile (experimental, default off)** | `TsubasaSharp.QuicFec` + `TsubasaSharp.QuicStreams` add an opt-in `ts1-quic-fec/1` TCP profile behind real QUIC v1/TLS 1.3: coded DATAGRAM symbols (systematic Cauchy Reed-Solomon over GF(256)), reports/HARQ/direct retransmission on the flow control stream, bounded credit and fail-closed validation. Enable with `quicStream.fec.enabled=true` / `--quic-fec` (client also needs `enableDatagrams=true`); disabled by default. TCP only: UDP CDF is not implemented and fails closed; `fec.udpFec=true` / `--quic-fec-udp` and `fec.tcpFec=false` are rejected at validation. See [QUIC-FEC/1 specification](quic-fec.md). Loopback-tested; no throughput benchmark yet. |
| **Client path** | `Entry` loopback SOCKS5 CONNECT/HTTP CONNECT plus opt-in SOCKS5 UDP ASSOCIATE → `ClientHost` policy + injected `IClientHostDirectTcpExit` / optional `IClientHostDirectUdpExit` (`QuicStreamExitSession` via `QuicStreamClientHostComposer`) → `TcpExitProtocol` request on a QUIC stream or `UdpExitProtocol` control open plus sibling DATAGRAMs. Optional custom DNS for domain TCP/UDP targets with per-address policy evaluation; SOCKS5 UDP ASSOCIATE is advertised only when the composed direct exit negotiated DATAGRAM, otherwise refused/unavailable. The opt-in Windows TUN host dispatches numeric IPv4 TCP into the same `ClientHost` policy/selected exit. |
| **CLI** | `check-config`, `run`, offline `simulate-policy`, `rule-sets-bootstrap`, system-proxy restore/recover, explicit-administrator Linux `network-tuning` and help. `run` always composes QUIC-STREAM/1 via `QuicStreamClientHostComposer.CreateHost`, passing client `quicStream.enableDatagrams` as the UDP opt-in; `--trust-root` is required by `run` and `check-config --check-secrets`. An explicit per-run Windows TUN opt-in (`run --tun-adapter <name> --tun-state-dir <dir>`) serves numeric IPv4 TCP through the same host; plain `run` and `check-config` still reject a configured `tun` section. |
| **ServerHost** | HTTPS Cover site, bearer-token lifecycle, optional QUIC-STREAM/1 listener via `quicStream` (real cover host + separate listener, live-reloadable cover certificate, cleanup; optional `udpExit.allow` enables the UDP DATAGRAM exit) and host-owned ACME lifecycle. Without `quicStream` the server is cover-only. |
| **Desktop** | Fluent 2 Light/Dark Avalonia shell with seven pages and a shared in-process `Desktop.Runtime`: strict config validation, QUIC-STREAM/1 client sessions, live thin exit health, compiled policy cards and on-demand config-derived diagnostics. Not packaged. |
| **Policy, rule sets, DNS** | Compiled policy snapshots and selectors; deterministic rule-set compiler/store/feed; DNS toolkit with CLI in-process custom-DNS scope only. |
| **Platform integration** | Split-TUN planning/route backends and the opt-in Windows TUN host slice (`TsubasaSharp.Tun.Host`, wired through the CLI with injected-test coverage only); transactional system-proxy adapters; Linux `network-tuning`. TUN, system-proxy and tuning changes require explicit opt-in; no live Wintun/OS mutation or system TUN capture is verified. High-throughput Linux deployments of the thin QUIC DATAGRAM exit need operator-set `net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself, the product only documents this requirement, and `network-tuning` never touches `net.core.*` sysctls. |
| **Exit library** | Version 1 numeric TCP/UDP wire codecs, authorizer/connector contracts and socket connectors. TCP and the optional UDP DATAGRAM exit are wired through QUIC-STREAM/1; the old TS1 exit services were removed and UDP remains fail closed unless both peers negotiate RFC 9221 (best effort, no FEC or reliable fallback). |
| **Retained only as models/tests** | Relay envelope/topology/share-grant authorization, Gateway L3 policy/flow models, MsQuic statistics snapshot and shared host helpers. Their old runtimes/adapters were removed. |

## How to read the status language

| Term | Meaning |
| :--- | :--- |
| **Implemented library slice** | Code exists and is covered by unit or loopback tests in isolation. It may not be composed into a host. |
| **Wired** | Composed into a runnable development host — the `tsubasa` CLI, `ServerHost`, or the desktop shell through its runtime — along a documented path. Still development-grade. |
| **Explicit opt-in** | Off by default; enabled only by a named configuration field or CLI flag, with its own validation and failure path. |
| **Not wired** | A standalone library or building block that no host currently composes. |
| **Explicitly disabled or unsupported** | Deliberately not provided. An attempt to use an unavailable option is rejected; there is no fallback protocol or silent downgrade. |
| **Verified** | Backed by specific evidence such as automated checks, loopback tests or headless renders. |

## Related documentation

- [Root README](../../README.md) — product identity and quick orientation
- [Architecture](architecture.md) — planes, request flow and composition rules
- [Module reference](modules.md) — every project by role
- [Security model](security.md) — trust boundaries and verification limits
- [Project status](status.md) — capability matrix and current evidence
- [Development and testing](development.md) — build, test and contribution workflow
- [License](../../LICENSE) and [third-party notices](../../THIRD-PARTY-NOTICES.md)

---

**English** | [简体中文](../zh-CN/index.md)
