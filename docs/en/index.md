# Tsubasa-Sharp documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

> [!NOTE]
> **Project stage: pre-release foundation.** There is no v1.0.0 release, installable package or complete host. This handbook describes the bounded slices in the repository and says plainly where each one stops.

## Overview

Tsubasa-Sharp is a clean-room network transport and routing foundation. It combines a carrier-neutral session and flow core (TS1), policy evaluation, a transport carrier, loopback proxy entry points and numeric exit services. The goal is an implementation that is precise, inspectable and honest about the boundary of what works.

This is the map of the handbook. Start with the question you need answered.

## Start here

| If you want to… | Read |
| :--- | :--- |
| Understand how the pieces fit together | [Architecture](architecture.md) |
| Find the project that owns a behaviour | [Module reference](modules.md) |
| Know what works, what is opt-in, and what is not available | [Project status](status.md) |
| Review trust boundaries and security behaviour | [Security model](security.md) |
| Build, test or contribute | [Development and testing](development.md) |
| See the project from the outside | [README](../../README.md) |

## At a glance

| Layer | What exists today |
| :--- | :--- |
| **TS1 session runtime** | Library slice used by the development client and server hosts; reliable byte flows, reliable IP-packet flows and unreliable message flows. Default reliable-flow receive window and send budgets are 32 MiB (27,963 units), within session-level 32 MiB send and 64 MiB receive byte budgets, allocated lazily; bookkeeping and repair metadata are excluded. |
| **HTTP/2 carrier (legacy)** | Still used by the Desktop shell and by `ServerHost`'s legacy path (a server document without `quicStream`, with optional `httpLane`); the CLI no longer selects it. An authenticated full-duplex lane over TLS 1.3. Owned client handlers default to 16 MiB stream and 64 MiB connection windows; both sides use 256-frame queues and immediate batches from one complete encoded frame (`Mps + 5` bytes, 16,389 by default) up to 256 KiB. Cover enables larger Kestrel server windows only via `CoverServerOptions.EnableHttpLaneHttp2Tuning` (default `false`), which `ServerHost` sets only when an HTTP/2 lane is wired; cover-only keeps Kestrel's normal windows. A caller-supplied HttpClient owns its window settings. The HttpLane and ClientHost.Http2 libraries remain in the solution for now. |
| **Client CLI** | Bounded developer host whose only carrier is the QUIC-STREAM/1 thin TCP-exit profile (`ts1-quic-stream/1`) composed via `QuicStreamClientHostComposer.CreateHost`: loopback SOCKS5 CONNECT and HTTP CONNECT with numeric TCP exit targets, explicit custom DNS for domain-name TCP targets, required `--trust-root` for `run` and `check-config --check-secrets`, optional `quicStream` tuning, and an offline `simulate-policy` what-if over strict synthetic facts through the real compiled evaluator. SOCKS5 UDP ASSOCIATE is unavailable because DATAGRAM and UDP exit are disabled in v0. |
| **ServerHost** | HTTPS Cover site, bearer-token lifecycle, optional QUIC-STREAM/1 TCP-exit listener via `quicStream` (real cover host plus separate QUIC listener, certificate cloned from cover; `check-config` validates without binding, `serve` uses `QuicStreamServerHost`), optional legacy HTTP/2 TS1 lane via `httpLane` when `quicStream` is absent, and a host-owned ACME certificate lifecycle. |
| **Policy and rule sets** | Ordered first-match routing, rule-set matching, validation and opt-in feed updates wired through supported CLI flags. |
| **DNS** | Toolkit and host library: DoH, DoT, UDP/TCP upstreams, caches, Fake-IP and loopback listeners. CLI use is limited to in-process custom DNS. |
| **Desktop shell** | Fluent 2 Light/Dark Avalonia shell with a session-scoped theme choice, seven pages and a shared in-process runtime for strict config loading, TLS 1.3 HTTP/2 client sessions through one loopback SOCKS5/HTTP entry, live TS1 exit health, compiled policy cards, and Tools that explicitly runs only config-derived diagnostics with all 25 results shown honestly. Settings separates schema validity from runtime acceptance. Not migrated to QUIC-STREAM/1 (still HTTP/2); no HTTP/3, TUN, system-proxy control, network/OS diagnostics, metrics or packaged build; GUI trust-root/store options and awaited window-exit cleanup are deferred. |
| **Platform integration** | TUN planning and route backends, Windows Wintun device and bounded IPv4 route transaction backend, and transactional system-proxy adapters. Not wired end to end. |
| **Linux TCP autotuning** | Administrator-only `tsubasa network-tuning status` / `apply --consent [--persist]` / `restore --consent` on Linux, current network namespace, maximum only for `tcp_wmem` and `tcp_rmem` up to 32 MiB, sealed journal and optional owned `sysctl.d` drop-in. `run`/`check-config` never tune. Tests use fake file-system/unit seams only; the physical Linux adapter is not live-validated. |
| **Experimental native MsQuic carrier** | The lower-level `TsubasaSharp.MsQuic` library maps one TS1 packet per QUIC datagram or `TS1_PACKET` frames on a QUIC bidirectional stream; it is not HTTP/3 or WebTransport. Its companion `TsubasaSharp.MsQuic.Hosting` library adds an opt-in, code-only host composition: `MsQuicServerHost`, `MsQuicClientHostComposer` and `MsQuicSessionServer` use real ClientHost/ServerHost with TLS 1.3 certificate validation and bearer admission before TS1 (`EnableDatagrams=false`, stream-only). It is not in the CLI, configuration or Desktop. Requires an operator-supplied app-local MsQuic 2.6.5 OpenSSL runtime; no production qualification. |
| **QUIC-STREAM/1 TCP-exit profile** | The `TsubasaSharp.QuicStreams` library runs `ts1-quic-stream/1` over QUIC v1 and TLS 1.3 as a separate listener and client exit (`QuicStreamServerHost`, `QuicStreamClientHostComposer`, `QuicStreamExitSession`): client bidirectional stream 0 carries the existing `TS1Q` bearer admission with a one-byte status, and each later client bidirectional stream is one reliable TCP exit flow opened with the existing `TcpExitProtocol` header and a two-byte status, then raw relay bytes. It reuses the existing authorizers, connectors, token authentication and strict certificate validation; it does not carry TS1 packets or UDP exit, and disables 0-RTT and DATAGRAM in v0. The CLI composes it via `QuicStreamClientHostComposer.CreateHost` on every `run` (and composes/disposes it for `check-config --check-secrets`); `ServerConfig` selects it through the optional `quicStream` section (validated by `check-config` without binding, started by `serve` beside the cover host; `httpLane` and `--tls12-compatibility` conflict with it). Client `quicStream` tuning is optional with 16 MiB stream / 64 KiB buffer / 64 MiB connection windows and CUBIC default. Desktop has not migrated and stays on HTTP/2. Requires the operator-supplied app-local MsQuic 2.6.5 OpenSSL runtime; no production qualification or remote/production performance claim. |

## How to read the status language

These terms are used consistently across the handbook and the root READMEs.

| Term | Meaning |
| :--- | :--- |
| **Implemented library slice** | Code exists and is covered by unit or loopback tests in isolation. It may not be composed into a host. |
| **Wired** | Composed into a runnable development host — the `tsubasa` CLI, `ServerHost`, or the desktop shell through its runtime — along a documented path. It is still development-grade. |
| **Explicit opt-in** | Off by default; enabled only by a named configuration field or CLI flag, and usually with its own validation and failure path. |
| **Not wired** | A standalone library or building block that no host currently composes. |
| **Explicitly disabled or unsupported** | Deliberately not provided. An attempt to use an unavailable option is rejected; there is no fallback protocol or silent downgrade. |
| **Verified** | Backed by specific evidence such as automated checks, loopback tests or headless renders. The scope of that evidence is stated wherever the claim appears. |

For a capability-by-capability view, including non-goals, see [Project status](status.md). For the rules that keep the boundary honest, see [Security model](security.md).

## Related documentation

- [Root README](../../README.md) — product identity, quick orientation and documentation map
- [Architecture](architecture.md) — planes, request flow and composition rules
- [Module reference](modules.md) — every project by role
- [Security model](security.md) — trust boundaries and verification limits
- [Project status](status.md) — capability matrix and current evidence
- [Development and testing](development.md) — build, test and contribution workflow
- [License](../../LICENSE) and [third-party notices](../../THIRD-PARTY-NOTICES.md)

---

**English** | [简体中文](../zh-CN/index.md)
