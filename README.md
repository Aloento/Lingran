# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**A clean-room network transport and routing foundation, built in bounded, testable slices.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Project status](docs/en/status.md)

> [!IMPORTANT]
> **Pre-release foundation — not a shipped product.** Tsubasa-Sharp is an independent, clean-room implementation in active development. There is no tagged v1.0.0, installable package, installer or complete host to deploy, and the code has not been production-qualified.

## Overview

Tsubasa-Sharp is a network transport and routing foundation for modern, session-oriented proxy paths. Its centre is **TS1**, a carrier-neutral session and flow protocol core. Around it sit policy evaluation, a transport carrier, loopback proxy entry points and numeric exit services — each a small library with an explicit boundary, not a hidden part of one monolith.

The project is written from scratch for the v1 line: configuration, protocol decisions and security behaviour are defined in this repository rather than inherited from a previous implementation. Every slice aims to be inspectable, strictly validated and honest about what is connected.

### At a glance

| Aspect | Current state |
| :--- | :--- |
| **Stage** | Clean-room v1 foundation; active development |
| **Release** | No v1.0.0 tag, package, installer or hosted service |
| **Protocol core** | TS1 session and flow runtime with reliable byte, reliable IP-packet and unreliable message flows |
| **Carrier** | HTTP/2 over TLS 1.3 — the carrier used by the CLI and default hosts; the server exposes it only through explicit configuration. The experimental, opt-in `TsubasaSharp.MsQuic.Hosting` library can compose a stream-only direct QUIC carrier into real client and server hosts from code; it is not selected by the CLI, configuration or Desktop. A separate experimental, code-only `TsubasaSharp.QuicStreams` library adds the QUIC-STREAM/1 TCP-exit profile (`ts1-quic-stream/1`) on the same native runtime, carrying only TCP exit flows; it is also not selected by the CLI, configuration or Desktop. On its nodes it is the only transport, with no legacy TS1 carrier fallback. |
| **Hosts** | `tsubasa` client CLI, `ServerHost` development server, Avalonia desktop shell backed by its in-process runtime |
| **License** | AGPL-3.0-only |

## Capabilities

| Area | What exists in the tree | State |
| :--- | :--- | :--- |
| **TS1 session core** | Carrier-neutral session runtime: reliable byte flows, reliable IP-packet flows, unreliable messages, setup, windows, lifecycle, ping/pong and optional repair. The default reliable-flow receive window and send budgets are 32 MiB (27,963 units), with session-level send and receive byte budgets of 32 MiB and 64 MiB; buffers are allocated lazily. Receive budgets combine retained payload and repair bytes with deterministic conservative metadata charges for known lengths, reordered units and repair state. Repair decoder charges include the projected growth of every existing basis row, source copies seeded from reordered units, solution arrays and decoded insertions; these are reserved before mutation, and rejected growth leaves the decoder and its charge unchanged. These charges are accounting units, not an exact CLR heap measurement. | Implemented library slice; carried by the development hosts |
| **Policy and routing** | Immutable compiled snapshots, ordered first-match rules, rule-set matching, fail-closed defaults and a protection floor. New-flow exit health comes from live connected TS1 state. | Wired into `ClientHost` and the CLI |
| **Carrier** | Authenticated HTTP/2 full-duplex lane over TLS 1.3. Owned client handlers default to 16 MiB stream and 64 MiB connection windows; both sides default to 256-frame queues and immediate batches from one complete encoded frame (`Mps + 5` bytes, 16,389 at the default `Mps`) up to 256 KiB. Cover opts into larger 32 MiB/64 MiB Kestrel server windows only through `CoverServerOptions.EnableHttpLaneHttp2Tuning` (default `false`); `ServerHost` enables that opt-in only when an authenticated HTTP/2 lane is wired, so cover-only serving keeps Kestrel's normal windows. The client default stays at the .NET 11 runtime ceiling of 16 MiB unless the operator sets `DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432` before runtime initialization and explicitly requests 32 MiB. No HTTP/3 carrier exists. The lower-level experimental native MsQuic TS1 library is standalone; its optional `TsubasaSharp.MsQuic.Hosting` library adds an explicit code-only composition in which a real ClientHost and ServerHost use a direct authenticated TLS 1.3 QUIC stream-only carrier (`EnableDatagrams=false`). It is not wired into the CLI, configuration or Desktop. | HTTP/2 is the only carrier the CLI and default hosts use; server opt-in. The native MsQuic writes are library-only, experimental and opt-in. |
| **Local entry** | Loopback SOCKS5 (CONNECT and UDP ASSOCIATE) and HTTP CONNECT. Numeric targets by default; domain targets only with explicit custom DNS. | Wired in the `tsubasa` CLI |
| **Exit services** | Numeric TCP request/status protocol and UDP datagram exit over TS1 flows, with caller-supplied authorization and connectors. | Library; optional in `ServerHost` lanes |
| **Server host** | HTTPS Cover site, bearer-token lifecycle, optional HTTP/2 lane and host-owned ACME certificate lifecycle. | Bounded development executable |
| **Rule sets** | Embedded canonical rule sets, a validated local store, opt-in authorized feed updates and offline bootstrap. | Wired through explicit CLI flags |
| **Desktop shell** | Fluent 2 Light/Dark Avalonia shell sharing an in-process runtime: validated config loading, session lifecycle, live TS1 exit health, compiled policy cards, on-demand config-derived diagnostics and settings that distinguish schema validity from runtime acceptance. | Local-first developer preview; TLS 1.3 HTTP/2 client sessions through one loopback SOCKS5/HTTP entry; not packaged |
| **Platform integration** | Linux TUN route backend; Windows Wintun device and bounded IPv4 route transaction backend; system-proxy plans and host adapters. | Mostly standalone libraries, not wired end to end |
| **Linux TCP autotuning** | Separate explicit-administrator `tsubasa network-tuning` commands: Linux-only, effective root and `--consent`, current network namespace only. They raise only the maximum of `net.ipv4.tcp_wmem` and `tcp_rmem` to at most 32 MiB, preserve minimum/default, journal a SHA-256-sealed transaction with read-back and rollback, and optionally install an owned `sysctl.d` drop-in. | Never runs in `run` or `check-config`; no daemon, watchdog, automatic restore or cross-process lock. Tests use an injected file system; the physical Linux adapter has not been live-validated. |
| **DNS toolkit** | DoH, DoT and UDP/TCP upstreams, per-pool caches, Fake-IP and loopback listeners. | Library; the CLI uses only its in-process custom-DNS path |
| **Diagnostics** | 25-check catalog, evidence classification, redacted reports and opt-in host probe adapters. | The CLI runs no probes. Desktop Tools explicitly runs only config-derived checks (including the rule-set snapshot) and reports all 25 results; unavailable or indeterminate checks stay explicit, and no network or OS probe or enforcement runs. |

See the full [capability matrix](docs/en/status.md) for the difference between implemented library slices, wired host paths and explicit non-goals.

## Architecture

The development slice is a policy-driven path from a loopback proxy entry to a numeric exit, carried by TS1 sessions over HTTP/2. The carrier is never discovered implicitly: the CLI uses it, and the server exposes a TS1 lane only when configured.

```mermaid
flowchart LR
    App["Proxy-aware application"] --> Entry["Entry<br/>SOCKS5 · HTTP CONNECT"]
    CLI["tsubasa CLI"] --> Host["ClientHost<br/>policy + TS1 session"]
    Entry --> Host
    Host -- "HTTP/2 lane over TLS 1.3" --> Server["ServerHost<br/>Cover HTTPS + TS1 lane"]
    Server --> Exit["Numeric TCP / UDP exit"]
    Exit --> Target["Destination"]
```

This is the slice that exists today, not a complete VPN design. There is no HTTP/3 carrier. The experimental `TsubasaSharp.MsQuic` library is a native-QUIC TS1 carrier, not HTTP/3 or WebTransport. Its companion `TsubasaSharp.MsQuic.Hosting` library can compose it into real ClientHost and ServerHost instances through explicit code only, using a separate direct QUIC listener and one bidirectional stream per connection (`EnableDatagrams=false`); the CLI, configuration and Desktop do not select it, and there is no fallback. Both rely on an operator-supplied native MsQuic 2.6.5 OpenSSL runtime; the native DLL is not committed. A separate experimental `TsubasaSharp.QuicStreams` library implements the QUIC-STREAM/1 TCP-exit profile (`ts1-quic-stream/1`) as another code-only composition: a dedicated direct QUIC listener and client exit carry one `TS1Q` bearer admission stream followed by one reliable TCP exit flow per client bidirectional stream, using existing `TcpExitProtocol` open headers, authorizers, connectors and strict certificate validation. Datagrams, 0-RTT and UDP exit are disabled on that path in v0; it is not selected by the CLI, configuration or Desktop, and needs the same MsQuic 2.6.5 runtime. It is the only transport bound on its nodes: an ALPN refusal or any other startup failure fails cleanly without a legacy TS1 carrier, connection, bearer attempt or local proxy.

1. **Entry** accepts a loopback SOCKS5 or HTTP CONNECT request and turns it into a typed flow request.
2. **ClientHost** evaluates it against a compiled policy snapshot, applies any explicit custom-DNS resolution and opens a TS1 session over HTTP/2.
3. **TS1** carries the flow over the authenticated HTTP/2 lane. The default hosts use no other TS1 carrier; the opt-in MsQuic host library instead composes a direct stream-only QUIC carrier from explicit code. The experimental `TsubasaSharp.QuicStreams` library adds a separate code-only TCP-exit path over `ts1-quic-stream/1` that does not carry TS1 packets.
4. **Exit** receives a numeric destination and dials it through a caller-supplied connector and authorizer. There is no DNS or automatic direct fallback there.

Read [Architecture](docs/en/architecture.md) for the component planes and the composition rules, and [Module reference](docs/en/modules.md) for every project.

## Usage

Nothing is packaged yet. Build from source with the pinned .NET SDK described in [Development and testing](docs/en/development.md). Examples use the CLI assembly name, `tsubasa`.

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

Validate a strict client configuration, then run the foreground client:

```bash
tsubasa check-config --config client.json
tsubasa run --config client.json
```

The CLI listens only on loopback and forwards numeric TCP CONNECT and SOCKS5 UDP ASSOCIATE requests over HTTP/2. `tsubasa simulate-policy --config client.json --facts flow-facts.json` is an offline what-if: strict synthetic facts (version 1, at most 256 flows and 262,144 bytes) are evaluated by the real compiled policy, and only `Route` with a selected exit is marked as permitted for dispatch. It prints the ordered explanation, may read `--rule-set-store` read-only, and never opens sockets or listeners, resolves names, reads secrets or changes settings.

Opt-in surfaces are explicit:

| To enable | What to add |
| :--- | :--- |
| **Domain targets** | Custom DNS with `dns.mode: custom`; `--dns-trust-root <file>` is required when any DoH or DoT pool is configured. |
| **Rule-set store and feed** | `--rule-set-store <dir>`. Initialise a new store once with `tsubasa rule-sets-bootstrap --store <dir>`. |
| **System-proxy apply/restore** | `systemProxy.enabled: true` plus a per-run consent flag and app-data directory; see the architecture page for the exact flags. |

There is no carrier-selection option in the CLI. No CLI or configuration option selects the QUIC-STREAM/1 TCP-exit library either. On the server, `serve --config server.json` starts Cover HTTPS; a TS1 lane exists only when `httpLane` is configured in the server document. See [Architecture](docs/en/architecture.md) for composition rules and [Development and testing](docs/en/development.md) for run commands.

### Explicit administrator commands and library-only composition

The Linux-only TCP autotuning group is intentionally separate from normal proxy operation:

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

Apply and restore require effective root Linux and `--consent`; `run` and `check-config` never tune. Only the current network namespace's `net.ipv4.tcp_wmem` and `tcp_rmem` maximum may rise, up to 32 MiB; minimum/default and larger existing maxima are kept, and `net.core.*` is never touched. Apply journals the exact baseline with a SHA-256 seal, verifies read-back and rolls back on failure. `--persist` owns `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` and depends on the distribution's boot loader; there is no automatic restore, daemon, watchdog or cross-process lock. Tests use an injected file system; the physical Linux adapter is not yet live-validated. The native MsQuic host composition is likewise library-only: callers explicitly use `MsQuicServerHost`, `MsQuicClientHostComposer` or `MsQuicSessionServer`; it is not in the CLI, configuration or Desktop. The `TsubasaSharp.QuicStreams` library is also library-only: callers explicitly use `QuicStreamServerHost`, `QuicStreamClientHostComposer` or `QuicStreamExitSession` to compose the QUIC-STREAM/1 TCP-exit profile; it is not in the CLI, configuration or Desktop.

## Verification and current status

- [x] TS1 core, carrier-neutral session runtime, and the authenticated HTTP/2 lane over TLS 1.3
- [x] Bounded CLI: loopback SOCKS5 / HTTP CONNECT, numeric TCP and UDP exit, an explicit custom-DNS scope for domain targets, and the separate explicit-administrator Linux TCP autotune command group
- [x] Ordered policy rules and authorized rule-set feed wired through opt-in flags
- [x] Runtime exit health derived from connected TS1 state drives failover for new flows
- [x] Fluent 2 Light/Dark Avalonia desktop shell with a session-scoped theme choice and a real in-process runtime for bounded TLS 1.3 HTTP/2 client sessions
- [x] Windows TUN bounded IPv4 route transaction backend, exercised with a fake PowerShell runner, plus a read-only snapshot probe
- [ ] Installable release, complete host, installer or service
- [ ] TUN, relay or gateway wired end to end, or network/OS diagnostic probes wired into a GUI (only config-derived checks are exposed there)
- [ ] Live Windows route mutations, production qualification, independent security audit, or a performance, fairness or anti-detection gate

Transport defaults now use larger bounded resources: owned HTTP/2 client handlers default to 16 MiB per-stream and 64 MiB connection windows, and both sides default to 256-frame queues and immediate write batches up to 256 KiB with a minimum of one complete encoded frame (`MaxPacketSize + 5` bytes total, 16,389 at the default packet size). Cover opts into the larger Kestrel server windows only through `CoverServerOptions.EnableHttpLaneHttp2Tuning` (default `false`); `ServerHost` enables that option only when an authenticated HTTP/2 lane is wired, so a cover-only listener keeps Kestrel's normal windows because unauthenticated cover visitors share its connection credit. TS1 reliable flows default to a 32 MiB (27,963-unit) receive window and send budget, within session-level send and receive byte budgets of 32 MiB and 64 MiB, with lazy allocation. Receive budgets combine retained payload and repair bytes with deterministic conservative metadata charges for known lengths, reordered units and repair state; these charges are accounting units, not an exact CLR heap measurement. In local raw h2c loopback runs during tuning, upload/download medians were 2,581.74/2,038.12 Mbps in the earlier baseline, 5,589.80/5,082.91 Mbps in the tuned test configuration, and 4,263.10/5,232.85 Mbps with batching alone and smaller windows. An earlier 60 ms one-way-delay loopback downlink experiment measured 262.5 and 271.7 Mbps with a 16 MiB TS1 window against 93.6 and 93.2 Mbps with the prior 2 MiB budget; those figures predate the current 32 MiB default. These are descriptive local observations across harness configurations, not production, remote-network or gated performance results. The experimental native MsQuic carrier has an opt-in library host composition (not CLI, configuration or Desktop); the lower-level carrier and host-library checks are local Windows loopback evidence with an operator-supplied 2.6.5 OpenSSL runtime. The experimental QUIC-STREAM/1 TCP-exit library has 11 ungated unit tests and 34 environment-gated local Windows x64 loopback cases against the same runtime; it is not in the CLI, configuration or Desktop and makes no throughput claim. Grouped HTTP/2 lanes and the Linux TCP-autotune commands are later opt-in additions covered by bounded tests; no production performance claim is made. The [status page](docs/en/status.md) is the authoritative, reader-facing summary.

Desktop evidence includes automated palette and contrast checks, headless Skia renders of the real Avalonia window, and a recorded native Windows 10 walkthrough at the default-size window. Real pointer and Invoke interactions changed the light/dark visuals and switched the Dashboard from Chinese to English; the native accessibility tree exposed the seven navigation entries, Light/Dark/System theme radios and the language control. This is not a full keyboard, screen-reader or DPI audit, and native coverage was limited to the default-size window. The headless renders and native walkthrough predate the current inspection cards; no native screenshot of those cards is recorded. Automated tests cover the real-runtime inspection bindings and lifecycle guards. A real outbound connection has not been verified on the local Windows 10 host.

## Security and boundaries

- **Development-grade, not audited.** No production qualification or independent security audit exists. Tests use loopback, local fixtures and synthetic peers unless a slice says otherwise.
- **Fail closed.** A deny result is not a route, and there is no direct fallback. Only explicit ordered rules authorize traffic; the protection floor applies to default routing and platform-protected destinations stay protected.
- **Explicit trust.** Authenticated lanes use TLS 1.3 and bearer credentials; 0-RTT is not used. Custom DNS has its own trust-root setting, and there is no implicit OS DNS fallback.
- **Secrets stay local.** Token stores hold digests, not token plaintext. Configuration secret references are environment variables or owner-restricted files. ACME and identity keys are unencrypted at rest and depend on host file permissions; no key protector ships.
- **Not a VPN.** TUN capture is not wired into the CLI or a complete host, and no system-wide DNS, firewall or route changes are applied by default. System-proxy changes require per-run consent and have only been tested with injected backends. Linux TCP autotuning runs only on an explicit administrator command; it is host-global for the current network namespace and is never part of `run` or `check-config`.
- **No alternate-language carrier.** There is no Go helper and no substitute protocol. The default hosts use the managed HTTP/2 lane. The opt-in MsQuic.Hosting library composes an experimental native-runtime carrier for explicit callers; it needs an operator-supplied native runtime and is not production-qualified. The experimental `TsubasaSharp.QuicStreams` library composes the QUIC-STREAM/1 TCP-exit profile the same way: C# over the same operator-supplied runtime, explicit callers only, not production-qualified.

Read the [Security model](docs/en/security.md) for trust boundaries, resource limits and the exact meaning of the verification evidence.

## Related documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | The map of the handbook and how to read its status language |
| [Architecture](docs/en/architecture.md) | Planes, request flow, what is wired today and composition rules |
| [Module reference](docs/en/modules.md) | Every project by role, with links to module-level engineering notes |
| [Security model](docs/en/security.md) | Trust boundaries, authentication, fail-closed behaviour and verification limits |
| [Project status](docs/en/status.md) | Capability matrix and the difference between library, host and opt-in |
| [Development and testing](docs/en/development.md) | Build requirements, test layers, repository layout and contribution rules |

## License

Tsubasa-Sharp is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
