# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**A clean-room, thin QUIC-STREAM/1 TCP/UDP-exit foundation, built in bounded, testable slices.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Project status](docs/en/status.md)

> [!IMPORTANT]
> **Pre-release foundation — not a shipped product.** Tsubasa-Sharp is an independent implementation in active development. There is no tagged v1.0.0, installable package, installer or complete deployable host, and the code has not been production-qualified. v1 has no legacy-carrier compatibility promise: the TS1 session/runtime and the HTTP-lane carrier stack have been retired.

## Overview

Tsubasa-Sharp is a network transport and routing foundation whose default wired carrier is **QUIC-STREAM/1** (`ts1-quic-stream/1`, QUIC v1 over TLS 1.3) on native MsQuic, with an experimental, default-off **QUIC-FEC/1** (`ts1-quic-fec/1`) TCP profile available by explicit configuration ([specification](docs/en/quic-fec.md); UDP CDF is not implemented and fails closed). Around it sit policy evaluation, loopback proxy entry points, numeric TCP/UDP exit protocols and explicit connector/authorizer seams — each a small library with a clear boundary. The CLI, `ServerHost` and the desktop runtime compose the thin TCP-exit path, and the CLI can opt into a thin UDP DATAGRAM exit. UDP DATAGRAM is disabled by default, requires both the client (`quicStream.enableDatagrams: true`) and server (`quicStream.udpExit.allow`) to opt in, and otherwise fails closed as unavailable.

### At a glance

| Aspect | Current state |
| :--- | :--- |
| **Stage** | Clean-room pre-release foundation; active development |
| **Release** | No v1.0.0 tag, published package, installer or service |
| **Carrier** | QUIC-STREAM/1 (`ts1-quic-stream/1`) over QUIC v1 and TLS 1.3, bearer admission on stream 0, one reliable TCP exit flow per later client bidirectional stream, plus an optional best-effort RFC 9221 DATAGRAM UDP exit when both peers opt in. An experimental, default-off QUIC-FEC/1 (`ts1-quic-fec/1`) profile adds application-layer FEC/reliability for TCP flows over QUIC DATAGRAM; it is not benchmarked and UDP CDF is not implemented. 0-RTT is disabled (v0). Legacy TS1 session/runtime and HTTP-lane/HTTP2 carrier projects were removed. |
| **Hosts** | `tsubasa` client CLI, `ServerHost` development server, Avalonia desktop shell backed by `Desktop.Runtime` — all thin QUIC-STREAM/1 only; the CLI also has an explicit Windows TUN opt-in for IPv4 TCP |
| **Runtime requirement** | App-local native MsQuic **2.6.5 OpenSSL** runtime (`msquic.dll` on Windows, `libmsquic.so.2` on Linux), supplied by the operator or staged from pinned official artifacts via `scripts/ci/stage-msquic.py` (not committed); `--trust-root` is required by `run` and `check-config --check-secrets` |
| **License** | AGPL-3.0-only |

## Capabilities

| Area | What exists in the tree | State |
| :--- | :--- | :--- |
| **QUIC-FEC/1 profile (experimental)** | `TsubasaSharp.QuicFec` (pure-C# GF(256) Cauchy Reed-Solomon, CDRL sender/receiver) and `TsubasaSharp.QuicStreams` real MsQuic adapter behind ALPN `ts1-quic-fec/1`. TCP flows carry coded symbols in RFC 9221 DATAGRAMs and control/report frames on the flow's reliable stream; default-off config/CLI (`--quic-fec...`), capability negotiation, adaptive parity/HARQ/direct retransmit, bounded credit and fail-closed UDP. See [QUIC-FEC/1 specification](docs/en/quic-fec.md). | Wired opt-in: CLI, `check-config`, ServerHost and library options; off by default. TCP CDRL only; UDP CDF is not implemented and fails closed (`fec.udpFec=true` / `--quic-fec-udp` and `fec.tcpFec=false` are rejected at validation). Loopback-tested only — no throughput/loss benchmark or A1 claim yet. |
| **QUIC-STREAM/1 and HTTP/3 exit profiles** | `TsubasaSharp.QuicStreams`: `QuicStreamServerHost`, `QuicStreamClientHostComposer`, `QuicStreamExitSession`. Two explicit profiles are selected by `profile` (`legacyV0` default, `http3Exit` opt-in). In LegacyV0 (ALPN `ts1-quic-stream/1`), the server advertises max(66, MaxConcurrentFlowsPerConnection + 2) inbound bidirectional streams, 64 live flows per connection, 16 MiB stream / 64 MiB connection windows, 64 KiB buffer, 5 s header timeout and 10 s handshake/auth/connect timeouts. Client tuning: 16 MiB stream window, 64 KiB buffer, 64 MiB connection window, CUBIC or BBR. Optional UDP DATAGRAM adds a `0x02`-tagged reliable control stream (`0x02 | UdpExitProtocol.EncodeOpen`), 3-byte `UdpExitProtocol.EncodeStatus` reply, and 6-byte-header best-effort datagrams (`u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`); no FEC, ordering, retransmit or fragmentation. UDP bounds: max payload `min(65507, MaxDatagramSendSize - 6)`, 32-datagram pre-admission queue, 16 pending datagrams per flow, open/auth 5 s, connect 10 s, idle 60 s, max lifetime 5 min, cleanup 5 s, shared flow caps. Http3Exit serves the configured public cover listener/port as HTTP/1.1+HTTP/2 over TCP and HTTP/3 over UDP with the same certificate snapshot/live rotation and `Alt-Svc` on TCP; authenticated H3 POST flows carry the same 9/21-byte `TcpExitProtocol` open and `[1, TcpExitStatus]` prefix, while missing/invalid auth falls through to the cover pipeline. | Wired: CLI carrier profiles (default LegacyV0 TCP plus opt-in UDP DATAGRAM; opt-in Http3Exit HTTP/3 POST flows), optional `ServerHost` `quicStream` (separate LegacyV0 listener or Http3Exit on a matching cover listener), Desktop runtime (LegacyV0 TCP only; DATAGRAM disabled). Http3Exit is TCP-exit only and rejects `udpExit`/`enableDatagrams`; WebTransport, 0-RTT and HTTP/3 datagrams are unsupported. Native tests are environment-gated; see [current status](docs/en/status.md) and `native/msquic/PROVENANCE.md`. |
| **Client entry and host** | `Entry` loopback SOCKS5 CONNECT, HTTP CONNECT and opt-in SOCKS5 UDP ASSOCIATE; `ClientHost` composes policy, injected direct TCP exits with optional UDP capability, caller-supplied custom DNS for domain targets and runtime-derived exit health. It also exposes numeric IPv4 TCP TUN dispatch (`DispatchTunTcpAsync`) and connected relay endpoint reporting for the opt-in Windows TUN host. | Wired. Numeric TCP and opt-in UDP; `ClientHost` enables SOCKS5 UDP ASSOCIATE only when the selected direct exit advertises UDP and both peers negotiated RFC 9221 DATAGRAM (`quicStream.enableDatagrams: true` + server `udpExit.allow`), otherwise it refuses/fails closed as `Unavailable`. Domain targets require explicit custom DNS and per-address policy evaluation. TUN dispatch keeps the same policy, health and exit selection with no direct fallback; the TUN path itself is IPv4 TCP only and independent of the UDP DATAGRAM option. |
| **Exit library** | `TcpExitProtocol` / `UdpExitProtocol` v1 wire codecs, authorizer/connector contracts and socket connectors (`SocketTcpExitConnector`, `SocketUdpExitConnector`). | TCP and optional UDP are wired through QUIC-STREAM/1 (`QuicStreamExitSession`); UDP is best-effort DATAGRAM only with no reliable fallback. Old `TcpExitService`/`UdpExitService` removed. |
| **Policy and rule sets** | Immutable compiled snapshots, ordered first-match rules, rule-set matching, fail-closed defaults, protection floor; embedded canonical rule sets, validated store, feed and offline bootstrap. | Wired into `ClientHost` and CLI through explicit flags. |
| **Server host** | HTTPS Cover site, bearer-token lifecycle, optional QUIC-STREAM/1 listener via `quicStream` (real cover host + separate listener, live-reloadable cover certificate; optional `udpExit.allow` enables the UDP DATAGRAM exit) and host-owned ACME lifecycle. | Bounded development executable. Legacy `httpLane` and `Exit.Hosting` were removed; `quicStream` rejects `--tls12-compatibility`. Without `quicStream` the server is cover-only. |
| **Desktop** | Fluent 2 Light/Dark Avalonia shell sharing an in-process `Desktop.Runtime`: strict config loading, lifecycle, live thin exit health, compiled policy cards, config-derived diagnostics and settings separating schema validity from runtime acceptance. | Developer preview; composes QUIC-STREAM/1 via `QuicStreamClientHostComposer`. Not packaged. |
| **DNS** | DoH, DoT, UDP/TCP upstreams, per-pool caches, Fake-IP and loopback listeners. | Library; CLI uses only the in-process custom-DNS path for domain TCP targets. |
| **Platform integration** | Split-TUN planner, Linux TUN route backend, Windows Wintun device and bounded IPv4 route transaction backend, the opt-in foreground Windows TUN host slice (`TsubasaSharp.Tun.Host`) with durable file journal and real `TunPipeline`/TCP stack, system-proxy plans/adapters, Linux TCP autotuning commands. | The Windows TUN host is wired only through `run --tun-adapter <name> --tun-state-dir <dir>` for numeric IPv4 TCP (UDP/DNS/IPv6 dropped/rejected, protected relay/local/private-default routes, cleanup/rollback). It is tested with injected doubles only; no live Wintun/route mutation is verified. Default CLI/Desktop paths remain proxy/loopback-only. Linux autotuning requires explicit root + `--consent` and fake-filesystem tests only. |
| **Diagnostics** | 25-check catalog, evidence classification, redacted reports and opt-in host probe adapters. | CLI runs no probes; Desktop Tools runs only config-derived checks. |
| **Retired in v1** | `TsubasaSharp.TS1`, `TsubasaSharp.Session`, `HttpLane`, `HttpLane.Hosting`, `HttpLane.Bond`, `ClientHost.Http2`, `Exit.Hosting`, old MsQuic carrier/host APIs, the unwired `TsubasaSharp.Firewall`, `TsubasaSharp.Gateway`, `TsubasaSharp.KernelGateway` and `TsubasaSharp.Relay` projects, and their tests. | Removed. Retained schema/contract names (`Ts1Credential`, `TcpExitProtocol`, Config `quicStream` models, strict certificate/host helpers) remain deliberately. |

See the [capability matrix](docs/en/status.md) and [module reference](docs/en/modules.md).

## Architecture

```mermaid
flowchart LR
    App["Proxy-aware application"] --> Entry["Entry<br/>SOCKS5 CONNECT · UDP ASSOCIATE · HTTP CONNECT"]
    Host["ClientHost\npolicy + injected direct TCP/UDP exits"] --> Entry
    CLI["tsubasa CLI / Desktop.Runtime"] --> Host
    Host -- "QUIC-STREAM/1 · ts1-quic-stream/1\nQUIC v1 + TLS 1.3 · bearer admission" --> Thin["ServerHost + quicStream\nCover HTTPS + QUIC-STREAM/1 listener\noptional RFC 9221 DATAGRAM"]
    Thin --> Exit["TcpExitProtocol / UdpExitProtocol\nauthorizer + connector"]
    Exit --> Target["Numeric TCP destination / UDP datagram"]
```

1. **Entry** accepts loopback SOCKS5 CONNECT, HTTP CONNECT and, only when advertised by the composed exit, SOCKS5 UDP ASSOCIATE, producing a typed flow request.
2. **ClientHost** evaluates the compiled policy with the matching transport facts, resolves explicit domains only through a caller-supplied resolver, re-evaluates each answer and opens a `TcpExitRequest` or `UdpExitRequest` through the selected connected direct exit.
3. **QUIC-STREAM/1** authenticates one bearer token on stream 0. Each later bidirectional stream is either an untagged TCP exit flow using `TcpExitProtocol` header/status and raw relay bytes, or a `0x02`-tagged UDP control stream (`UdpExitProtocol.EncodeOpen`/`EncodeStatus`) with best-effort sibling RFC 9221 DATAGRAMs carrying `flow_id | version=1 | kind=0x02 | payload`.
4. **Exit** authorizes the numeric destination against the TCP or independent UDP allowlist and dials it through an injected connector. There is no DNS, open relay or direct fallback; UDP remains unavailable unless both peers explicitly enable DATAGRAM.

Read [Architecture](docs/en/architecture.md) for planes and composition rules.

## Usage

Build from source with the pinned .NET SDK described in [Development and testing](docs/en/development.md):

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

Validate and run the client with an explicit trust-root bundle:

```bash
tsubasa check-config --config client.json
tsubasa check-config --config client.json --check-secrets --trust-root ./pki/ca.pem
tsubasa run --config client.json --trust-root ./pki/ca.pem
```

`--trust-root <file>` is a UTF-8 PEM bundle of 1–64 `CERTIFICATE` anchors (at most 1 MiB) that replaces platform trust for QUIC-STREAM/1 and is never stored in configuration. Credentials come from environment variables or owner-only files under `--secret-file-root`. The CLI listens on loopback only and carries TCP CONNECT flows plus opt-in SOCKS5 UDP ASSOCIATE datagrams when both peers are configured for DATAGRAM (`quicStream.enableDatagrams: true` on the client and `quicStream.udpExit.allow` on the server); otherwise UDP is unavailable and fails closed.

Server and desktop from source:

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
dotnet run --project src/TsubasaSharp.Desktop
```

`ServerConfig.quicStream` enables the separate QUIC-STREAM/1 listener beside Cover HTTPS; without it the server is cover-only. Client `quicStream` tuning and `enableDatagrams` (default `false`), and server bounds and `udpExit.allow` (independent numeric UDP allowlist), are optional; omitting `udpExit` leaves DATAGRAM and UDP exit disabled. `tsubasa simulate-policy --config client.json --facts flow-facts.json` evaluates strict synthetic facts offline without sockets, DNS, secrets or settings changes.

> **Experimental QUIC-FEC/1 (TCP only):** setting `quicStream.fec.enabled=true` (CLI `--quic-fec` / `--no-quic-fec`) opts into the `ts1-quic-fec/1` profile for TCP exit flows; the client also requires `quicStream.enableDatagrams=true`. It offers no UDP CDF: `fec.udpFec=true` / `--quic-fec-udp` and `fec.tcpFec=false` / `--no-quic-fec-tcp` are recognized but rejected at validation, and UDP associations fail closed. All tuning keys and CLI flags, wire formats, validation and limits are listed in [QUIC-FEC/1 specification](docs/en/quic-fec.md). The profile is default off and loopback-tested, not yet benchmarked; `ts1-quic-stream/1` behaviour is unchanged when it is off.

### Windows x64 reference bundle

A tracked packaging slice for a self-contained Windows x64 CLI + ServerHost reference deliverable lives in [packaging/windows-x64](packaging/windows-x64/README.md). It stages the operator-supplied pinned MsQuic 2.6.5 OpenSSL runtime app-locally, copies the committed Wintun 0.14.1 DLL, emits `manifest.json`, a CycloneDX SBOM and `SHA256SUMS`, and includes a smoke script covering hashes, CLI help/config and the loopback QUIC-STREAM/1 flow:

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 -Bundle .\artifacts\windows-x64\tsubasa-sharp-0.7.0-win-x64
```

This is one reference platform slice, not an installer or the six-platform gate; Desktop and TUN wiring are not included.

### Administrator commands

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

Linux-only; apply/restore require effective root and explicit consent. Only `net.ipv4.tcp_wmem`/`tcp_rmem` maxima may rise (up to 32 MiB) in the current network namespace; a SHA-256-sealed journal supports read-back and rollback. `run` and `check-config` never invoke it. Tests use injected file systems only.

**Linux throughput note:** high-throughput Linux deployments of the thin QUIC DATAGRAM exit need the operator to set `net.core.rmem_max >= 32 MiB`. MsQuic sets `SO_RCVBUF` itself; this product only documents the requirement and never modifies `net.core.*` sysctls (`network-tuning` manages only `net.ipv4.tcp_wmem`/`tcp_rmem`).

## Verification and boundaries

- **Current tree:** 83 projects (44 source, 39 test). The solution builds with 0 warnings and 0 errors. A local Windows x64 Release run on 2026-12-30 (ungated; no app-local MsQuic DLL staged) recorded **3,564 passed, 92 skipped, 0 failed of 3,656** across 39 assemblies. A pre-cleanup native-gated run before the four unwired projects were removed recorded **3,790 passed, 12 skipped, 0 failed of 3,802** across 43 assemblies (QuicStreams 72/72, CLI 119/119, Config 310/310, ServerHost 133 passed/1 skipped, Tun.Host 17/17); the native-gated suite has not been re-run since that deletion. `check-v1-tree.py` passes, `check-docs.py` validates seven paired pages and links, `privacy-scan.py --tracked` reports 0 findings.
- **Native evidence:** thin QUIC-STREAM/1 loopback tests are environment-gated and require an app-local MsQuic 2.6.5 OpenSSL runtime. `scripts/ci/stage-msquic.py` stages pinned official artifacts for win-x64/win-arm64/linux-x64/linux-arm64; CI wires native tests on Windows x64 and Ubuntu 24.04 x64, runs macOS as managed build/test-only (no pinned dylib yet), and cross-builds ARM64 without executing. Local execution evidence is Windows x64 only; production, remote-node, Linux/macOS/ARM64 native execution, lossy-network and throughput/anti-detection qualification are unverified.
- **Fail closed.** Only explicit ordered rules authorize traffic; protection floors apply; there is no direct fallback. UDP DATAGRAM is opt-in on both peers and has no reliable-stream fallback. TLS 1.3, exact hostname and serverAuth EKU are validated against supplied roots; 0-RTT is not used.
- **Secrets stay local.** Token stores hold digests, not token plaintext; configuration credential references are environment variables or owner-restricted files. ACME and identity keys are unencrypted at rest and depend on host file permissions.
- **Not a VPN.** Default TUN capture is not wired; the explicit opt-in foreground Windows TUN CLI slice serves numeric IPv4 TCP only and has injected-double tests, with no live Wintun/route/system-capture validation. Network/OS diagnostic probes are not wired end to end. No legacy TS1/HTTP-lane compatibility path remains. The LegacyV0 thin UDP exit is a best-effort DATAGRAM extension without FEC, fragmentation, ordering or retransmission guarantees. The opt-in `quicStream.profile: http3Exit` is a standard HTTP/3 cover/tunnel exit profile on the public cover endpoint; WebTransport, 0-RTT and HTTP/3 datagrams remain unsupported.

## Related documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Handbook map and status language |
| [Architecture](docs/en/architecture.md) | Planes, flow and composition rules |
| [Windows TUN host slice](docs/en/windows-tun.md) | Explicit Windows TUN CLI opt-in, protections, journal/cleanup, limits and gaps |
| [QUIC-FEC/1 specification (TCP, experimental)](docs/en/quic-fec.md) | Default-off coded-datagram TCP profile: wire format, negotiation, FEC/recovery, credit, failure modes, tuning and verification limits |
| [Module reference](docs/en/modules.md) | Every project by role and README link |
| [Security model](docs/en/security.md) | Trust boundaries and verification limits |
| [Project status](docs/en/status.md) | Capability matrix and non-goals |
| [Development and testing](docs/en/development.md) | Build requirements, test layers and contribution rules |

## License

Tsubasa-Sharp is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
