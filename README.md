# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**A clean-room, thin QUIC-STREAM/1 TCP-exit foundation, built in bounded, testable slices.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Project status](docs/en/status.md)

> [!IMPORTANT]
> **Pre-release foundation — not a shipped product.** Tsubasa-Sharp is an independent implementation in active development. There is no tagged v1.0.0, installable package, installer or complete deployable host, and the code has not been production-qualified. v1 has no legacy-carrier compatibility promise: the TS1 session/runtime and the HTTP-lane carrier stack have been retired.

## Overview

Tsubasa-Sharp is a network transport and routing foundation whose only wired carrier is **QUIC-STREAM/1** (`ts1-quic-stream/1`, QUIC v1 over TLS 1.3) on native MsQuic. Around it sit policy evaluation, loopback proxy entry points, a numeric TCP exit protocol and explicit connector/authorizer seams — each a small library with a clear boundary. The CLI, `ServerHost` and the desktop runtime all compose the thin TCP-exit path. UDP exit is currently unavailable pending a thin DATAGRAM transport and fails closed.

### At a glance

| Aspect | Current state |
| :--- | :--- |
| **Stage** | Clean-room pre-release foundation; active development |
| **Release** | No v1.0.0 tag, published package, installer or service |
| **Carrier** | QUIC-STREAM/1 (`ts1-quic-stream/1`) over QUIC v1 and TLS 1.3, bearer admission on stream 0, one reliable TCP exit flow per later client bidirectional stream. DATAGRAM, UDP exit and 0-RTT are disabled (v0). Legacy TS1 session/runtime and HTTP-lane/HTTP2 carrier projects were removed. |
| **Hosts** | `tsubasa` client CLI, `ServerHost` development server, Avalonia desktop shell backed by `Desktop.Runtime` — all thin QUIC-STREAM/1 only |
| **Runtime requirement** | Operator-supplied native MsQuic **2.6.5 OpenSSL x64** (not committed); `--trust-root` is required by `run` and `check-config --check-secrets` |
| **License** | AGPL-3.0-only |

## Capabilities

| Area | What exists in the tree | State |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 profile** | `TsubasaSharp.QuicStreams`: `QuicStreamServerHost`, `QuicStreamClientHostComposer`, `QuicStreamExitSession`. Server advertises max(66, MaxConcurrentFlowsPerConnection + 2) inbound bidirectional streams, 64 live flows per connection, 16 MiB stream / 64 MiB connection windows, 64 KiB buffer, 5 s header timeout and 10 s handshake/auth/connect timeouts. Client tuning: 16 MiB stream window, 64 KiB buffer, 64 MiB connection window, CUBIC or BBR. | Wired: CLI's only carrier, optional `ServerHost` listener (`quicStream`), Desktop runtime. Not HTTP/3 or WebTransport. 46 tests: 12 ungated + 34 gated Windows x64 native loopback cases. |
| **Client entry and host** | `Entry` loopback SOCKS5 CONNECT and HTTP CONNECT; `ClientHost` composes policy, injected direct TCP exits, caller-supplied custom DNS for domain TCP targets and runtime-derived exit health. | Wired. Numeric TCP only without DNS; SOCKS5 UDP ASSOCIATE is refused and `DispatchUdpAsync` fails closed as `Unavailable`. |
| **Exit library** | `TcpExitProtocol` v1 wire codec, `TcpExitAuthorizationContext`, `ITcpExitAuthorizer`, `ITcpExitConnector`, `SocketTcpExitConnector`; retained UDP protocol/contracts/connector for a future transport. | TCP wired through QUIC-STREAM/1. Old `TcpExitService`/`UdpExitService` removed; **UDP capability is unavailable pending thin DATAGRAM**. |
| **Policy and rule sets** | Immutable compiled snapshots, ordered first-match rules, rule-set matching, fail-closed defaults, protection floor; embedded canonical rule sets, validated store, feed and offline bootstrap. | Wired into `ClientHost` and CLI through explicit flags. |
| **Server host** | HTTPS Cover site, bearer-token lifecycle, optional QUIC-STREAM/1 listener via `quicStream` (real cover host + separate listener, live-reloadable cover certificate) and host-owned ACME lifecycle. | Bounded development executable. Legacy `httpLane` and `Exit.Hosting` were removed; `quicStream` rejects `--tls12-compatibility`. Without `quicStream` the server is cover-only. |
| **Desktop** | Fluent 2 Light/Dark Avalonia shell sharing an in-process `Desktop.Runtime`: strict config loading, lifecycle, live thin exit health, compiled policy cards, config-derived diagnostics and settings separating schema validity from runtime acceptance. | Developer preview; composes QUIC-STREAM/1 via `QuicStreamClientHostComposer`. Not packaged. |
| **DNS** | DoH, DoT, UDP/TCP upstreams, per-pool caches, Fake-IP and loopback listeners. | Library; CLI uses only the in-process custom-DNS path for domain TCP targets. |
| **Platform integration** | Linux TUN route backend, Windows Wintun device and bounded IPv4 route transaction backend, system-proxy plans/adapters, Linux TCP autotuning commands. | Mostly standalone libraries, not wired end to end. Linux autotuning requires explicit root + `--consent` and fake-filesystem tests only. |
| **Diagnostics** | 25-check catalog, evidence classification, redacted reports and opt-in host probe adapters. | CLI runs no probes; Desktop Tools runs only config-derived checks. |
| **Retired in v1** | `TsubasaSharp.TS1`, `TsubasaSharp.Session`, `HttpLane`, `HttpLane.Hosting`, `HttpLane.Bond`, `ClientHost.Http2`, `Exit.Hosting`, old MsQuic carrier/host APIs, Relay hop runtime/endpoints, Gateway L3 adapter and their tests. | Removed. Retained schema/contract names (`Ts1Credential`, `TcpExitProtocol`, Config `quicStream` models, strict certificate/host helpers) remain deliberately. |

See the [capability matrix](docs/en/status.md) and [module reference](docs/en/modules.md).

## Architecture

```mermaid
flowchart LR
    App["Proxy-aware application"] --> Entry["Entry<br/>SOCKS5 CONNECT · HTTP CONNECT"]
    Host["ClientHost\npolicy + injected direct TCP exits"] --> Entry
    CLI["tsubasa CLI / Desktop.Runtime"] --> Host
    Host -- "QUIC-STREAM/1 · ts1-quic-stream/1\nQUIC v1 + TLS 1.3 · bearer admission" --> Thin["ServerHost + quicStream\nCover HTTPS + QUIC-STREAM/1 listener"]
    Thin --> Exit["TcpExitProtocol\nauthorizer + connector"]
    Exit --> Target["Numeric TCP destination"]
```

1. **Entry** accepts loopback SOCKS5 or HTTP CONNECT and produces a typed flow request; UDP ASSOCIATE is rejected.
2. **ClientHost** evaluates the compiled policy, resolves explicit domains only through a caller-supplied resolver, re-evaluates each answer and opens a `TcpExitRequest` through the selected connected direct exit.
3. **QUIC-STREAM/1** authenticates one bearer token on stream 0 and maps each later bidirectional stream to one TCP exit flow using the existing `TcpExitProtocol` header/status and raw relay bytes.
4. **Exit** authorizes the numeric destination and dials it through an injected connector. There is no DNS, open relay or direct fallback.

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

`--trust-root <file>` is a UTF-8 PEM bundle of 1–64 `CERTIFICATE` anchors (at most 1 MiB) that replaces platform trust for QUIC-STREAM/1 and is never stored in configuration. Credentials come from environment variables or owner-only files under `--secret-file-root`. The CLI listens on loopback only and carries TCP CONNECT flows; SOCKS5 UDP ASSOCIATE is unavailable.

Server and desktop from source:

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
dotnet run --project src/TsubasaSharp.Desktop
```

`ServerConfig.quicStream` enables the separate QUIC-STREAM/1 listener beside Cover HTTPS; without it the server is cover-only. Client `quicStream` tuning and server bounds are optional. `tsubasa simulate-policy --config client.json --facts flow-facts.json` evaluates strict synthetic facts offline without sockets, DNS, secrets or settings changes.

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

## Verification and boundaries

- **Current tree:** 89 projects (47 source, 42 test). Release solution build succeeds; the standard test run passes (3,649 passed, 54 skipped, 0 failed), and the native-gated run passes too (3,694 passed, 12 skipped, 0 failed of 3,706) when `TSUBASHARP_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=<path>` are supplied. `check-v1-tree.py` passes, `check-docs.py` validates paired pages and links, and `privacy-scan.py --tracked` reports 0 findings.
- **Native evidence:** thin QUIC-STREAM/1 loopback tests are environment-gated Windows x64 tests requiring the operator-supplied MsQuic 2.6.5 OpenSSL runtime. Earlier recorded native runs are not re-claimed here; production, remote-node, Linux/ARM64, lossy-network and throughput/anti-detection qualification are unverified.
- **Fail closed.** Only explicit ordered rules authorize traffic; protection floors apply; there is no direct fallback. TLS 1.3, exact hostname and serverAuth EKU are validated against supplied roots; 0-RTT is not used.
- **Secrets stay local.** Token stores hold digests, not token plaintext; configuration credential references are environment variables or owner-restricted files. ACME and identity keys are unencrypted at rest and depend on host file permissions.
- **Not a VPN.** TUN capture, relay hops, the gateway L3 adapter and network/OS diagnostic probes are not wired end to end. No legacy TS1/HTTP-lane compatibility path remains. UDP capability is unavailable pending thin DATAGRAM.

## Related documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Handbook map and status language |
| [Architecture](docs/en/architecture.md) | Planes, flow and composition rules |
| [Module reference](docs/en/modules.md) | Every project by role and README link |
| [Security model](docs/en/security.md) | Trust boundaries and verification limits |
| [Project status](docs/en/status.md) | Capability matrix and non-goals |
| [Development and testing](docs/en/development.md) | Build requirements, test layers and contribution rules |

## License

Tsubasa-Sharp is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)