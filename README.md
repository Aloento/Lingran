# Lingran

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **The name:** The Chinese name **泠然** (Lingran) comes from *Zhuangzi*, “Free and Easy Wandering” (《庄子·逍遥游》): “夫列子御风而行，泠然善也。” It evokes something light, crisp and graceful—riding on the wind.

**A lightweight C# proxy for TCP, with a small, fail-closed exit server.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md)

> [!IMPORTANT]
> **v1.0.0 is a packaging candidate, not a published release.** CI builds unsigned portable archives for Windows x64, Linux x64/arm64 and macOS x64/arm64, plus separately labeled Android debug-signed and unsigned iOS simulator previews. There is no tagged GitHub Release, signed installer, qualified general OS service or production qualification. The converged data plane has exactly one default UDP carrier, **StreamCoreV1**, and one TCP fallback, **T1/TLS-TCP** (`quicStream.tcpFallback` defaults to `true`). The removed LUC/1, QUIC-FEC/1, QUIC-UDP-FEC/1, LegacyV0 and thin-QUIC profiles are no longer configuration choices. `http3Exit` remains an explicit opt-in TCP-exit cover profile. QUIC-L3/1 raw-IP tunneling is a separate explicit opt-in (see [L3 host](docs/en/l3-host.md)). The final target is a three-tier fallback **StreamCoreV1 (UDP) → FastTCP (fake-TCP) → T1 (kernel TCP + TLS 1.3)** sharing one tunnel core. Current main `e5dfbe80` wires that chain as an explicit opt-in (`fastTcpFallback=true` plus a dedicated raw FastTCP port) and adds T1 opt-in auto-high and raw FastTCP `lossyWan`; the default profile remains the two-tier StreamCoreV1 → T1 path, FastTCP stays opt-in and unqualified, and it must pass the same-field elimination line before any default promotion. Performance, fairness and anti-detection gates are **not** met; evidence and unresolved gaps are tracked in [Status and limits](docs/en/status.md).

## What it is

Lingran carries allowed TCP flows from a loopback HTTP/SOCKS5 proxy to an exit server. Applications use a standard local proxy; the client chooses an exit through policy and pools; the server checks a bearer token and a numeric destination allowlist before connecting. The steady-state default is StreamCoreV1 over UDP with TLS 1.3, paired with a same-port T1/TLS-TCP fallback when UDP is unavailable or fails. There is no direct fallback, open relay, exit-side DNS lookup or UDP exit in the current profiles.

The target three tier carriers share one tunnel core: session/flow lifecycle, TS1Q admission, TcpExit policy, connection selection, bounded failover/backoff and return, metrics/logging, framing, buffer pools, low-copy handoff and scheduling. Only transport-specific mechanisms diverge: UDP FEC/HARQ, batching I/O and pacing; the FastTCP wire protocol, retransmission, window scaling, SACK/RACK/TLP and fair congestion control; and T1 kernel TCP/TLS record handling and kernel congestion control. **Each carrier keeps the sole capacity authority; no upper layer may add a constant-rate pump bypassing congestion control.** See [Architecture](docs/en/architecture.md).

## Features

| Feature | State | Notes |
| :--- | :--- | :--- |
| **StreamCoreV1 + T1 fallback** | Wired; default in CLI, ServerHost and Desktop runtime | `quicStream.profile` defaults to `streamCoreV1`. One shared UDP listener demultiplexes per-flow TLS 1.3 + TS1Q sessions (ALPN `ts1-streamcore/1`) and reuses the allow-listed TCP exit connector. Wire v3 is negotiated by default: once both peers announce it, datagrams use a compact 27-byte header with an 8-byte derived session tag; `SymbolBytes` defaults to 1412 and shared batch receive is enabled by default. A real UDP readiness probe runs before use; failed or lost UDP moves **new** flows to a T1 TLS listener on the same bind IP and numeric port with bounded backoff and a circuit breaker. Existing flows are not migrated or replayed, open failures are not replayed, and UDP exits fail closed on fallback. See [Protocols](docs/en/protocols.md) and [TLS 1.3 and T1](docs/en/tls-tcp.md). |
| **Linux UDP batch and offload fast path** | Wired; opt-in GSO/GRO (default off) | Shared UDP listener and owned connected sockets use Linux `recvmmsg`/`sendmmsg`; `--streamcore-udp-offload` opts in to `UDP_SEGMENT` GSO/`UDP_GRO` with managed fallback. A1 short-loopback 16/64 Mbps samples engaged non-zero GSO/GRO counters and were byte-exact; shared-listener offload E2E and full quiet-window matrix remain unverified. Recorded A1 samples and later branch-level candidates are not gate results; no speed or fairness pass is claimed on current main. See [StreamCoreV1 Linux UDP offload](docs/en/streamcore-linux-udp-offload.md). |
| **T1/TLS-TCP carrier and portable TLS** | Wired; fallback and direct opt-in (`tlsTcpV1`) | Real TCP + TLS 1.3 multiplexing (ALPN `ts1-tls-tcp/1`) with 10-byte frames, 64 KiB maximum data frames, credit-windowed per-flow receive windows (4 MiB default), half-close and kernel TCP congestion control. `tlsTcpV1` selects T1 directly; `tcpFallback=false` disables fallback. `Lingran.TlsPortable` is the pure C# TLS 1.3-only backend used by portable/Desktop fallback paths. Recorded evidence includes local Windows portable-TLS SOCKS5 E2E 42/42, Config 344/344, A1 TlsTcp 42/42, A1 T1-vs-Xray 24/24 valid runs and unshaped in-process loopback 1176.4 Mbps single-flow / 1311.9 Mbps four-flow; these are not shaped-WAN or gate passes. See [TLS 1.3 and T1](docs/en/tls-tcp.md). |
| **T2 FastTCP carrier** | Explicit opt-in raw product path (not default or qualified); legacy engine prototype remains experimental | C# user-space TCP-like engine/simulator plus a raw-packet FastTCP carrier wired as explicit opt-in (`fastTcpRaw`; raw-only when present, or three-tier with `fastTcpFallback=true` on client, CLI and Desktop; server raw listener with real Kestrel cover/bootstrap front door, TLS 1.3 + TS1Q + TcpExit, Linux TUN or operator-supplied WinDivert capture). Defaults stay off and no packaging changes: WinDivert is not vendored, packaged or in any manifest/SBOM, and LGPL-3.0-only notice/source-offer obligations must be completed before any distribution. Loopback/unit tests cover bootstrap single-use tokens, cover fallback and composite failover; real TUN/WinDivert impairment throughput, fairness and gate evidence are not established, so FastTCP remains opt-in. FairBench `6cfde9c5`/`6b957a94` add a generic runner adapter, runner-owned shaping metadata and T2 schema templates. See [FastTCP experiment](docs/en/fasttcp-experiment.md) and [bootstrap wiring](docs/en/fasttcp-bootstrap-wiring.md). |
| **HTTP/3 cover profile** | Explicit opt-in on both ends | `http3Exit` shares the public cover port: HTTP/1.1+HTTP/2 on TCP and HTTP/3 on UDP. TCP exits only; no WebTransport, 0-RTT, HTTP/3 datagrams or HTTP/2 fallback. `lookProfile: u2Look` is a client-only look for `http3Exit`; it is not a speed or anti-detection claim. See [Protocols](docs/en/protocols.md). |
| **QUIC-L3/1 raw-IP host** | Explicit opt-in in CLI and ServerHost | IPv4/IPv6 TUN tunnel with ALPN `ts1-quic-l3/1`; Linux, Windows and macOS client backends; Linux/macOS kernel gateways and a Windows WinDivert Model R2 gateway. On 2027-01-01 the unchanged Linux PMTU scenario passed end-to-end on a generic x86_64 host, including IPv4/IPv6 target-probe EMSGSIZE and cleanup; TCP/UDP-only nft isolation, Windows-to-Windows gateway topology and macOS full-tunnel remain unproven. See [L3 host](docs/en/l3-host.md). |
| **Windows TUN foreground slice** | Explicit foreground CLI slice | Numeric IPv4 TCP only; requires a `tun` section plus `run --tun-adapter ... --tun-state-dir ...`, Wintun 0.14.1 and elevation. Tests use injected doubles; this is not the L3 client backend. See [Windows TUN](docs/en/windows-tun.md). |
| **Loopback proxy entry and custom DNS** | Wired | HTTP CONNECT and SOCKS5 CONNECT; SOCKS5 UDP ASSOCIATE is accepted only when a direct exit advertises UDP, which none of the current profiles do. Loopback only; LAN sharing is rejected. In-process DNS upstreams: UDP, TCP, DoH and DoT; encrypted DNS requires `--dns-trust-root`, and hostname DoH/DoT fail closed. See [Client configuration](docs/en/client.md). |
| **Policy and rule sets** | Wired | Ordered first-match rules, pools, protection floor and no direct fallback. Embedded catalog `v20261227` has 16 rule sets; feed updates use GitHub HTTPS with digests, not an offline publisher signature, and apply on next start. See [Client configuration](docs/en/client.md). |
| **Desktop preview (Fluent 2)** | Developer preview; packaged; native acceptance pending | The Desktop runtime is wired to the real StreamCoreV1 + T1 fallback composer, direct `tlsTcpV1`, and explicit `http3Exit` (including `u2Look`). It has no TUN, system proxy, Fake-IP, LAN sharing, UDP entry, persistence or traffic/latency measurement. Recorded local checks: Desktop.Tests 98 passed/0 failed/0 skipped in Release, Release build 0 warnings/0 errors, headless Avalonia.Headless + Skia frames; real-window, DPI/font-scaling, multi-monitor, IME and screen-reader evidence is pending, and the CUA native walkthrough was blocked by approval timeout in the delegated environment. See [Development and testing](docs/en/development.md). |
| **Platforms and packaging** | Build/publish workflows | Pinned MsQuic 2.6.5 OpenSSL targets for five desktop RIDs plus mobile and cross-build pins; nine CI job definitions expand to seventeen jobs. CI produces unsigned portable archives and labeled mobile previews with checksums/SBOM provenance; no installers, signed packages or qualified general OS services. See [packaging/release](packaging/release/README.md) and [Development and testing](docs/en/development.md). |
| **Android client foundation** | Build-verified; runtime unverified | Debug-signed preview APK with shared L3 QUIC client and capture-aware VPN service; recorded Mobile.Core 110 managed tests passed / 4 native-gated skipped. No device/emulator run, native library load, VPN consent, DNS proxy, Keystore credential store or release signing verified. See [Android client](docs/en/android-client.md). |
| **iOS client foundation** | Unsigned simulator build; runtime unverified | Avalonia shell with a real `NEPacketTunnelProvider` over `NEPacketTunnelFlow` and App Group configuration; recorded 58/58 managed tests passing. No device/simulator runtime, signing, provisioning or configuration UI. See [iOS client](docs/en/ios-client.md). |

## Quick start

Follow the full [Quick start: server and client](docs/en/quick-start.md). In short:

1. Get the [v1.0.0 portable archive or build from source](docs/en/install.md), verify `SHA256SUMS`, and run `python smoke.py`.
2. Prepare `ca.pem`, `server.pem` and `server-key.pem` in server-side `pki/`; keep the private key owner-only.
3. Copy the packaged server template to `server.json` and replace every placeholder such as `@SERVER_ROOT@` and `edge.example.com` with server-local values; create an allowlist entry and a bearer token store, then validate with `check-config` before `serve`.
4. Copy the packaged client template to `client.json`; set your endpoint hostname, export the token as `LINGRAN_EDGE_A_TOKEN`, validate with `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem`, then run `lingran run --config client.json --trust-root pki/ca.pem` and point applications at `127.0.0.1:7890`. StreamCoreV1 requires a trust root, and fallback uses the same endpoint port over TCP.

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Handbook map and mode chooser |
| [Install and runtime requirements](docs/en/install.md) | Portable archives, source builds, MsQuic runtime, permissions, platform status |
| [Quick start](docs/en/quick-start.md) | TLS files, token issuance and the first proxied request |
| [Server configuration](docs/en/server.md) | Certificates, cover, listeners, allowlists, carriers and tokens |
| [Client configuration](docs/en/client.md) | Proxy, nodes, pools, policy, custom DNS, tuning and system proxy |
| [Protocols and modes](docs/en/protocols.md) | StreamCoreV1, T1 fallback, HTTP/3 cover and L3 at a glance |
| [CLI reference](docs/en/cli.md) | Commands, flags, defaults and exit codes for `lingran` and `ServerHost` |
| [TLS 1.3 and T1/TLS-TCP](docs/en/tls-tcp.md) | Portable TLS, framing, fallback semantics, measured evidence and limits |
| [FastTCP experiment](docs/en/fasttcp-experiment.md) | T2 research boundary, Linux TUN run, WinDivert plans and gaps |
| [QUIC-L3/1 host opt-in](docs/en/l3-host.md) | Raw-IP TUN tunnel: configuration, platform support, evidence and gaps |
| [Windows TUN opt-in](docs/en/windows-tun.md) | Foreground IPv4 TCP capture: requirements, journal, cleanup, gaps |
| [Security and trust](docs/en/security.md) | Trust boundaries, secrets, limits and non-goals |
| [Troubleshooting](docs/en/troubleshooting.md) | Fixes for configuration, certificates, transport, DNS, TUN, L3 and policy errors |
| [Status and limits](docs/en/status.md) | What is wired, opt-in, unverified or not delivered |
| [Release notes: v1.0.0 candidate](docs/en/release-notes.md) | Candidate scope, configuration compatibility and known limitations |
| [Release checklist](docs/en/release-checklist.md) | Open v1.0.0 gates and required actions before tag/publish |
| [Anti-detection ci-small profile and runbook](docs/en/anti-detect-ci-small.md) | Reduced ci-small anti-detection evaluation contract, preregistration template, manual roles and unexecuted Linux runbook (not original C1) |
| [Development and testing](docs/en/development.md) | Build, native tests, repository checks, packaging and contribution rules |
| [Architecture](docs/en/architecture.md) | How components fit and where they live |
| [Module map](docs/en/modules.md) | Current projects, wiring and removed modules |
| [Android client foundation](docs/en/android-client.md) | Mobile preview configuration and remaining gaps |
| [iOS client foundation](docs/en/ios-client.md) | Mobile preview configuration and remaining gaps |

## Build and verify

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

As of 2027-01-02, current main `e5dfbe80` contains **112 projects** across two solutions: 105 in `Lingran.slnx` (54 source, 51 test) and 7 in `Lingran.Mobile.slnx` (5 source, 2 test), for 59 source and 53 test projects. `check-v1-tree.py` validates tree boundaries and rejects removed legacy projects. `check-docs.py` validates **33 paired pages**, local links/anchors, reference definitions, fenced blocks, table shapes and bilingual structural alignment; its self-tests run separately. See [Status and limits](docs/en/status.md) for dated evidence and honest gaps, and the bilingual [release notes](docs/en/release-notes.md) and [release checklist](docs/en/release-checklist.md) for candidate scope and open gates. The release-prep pass re-ran the repository guards and packaging unit tests, not the full build/test suites or hosted CI at `e5dfbe80`. A prior read-only audit recorded a local win-x64 archive build and full smoke at clean `e5dfbe80`; the release-prep template/documentation edits postdate that archive, so a final rebuild is required. Earlier delivery records are not current-main measurements; the pre-2027-01-02 `tmp/v1.0.0-run` reports and frozen archives were lost in the disk-exhaustion rebuild, and newer local reports under `tmp/v1.0.0-run` are branch evidence, not release qualification. Performance, fairness and anti-detection gates remain unmet; the default data plane remains two-tier on main (StreamCoreV1 → T1), with explicit opt-in FastTCP raw/three-tier wiring present and defaults unchanged; Windows/macOS privileged L3 paths were not re-verified by the Linux PMTU run; mobile runtime and native Desktop acceptance remain unverified.

Build requirements, pinned SDK, staged native runtime and native-gated tests are in [Development and testing](docs/en/development.md). The v1.0.0 portable pipeline lives in [packaging/release](packaging/release/README.md): deterministic archives for CLI, ServerHost and Desktop preview on Windows x64, Linux x64/arm64 and macOS x64/arm64, plus labeled Android debug-signed and unsigned iOS simulator previews, verified on native runners with aggregated checksums and SBOM provenance. The archive builder is `packaging/release/build.py`; `packaging/windows-x64/` carries the PowerShell smoke script. These remain unsigned portable archives, not installers, signed packages or a tagged GitHub Release. Optional C# ServerHost `service` commands are documented in `service/README.md`, are not installed automatically, and are not runtime-qualified.

## License

Lingran is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
