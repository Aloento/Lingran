# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**A lightweight QUIC proxy for TCP — and optionally UDP — with a small, fail-closed exit server.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md)

> [!IMPORTANT]
> **Source-built pre-release.** At the time of writing there is no tagged v1.0.0 release, installer, package, service, or production qualification. The QUIC-STREAM/1 family (LegacyV0 and the opt-in QUIC-FEC/1 TCP profile) is the default carrier family in the CLI and ServerHost. The QUIC-L3/1 host path is a separate explicit opt-in: CLI and ServerHost compose it only through `l3` configuration and `--l3 --l3-state-dir`, with Linux, Windows and macOS client route/address backends and Linux/macOS 14+ kernel server gateways (the macOS gateway is an explicit partial IPv4-only slice, not accepted M2-M; the Windows server gateway is not implemented). The Windows and macOS client backends passed their respective real-Wintun and real-utun address/route transaction gates, but neither is a live `L3TunHost` + QUIC tunnel traffic run, and full-tunnel/IPv6 bypass routes are plan/fake-system coverage only; no signing or DNS takeover is added. No live `L3TunHost` + QUIC + real OS TUN client run is claimed, and there is no production qualification. An Android client foundation exists as a build-verified client (shared client-v1 configuration loader from app-private `files/l3`, real `L3QuicTunClient`/`L3QuicClientSession` wiring, capture-aware `VpnService`/TUN path and bounded runtime-fault reconnect), but it is not runtime-verified on Android: no device or emulator run is claimed, configuration must be provisioned outside the app (missing/invalid configuration or a failed native runtime preflight fails closed), and there is no DNS proxy, Keystore credential store, release signing, licence bundle or device CI. An iOS client foundation also exists in the tree: it loads shared client-v1 configuration, trust roots and owner-only secret files from the App Group container into the real `L3QuicTunClient`/`L3QuicClientSession`, drives a production `NETunnelProviderManager` controller and a `NEPacketTunnelProvider` over `NEPacketTunnelFlow`, and statically links CI-built pinned MsQuic/OpenSSL archives; its unsigned simulator app with embedded `.appex` builds in CI, with 55 passing managed tests. It has not run on an Apple device or simulator, is not signed or provisioned, and configuration must be provisioned manually outside the app; missing or invalid configuration fails closed. Read [Status and limits](docs/en/status.md) for the exact boundary. Read [Status and limits](docs/en/status.md) for the exact boundary.

## What it is

Tsubasa-Sharp carries allowed flows from a loopback HTTP/SOCKS5 proxy to an exit server over QUIC v1 and TLS 1.3. Applications use a standard local proxy; the client selects an exit through policy and pools; the server checks a bearer token and a numeric destination allowlist before connecting to the destination. The default profile is **LegacyV0 QUIC-STREAM/1** with reliable TCP exits.

Optional features are explicit: best-effort UDP DATAGRAM on LegacyV0, a coded FEC/loss-recovery profile (QUIC-FEC/1) for TCP exits, an experimental UDP-only FEC profile (QUIC-UDP-FEC/1 M2) with tail repetition and adaptive block parity for best-effort UDP datagrams, an HTTP/3 cover profile for TCP-only exits (with an optional client-only `u2Look` look stack), and a foreground Windows TUN mode for numeric IPv4 TCP. There is no direct fallback, open relay, or DNS lookup at the exit.

## Features

| Feature | State | Notes |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP exit** | Wired; default | QUIC v1 + TLS 1.3, ALPN `ts1-quic-stream/1`, bearer admission, one TCP flow per client stream, 0-RTT disabled. CLI, ServerHost, and Desktop preview. |
| **QUIC-FEC/1 TCP loss recovery** | Opt-in on both ends; default off; wired into CLI and ServerHost (not Desktop) | Separate ALPN `ts1-quic-fec/1` with the same QUIC v1/TLS 1.3 bearer admission; TCP flows only. Systematic Cauchy Reed-Solomon over RFC 9221 DATAGRAM plus a reliable control stream with receiver credit. UDP FEC is not implemented and fails closed. See [QUIC-FEC/1](docs/en/quic-fec.md). |
| **QUIC-UDP-FEC/1 (M2)** | Experimental; opt-in on both ends; default off; wired into CLI and ServerHost (not Desktop) | Separate UDP-only ALPN `ts1-quic-udp-fec/1` with the same strict QUIC v1/TLS 1.3 bearer admission and RFC 9221 DATAGRAM. `tail` duplicates qualifying small datagrams (k=1, r=1); `block`/`both` add time/block-limited systematic Cauchy GF(256) parity with adaptive redundancy, bounded per-flow and shared connection memory ledgers, and no retransmission. Loss estimation is connection-wide and coarse; `UDP_FEC_REPORT`/per-flow reports and HARQ are reserved and not implemented. No benchmark claim. See [QUIC-UDP-FEC/1](docs/en/quic-udp-fec.md). |
| **UDP DATAGRAM** | Opt-in on both ends | LegacyV0 only. Best effort without ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. Disabled in Desktop; rejected by `http3Exit`. Linux high-throughput use requires operator-set `net.core.rmem_max >= 32 MiB`; the product never changes `net.core.*`. |
| **HTTP/3 cover profile** | Opt-in on both ends | `http3Exit` shares a public cover listener/port: TCP HTTP/1.1+HTTP/2 and UDP HTTP/3. TCP exits only; no WebTransport, 0-RTT, or HTTP/3 datagrams. Production/anti-detection qualification is not claimed. |
| **QuicLook U2 client look (M4)** | Opt-in client-only, on `http3Exit` | `lookProfile: u2Look` selects the managed U2 look stack in CLI and Desktop; the server and authentication are unchanged. Rejects conflicting window/buffer/BBR/DATAGRAM tuning; CUBIC only. M4 hardening and benchmarks are merged; measured loopback throughput is still about 2x slower than native MsQuic on large transfers, and no speed-win or final anti-detection qualification is claimed (the u2Look anti-detection evaluation has not passed). |
| **Windows TUN** | Opt-in foreground CLI slice | Numeric IPv4 TCP only; same policy and selected exit. All automated tests use injected doubles; no live Wintun or real route mutation is verified. No service or crash auto-restore. |
| **Platforms and native runtime** | Source build/publish on Windows, Linux, and macOS | Pinned MsQuic 2.6.5 OpenSSL artifacts for win-x64, win-arm64, linux-x64, linux-arm64, osx-arm64, and osx-x64. CI runs native-gated tests on Windows x64, Ubuntu 24.04 x64, and macOS 15 arm64/Intel; ARM64 outputs are cross-built only. The workflow has eight job definitions that expand to twelve jobs: repository checks, three `build-test` legs, two `macos-native` legs, two ARM64 `cross-build` legs, `android-build` (Android native supply, managed and native-gated tests, direct Android app Release build and APK checks; no device or emulator), `ios-native-build` (pinned iOS device/simulator arm64 MsQuic/OpenSSL static archives built from source and manifest-verified; no device runtime), `ios-build` (55 iOS managed tests and unsigned simulator app with embedded extension statically linked against the pinned archive; no device or simulator runtime, signing or provisioning), and `packaging-windows-x64` (the only packaging slice: Windows x64 reference bundle build, full smoke, manifest/sidecar verification, and artifact upload). |
| **Loopback proxy entry** | Wired | HTTP CONNECT and SOCKS5 CONNECT; SOCKS5 UDP ASSOCIATE only when DATAGRAM was negotiated. Loopback only; LAN sharing is rejected. |
| **Custom DNS** | Opt-in in-process path | UDP, TCP, DoH, and DoT upstreams. Encrypted DNS requires `--dns-trust-root`; hostname DoH/DoT upstreams fail closed today — use IP literals. Every resolved address is re-evaluated. No OS-resolver fallback; Fake-IP is rejected by the CLI. |
| **Policy and rule sets** | Wired | Ordered first-match rules, pools, protection floor, no direct fallback. Embedded catalog `v20261227` with 16 rule sets; feed uses GitHub HTTPS + digests (no offline publisher signature). Updates apply on next start. |
| **Platform helpers** | Explicit opt-in | Transactional system-proxy commands and Linux `network-tuning` (root + `--consent`; only `net.ipv4.tcp_wmem`/`tcp_rmem` maxima, never `net.core.*`). Real OS proxy mutation and live tuning are not verified. |
| **QUIC-L3/1 host (M1/M2 host slice, explicit opt-in)** | Wired in CLI and ServerHost behind `l3` + `--l3 --l3-state-dir`; Linux/Windows/macOS client route backends; Linux/macOS 14+ server kernel gateways; Windows server gateway not delivered | `TsubasaSharp.L3` provides the QUIC-L3/1 core and `TsubasaSharp.L3.Quic` the MsQuic client/server sessions. `TsubasaSharp.L3.Hosts` adds `L3TunHost`, Linux, Windows and macOS client route/address platforms, and kernel gateway backends: Linux dual-stack with a recorded real netns gate, and macOS 14+ as an explicit partial IPv4-only slice (not accepted M2-M; IPv6/NAT66 rejected). The Windows Wintun backend passed its elevated real-Wintun address/route transaction gate, and the macOS backend passed its privileged real-utun address/route gate (157/157 unprivileged + 3/3 privileged tests, CI run `52734662828`), but neither is a live `L3TunHost` + QUIC traffic run; full-tunnel routes and IPv6 bypass routes are plan/fake-system coverage only. CLI and ServerHost compose this path only with explicit `l3` configuration; Desktop is not wired. Android uses its own mobile L3 client path (shared client-v1 configuration loader, `L3QuicTunClient`/`L3QuicClientSession`, capture-aware `VpnService` TUN and bounded reconnect) rather than this host `L3TunHost` path, and remains runtime-unverified on Android. There is no live `L3TunHost` + QUIC + real OS TUN client run, no Windows server gateway, no DNS/proxy takeover or signing, no OS kill switch, and no installer/service manager; Relay is not delivered. |
| **Android client foundation** | Build-verified client; runtime unverified on Android | Source-built APK/AAB passes the recorded direct Release build, signature, 16 KB alignment, manifest, managed runtime and native-library pin checks; CI run `52746219529` at `e7e0beae` passed all 11 jobs including `android-build` (`163251690655`), and privacy run `52746219637` succeeded. Shared mobile core has 106 managed unit tests and 4 native-gated host loopback tests (106 passed/4 skipped without the native gate; 110 passed/0 skipped with it). App-private `files/l3/{client.json,trust-roots.pem,secrets/<name>}` is loaded as shared client-v1 configuration and installs a real `L3QuicTunClient`/`L3QuicClientSession` with capture-aware TUN routes and bounded runtime-fault reconnect; missing/invalid configuration or a failed native preflight fails closed. An installed client is not reloaded until the app process restarts. Not launched on a device or emulator; no Android native `libmsquic.so` load, on-device TLS/TS1Q handshake, VPN consent/TUN I/O or self-exclusion runtime evidence. No provisioning UI/Android Keystore store, DNS proxy, release signing, bundled licence notices, POST_NOTIFICATIONS runtime request or device CI; no OpenWrt app. See [Android client foundation](docs/en/android-client.md). |
| **iOS client foundation** | Unsigned simulator build with static MsQuic; device runtime unverified | Avalonia.iOS shell, production `NETunnelProviderManager` controller, and real `NEPacketTunnelProvider` extension over `NEPacketTunnelFlow`; App Group L3 config/trust-root/secret loading feeds the shared `L3QuicTunClient`/`L3QuicClientSession`; full or split capture; **55 managed tests pass**. CI run `52771984168` (code commit `9db1e6a4`) completed **success** with all twelve expanded jobs passing: it builds and manifest-verifies pinned `ios-arm64`/`iossimulator-arm64` static MsQuic/OpenSSL archives, links the simulator appex, and verifies bundle ids, extension point, principal class, arch and statically linked symbols—see [Status and limits](docs/en/status.md). No device/simulator runtime, signing, provisioning or config UI yet. See [iOS client foundation](docs/en/ios-client.md). |

## Quick start

Follow the full [Quick start: server and client](docs/en/quick-start.md). In short:

1. [Install the Windows x64 reference bundle or publish self-contained binaries](docs/en/install.md) with the pinned MsQuic 2.6.5 OpenSSL runtime.
2. Prepare a server certificate and key for your hostname plus the issuing trust root, and keep the files owner-only.
3. Write `server.json`, issue a bearer token with `TsubasaSharp.ServerHost token issue`, validate with `check-config`, then `serve`.
4. Write `client.json`, validate with `tsubasa check-config --check-secrets --trust-root ca.pem`, then `tsubasa run --trust-root ca.pem` and point an application at `127.0.0.1:7890`.

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Handbook map and path chooser |
| [Install and runtime requirements](docs/en/install.md) | Bundle, source publish, MsQuic staging, permissions, platform status |
| [Quick start](docs/en/quick-start.md) | From TLS files and token issuance to first proxied request |
| [Android client foundation](docs/en/android-client.md) | Build-verified Android client, shared L3 configuration, VPN lifecycle, remaining Android gaps |
| [iOS client foundation](docs/en/ios-client.md) | Unsigned simulator build with static MsQuic, NetworkExtension packet-tunnel provider, Apple/device gaps |
| [Server configuration](docs/en/server.md) | Certificates, cover modes, listeners, allowlists, profiles, tokens |
| [Client configuration](docs/en/client.md) | Proxy, nodes, pools, policy, custom DNS, tuning, commands |
| [Protocols and features](docs/en/protocols.md) | QUIC-STREAM/1 family, QUIC-FEC/1, UDP DATAGRAM, HTTP/3 cover, TUN, platform helpers |
| [QUIC-FEC/1 TCP profile](docs/en/quic-fec.md) | Coded loss recovery wire format, credit, validation and limits |
| [QUIC-UDP-FEC/1 profile](docs/en/quic-udp-fec.md) | UDP-only tail repetition and adaptive block Cauchy parity, wire format, memory bounds, loss sampling, configuration and M2 limits |
| [Security and trust](docs/en/security.md) | Trust boundaries, secrets, limits, non-goals |
| [Troubleshooting](docs/en/troubleshooting.md) | Error codes, certificates, transport, UDP, DNS, TUN and policy issues |
| [Windows TUN opt-in](docs/en/windows-tun.md) | Requirements, capture/protection, journal, cleanup, gaps |
| [Status and limits](docs/en/status.md) | What is wired, opt-in, unverified, or not delivered |
| [Development and testing](docs/en/development.md) | Build, native tests, repository checks, packaging, contribution rules |
| [Architecture](docs/en/architecture.md) · [Module map](docs/en/modules.md) | How components fit and where they live |

## Build and verify

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
python scripts/ci/check-docs.py
```

On 2026-12-30 this tree (iOS L3 slice; main `ced5a8bb` merged into it, then main `267e82ba`) contains **102 projects** across two solutions: 95 in `TsubasaSharp.slnx` (51 source, 44 test) and 7 in `TsubasaSharp.Mobile.slnx` (5 source, 2 test); `check-docs.py` validates 17 paired pages. `TsubasaSharp.Mobile.iOS.Tests` records **55 passed, 0 skipped, 0 failed of 55**. The workflow now has eight job definitions expanding to twelve jobs. CI run `52771984168` (code commit `9db1e6a4`, merging main `ced5a8bb`) completed **success** with all twelve expanded jobs passing, including the manifest-pinned iOS static archives, 55/55 iOS managed tests, and the verified unsigned simulator app/embedded `.appex` with static symbols. Main `ced5a8bb` also passed all eleven jobs in run `52767598576` (seven-job workflow before `ios-native-build`); earlier main `650bcc98` passed all eleven in run `52740443952`, with same-SHA `v1 privacy gate` run `52740443994`, CodeQL run `52740493779`, macOS client utun gate run `52740444092` and L3 macOS gateway run `52740443989` succeeded. After that run the branch merged later main `267e82ba` (bounded HARQ feedback fix, no iOS changes) and updated documentation; checks on the final tip run separately. The most recent full-suite snapshot at main `adbc72cc` (before the L3 Linux gateway and QUIC-FEC/1 merge) recorded **3,699 passed, 133 skipped, 0 failed of 3,832** tests across 42 assemblies, plus **64 passed, 2 skipped, 0 failed of 66** for `TsubasaSharp.Mobile.Core.Tests`. See [Status and limits](docs/en/status.md) for dated snapshots and the CI matrix; QUIC-FEC/1 kernel and loopback evidence is summarized in [QUIC-FEC/1](docs/en/quic-fec.md).

Build requirements, pinned SDK, staged native runtime, and native-gated test commands are in [Development and testing](docs/en/development.md). A Windows x64 reference bundle (CLI + ServerHost, manifest, SBOM, checksums, smoke test) lives in [packaging/windows-x64](packaging/windows-x64/README.md); it is built and full-smoke-tested in CI by `packaging-windows-x64`, and is not an installer or a v1.0.0 release.

## License

Tsubasa-Sharp is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
