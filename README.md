# Lingran

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **The name:** The Chinese name **泠然** (Lingran) comes from *Zhuangzi*, “Free and Easy Wandering” (《庄子·逍遥游》): “夫列子御风而行，泠然善也。” It evokes something light, crisp and graceful—riding on the wind.

**A lightweight QUIC proxy for TCP — and optionally UDP — with a small, fail-closed exit server.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md)

> [!IMPORTANT]
> **v1.0.0 is a packaging candidate, not a published release.** CI builds unsigned portable archives for Windows x64, Linux x64/arm64 and macOS x64/arm64, plus separately labeled Android debug-signed and unsigned iOS simulator previews. There is no tagged GitHub Release, signed installer/MSI/DEB/RPM/PKG, qualified general OS service, or production qualification; on macOS an unsigned opt-in L3 LaunchDaemon helper exists, with a guarded real root ServerHost launchd lifecycle gate passed in CI `53011403330` (see [QUIC-L3/1 host](docs/en/l3-host.md#macos-launchdaemon-service-helper)). Optional C# ServerHost `service` commands for systemd, launchd and Windows SCM are documented in `service/README.md`; they are not auto-installed and real service-manager runtime is not qualified. The default carrier family is the QUIC-STREAM/1 family (LegacyV0 and opt-in QUIC-FEC/1). StreamCoreV1 is a separate explicit opt-in TCP-exit carrier wired into ServerHost and CLI/ClientHost, and QUIC-L3/1 raw-IP tunneling is a separate explicit opt-in; LUC/1 is a standalone experimental UDP carrier prototype with no product wiring. See [Status and limits](docs/en/status.md) for evidence and open gaps; no v1 completion is claimed.

## What it is

Lingran carries allowed flows from a loopback HTTP/SOCKS5 proxy to an exit server over QUIC v1 and TLS 1.3. Applications use a standard local proxy; the client chooses an exit through policy and pools; the server checks a bearer token and a numeric destination allowlist before connecting. The default profile is **LegacyV0 QUIC-STREAM/1** with reliable TCP exits. UDP DATAGRAM, TCP/UDP FEC, HTTP/3 cover, Windows TUN and raw-IP L3 are explicit opt-ins. There is no direct fallback, open relay, or DNS lookup at the exit.

## Features

| Feature | State | Notes |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP exit** | Wired; default | QUIC v1 + TLS 1.3, ALPN `ts1-quic-stream/1`, bearer admission, one TCP flow per client stream, 0-RTT disabled. CLI, ServerHost and Desktop preview. |
| **StreamCoreV1 carrier** | Explicit opt-in; default off | `quicStream.profile: streamCoreV1` on ServerHost and in CLI/ClientHost composition: one shared UDP listener with strict demux, one TLS 1.3 + StreamCore session per TCP flow with ALPN `ts1-streamcore/1` and TS1Q admission inside TLS, then the existing TcpExit allow-list/connector. No mux, UDP exit, DATAGRAM, QUIC-FEC/1, HTTP/3 cover or fallback. Requires a TLS 1.3-capable platform (Windows 10 Schannel cannot negotiate TLS 1.3). Local Windows 10 verification covers Config, ServerHost/CLI/ClientHost composition tests and a loopback relay over the real StreamCore cookie handshake and shared-listener demux through a test-only session seam; the real TLS 1.3 + TS1Q loopback test is platform-gated and was skipped there, so client `run` over TLS is not claimed verified. No performance or anti-detection claim. |
| **LUC/1 UDP carrier prototype** | Experimental standalone prototype; no product wiring | The C#-only `Lingran.UdpCarrier` project defines a separate `luc/1` wire protocol, not a `quicStream.profile` or product carrier; no product project references it. It provides a simulator, local kernel UDP loopback harness and `sim`/`loopback`/`policy` CLI. Its 35 tests pass on the current tree, but evidence is limited to a virtual-time model and unimpaired localhost loopback with one CPU-bound driver thread; there is no real-network, A1 or Hysteria2 comparison, no forward secrecy (epochs derive from a static PSK), and no throughput or anti-detection claim. See [UdpCarrier README](src/Lingran.UdpCarrier/README.md). |
| **UDP DATAGRAM** | Opt-in on both ends; LegacyV0 only | Best effort: no ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. Requires client `quicStream.enableDatagrams` and server `quicStream.udpExit.allow`. Desktop does not support it. Linux high-throughput use needs `net.core.rmem_max >= 32 MiB` set by the operator. |
| **QUIC-FEC/1 TCP profile** | Opt-in on both ends; default off; CLI and ServerHost only | Separate ALPN `ts1-quic-fec/1` for TCP exits. Systematic Cauchy Reed-Solomon over RFC 9221 DATAGRAM with a reliable credit-bounded control stream. UDP CDF is not implemented and fails closed. See [QUIC-FEC/1](docs/en/quic-fec.md). |
| **QUIC-UDP-FEC/1 (M2)** | Experimental; opt-in on both ends; default off; CLI and ServerHost only | UDP-only ALPN `ts1-quic-udp-fec/1`. When enabled, defaults are `mode=both` and `maxOverheadRatio=1.25`: `tail` duplicates qualifying small datagrams; `block`/`both` add bounded adaptive Cauchy parity with bucket-aware receive-memory ledgers. For full k=64 blocks, the byte-exact binomial design point reaches the 0.002 residual target across 0%–40% loss (a design calculation, not a measured guarantee); partial blocks and estimated loss remain best-effort. No retransmission or per-flow reports yet; no benchmark claim. See [QUIC-UDP-FEC/1](docs/en/quic-udp-fec.md). |
| **HTTP/3 cover profile** | Opt-in on both ends | `http3Exit` shares the public cover port: HTTP/1.1+HTTP/2 on TCP and HTTP/3 on UDP. TCP exits only; no WebTransport, 0-RTT, HTTP/3 datagrams or HTTP/2 fallback. Production hardening and anti-detection qualification are not claimed. |
| **QuicLook U2 client look** | Client-only opt-in on `http3Exit` | `lookProfile: u2Look` in the CLI and Desktop; server and authentication are unchanged. CUBIC only; rejects conflicting window/buffer/DATAGRAM tuning. Measured loopback throughput remains about 2x slower than native MsQuic on large transfers; no speed-win or anti-detection qualification is claimed, and the anti-detection evaluation has not passed. |
| **QUIC-L3/1 raw-IP host** | Explicit opt-in in CLI and ServerHost | IPv4/IPv6 TUN tunnel using ALPN `ts1-quic-l3/1` with dynamic leases and kernel-handled forwarding/NAT/ICMP. Linux, Windows and macOS client route backends; Linux and macOS 14+ kernel server gateways; Windows WinDivert Model R2 gateway (operator-supplied WinDivert 2.2.2; not WFP kernel NAT; release/LGPL approval pending). The Windows client platform owns and journals scoped inbound ICMPv4 type 3 / ICMPv6 type 1 firewall allowances on its own tunnel adapter and lease (verified on apply, removed and verified on rollback/recovery), hardens owned-rule readback by rule Name/Description/exact suffix identity, and in non-compact split mode leaves non-relay protected bypass prefixes unrouted when an address family lacks a non-Wintun default (relay endpoints fail closed). In compact full-tunnel mode it realizes the plan as one `0.0.0.0/0` and one `::/0` NetMgmt capture route on Wintun, installs explicit protected non-TUN bypass routes before the defaults (reusing verified existing coverage or using on-link bypass paths where no physical default exists; relay still fails closed), lowers/caps the TUN metric to win (fail-closed otherwise), and verifies route readback and residue-free rollback. Focused tests are now 74/74 and the merged tree's `L3.Hosts.Tests` suite passes 334/334 locally with 0 warnings/0 errors. Elevated CI at tips `ca387695`/`7082db93` (68 focused tests) established firewall ownership, hardened identity readback and no-default split behavior; at tip `c1cf6380`, elevated CI run `53023443714` passed both split-dualstack and compact full-tunnel WSL2 E2E jobs (Windows E2E 1/1, Linux GatewayRole 1/1 and 74 focused tests each; full-tunnel apply 4048 ms within the 10 s reservation, baseline Wintun metric 5 with `AutomaticMetric=Enabled` restored, product-owned firewall rules and full-tunnel routes removed and verified). It still does not manage WFP, DNS takeover, an OS-wide kill switch, installer/service packaging or server/arbitrary-host ICMP firewall provisioning; the compact full-tunnel qualification is limited to Windows client → WSL2 Linux kernel gateway and a captured-destination blackhole. macOS routed client+gateway on one host remains blocked by the single XNU FIB; Windows client to Windows server same topology and macOS full-tunnel remain unproven. See [QUIC-L3/1 host](docs/en/l3-host.md). |
| **Windows TUN** | Explicit foreground CLI slice | Numeric IPv4 TCP only. Requires a `tun` section plus `run --tun-adapter ... --tun-state-dir ...`, Wintun 0.14.1 and elevation. Automated tests use injected doubles; no live Wintun or route mutation is verified. Not the L3 client backend. |
| **Loopback proxy entry and custom DNS** | Wired | HTTP CONNECT and SOCKS5 CONNECT; SOCKS5 UDP ASSOCIATE only when DATAGRAM was negotiated. Loopback only; LAN sharing is rejected. In-process DNS upstreams: UDP, TCP, DoH and DoT; encrypted DNS requires `--dns-trust-root`; hostname DoH/DoT fail closed today, so use IP literals. |
| **Policy and rule sets** | Wired | Ordered first-match rules, pools, protection floor, no direct fallback. Embedded catalog `v20261227` with 16 rule sets; feed uses GitHub HTTPS and digests, not an offline publisher signature. Updates apply on next start. |
| **Platforms and packaging** | Build/publish on Windows, Linux and macOS | Pinned MsQuic 2.6.5 OpenSSL artifacts for win-x64/win-arm64/linux-x64/linux-arm64/osx-arm64/osx-x64. CI has nine job definitions expanding to seventeen jobs, including Windows/Ubuntu/macOS native legs, ARM64 cross-builds, packaging for five desktop RIDs, mobile previews and the aggregate release index. No installers, signed packages or general OS services; macOS ships only the unsigned opt-in L3 LaunchDaemon helper. |
| **Android client foundation** | Build-verified; Android runtime unverified | Debug-signed preview APK loads app-private `files/l3` configuration into the shared L3 QUIC client and capture-aware VPN service. No device/emulator run, native on-device library load, VPN consent, DNS proxy, Keystore credential store or release signing is verified. See [Android client](docs/en/android-client.md). |
| **iOS client foundation** | Unsigned simulator build; device runtime unverified | Avalonia shell with a real `NEPacketTunnelProvider` over `NEPacketTunnelFlow` and App Group configuration loading; 55 managed tests pass; static pinned MsQuic/OpenSSL archives. No device/simulator runtime, signing, provisioning or config UI. See [iOS client](docs/en/ios-client.md). |

## Quick start

Follow the full [Quick start: server and client](docs/en/quick-start.md). In short:

1. Get the [v1.0.0 portable archive or build from source](docs/en/install.md), verify `SHA256SUMS`, and run `python smoke.py`.
2. Put `ca.pem`, `server.pem` and `server-key.pem` in `pki/` on the server and make the certificate and key owner-only.
3. Copy `config/server.example.json` to `server.json`; replace `edge.example.com`, replace the template's relative paths with absolute paths (the config validator requires absolute paths), and adjust `allow`. Issue a token with an absolute `--store`, then run `check-config` and `serve` with `--allow-external-certificate-files`.
4. Copy `config/client.example.json` to `client.json`; set your endpoint hostname, export the token as `LINGRAN_EDGE_A_TOKEN`, validate with `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem`, then `lingran run --config client.json --trust-root pki/ca.pem` and point an application at `127.0.0.1:7890`.

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Handbook map and mode chooser |
| [Install and runtime requirements](docs/en/install.md) | Portable archives, source builds, MsQuic runtime, permissions, platform status |
| [Quick start](docs/en/quick-start.md) | From TLS files and token issuance to the first proxied request |
| [Server configuration](docs/en/server.md) | Certificates, cover modes, listeners, allowlists, QUIC profiles, tokens |
| [Client configuration](docs/en/client.md) | Proxy, nodes, pools, policy, custom DNS, tuning, system proxy, TUN |
| [Protocols and modes](docs/en/protocols.md) | TCP, UDP, TCP/UDP FEC, HTTP/3 cover and raw-IP L3 at a glance |
| [CLI reference](docs/en/cli.md) | Commands, flags, defaults and exit codes for `lingran` and `ServerHost` |
| [QUIC-FEC/1 TCP profile](docs/en/quic-fec.md) | Coded loss recovery wire format, credit, validation and limits |
| [QUIC-UDP-FEC/1 profile](docs/en/quic-udp-fec.md) | UDP-only tail repetition and adaptive block parity, wire format, memory bounds and M2 limits |
| [QUIC-L3/1 host opt-in](docs/en/l3-host.md) | Raw-IP TUN tunnel: configuration, platform support, evidence and gaps |
| [Windows TUN opt-in](docs/en/windows-tun.md) | Legacy foreground IPv4 TCP capture: requirements, journal, cleanup, gaps |
| [Security and trust](docs/en/security.md) | Trust boundaries, secrets, limits and non-goals |
| [Troubleshooting](docs/en/troubleshooting.md) | Fixes for configuration, certificates, transport, UDP, DNS, TUN, L3 and policy errors |
| [Status and limits](docs/en/status.md) | What is wired, opt-in, unverified, or not delivered |
| [Development and testing](docs/en/development.md) | Build, native tests, repository checks, packaging, contribution rules |
| [Architecture](docs/en/architecture.md) · [Module map](docs/en/modules.md) | How components fit and where they live |
| [Android client foundation](docs/en/android-client.md) · [iOS client foundation](docs/en/ios-client.md) | Mobile preview configuration and remaining gaps |

## Build and verify

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

As of 2027-01-01 this tree contains **105 projects** across two solutions: 98 in `Lingran.slnx` (52 source, 46 test) and 7 in `Lingran.Mobile.slnx` (5 source, 2 test), 57 source and 48 test in total. `check-v1-tree.py` validates the project/tree boundaries and rejects removed legacy project references; `check-docs.py` validates **19 paired pages**, links, anchors, reference definitions, fenced blocks, table shapes and bilingual structural alignment, with self-tests for the checker. See [Status and limits](docs/en/status.md) for dated test and CI snapshots and [QUIC-FEC/1](docs/en/quic-fec.md) for kernel and loopback evidence. The last all-green hosted CI run recorded for `origin/main` is **run 52965820860 at commit 4c610085**, which predates the legacy project removal and the later StreamCoreV1, LUC/1 and UDP carrier batch work. This documentation tree is based on local main `8f417775`, which adds the 2027-01-01 mobile fix port (Android manifest `<property>` fix, iOS `CFBundleExecutable` placeholder fix, `IosTunnelBypassGuard`, and `StartTunnel` cancellation) on top of the content-identical `1dc36de7`/`b9d79597` base; repository checks and focused StreamCore/LUC/1 tests were run on that base and the repository checks were re-run on `8f417775` after rebasing these docs, while the win-x64 archive was built from source commit `b9d79597` before the mobile fixes and history rewrites. It includes the StreamCoreV1 host wiring, LUC/1 prototype, legacy project removal and Lingran rename; no hosted CI run is recorded here for that commit or this documentation branch. Earlier evidence reports under `tmp/v1.0.0-run` and frozen bundles were lost in the local disk-full rebuild and are not present in this checkout; historical numbers in the status page are not current-main measurements. Across the rebuilt worktree, local repository checks, focused StreamCore/LUC/1 tests and packaging unit tests passed, and one win-x64 archive build/full smoke passed from the `b9d79597` base; see the status page for exact commands and limits.

Build requirements, pinned SDK, staged native runtime, and native-gated test commands are in [Development and testing](docs/en/development.md). The v1.0.0 portable release pipeline lives in [packaging/release](packaging/release/README.md): it builds deterministic archives for CLI, ServerHost and Desktop preview on Windows x64, Linux x64/arm64 and macOS x64/arm64, packages labeled Android debug-signed and unsigned iOS simulator previews from CI, verifies them on native runners, and aggregates checksums/SBOM provenance. The `packaging/windows-x64/` directory keeps the PowerShell smoke script bundled into Windows archives; the archive builder is `packaging/release/build.py`. These are unsigned portable archives, not installers, signed packages or a tagged GitHub Release; optional C# ServerHost `service` commands are documented in `service/README.md` and are not installed automatically; their real service-manager installation and runtime are not qualified.

## License

Lingran is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
