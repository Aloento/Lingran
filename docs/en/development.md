# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md) · [Install](install.md) · [Quick start](quick-start.md)

This page is for contributors and operators building from source. User-facing setup is in [Install and runtime requirements](install.md).

## Prerequisites

- **.NET SDK 11.0.101** pinned by `global.json` (target framework `net11.0`).
- **Python 3.10+** for MsQuic staging, documentation checks, and packaging helpers.
- **PowerShell 7** (`pwsh`) for the optional Windows archive `smoke.ps1` script (the cross-platform `smoke.py` uses Python).
- **MsQuic 2.6.5 OpenSSL** runtime staged by `scripts/ci/stage-msquic.py` for native-gated QUIC-STREAM/1 tests. Supported RIDs: `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64`; binaries are not committed. Linux needs `libssl3t64` and `libnuma1`. macOS dylibs are built from pinned sources by `.github/workflows/build-msquic-darwin.yml`. Android and iOS are source-build manifest entries; see [MsQuic provenance](../legal/msquic-PROVENANCE.md), [Android client](android-client.md), and [iOS client](ios-client.md).
- For the optional Linux L3 real-netns gate: a disposable Linux host with root, TUN, `iproute2`, `nftables`, conntrack, and `python3`. The script `scripts/v1/l3-linux-netns-test.sh` is root-only and never runs on Windows or macOS. See [QUIC-L3/1 host opt-in](l3-host.md).

## Build and test

Stage the pinned runtime for your RID and verify archive/member hashes (`--offline` supports a populated cache):

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore Lingran.slnx -p:MsQuicNativeDll=$msquic
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

On Linux x64 use `libmsquic.so.2`; on macOS use `libmsquic.dylib` for the host RID (`osx-arm64` or `osx-x64`):

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export LINGRAN_MSQUIC_INTEGRATION=1
dotnet restore Lingran.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

On macOS, stage the pinned dylib for the host architecture (`osx-arm64` or `osx-x64`; use `osx-arm64` on Apple Silicon and `osx-x64` on Intel) and pass `libmsquic.dylib`:

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
export LINGRAN_MSQUIC_INTEGRATION=1
dotnet restore Lingran.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
```

Staging creates `libmsquic.dylib` plus the versioned aliases `libmsquic.2.dylib` and `libmsquic.2.6.5.dylib`. `libmsquic.dylib` is the name `System.Net.Quic` loads on macOS; `Http3NativeRuntime` accepts the staged versioned aliases as well.

`-p:MsQuicNativeDll` makes only the native-test projects self-contained for the current host RID (or an explicitly supplied RID) and copies the library beside the test assembly. Relative paths resolve from the repository root. Without it, the build is managed-only and native tests are skipped. The helper verifies every archive and member against `native/msquic/manifest.json` and fails on a missing or mismatched artifact.

Native-gated cases are loopback tests. CI stages pinned runtimes and runs the native-gated suite on Windows x64 and Ubuntu 24.04 x64. The `macos-native` job runs the full `QuicStreams.Tests` and `CLI.Tests` projects plus the selected ServerHost native group (4 tests), on macOS 15 arm64 (`osx-arm64`) and Intel (`osx-x64`) against the pinned dylibs, with assertions that no selected test is skipped. The H3 `ServerHostHttp3NativeTests` group and Cover HTTP/3 native tests run on the Windows/Ubuntu x64 native legs but are not in the `macos-native` filter. The `build-test` macOS leg runs the managed suite, including the separate Network.framework TLS 1.3 opt-in step. CI cross-builds the `win-arm64` and `linux-arm64` CLI/ServerHost outputs with staged libraries without executing them. The Linux L3 gateway real-netns gate (`scripts/v1/l3-linux-netns-test.sh`, root-only), the recorded macOS gateway kernel gate in `src/Lingran.L3.Hosts/README.md`, and the separate `.github/workflows/v1-macos-l3-client-gate.yml` macOS client utun gate (CI run `52734662828`; passed again at main `650bcc98` in run `52740444092`) are independent of these main CI loopback jobs and are not counted in the main CI matrix. These tests do not exercise remote nodes, lossy networks, mobile platforms, or OpenWrt, and they are not production qualification.

This tree has **115 projects** across two solutions: 108 in `Lingran.slnx` (56 source, 52 test) and 7 in `Lingran.Mobile.slnx` (5 source, 2 test), 61 source and 54 test in total. Dated test-suite and CI snapshots are recorded in [Status and limits](status.md); skipped tests are not passes. The iOS managed suite and native-gated tests remain opt-in as described below.

The composed server's local active-probe baseline can be reproduced with the native-gated acceptance test described in the native-gated acceptance tests in `tests/Lingran.ServerHost.Tests/ServerHostHttp3NativeTests.cs`:

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## Repository checks

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python -m unittest scripts/ci/test_check_docs.py -v
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` verifies that the solutions and filter list exactly the tracked `*.csproj` files, with no retired project references or directories. The tree currently has **115 projects**: 108 in `Lingran.slnx` (56 source, 52 test) and 7 in `Lingran.Mobile.slnx` (5 source, 2 test).
- `check-docs.py` verifies that English and Chinese page sets match, that both READMEs participate, that local inline, HTML and reference-style links/definitions resolve (including Markdown anchors), and that each page pair has the same ordered heading-level structure, fenced-code language sequence, table shapes (row and cell counts), link count, and reference-definition count. It also rejects unclosed or mismatched fences, malformed table rows, and over-escaped Windows drive paths. The tree currently has **22 paired pages**; `python -m unittest scripts/ci/test_check_docs.py -v` runs the checker's regression self-tests.
- `privacy-scan.py --tracked` scans tracked files for forbidden private/secret content and must report no findings.
- `stage-msquic.py --check-manifest` validates the pinned MsQuic artifact manifest without network access.

## CI and current evidence

- `.github/workflows/ci.yml` has **nine job definitions expanding to seventeen jobs**, covering repository checks, build/test on Windows/Ubuntu/macOS, native MsQuic legs, ARM64 cross-builds, Android and iOS previews, packaging for five desktop RIDs, and the aggregate release index.
- Current main is `0c9c17c0`, which advances `2beaf5b5` with T1/TLS-TCP and portable TLS 1.3, the T2 FastTCP experiment, StreamCore Fate/Brutal/BBR rate control and bounded outbound queues, FairBench phase 2 (product-stack runner, Hysteria2/thin-QUIC cross-check, Xray VLESS/REALITY and T1 runners, C# `tcp-netem`), L3 downstream PMTU synthesis and A1 privileged standard/PMTU E2E passes, Desktop UI round 2, LegacyV0 default BBR, QuicLook/http3Exit hardening and the C1 harness rebuild audit. It retains StreamCoreV1 host wiring, LUC/1 prototype, UDP carrier batch work, legacy removal and Lingran rename. Repository checks are re-run on this docs worktree of `0c9c17c0`; recorded full Release build, focused tests and allocation observations come from the delivery commits listed below and on the status page and were not re-run by this documentation pass. The local full Release build at `0c9c17c0` recorded 0 warnings and 0 errors, but no full test suite or hosted CI run is recorded for current main `0c9c17c0`, its predecessors `2beaf5b5`/`8f417775`/`1dc36de7`/`b9d79597`, or this documentation branch tip. The last all-green hosted CI run recorded for `origin/main` is **52965820860 at commit `4c610085`** (all jobs, including iOS, privacy, macOS gates, and CodeQL); it predates the legacy removal and later work. Earlier reports under `tmp/v1.0.0-run` and frozen bundles were lost in the local disk-full rebuild and are not present in this checkout; figures from earlier trees on the status page are historical.
- New delivery verification recorded by main `0c9c17c0` commits (not re-run by this documentation pass): T1/TLS-TCP and portable TLS — 25 focused fake-transport tests, later portable-TLS/fallback integration tests, and an unshaped Windows loopback product smoke of 357.156 Mbps goodput, p95 96.81 ms, CPU 50.67 s/GiB with exact 8,388,608 bytes (not a gate result). T2 FastTCP — 29-test Release suite, deterministic bottleneck simulation where Cubic/Reno leave 62–64% of the link idle and Unbounded collapses fairness, loopback TLS 1.2 shim and negative controls; the current prototype is not a product default, T1 remains the current preferred candidate, and real elevated/driver transparent OS TCP interception, real-network, fairness, throughput, tail latency and stability are not yet measured (T2 may use administrator/system-service privileges and existing license-compatible drivers/kernel interfaces via C# P/Invoke; no new C/kernel drivers unless separately approved). StreamCore rate control/queues — unified Fate/Brutal/BBR API replaced `FixedRateMbps`; local Windows weak-net raw-engine goodput (Mbps, 0%/5%) Fate 87.81–89.20/67.30–76.39, Brutal 96.97–96.40/81.20–81.05, BBR 93.65–93.35/85.03–81.43; recorded RateControlTests 21/21, engine 80/81 (one shared-host throughput smoke failed in full run and passed alone), carrier 46/46, blackbox 32/32, security 71 passed/13 skipped; bounded per-session outbound queues and a local raw-wire A/B probe of 420.0→1004.8 Mbps, CPU 93.28→76.23 s/GB, allocation 33.94→44.29 MB/run. FairBench phase 2 — Windows product-stack thin-QUIC CUBIC vs Hysteria2 cross-check A 76.77 vs 78.74, B 77.63 vs 75.37, C 4.60 vs 79.22 Mbps (p95 13,838.6 vs 578.3 ms); near parity at zero loss, clear failure at 1% forward loss; Xray VLESS/REALITY loopback validation 974.145 Mbps/p95 4.05 ms/CPU 18.67 s/GiB valid and exact; `tcp-netem` is unit-tested only, no shaped T1/VLESS/REALITY/StreamCoreV1 Linux run. L3 — requested-MTU OFFER fix (earlier counts), downstream PMTU synthesis and A1 standard/PMTU E2E both exit 0 with gateway/client 1/1 (standard 27 s/25 s; PMTU 31 s/28 s), counters and clean cleanup verified; limits remain (no EMSGSIZE/host route-PMTU/nft related proof, gateway MTU server-configured, Windows/macOS privileged L3 not re-verified). Desktop — Fluent 2 plus round 2 High contrast/Reduce motion/Refresh/page headers; Desktop.Tests 98/98 in Release, Desktop Release build 0 warnings/0 errors, headless Skia frames are not native acceptance; CUA walkthrough remains blocked by approval timeout/unavailable approval. LegacyV0 defaults to BBR with explicit CUBIC opt-out; QuicLook spoof/GOAWAY hardening and fail-closed http3Exit tuning validation are recorded. LUC/1 and C1 records remain as in the status page (LUC 36/36, C1 offline 85 OK/3 skipped, no capture/approval/model/R1/R2). None of these establishes a performance, anti-detection or release gate.
- Mobile evidence: Android CI `52746219529` at `e7e0beae` (11/11 jobs; shared mobile core 106 managed + 4 native-gated = 110 tests) and iOS CI `52771984168` at `9db1e6a4` (12 jobs; unsigned simulator build, 55 managed tests). Neither has device runtime, signing/provisioning for iOS, VPN consent, Keystore, or store qualification. The recorded local Windows mobile fix port adds Mobile.Core 110 passed/4 native-gated skipped and iOS 58/58, which are host managed/static checks only and not device or simulator evidence.
- Packaging run `52912422508` at `00f51fe1` passed 17/17 (historical; it predates StreamCoreV1 host wiring, LUC/1 and UDP batch work). Artifacts are unsigned portable archives and labeled mobile previews; there is no tagged GitHub Release, signed installer/package, or OS service. On the `0c9c17c0` docs worktree packaging unit tests pass 16/16; the earlier-wave local win-x64 archive built from `b9d79597` and passed full smoke (1,243 payload files; 189,274,955-byte ZIP, SHA-256 `1fef4e49ca09982c43f63f2c588ad7231e6c8639c730015b86a1b174e5f51389`). No win-x64 archive for current main `0c9c17c0` is embedded or was rebuilt in this pass; v1.0.0 remains a non-final packaging candidate. Repository checks were re-run on `0c9c17c0`, and this does not cover the other RIDs or mobile previews. See [Status and limits](status.md) for details.
- Platform L3 evidence and gaps are listed in [QUIC-L3/1 host opt-in](l3-host.md) and [Status and limits](status.md).

## Documentation workflow

Documentation lives in paired pages under `docs/en/` and `docs/zh-CN/` with matching relative paths. When adding or renaming a page, update its counterpart, the navigation links in `index.md` and the READMEs, and run `python scripts/ci/check-docs.py`. English and Chinese pages must keep the same section order, heading levels, fenced-code language sequence, table shapes, link counts, and reference definitions, and all local links and anchors must resolve. Run the checker self-tests when changing the checker. Commands, JSON field names, error codes, ranges, and link counts must stay aligned. Put unresolved design notes in internal trackers, not public instructions; never claim v1 completion or an unproven hard requirement.

## Release packaging (v1.0.0 candidate)

The tracked pipeline lives under `packaging/release/` (`README.md` there). From a clean tracked checkout, build and smoke a desktop RID:

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` accepts `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64`, and `osx-arm64`. `build.py` checks version agreement, refuses dirty tracked trees unless `--allow-dirty`, stages and hash-verifies MsQuic, publishes CLI/ServerHost/Desktop, replaces runtime-pack MsQuic files with the pinned set, and collects licenses, config templates, SBOM/checksum manifests, and `smoke.py`. Outputs go to `artifacts/release/` (ignored by git): a bundle directory, a deterministic archive, and a `.sha256` sidecar. `smoke.py` checks checksums and manifest coverage, PE/ELF/Mach-O architecture, native pins, bundled licenses/SBOM, template schema, and (unless skipped) a real packaged loopback flow with synthetic PKI/tokens. Use `--expected-commit <sha>` in CI.

The Windows x64 archive is built directly by the same builder:

```powershell
python packaging/release/build.py --rid win-x64 --output-dir artifacts/windows-x64
```

The builder stages and verifies pinned MsQuic inputs from `native/msquic/manifest.json` (default output `artifacts/release/`); `--archive <nupkg>` and `--native-dir <dir>` remain available for controlled offline inputs. Do not edit the generated bundle after manifest/checksum assembly.

`smoke.py` is dependency-free (Python standard library) and covers `SHA256SUMS` and manifest coverage, source commit/cleanliness, PE/ELF/Mach-O architecture, native MsQuic pins, Wintun on Windows, bundled NuGet license texts and non-`NOASSERTION` SBOM assertions, config-template schema, CycloneDX 1.5 SBOM consistency, archive sidecar/members/Unix executable modes, packaged CLI `help`, ServerHost `--help`, CLI `check-config` on the client template, and (unless `--skip-loopback`) a real packaged loopback flow: synthetic PKI/tokens, ephemeral listener ports, SOCKS5 -> QUIC-STREAM/1 -> TCP echo (8193 bytes), token-leak checks and cleanup. `--skip-run` is static cross-bundle validation only; `--skip-loopback` skips only the local flow. Use `--expected-commit <sha>` in CI.

Mobile preview packaging is separate and preserves explicit signing/runtime labels:

```bash
python packaging/release/package_mobile.py --kind android --apk <release-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

These commands inspect ZIP/app and native members and emit a deterministic zip with `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, licenses, and README. Android is marked `android-debug-signature`, `releaseSigned=false`, `runtimeVerified=false`; iOS is marked `unsigned-simulator`, `appleProvisioned=false`, `runtimeVerified=false`. `release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` verifies all seven archives and sidecars and writes `release-manifest.json` + `SHA256SUMS` with `taggedRelease=false` and `publishedRelease=false`. No tag or GitHub Release is created automatically. Optional C# ServerHost `service install|uninstall|status` commands implement systemd/launchd/SCM management; `service/` contains only `service/README.md` (no shell or PowerShell helper), nothing is installed automatically, and real service-manager runtime is not qualified by smoke. See `packaging/release/README.md` for archive details and limits.

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | Libraries, CLI, ServerHost, Desktop preview, and tools |
| `tests/` | Unit, loopback, and end-to-end test projects |
| `docs/en/`, `docs/zh-CN/` | Paired English and Chinese documentation |
| `scripts/ci/` | Repository checks, manifest validation, pinned native staging, build helpers |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `packaging/release/` | v1.0.0 portable archive pipeline (CLI/ServerHost/Desktop), mobile preview packaging, release index, smoke and unit tests |
| `packaging/windows-x64/` | PowerShell `smoke.ps1` source bundled into Windows archives (static bundle/native/checksum checks and loopback smoke) |
| `native/` | Native-binary provenance, license texts, and pinned manifest (no MsQuic binaries committed) |

## Contribution rules

- Work from your own worktree on a feature branch; do not edit another worktree or frozen evidence.
- Keep the solutions and filter in sync when adding or removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish library slices, wired paths, explicit opt-ins, not-wired components, and unsupported features. Do not claim a v1.0.0 release, complete six-platform delivery, anti-detection superiority, a production-qualified L3 client, or Relay delivery.
- Update both English and Chinese documentation for user-visible changes, and validate example configuration against the current schema before committing.
- Run the tree/docs/privacy/manifest checks plus the full Release build and test suite before committing. Run native-gated tests with the pinned runtime when touching transport or platform code.
- v1 has no legacy-carrier compatibility requirement; do not reintroduce TS1/HTTP-lane hosts, fallback ALPNs, or silent downgrades.

## Related pages

[Architecture](architecture.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)
