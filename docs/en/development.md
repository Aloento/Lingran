# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md) · [Install](install.md) · [Quick start](quick-start.md)

This page is for contributors and operators building from source. User-facing setup is in [Install and runtime requirements](install.md).

## Prerequisites

- **.NET SDK 11.0.101** pinned by `global.json` (target framework `net11.0`).
- **Python 3.10+** for MsQuic staging, documentation checks, and packaging helpers.
- **PowerShell 7** (`pwsh`) for the Windows x64 packaging wrapper.
- **MsQuic 2.6.5 OpenSSL** runtime staged by `scripts/ci/stage-msquic.py` for native-gated QUIC-STREAM/1 tests. Supported RIDs: `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64`; binaries are not committed. Linux needs `libssl3t64` and `libnuma1`. macOS dylibs are built from pinned sources by `.github/workflows/build-msquic-darwin.yml`. Android and iOS are source-build manifest entries; see [MsQuic provenance](../../native/msquic/PROVENANCE.md), [Android client](android-client.md), and [iOS client](ios-client.md).
- For the optional Linux L3 real-netns gate: a disposable Linux host with root, TUN, `iproute2`, `nftables`, conntrack, and `python3`. The script `scripts/v1/l3-linux-netns-test.sh` is root-only and never runs on Windows or macOS. See [QUIC-L3/1 host opt-in](l3-host.md).

## Build and test

Stage the pinned runtime for your RID and verify archive/member hashes (`--offline` supports a populated cache):

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=$msquic
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

On Linux x64 use `libmsquic.so.2`; on macOS use `libmsquic.dylib` for the host RID (`osx-arm64` or `osx-x64`):

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

- Native integration cases are environment-gated. Set `TSUBASHARP_MSQUIC_INTEGRATION=1` (as above) to include them; without a staged runtime the build is managed-only and native tests are skipped.
- `-p:MsQuicNativeDll` makes only the native-test projects self-contained for the host RID and copies the library beside the test assemblies. Relative paths resolve from the repository root. The staging helper verifies every archive/member against `native/msquic/manifest.json`.
- Native-gated cases are loopback tests. CI stages pinned runtimes on Windows x64 and Ubuntu 24.04 x64. The `macos-native` job runs `QuicStreams.Tests`, `CLI.Tests`, and selected ServerHost native groups on macOS 15 arm64 and Intel; H3 ServerHost/Cover native groups run on Windows/Ubuntu x64 only. CI cross-builds `win-arm64` and `linux-arm64` outputs without executing them.
- Independent platform gates (Linux L3 netns, macOS gateway kernel gate in `src/TsubasaSharp.L3.Hosts/README.md`, macOS client utun workflow) are not part of the main loopback matrix. These tests do not exercise remote nodes, lossy networks, mobile devices, or OpenWrt, and are not production qualification.
- A separate local active-probe baseline can be run with `./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json`. A baseline is not an anti-detection pass.

## Repository checks

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` verifies that the solutions and filter list exactly the tracked `*.csproj` files, with no retired project references or directories. The tree currently has **102 projects**: 95 in `TsubasaSharp.slnx` (51 source, 44 test) and 7 in the mobile solutions (5 source, 2 test).
- `check-docs.py` verifies that English and Chinese page sets match, that every local link resolves (including Markdown anchors), that both READMEs participate, and that each page pair has the same ordered heading-level structure, fenced-code block count, and table count. The tree currently has **19 paired pages**.
- `privacy-scan.py --tracked` scans tracked files for forbidden private/secret content and must report no findings.
- `stage-msquic.py --check-manifest` validates the pinned MsQuic artifact manifest without network access.

## CI and current evidence

- `.github/workflows/ci.yml` has **nine job definitions expanding to seventeen jobs**, covering repository checks, build/test on Windows/Ubuntu/macOS, native MsQuic legs, ARM64 cross-builds, Android and iOS previews, packaging for five desktop RIDs, and the aggregate release index.
- The last all-green hosted CI run recorded for `origin/main` is **52965820860 at commit `4c610085`** (all jobs, including iOS, privacy, macOS gates, and CodeQL).
- Local main **`d1094982`** is two merges ahead of `origin/main`: `54e15f4e` (Windows dual-stack L3 client + WinDivert gateway E2E gates) and `d1094982` (test-only UDP-FEC tail flake fix). Local docs/tree/privacy/build checks passed; **no hosted CI run is recorded for `d1094982`**.
- Mobile evidence: Android CI `52746219529` at `e7e0beae` (11/11 jobs; shared mobile core 106 managed + 4 native-gated = 110 tests) and iOS CI `52771984168` at `9db1e6a4` (12 jobs; unsigned simulator build, 55 managed tests). Neither has device runtime, signing/provisioning for iOS, VPN consent, Keystore, or store qualification.
- Packaging run `52912422508` at `00f51fe1` passed 17/17. Artifacts are unsigned portable archives and labeled mobile previews; there is no tagged GitHub Release, signed installer/package, or OS service.
- Platform L3 evidence and gaps are listed in [QUIC-L3/1 host opt-in](l3-host.md) and [Status and limits](status.md).

## Documentation workflow

Documentation lives in paired pages under `docs/en/` and `docs/zh-CN/` with matching relative paths. When adding or renaming a page, update its counterpart, the navigation links in `index.md` and the READMEs, and run `python scripts/ci/check-docs.py`. English and Chinese pages must keep the same section order, heading levels, code-block count, and table count, and all local anchors must resolve. Commands, JSON field names, error codes, ranges, and link counts must stay aligned. Put unresolved design notes in internal trackers, not public instructions; never claim v1 completion or an unproven hard requirement.

## Release packaging (v1.0.0 candidate)

The tracked pipeline lives under `packaging/release/` (`README.md` there). From a clean tracked checkout, build and smoke a desktop RID:

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/tsubasa-sharp-1.0.0-linux-x64 \
  --archive artifacts/release/tsubasa-sharp-1.0.0-linux-x64.tar.gz
```

`--rid` accepts `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64`, and `osx-arm64`. `build.py` checks version agreement, refuses dirty tracked trees unless `--allow-dirty`, stages and hash-verifies MsQuic, publishes CLI/ServerHost/Desktop, replaces runtime-pack MsQuic files with the pinned set, and collects licenses, config templates, SBOM/checksum manifests, and `smoke.py`. Outputs go to `artifacts/release/` (ignored by git): a bundle directory, a deterministic archive, and a `.sha256` sidecar. `smoke.py` checks checksums and manifest coverage, PE/ELF/Mach-O architecture, native pins, bundled licenses/SBOM, template schema, and (unless skipped) a real packaged loopback flow with synthetic PKI/tokens. Use `--expected-commit <sha>` in CI.

Mobile preview packaging is separate:

```bash
python packaging/release/package_mobile.py --kind android --apk <release-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

These commands inspect ZIP/app and native members and emit a deterministic zip with `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, licenses, and README. Android is marked `android-debug-signature`, `releaseSigned=false`, `runtimeVerified=false`; iOS is marked `unsigned-simulator`, `appleProvisioned=false`, `runtimeVerified=false`. `release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` verifies all seven archives and sidecars and writes `release-manifest.json` + `SHA256SUMS` with `taggedRelease=false` and `publishedRelease=false`. No tag or GitHub Release is created automatically. See `packaging/release/README.md` for archive details and limits.

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | Libraries, CLI, ServerHost, Desktop preview, and tools |
| `tests/` | Unit, loopback, and end-to-end test projects |
| `docs/en/`, `docs/zh-CN/` | Paired English and Chinese documentation |
| `scripts/ci/` | Repository checks, manifest validation, pinned native staging, build helpers |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `packaging/release/` | v1.0.0 portable archive pipeline, mobile preview packaging, release index, smoke and unit tests |
| `packaging/windows-x64/` | Compatibility wrapper for the Windows x64 archive builder and PowerShell smoke |
| `native/` | Native-binary provenance, license texts, pinned manifest (no binaries committed) |
| `tools/` | Desktop/app assets and helper tooling |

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