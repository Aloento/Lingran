# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md) · [Install](install.md) · [Quick start](quick-start.md)

This page is for contributors and operators building from source. User-facing setup is in [Install and runtime requirements](install.md).

## Prerequisites

- **.NET SDK 11.0.101** pinned by `global.json` (target framework `net11.0`).
- **Python 3.10+** for MsQuic staging, documentation checks and packaging helpers.
- **PowerShell 7** (`pwsh`) for the optional Windows `smoke.ps1`; cross-platform `smoke.py` uses Python.
- **MsQuic 2.6.5 OpenSSL** runtime staged by `scripts/ci/stage-msquic.py` for native-gated cover/L3 tests. Supported RIDs: `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64`; binaries are not committed. Linux needs `libssl3t64` and `libnuma1`. macOS dylibs are built from pinned sources by `.github/workflows/build-msquic-darwin.yml`. Android/iOS are source-build manifest entries; see [MsQuic provenance](../legal/msquic-PROVENANCE.md), [Android client](android-client.md) and [iOS client](ios-client.md).
- For optional Linux L3 netns gates: a disposable Linux host with root, TUN, `iproute2`, `nftables`, conntrack and `python3`. `scripts/v1/l3-linux-netns-test.sh` is root-only and never runs on Windows/macOS. See [QUIC-L3/1 host opt-in](l3-host.md).

## Build and native tests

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

`-p:MsQuicNativeDll` makes only the native-test projects self-contained for the current host RID (or an explicitly supplied RID) and copies the library beside the test assembly. Relative paths resolve from the repository root. Without it, the build is managed-only and native tests are skipped. The helper verifies archives and members against `native/msquic/manifest.json`. Staging creates macOS aliases `libmsquic.2.dylib`/`libmsquic.2.6.5.dylib`; `libmsquic.dylib` is the name `System.Net.Quic` loads. Native-gated cases are loopback tests on Windows x64/Ubuntu 24.04 x64 and selected macOS legs; ARM64 is cross-built without native execution. They do not prove remote-node, lossy-network, mobile or production behavior. StreamCoreV1/T1 focused tests include real portable-TLS fallback and same-port dual-listener cases; TLS 1.3 platform gates still skip where the OS lacks TLS 1.3. Skipped tests are not passes.

This tree has **112 projects** across two solutions: 105 in `Lingran.slnx` (54 source, 51 test) and 7 in `Lingran.Mobile.slnx` (5 source, 2 test), 59 source and 53 test in total. Dated test-suite and CI snapshots are recorded in [Status and limits](status.md); no full-suite or hosted-CI run is claimed for current main `92bc6f96` by this documentation pass.

## Repository checks

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python -m unittest scripts/ci/test_check_docs.py -v
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` verifies that solutions/filter exactly match tracked `*.csproj` files and rejects retired project references/directories. Current result: **112 projects**.
- `check-docs.py` verifies English/Chinese page sets match, both READMEs participate, local inline/HTML/reference links and anchors resolve, and each page pair has the same ordered heading-level structure, fenced-code language sequence, table shapes (rows/cells), link count and reference-definition count. It rejects unclosed fences, malformed table rows and over-escaped Windows paths. Current tree: **29 paired pages**; checker self-tests: 17.
- `privacy-scan.py --tracked` scans tracked files for forbidden private/secret content and must report no findings.
- `stage-msquic.py --check-manifest` validates the pinned MsQuic artifact manifest without network access.
- Packaging unit tests: `python -m unittest discover -s packaging/release -p 'test_*.py' -v` records 20/20 on the 2027-01-02 audit branch (16 existing checks plus 4 guards for the converged StreamCoreV1 template/smoke/wrapper). `git diff --check` guards whitespace.

## Current verification status

Repository checks on the 2027-01-02 audit worktree (base main `92bc6f96`) are current. Product builds/tests and measurements below are delivery-commit records, not reruns by this pass unless stated:

- T1/TLS-TCP and portable TLS were recorded on main: local Windows portable-TLS SOCKS5 E2E 42/42, Config 344/344, A1 TlsTcp 42/42, A1 T1-vs-Xray 24/24 valid/exact, and unshaped in-process loopback 1176.4 Mbps single-flow/1311.9 Mbps four-flow. These are not shaped-WAN or gate results. See [TLS 1.3 and T1/TLS-TCP](tls-tcp.md).
- StreamCoreV1 real fallback/dual-listener and ClientHost failover race fixes are main commits `e54e2a35` and `1159bf3f`. Main `7d09261f` (with offload evidence `22b3286b`) adds the Linux shared UDP batch fast path and opt-in GSO/GRO offload: recorded focused results are StreamCore 95 passed, Carrier 53 passed, StreamCore CLI tests 8 passed and ServerHost 206 passed. A1 Linux 2027-01-01 executed the connected engine's `sendmmsg`/`recvmmsg` + opt-in `UDP_SEGMENT`/`UDP_GRO` path: `BatchGsoSendmsgCalls`/`BatchGroDatagrams` were non-zero and 16/64 Mbps short loopback samples were exact (not a performance gate; shared-listener offload end-to-end and full quiet-window matrix remain open). See [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md). Current main's wire-v3 (compact 27-byte header, 8-byte derived tag), 1412-byte symbols and default shared batch receive have no hosted-CI or gate-eligible A1 run at `92bc6f96`; branch-level weak-network candidates in ignored `tmp/v1.0.0-run` status/report files are not current-main evidence, and no gate pass is claimed.
- FairBench main `6cfde9c5` adds a generic runner adapter, non-runnable T2 schema templates (Linux x64/Windows amd64) and Linux x64 baseline templates; main `6b957a94` adds runner-owned shaping metadata (`shaping`, explicit cpuAccounting/kernelSoftirqCpuExcluded, no double shaping) and records FairBench tests 20/20 passed. No T2 executable slice or Linux x64 benchmark was run; the local adapter smoke used a dummy SOCKS5 runner only, and a second scratch runner validated metadata mechanics only. No T2 or gate result is claimed.
- L3 real Linux PMTU run on 2027-01-01 at `d882324f` passed unchanged script roles, IPv4/IPv6 target EMSGSIZE and cleanup on a generic x86_64 host; TCP/UDP-only nft isolation, Windows-to-Windows topology and macOS full-tunnel remain open. See [L3 host](l3-host.md).
- T2 FastTCP records a 66-test Release suite, deterministic simulation and Linux netns TUN takeover/port-filter tests; Windows real capture was blocked by Win32 error 5 on a non-elevated host. The default profile remains StreamCoreV1 → T1 (two tiers). The `v1/integration-3tier` branch wires an explicit opt-in three-tier StreamCoreV1 → FastTCP → T1 chain (`fastTcpFallback=true` plus a dedicated raw port), but FastTCP stays off by default and must pass the same-field elimination line before promotion.
- Mobile recorded local Windows checks: Mobile.Core 110 managed passed/4 native-gated skipped and iOS 58/58; Android/iOS device runtime, signing/provisioning/VPN consent/Keystore are unverified. See [Android client](android-client.md) and [iOS client](ios-client.md).
- Evidence from the pre-2027-01-02 `tmp/v1.0.0-run` reports/frozen archives was lost in the disk-full rebuild and was not recovered. Newer ignored `tmp/v1.0.0-run` report/status files exist again for in-progress branch work (2027-01-02) but are branch-local and not current-main or release evidence.

## Release packaging

The tracked pipeline lives under `packaging/release/` (see [packaging/release](../../packaging/release/README.md)). From a clean tracked checkout, build and smoke a desktop RID:

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py --bundle artifacts/release/lingran-1.0.0-linux-x64 --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` accepts `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64` and `osx-arm64`. `build.py` checks version agreement, refuses dirty tracked trees unless `--allow-dirty`, stages/hash-verifies MsQuic, publishes CLI/ServerHost/Desktop, replaces runtime-pack MsQuic files with the pinned set, and collects licenses, templates, SBOM/checksum manifests and `smoke.py`. Outputs are ignored under `artifacts/`: bundle, deterministic archive and `.sha256` sidecar. `smoke.py` checks checksums, manifest coverage, PE/ELF/Mach-O architecture, native pins, bundled licenses/SBOM, template schema and (unless skipped) a packaged loopback flow with synthetic PKI/tokens over the default StreamCoreV1 template and a same-port T1/TLS-TCP fallback, reading the ServerHost `streamcore:` or `tcp-fallback:` port line rather than a fixed legacy string. Use `--expected-commit <sha>` in CI. `--archive <nupkg>` / `--native-dir <dir>` provide controlled offline inputs; do not edit the generated bundle after manifest/checksum assembly.

- **Packaging status (release-audit branch `5671bd3f`, 2027-01-02):** the checked `packaging/release/smoke.py`, `release_index.py`, templates, bundle README and the Windows `smoke.ps1` wrapper now match the converged StreamCoreV1 + T1/TLS-TCP fallback; the retired `carrier: QUIC-STREAM/1` and removed window/congestion-control fields are no longer expected or used. On that clean commit, `build.py --rid win-x64 --output-dir artifacts/release` and the full archive `smoke.py` passed locally on Windows (manifest, native pins, licenses, SBOM, templates, and packaged loopback SOCKS5 → StreamCoreV1 → TCP echo of 8193 bytes). That is local branch evidence only, not hosted-CI or final-release qualification: the other four desktop RIDs, `release_index.py` across all seven archives, mobile packaging, hosted `ci.yml` at current main `92bc6f96`, and final tag/Release approval remain open. Earlier archives at older commits are historical and not current-main evidence. Follow-up branch edits refresh the four Android/iOS MsQuic source-build pins after the `ad018742` prefix rename (Android staging verifies locally; iOS and hosted rerun pending) and make the >1 Gbps loopback smoke Windows-only; no hosted CI run was triggered by this branch.

Mobile preview packaging is separate and preserves explicit labels: `package_mobile.py --kind android --apk <release-apk>` or `--kind ios-simulator --app <unsigned .app>`. It inspects members and emits a deterministic zip with `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, licenses and README. Android is marked `android-debug-signature`, `releaseSigned=false`, `runtimeVerified=false`; iOS is `unsigned-simulator`, `appleProvisioned=false`, `runtimeVerified=false`. `release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` verifies all seven archives/sidecars and writes `release-manifest.json` + `SHA256SUMS` with `taggedRelease=false` and `publishedRelease=false`; it never creates a tag or Release. Optional C# ServerHost `service` commands are documented in `service/README.md`, are not auto-installed and are not runtime-qualified by smoke. The Windows wrapper `packaging/windows-x64/smoke.ps1` requires PowerShell 7 and Python 3.10+ and forwards to the bundled `smoke.py`; it is not an independent implementation.

## Documentation workflow

Documentation lives in paired pages under `docs/en/` and `docs/zh-CN/` with matching relative paths. When adding or renaming a page, update its counterpart, navigation links in `index.md` and both READMEs, then run `check-docs.py`. English and Chinese pages must keep the same section order, heading levels, fenced-code language sequence, table shapes, link counts and reference definitions, and all local links/anchors must resolve. Commands, JSON field names, error codes, ranges and link counts must stay aligned. Documentation-only policy: only root READMEs and `docs/**/*.md` markdown may change in this pass; do not edit scripts or add `.py`/`.sh` helpers. Put unresolved design notes in internal trackers, not public instructions; never claim v1 completion or an unproven hard requirement. Third-party provenance moved to [docs/legal](../legal/native-PROVENANCE.md); link those paths, not retired `native/msquic/PROVENANCE.md` labels.

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | Libraries, CLI, ServerHost, Desktop preview and tools (112-project tree includes 59 source projects across two solutions) |
| `tests/` | Unit, loopback and end-to-end test projects (53 test projects) |
| `docs/en/`, `docs/zh-CN/` | Paired English and Chinese documentation (29 pairs) |
| `docs/legal/` | Third-party notices and provenance (`MsQuic-*`, `msquic-PROVENANCE.md`, `native-PROVENANCE.md`) |
| `scripts/ci/`, `scripts/v1/` | Repository checks, manifest validation/staging, privacy scan and acceptance probes; not modified by docs passes |
| `packaging/release/`, `packaging/windows-x64/` | Portable archive, mobile preview, release index, smoke and unit tests |
| `native/` | Native-binary provenance, license texts and pinned manifest (no MsQuic binaries committed) |

## Contribution rules

- Work from your own worktree on a feature branch; do not edit another worktree or frozen evidence.
- Keep solutions and filter in sync when adding/removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish library slices, wired paths, explicit opt-ins, not-wired components and unsupported features. Do not claim a v1.0.0 release, complete six-platform delivery, anti-detection superiority, a production-qualified L3 client or Relay delivery.
- Update both English and Chinese documentation for user-visible changes, and validate example configuration against the current schema before committing.
- Run tree/docs/privacy/manifest checks plus the full Release build and test suite before committing; run native-gated tests with the pinned runtime when touching transport/platform code.
- Each carrier has one capacity authority; do not introduce an upper-layer constant-rate pump bypassing congestion control. v1 has no legacy-carrier compatibility requirement: do not reintroduce LegacyV0/QUIC-FEC/thin-QUIC/LUC fallback ALPNs or silent downgrades.
- Third-party binary policy: MsQuic license/provenance stays under docs/legal; official WinDivert 2.2.2 (LGPLv3/GPLv2) may be distributed after notices/source-offer obligations are added. Never commit upstream Tsubasa binaries or copied protocol source.

## Related pages

[Architecture](architecture.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)
