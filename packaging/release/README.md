# Portable release packaging (v1.0.0)

This directory is the reproducible distribution pipeline for the real v1.0.0 products:
the CLI, ServerHost and Desktop preview. It also packages the Android preview APK and the
unsigned iOS simulator app produced by the existing CI jobs. It does **not** create signed
installers, a device IPA, or a GitHub Release. Desktop archives additionally carry
`service/README.md`, which documents optional operating-system service management implemented
as the C# ServerHost `service install|uninstall|status` commands (systemd on Linux, launchd on
macOS, Service Control Manager on Windows). They are explained below and are not installed or
started by the archive; no shell or PowerShell helper is bundled.

## Asset matrix

| RID | Archive | Applications | Native runtime | Smoke |
| --- | --- | --- | --- | --- |
| `win-x64` | `lingran-1.0.0-win-x64.zip` | CLI, ServerHost, Desktop | pinned MsQuic 2.6.5 OpenSSL + Wintun 0.14.1 | Windows runner, full loopback |
| `linux-x64` | `lingran-1.0.0-linux-x64.tar.gz` | CLI, ServerHost, Desktop | pinned MsQuic 2.6.5 OpenSSL; system `libssl3t64`/`libnuma1` | Ubuntu x64 runner, full loopback |
| `linux-arm64` | `lingran-1.0.0-linux-arm64.tar.gz` | CLI, ServerHost, Desktop | pinned MsQuic 2.6.5 OpenSSL; system `libssl3t64`/`libnuma1` | Ubuntu arm64 runner, full loopback |
| `osx-x64` | `lingran-1.0.0-osx-x64.tar.gz` | CLI, ServerHost, Desktop | pinned self-built MsQuic 2.6.5 OpenSSL dylibs | macOS 15 Intel runner, full loopback |
| `osx-arm64` | `lingran-1.0.0-osx-arm64.tar.gz` | CLI, ServerHost, Desktop | pinned self-built MsQuic 2.6.5 OpenSSL dylibs | macOS 15 arm64 runner, full loopback |
| Android preview | `lingran-1.0.0-android-preview.zip` | debug-signed APK | pinned MsQuic 2.6.5 Android arm64/x86_64 libraries | CI build + APK static checks only; no device/emulator run |
| iOS simulator preview | `lingran-1.0.0-ios-simulator-unsigned.zip` | unsigned simulator `.app` + embedded `.appex` | statically linked pinned iOS simulator MsQuic 2.6.5 | CI managed tests/build/static checks only; no signing or runtime |

Every desktop archive has one top-level directory containing `cli/`, `server/`, `desktop/`,
`config/{server,client}.example.json`, `licenses/`, `README.md`, `smoke.py`, `manifest.json`,
`sbom.cdx.json` and `SHA256SUMS`. Windows archives additionally carry `smoke.ps1` for backward
compatibility. The manifest pins the exact commit, SDK, native inputs and every payload file.
`licenses/NuGet/INDEX.md` and `licenses/NuGet/<package-id>/<version>/` carry per-package license and
notice texts for every shipped NuGet package (including runtime packs); `manifest.json` lists these
under `licenses` and records one `nugetPackages` entry per package.

The server config template is rendered per platform with absolute deployment paths:
`/etc/lingran/{pki/server.pem,pki/server-key.pem,tokens}` on Linux/macOS and
`C:/ProgramData/Lingran/{pki/server.pem,pki/server-key.pem,tokens}` on Windows (the same roots
the service helper examples use). `README.md` inside the archive is rendered with those same
absolute paths for `token issue --store`, `check-config --config`, `serve --config` and the client
`--trust-root`. The config validator requires absolute paths, so the commands match the template
without a relative-path edit step.

The Desktop GUI is published and statically verified (executable format/architecture, runtime
deps/config presence, native pin) on every desktop RID, but the archive smoke does not launch a
GUI. Existing managed Desktop tests remain part of the test suites; no Desktop visual qualification
is claimed. Mobile archives are separate preview artifacts and never contain release signing.

## Build a desktop archive

Requirements: Python 3.10+, .NET SDK 11.0.101 (pinned by `global.json`), git, and network access
or a populated `tmp/native-supply-cache`. MsQuic staging is delegated to
`scripts/ci/stage-msquic.py`, which checks archive member hashes against
`native/msquic/manifest.json`.

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` accepts `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`. The build refuses a
dirty tracked tree unless `--allow-dirty` is passed for a local, non-redistributable trial; the
manifest records `source.dirty`. It checks `packaging/release/inputs.json` against
`Directory.Build.props` (`1.0.0`) and mobile display versions. Each app is published self-contained
with `DebugType=None`, `DebugSymbols=false`, `PublishReadyToRun=false`; old runtime-pack MsQuic
binaries are pruned before the pinned files are copied beside every app. No .NET runtime install is
needed on target machines. Linux still needs `libssl3t64` and `libnuma1` for the pinned Ubuntu
package; macOS dylibs target macOS 13.

Pre-staged native inputs can be supplied with `--native-dir <dir>` (where `stage-metadata.json`
from `stage-msquic.py` lives, or the exact pinned file names for a simple local DLL directory).
`--offline` restricts staging to the cache; `--archive` supplies a pre-downloaded archive or a
locally built source-build archive. `--dotnet <path>` selects the pinned SDK. Outputs are written
under `artifacts/release/` by default and are git-ignored. Failed builds retain `.work-<rid>/`.

## Server service management

Every desktop archive contains a `service/` directory selected by RID (listed in
`manifest.json` under `serviceAssets` and covered by `SHA256SUMS`):

| Platform | Files |
| --- | --- |
| `linux-x64`, `linux-arm64` | `README.md` (C# ServerHost `service` systemd commands: install/uninstall/status/dry-run) |
| `osx-x64`, `osx-arm64` | `README.md` (C# ServerHost `service` launchd commands: install/uninstall/status/dry-run) |
| `win-x64` | `README.md` (C# ServerHost `service` SCM commands: install/uninstall/status/dry-run) |

Service management is implemented entirely in C# in `ServerHost` (`ServerServiceDefinition.cs`,
`ServerServiceInstallers.cs`, `ServerServiceCommandLine.cs`): Linux systemd via `systemctl`, macOS
launchd via `launchctl`/`plutil`/`chown`, and Windows SCM via `sc.exe`. Commands invoke the
existing managed `L3ProcessCommandRunner` with explicit argument vectors, check exit codes and read
back written files and service state. Linux install detects an already-active unit and explicitly
restarts it so the new definition takes effect; an inactive unit is enabled and started. macOS
install verifies a loaded job is booted out before replacing the plist, then bootstraps, enables and
verifies loaded state. Windows install refuses an existing service, registers automatic startup and
failure recovery, optionally starts it and verifies `RUNNING` with `sc.exe query`. Uninstall is
fail-closed on all three platforms: if stop/unload fails or readback shows the service still running,
the unit/plist/service definition is kept and the command returns nonzero. `service install
--dry-run` renders the systemd unit, launchd plist or Windows registration preview without touching
the host or requiring elevation.

On Windows the same binary keeps the native C# SCM launcher mode (`WindowsServiceHost.cs`):
`--windows-service <name>` and `--windows-service-log <absolute file>` before `serve` report SCM
states, map stop/shutdown controls to the host cancellation token, and fail closed with
`windows_service_unavailable` (Win32 1063) outside the SCM. Defaults are `root`/`LocalSystem`
service accounts (use `--user`/`--group` on Linux/macOS for a dedicated account), the archive
directory is referenced in place (no copy) and no users, groups, configuration, certificates, tokens
or firewall rules are created. No shell or PowerShell helper script is generated or shipped.
`service/README.md` is the only `service/` asset (listed in the manifest under `serviceAssets` and
covered by `SHA256SUMS`). `smoke.py` validates the manifest/README and ServerHost service help, and
C# unit tests in `tests/Lingran.ServerHost.Tests/ServerServiceManagerTests.cs` cover renderers
and success/failure/restart/readback lifecycle with a fake process runner and filesystem. Real
systemd, launchd or SCM installation, privilege elevation and runtime are not executed by CI or
claimed qualified; no real service is installed, loaded, started, stopped or uninstalled by smoke.

## Verify an archive

`packaging/release/smoke.py` is copied into every desktop archive and needs only the Python
standard library. From the extracted folder run `python smoke.py`. It checks:

- every file is covered by `SHA256SUMS`, and manifest payload hashes/sizes, `fileCount` and
  `totalBytes` match;
- source commit/cleanliness and optional `--expected-commit`;
- PE/ELF/Mach-O format and architecture of all apphosts and native libraries, pinned MsQuic
  hashes, Wintun 0.14.1 on Windows, bundled NuGet license texts, config-template schema and
  CycloneDX 1.5 SBOM refs; every NuGet SBOM component must have a non-`NOASSERTION` license
  assertion plus existing `lingran:licenseFiles` and `lingran:licenseNotice` paths;
- when `--archive` is supplied, the archive SHA-256 sidecar, member set/contents, and Unix
  executable modes;
- packaged CLI `help`, ServerHost `--help`, plain `cli check-config` against
  `config/client.example.json`, and real packaged `ServerHost check-config` against a temporary
  copy of `config/server.example.json` whose documented deployment root is relocated to a
  temporary directory with synthetic PKI and an issued token store (asserted accepted with
  `carrier: QUIC-STREAM/1`);
- unless `--skip-loopback`, a temporary synthetic CA/leaf (pure Python DER/RSA), ServerHost token
  issuance, ephemeral listener ports, and a real packaged `ServerHost` + `lingran` loopback flow:
  SOCKS5 -> QUIC-STREAM/1 -> TCP echo of 8193 bytes, with token-leak checks and cleanup. It uses no
  external network, no real credentials and no root/TUN privileges. Windows PKI file ACLs are
  replaced with an exact DACL for the current token user, SYSTEM and Administrators (using the
  current Windows token SID, independent of `USERDOMAIN`/`USERNAME`) and read back before use;
  Unix files are chmod 600.

`--skip-run` performs static/archive/format checks only for a cross-built bundle; it does not
replace the native runner smoke. `--skip-loopback` skips only the loopback flow.

## Mobile preview artifacts

```bash
python packaging/release/package_mobile.py --kind android --apk <debug-signed-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

The Android zip contains the APK copied as `apk/lingran-1.0.0-android-debugsigned.apk`;
the script validates ZIP integrity and pinned `lib/arm64-v8a/libmsquic.so` /
`lib/x86_64/libmsquic.so` member hashes. The manifest and SBOM explicitly record
`signing.kind=android-debug-signature`, `releaseSigned=false`, `playUploadReady=false`, and
`runtimeVerified=false`. Existing CI APK checks (signature, 16 KB alignment, badging and managed
runtime entries) still run first.

The iOS zip contains the CI-built unsigned `iossimulator-arm64` `.app` with its embedded
packet-tunnel `.appex`; main/appex executables keep executable mode. The manifest records
`signing.kind=unsigned-simulator`, `releaseSigned=false`, `appleProvisioned=false`,
`runtimeVerified=false`. There is no signed IPA, device archive, App Store upload or runtime launch.

## Aggregate index and CI

`release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` requires all seven assets
and sidecars, verifies sidecars and each embedded manifest (commit, clean source, RID/kind, mobile
signing flags), copies top-level `LICENSE`/`THIRD-PARTY-NOTICES.md`, and writes
`release-manifest.json` plus `SHA256SUMS`. It marks `taggedRelease=false` and
`publishedRelease=false`: creating a tag or GitHub Release remains a maintainer action.

CI job `packaging` is a five-entry matrix (`windows-latest`, `ubuntu-24.04`, `ubuntu-24.04-arm`,
`macos-15`, `macos-15-intel`). Each entry builds its RID, runs the full native smoke and uploads
archive + sidecar. The existing `android-build` and `ios-build` jobs package and upload their
preview artifacts after their existing checks. `release-index` waits for all three and uploads the
aggregate index. Nothing is signed or published automatically.

## v1.0.0 release gate checklist (as of 2027-01-01)

Status: **v1.0.0 is a packaging candidate, not a release.** This checklist was evaluated on the rebuilt docs worktree on current main `0c9c17c0` (which advances `2beaf5b5` with T1/TLS-TCP and portable TLS 1.3, the T2 FastTCP experiment, StreamCore Fate/Brutal/BBR rate control and bounded outbound queues, FairBench phase 2, L3 downstream PMTU synthesis and A1 standard/PMTU E2E passes, Desktop UI round 2, LegacyV0 default BBR and QuicLook/http3Exit hardening). Repository/doc/privacy/manifest/packaging-unit checks were re-run on this branch; delivery-commit test counts, allocation observations and the recorded local full Release build (0 warnings/0 errors) are from those commits and were not re-run by this documentation pass. The only local archive evidence embedded here is the earlier-wave win-x64 build at source commit `b9d79597`; no archive for current main `0c9c17c0` is embedded or was rebuilt in this pass. Older CI runs and report figures are historical unless explicitly dated to this tree.

| Gate | State | Evidence or remaining work |
| --- | --- | --- |
| Version and metadata | Met for candidate | `inputs.json` pins `1.0.0` and agrees with `Directory.Build.props`; manifests record source commit, SDK, native inputs and payload hashes. |
| Deterministic unsigned desktop archives | Implemented; earlier-wave win-x64 verified, current-main rebuild reported separately | `build.py` supports win-x64, linux-x64, linux-arm64, osx-x64 and osx-arm64. Earlier-wave clean `b9d79597` (base tree before the 2027-01-01 mobile fix port and later optimization commits; the archive manifest records `b9d79597`) produced `lingran-1.0.0-win-x64.zip` (189,274,955 bytes, SHA-256 `1fef4e49ca09982c43f63f2c588ad7231e6c8639c730015b86a1b174e5f51389`, 1,243 payload files) and `smoke.py --expected-commit` passed. No win-x64 archive for current main `0c9c17c0` or `2beaf5b5` is embedded in this docs commit and this pass did not rebuild one; v1.0.0 remains a non-final candidate. The other four desktop RIDs, Android/iOS previews and `release-index` were not rebuilt locally on this main; hosted run 52912422508 at 00f51fe1 predates later StreamCoreV1/LUC/1/UDP, FairBench and optimization work. |
| Repository and unit guards | Met on this docs worktree | Packaging unit tests 16/16; `check-v1-tree.py` 115 projects (108 in `Lingran.slnx` = 56 source/52 test, plus 7 mobile = 5 source/2 test; 61 source/54 test total); `check-docs.py` 23 paired pages plus 17 checker self-tests; `privacy-scan.py --tracked` 0 findings (1,815 tracked files, 1,780 text files on the `0c9c17c0` docs worktree); `stage-msquic.py --check-manifest` ok. Recorded full local Release build at `0c9c17c0`: 0 warnings/0 errors (not a full test suite). Delivery-commit focused results recorded in `docs/en/status.md`: T1 25 focused fake-transport tests plus portable-TLS/fallback tests and an unshaped Windows loopback product smoke; FastTCP 29-test Release suite (experimental prototype, not a product default; T1 remains the current preferred candidate; elevated/driver transparent OS TCP interception, real-network fairness/tail-latency/stability and anti-detection are not yet measured); StreamCore RateControlTests 21/21, engine 80/81 at the rate-control branch (one shared-host throughput smoke failed in the full run and passed alone), carrier 46/46, blackbox 32/32, security 71 passed/13 skipped; FairBench phase-2 local cross-check with no gate pass; L3 A1 standard/PMTU E2E and downstream PMTU synthesis; Desktop.Tests 98/98; LUC/1 36/36; C1 offline 85 tests OK/3 skipped. These were not re-run by this documentation pass. |
| `check-config` and packaged loopback smoke | Met for earlier-wave local win-x64 (b9d79597); no current-main archive | Archive smoke at `b9d79597` validates `SHA256SUMS`, manifest, native pins, licenses, SBOM, config templates, archive sidecar/members, CLI help, ServerHost help and service help, client-template `check-config`, rendered `server.example.json` `check-config`, and a packaged SOCKS5 -> QUIC-STREAM/1 -> ServerHost -> TCP loopback (8,193 bytes exact echo, clean close, token absent from output). |
| SBOM, licenses and compliance sign-off | Generated and statically checked for earlier-wave win-x64; legal sign-off not met | Earlier-wave `b9d79597` local win-x64 bundle: 77 license entries, 28 NuGet package records, SBOM with 76 components and 0 missing/`NOASSERTION` licenses; no archive or SBOM figures are assumed for `0c9c17c0`, and a final clean-commit rebuild is still required. A release owner must still review LGPL-2.1-only obligations (including VpnHood packages), WinDivert distribution approval and the final third-party compliance posture; this is not legal advice. |
| Hosted CI at current main | Not met | No hosted CI run is recorded for current main `0c9c17c0` (or its predecessors `2beaf5b5`/`8f417775`/`1dc36de7`/`b9d79597`); there is also no full local test-suite or native-MsQuic snapshot for `0c9c17c0` (the recorded local full Release build 0 warnings/0 errors is not a test-suite result). The last all-green recorded `origin/main` run is 52965820860 at `4c610085`, which predates legacy removal. Only the repository checks re-run on this docs worktree and the delivery-commit tests recorded in the status page are current-tree evidence. |
| Release signing and installers | Not met | No Authenticode, Apple notarization/Developer ID, Android release signing or iOS signing/provisioning exists; no MSI/DEB/RPM/PKG, desktop app bundle, auto-update channel or store upload is produced. Only unsigned portable archives and clearly labeled Android debug-signed / unsigned iOS simulator previews exist. |
| OS service qualification | Not met | Generic C# ServerHost `service install|uninstall|status` commands for systemd, launchd and Windows SCM, plus the macOS L3 LaunchDaemon helper, exist. Coverage is fake-runner/filesystem tests, static archive smoke and the guarded macOS launchd lifecycle gate; real service-manager installation/runtime is not qualified, archives install nothing automatically and there is no signed service package. |
| Mobile release | Not met (fixes recorded, runtime unverified) | Android and iOS are build/preview only: no device or emulator runtime qualification, VPN consent/Keystore/DNS proxy verification, iOS provisioning, App Group runtime or store delivery. The 2027-01-01 mobile fix port on main `8f417775` fixes the Android manifest `<property>` declaration, the iOS `CFBundleExecutable` placeholder in both plists, the `IosTunnelBypassGuard` capture mapping and `StartTunnel` cancellation; recorded local Windows checks are Mobile.Core 110 passed/4 native-gated skipped, iOS 58/58, a direct Android Release build and static `aapt2` manifest checks. These are managed/static host checks only, not device or simulator evidence. Mobile preview zips do not use the desktop NuGet license bundle and still need a separate mobile NuGet/license compliance pass. |
| Desktop native UI acceptance | Not met | Recorded local Windows checks are Desktop.Tests **98 passed/0 failed/0 skipped** in Release and Desktop Release build 0 warnings/0 errors for the Fluent 2 command bar, runtime loading options, activity log (last 200 sanitized entries), snapshot diagnostics/capability boundary and round-2 manual High contrast theme, session-scoped Reduce motion toggle, Refresh action and page headers. Headless Avalonia.Headless + Skia 1360×880 frames cover several themes/pages, but are not real-window, DPI/font-scaling, multi-monitor, IME or screen-reader evidence. The CUA native window walkthrough was blocked by approval timeout/unavailable application approval in the delegated environment; the native acceptance checklist in `src/Lingran.Desktop/README.md` remains pending a human/root-agent desktop session. Earlier headless renders and native walkthroughs predate these surfaces and are not evidence; a live outbound QUIC-STREAM/1 connection was not verified on the local Windows 10 host. |
| Performance and anti-detection hard requirements | Not met | No gate-eligible evidence for beating VLESS in TCP mode or Hysteria2 in fair UDP mode; no Tsubasa parity qualification; anti-detection evaluation has not passed. `u2Look` is about 2x slower than native MsQuic on large loopback transfers; StreamCoreV1 is opt-in in ServerHost/CLI but has no A1 or public-network result (its FEC block recycling and synchronous send fast path cut loopback managed allocation from 3.293 to 0.215–0.244 GB/GiB with overlapping A/B throughput medians, and no Linux re-run was done on that branch); thin-QUIC receive pooling/send-slot reuse cut loopback allocation from about 2.1 GiB to 49–111 MiB per GiB with throughput/CPU inside host noise; LUC/1 is simulator/local-loopback only and not product-wired (managed batch-I/O audit: 36/36 tests, allocation ~361 to 15.7–20.3 MB/GB, no AEAD median goodput gain, bilingual fair measurement plan unexecuted). The C1 harness rebuild audit is offline-only: 85 tests OK (skipped=3), retry-artifact isolation and pre-capture schedule validation fixes, non-gate example manifest, dead H5 workflow removed; no C1 capture, lead approval, custodian operation, LightGBM training, R1/R2 or package evaluation was run and H1–H6 remain unbound. Windows client -> Windows server same-topology, real-host macOS compact full-tunnel, DNS takeover, OS-wide kill switch and WinDivert LGPL approval remain open. Main `0c9c17c0` adds recorded T1/TLS-TCP unshaped smoke (357.156 Mbps, not a gate result), Xray VLESS/REALITY unshaped validation (974.145 Mbps), FairBench phase-2 local Windows cross-check (thin-QUIC CUBIC vs Hysteria2: 76.77 vs 78.74, 77.63 vs 75.37 and 4.60 vs 79.22 Mbps at 1% forward loss; no strict win, clear lossy-cell failure), StreamCore Fate/Brutal/BBR local weak-net raw-engine results and bounded outbound queues (no A1/public-network or full TLS product-stack result), and L3 A1 standard/PMTU E2E passes with downstream PMTU synthesis. Limits: A1 StreamCoreV1 product-stack validation remains pending; Windows/macOS privileged L3 paths were not re-verified by the Linux A1 runs; `tcp-netem` is unit-tested only and no shaped T1/VLESS/REALITY Linux run exists; the C1 audit remains offline with no capture, approval, model or R1/R2 run. |
| Tag and publish | Not met | There is no `v1.0.0` git tag or published GitHub Release. `release_index.py` writes `taggedRelease=false` and `publishedRelease=false`; creating a tag or release plus release-owner approval remains a maintainer action. |
| Evidence retention | Not met | Earlier `tmp/v1.0.0-run` reports and frozen bundles were lost in the local disk-full rebuild and are absent from this checkout. The earlier-wave archive built for this checklist is untracked under `artifacts/release/`; no win-x64 archive for current main `0c9c17c0` or `2beaf5b5` is embedded in this docs commit and this pass did not rebuild one. Before any release the archive must be rebuilt from the final clean approved commit, retained durably, and bound to that commit's hosted CI result. |

## Reproducibility and limits

Manifest, SBOM and checksums use sorted JSON keys/lists, LF line endings and no timestamps. ZIP
entries are sorted, use the fixed 1980-01-01 timestamp and fixed Unix mode; tar.gz entries use
sorted names, uid/gid 0, empty owner names, mtime 0 and deterministic executable modes (0755 for
apphosts/native libraries, 0644 otherwise). `.gitattributes` checks `packaging/release/**` out as LF,
and the builder normalizes every copied repository text input and generated README/JSON/SHA256SUMS
to LF, so a fresh checkout with `core.autocrlf=true` yields the same logical bundle inputs. The
vendored SPDX texts are also normalized to LF. Original NuGet package license/notice files are copied
verbatim from the restored package cache. Identical staged inputs produce identical archive bytes on
the same Python/zlib runtime; compiled assemblies and cross-host archives are not claimed
bit-identical. `manifest.json` always records the actual commit, SDK, staged native inputs and file
hashes.

## Third-party license bundle and compliance

For every NuGet package referenced by the three apps' `deps.json` (including runtime packs),
`assemble.py` reads the restored `.nuspec` and copies its license file and top-level license/notice
files into `licenses/NuGet/<lowercase-id>/<version>/`. For SPDX-expression packages it also copies
the canonical SPDX text for each identifier from `packaging/release/spdx/` (currently `MIT` and
`LGPL-2.1-only`; `spdx/README.md` records sources and hashes) and writes a deterministic `NOTICE.txt`
with package id, version, authors, copyright, license declaration and URLs. Missing package metadata,
a missing declared license file, or a missing vendored SPDX identifier fails the build rather than
emitting an incomplete archive. The Avalonia.Angle.Windows.Natives package uses a file-based
`LICENSE`; it is bundled and represented in the SBOM as a `license.name` referencing that file plus
`lingran:licenseFile`/`lingran:licenseFiles` properties, never `NOASSERTION`. `licenses/NuGet/INDEX.md`
maps every package to its texts. The generated desktop archives include the four `LGPL-2.1-only`
VpnHood package notices and the MIT texts; the release owner must still review the compliance
posture (including LGPL obligations) before any public or tagged distribution. This is not legal
advice.

Not delivered by this pipeline: Authenticode/notarization/Apple/Google credentials, signed MSI/DEB/
RPM/PKG, desktop app bundles, signed installers, auto-update channels, store uploads, Android/iOS
device runtime qualification, TUN/root privilege qualification, production qualification, or a
release-owner compliance sign-off. Service management is provided by unsigned C# ServerHost commands
plus a `service/README.md`; only that README is bundled (no shell or PowerShell helper), nothing is
installed or started automatically, and real service-manager installation and runtime are operator
actions not exercised or qualified by archive smoke or CI. `packaging/windows-x64/`
holds the PowerShell `smoke.ps1` script carried by Windows archives; the only archive builder is
`packaging/release/build.py`. Android/iOS preview archives remain
preview-labeled and do not use the desktop `licenses/NuGet` bundle; do not promote them to release
artifacts without a separate mobile license/compliance pass.
