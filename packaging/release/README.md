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
`sbom.cdx.json` and `SHA256SUMS`. Windows archives additionally carry `smoke.ps1`, a thin
PowerShell 7 wrapper that forwards to `smoke.py` and therefore still requires Python 3.10+. The manifest pins the exact commit, SDK, native inputs and every payload file.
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

Both packaged templates explicitly state `quicStream.profile: "streamCoreV1"` and `quicStream.tcpFallback: true`, and neither contains a `fastTcpRaw` block, so the third FastTCP tier remains off unless an operator adds an explicit raw configuration. The server example keeps its existing certificate, token-store, listener and allowlist fields; the client example keeps its existing proxy, node, pool and policy fields.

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
  `carrier: StreamCoreV1`);
- unless `--skip-loopback`, a temporary synthetic CA/leaf (pure Python DER/RSA), ServerHost token
  issuance, ephemeral listener ports, and a real packaged `ServerHost` + `lingran` loopback flow:
  SOCKS5 -> StreamCoreV1 -> TCP echo of 8193 bytes, using the packaged default StreamCoreV1
  template with same-port T1/TLS-TCP fallback, waiting for `carrier: StreamCoreV1`,
  `profile: streamCoreV1`, `alpn=ts1-streamcore/1` and `tls=TLS 1.3`, and parsing the ServerHost
  `streamcore:` or `tcp-fallback:` port line (not a fixed legacy carrier string), with token-leak
  checks and cleanup. It uses no external network, no real credentials and no root/TUN privileges.
  Windows PKI file ACLs are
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

## v1.0.0 release gate checklist (as of 2027-01-02)

Status: **v1.0.0 is a packaging candidate, not a release.** Evaluated against main `e5dfbe80` and the `v1/agent/release-prep` cleanup branch. See the bilingual [release notes](../../docs/en/release-notes.md) and [release checklist](../../docs/en/release-checklist.md) for candidate scope, compatibility and the full gate matrix.

| Gate | State | Evidence or remaining work |
| --- | --- | --- |
| Version and metadata | Met for candidate | `inputs.json`, `Directory.Build.props`, `global.json` and mobile display versions agree on 1.0.0 / SDK 11.0.101. No `v1.0.0` tag or Release exists. |
| Repository guards | Met on release-prep | `check-v1-tree.py` 112 projects; `check-docs.py` 33 paired pages; checker self-tests 17 passed; packaging unit tests 20/20; `privacy-scan.py --tracked` 0 findings; pinned MsQuic manifest accepts 10 targets; `git diff --check` clean. Exact run counts are in the release-prep audit report. |
| Local win-x64 archive and smoke | Recorded at clean `e5dfbe80`; rebuild required | The prior read-only audit recorded local `build.py --rid win-x64` and full `smoke.py` passes (manifest source commit `e5dfbe80...`, 1,256 files, 80 SBOM components, zip 189,842,168 bytes, SHA-256 `ca1f2c9860c88e79e2ea191094ef7b48988cc66a479aa844839eafb5c8038a59`, 8/8 SMOKE PASS). Release-prep then made the default template fields explicit and edited bundle/README text, so this archive predates the branch and must be rebuilt. |
| Other desktop RIDs, release index and hosted CI | Not met | linux-x64, linux-arm64, osx-x64, osx-arm64 builds/smoke, the seven-archive `release_index.py` aggregate and hosted packaging jobs were not revalidated at this candidate. `e5dfbe80` has no hosted `ci.yml` run (only CodeQL); the most recent `ci.yml` runs are historical failures from before convergence. No CI was triggered by release-prep. |
| SBOM, licenses and legal sign-off | Generated/static checks recorded; legal sign-off not met | The clean `e5dfbe80` win-x64 smoke checked licenses and non-`NOASSERTION` SBOM assertions. A release owner must still review LGPL-2.1-only obligations (including VpnHood), mobile preview notices and final third-party compliance. WinDivert 2.2.2 remains paused, not vendored/packaged and absent from manifest/SBOM. |
| Signing and installers | Not met | No Authenticode, Apple notarization/Developer ID, Android release signing or iOS provisioning; no MSI/DEB/RPM/PKG, app bundle, auto-update channel or store upload. Only unsigned portable archives and preview-labeled mobile artifacts exist. |
| Real network, OS features and services | Not met | Real Linux TUN and elevated Windows WinDivert `lossyWan` end-to-end, T1 auto-high/low-bandwidth A1, privileged Windows/macOS L3 revalidation, nftables isolation and live Windows TUN remain open. No OS-wide kill switch, DNS listener/system DNS takeover or Fake-IP. Generic service-manager install/runtime, real system-proxy mutation and Linux tuning remain unqualified. |
| Desktop native and mobile runtime | Not met | Desktop headless/unit evidence is not live-window/DPI/input/screen-reader acceptance; archive smoke does not launch the GUI. Android/iOS are preview/build-only with no device/emulator runtime, VPN consent, Keystore, provisioning or store signing. |
| Performance, fairness and anti-detection | Not met | No gate-eligible evidence passes the hard requirements; C1 is not passed and low-spec smoke is measurement-only. FastTCP raw, `lossyWan`, T1 auto-high and three-tier fallback remain explicit opt-ins; no qualified same-stack Tsubasa/Hysteria2/VLESS/REALITY comparison exists. |
| Evidence retention and tag/publish | Not met | Current report/logs are local/ignored; final candidate needs durable, hash-addressed archives and evidence bound to a frozen commit and hosted CI. No v1.0.0 tag or GitHub Release exists; `release_index.py` writes `taggedRelease=false` and `publishedRelease=false`. |

Merging this branch does not close any release gate. The final commit needs a fresh archive/smoke, the full hosted matrix (or an explicitly approved documented matrix), all seven assets, native/runtime qualification and legal sign-off before a maintainer manually creates the tag and Release.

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
