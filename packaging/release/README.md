# Portable release packaging (v1.0.0)

This directory is the reproducible distribution pipeline for the real v1.0.0 products:
the CLI, ServerHost and Desktop preview. It also packages the Android preview APK and the
unsigned iOS simulator app produced by the existing CI jobs. It does **not** create signed
installers, OS service definitions, a device IPA, or a GitHub Release.

## Asset matrix

| RID | Archive | Applications | Native runtime | Smoke |
| --- | --- | --- | --- | --- |
| `win-x64` | `tsubasa-sharp-1.0.0-win-x64.zip` | CLI, ServerHost, Desktop | pinned MsQuic 2.6.5 OpenSSL + Wintun 0.14.1 | Windows runner, full loopback |
| `linux-x64` | `tsubasa-sharp-1.0.0-linux-x64.tar.gz` | CLI, ServerHost, Desktop | pinned MsQuic 2.6.5 OpenSSL; system `libssl3t64`/`libnuma1` | Ubuntu x64 runner, full loopback |
| `linux-arm64` | `tsubasa-sharp-1.0.0-linux-arm64.tar.gz` | CLI, ServerHost, Desktop | pinned MsQuic 2.6.5 OpenSSL; system `libssl3t64`/`libnuma1` | Ubuntu arm64 runner, full loopback |
| `osx-x64` | `tsubasa-sharp-1.0.0-osx-x64.tar.gz` | CLI, ServerHost, Desktop | pinned self-built MsQuic 2.6.5 OpenSSL dylibs | macOS 15 Intel runner, full loopback |
| `osx-arm64` | `tsubasa-sharp-1.0.0-osx-arm64.tar.gz` | CLI, ServerHost, Desktop | pinned self-built MsQuic 2.6.5 OpenSSL dylibs | macOS 15 arm64 runner, full loopback |
| Android preview | `tsubasa-sharp-1.0.0-android-preview.zip` | debug-signed APK | pinned MsQuic 2.6.5 Android arm64/x86_64 libraries | CI build + APK static checks only; no device/emulator run |
| iOS simulator preview | `tsubasa-sharp-1.0.0-ios-simulator-unsigned.zip` | unsigned simulator `.app` + embedded `.appex` | statically linked pinned iOS simulator MsQuic 2.6.5 | CI managed tests/build/static checks only; no signing or runtime |

Every desktop archive has one top-level directory containing `cli/`, `server/`, `desktop/`,
`config/{server,client}.example.json`, `licenses/`, `README.md`, `smoke.py`, `manifest.json`,
`sbom.cdx.json` and `SHA256SUMS`. Windows archives additionally carry `smoke.ps1` for backward
compatibility. The manifest pins the exact commit, SDK, native inputs and every payload file.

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
  --bundle artifacts/release/tsubasa-sharp-1.0.0-linux-x64 \
  --archive artifacts/release/tsubasa-sharp-1.0.0-linux-x64.tar.gz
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

## Verify an archive

`packaging/release/smoke.py` is copied into every desktop archive and needs only the Python
standard library. From the extracted folder run `python smoke.py`. It checks:

- every file is covered by `SHA256SUMS`, and manifest payload hashes/sizes, `fileCount` and
  `totalBytes` match;
- source commit/cleanliness and optional `--expected-commit`;
- PE/ELF/Mach-O format and architecture of all apphosts and native libraries, pinned MsQuic
  hashes, Wintun 0.14.1 on Windows, licenses, config-template schema and CycloneDX 1.5 SBOM refs;
- when `--archive` is supplied, the archive SHA-256 sidecar, member set/contents, and Unix
  executable modes;
- packaged CLI `help`, ServerHost `--help`, and plain `cli check-config` against
  `config/client.example.json`;
- unless `--skip-loopback`, a temporary synthetic CA/leaf (pure Python DER/RSA), ServerHost token
  issuance, ephemeral listener ports, and a real packaged `ServerHost` + `tsubasa` loopback flow:
  SOCKS5 -> QUIC-STREAM/1 -> TCP echo of 8193 bytes, with token-leak checks and cleanup. It uses no
  external network, no real credentials and no root/TUN privileges. Windows PKI file ACLs are
  restricted for the test; Unix files are chmod 600.

`--skip-run` performs static/archive/format checks only for a cross-built bundle; it does not
replace the native runner smoke. `--skip-loopback` skips only the loopback flow.

## Mobile preview artifacts

```bash
python packaging/release/package_mobile.py --kind android --apk <debug-signed-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

The Android zip contains the APK copied as `apk/tsubasa-sharp-1.0.0-android-debugsigned.apk`;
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

## Reproducibility and limits

Manifest, SBOM and checksums use sorted JSON keys/lists and no timestamps. ZIP entries are sorted,
use the fixed 1980-01-01 timestamp and fixed Unix mode; tar.gz entries use sorted names, uid/gid 0,
empty owner names, mtime 0 and deterministic executable modes (0755 for apphosts/native libraries,
0644 otherwise). Identical staged inputs produce identical archive bytes on the same Python/zlib
runtime; compiled assemblies and cross-host archives are not claimed bit-identical. `manifest.json`
always records the actual commit, SDK, staged native inputs and file hashes.

Not delivered by this pipeline: Authenticode/notarization/Apple/Google credentials, signed MSI/DEB/
RPM/PKG, desktop app bundles, systemd units, Windows services, installers, uninstallers,
auto-update channels, store uploads, Android/iOS device runtime qualification, TUN/root privilege
qualification, or production qualification. The `packaging/windows-x64/` scripts remain as
compatibility wrappers around the same builder and Windows smoke.
