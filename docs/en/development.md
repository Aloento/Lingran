# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

This page is for contributors and operators building from source. User-facing setup lives in [Install](install.md) and [Quick start](quick-start.md).

## Prerequisites

- **.NET SDK 11.0.101** pinned by `global.json` (target framework `net11.0`).
- **Python 3.10+** for `scripts/ci/stage-msquic.py`, documentation checks, and packaging helpers.
- **PowerShell 7** (`pwsh`) for the Windows x64 packaging scripts.
- For native-gated QUIC-STREAM/1 tests: a staged **MsQuic 2.6.5 OpenSSL** runtime. `scripts/ci/stage-msquic.py` supports `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-arm64`, and `osx-x64` from pinned sources; binaries are not committed. Linux needs `libssl3t64` and `libnuma1`. macOS dylibs are self-built from pinned MsQuic v2.6.5 and OpenSSL sources by `.github/workflows/build-msquic-darwin.yml` and pinned as release assets with a macOS 13 deployment target; see [MsQuic provenance](../../native/msquic/PROVENANCE.md).
- For the Android build: the Android workload/SDK/JDK toolchain and verification notes are in [Android client foundation](android-client.md). Android `android-arm64`/`android-x64` are `source-build` entries in the MsQuic manifest: build `libmsquic.so` locally from the pinned recipe in [MsQuic provenance](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64) and stage it with `--archive <built file>`; the helper verifies it against the manifest. iOS `ios-arm64` and `iossimulator-arm64` are also `source-build` entries in the MsQuic manifest: on macOS with Xcode 27.3, `bash scripts/ci/build-msquic-ios.sh` builds both pinned static archives from the source tarballs (CI verifies them against the manifest and uploads them; no binary is committed), and the app/extension link them with `-p:MsQuicIosLibrary=<absolute path to libmsquic.a>`. See [iOS client foundation](ios-client.md).
- For the optional Linux gateway netns gate: a disposable Linux host with root (or passwordless sudo), TUN, `iproute2`, `nftables`, conntrack support, and `python3`. The gate script is `sudo DOTNET=/path/to/dotnet bash scripts/v1/l3-linux-netns-test.sh`; it creates fresh network namespaces and never runs on Windows or macOS. The recorded pass is from an A1 Ubuntu aarch64 host, not from the default CI workflow.

## Build and test

Stage the pinned runtime and verify archive/member hashes (`--offline` supports a cache):

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=$msquic
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

Native integration cases are environment-gated. Include them with:

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

On Linux x64, stage and pass `libmsquic.so.2` instead:

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

On macOS, stage the pinned dylib for the host architecture (`osx-arm64` or `osx-x64`; use `osx-arm64` on Apple Silicon and `osx-x64` on Intel) and pass `libmsquic.dylib`:

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
```

Staging creates `libmsquic.dylib` plus the versioned aliases `libmsquic.2.dylib` and `libmsquic.2.6.5.dylib`. `libmsquic.dylib` is the name `System.Net.Quic` loads on macOS; `Http3NativeRuntime` accepts the staged versioned aliases as well.

`-p:MsQuicNativeDll` makes only the native-test projects self-contained for the current host RID (or an explicitly supplied RID) and copies the library beside the test assembly. Relative paths resolve from the repository root. Without it, the build is managed-only and native tests are skipped. The helper verifies every archive and member against `native/msquic/manifest.json` and fails on a missing or mismatched artifact.

Native-gated cases are loopback tests. CI stages pinned runtimes and runs the native-gated suite on Windows x64 and Ubuntu 24.04 x64. The `macos-native` job runs the full `QuicStreams.Tests` and `CLI.Tests` projects plus the selected ServerHost native group (4 tests), on macOS 15 arm64 (`osx-arm64`) and Intel (`osx-x64`) against the pinned dylibs, with assertions that no selected test is skipped. The H3 `ServerHostHttp3NativeTests` group and Cover HTTP/3 native tests run on the Windows/Ubuntu x64 native legs but are not in the `macos-native` filter. The `build-test` macOS leg runs the managed suite, including the separate Network.framework TLS 1.3 opt-in step. CI cross-builds the `win-arm64` and `linux-arm64` CLI/ServerHost outputs with staged libraries without executing them. The Linux L3 gateway real-netns gate (`scripts/v1/l3-linux-netns-test.sh`, root-only), the recorded macOS gateway kernel gate in `src/TsubasaSharp.L3.Hosts/README.md`, and the separate `.github/workflows/v1-macos-l3-client-gate.yml` macOS client utun gate (CI run `52734662828`; passed again at main `650bcc98` in run `52740444092`) are independent of these main CI loopback jobs and are not counted in the main CI matrix. These tests do not exercise remote nodes, lossy networks, mobile platforms, or OpenWrt, and they are not production qualification.

This tree (iOS L3 slice with main `ced5a8bb` merged, then main `267e82ba`) has **102 projects** (95 in `TsubasaSharp.slnx`: 51 source, 44 test; plus 7 in `TsubasaSharp.Mobile.slnx`: 5 source, 2 test). Its iOS managed suite records **55 passed, 0 failed, 0 skipped**. In CI run `52771984168` (code commit `9db1e6a4`, merging main `ced5a8bb`), the workflow completed **success** with all twelve expanded jobs passing: `ios-native-build` (job `163339073560`) rebuilt and manifest-verified both pinned `ios-arm64`/`iossimulator-arm64` static archives, and `ios-build` (job `163341725214`) ran the 55 tests and built the unsigned simulator app with the embedded `.appex` statically linked against the simulator archive (12 pre-existing RuleSets.Tool warnings, 0 errors, build time 00:06:51.37). After that run the branch merged current main `267e82ba` (bounded HARQ feedback fix, no iOS changes) and documentation-only citation updates; the repository checks on that final tip run separately. The latest available local full-suite snapshot is from 2026-12-30 on the merged l3-host tree (main `79bdb9de` merged into `v1/agent/l3-host`) and predates the Windows L3 client, QuicLook M4, iOS foundation and test-synchronization merges: the desktop solution built with 0 warnings and 0 errors and its Windows x64 Debug native-gated sequential run (`TSUBASHARP_MSQUIC_INTEGRATION=1`, staged MsQuic 2.6.5 DLL, `-m:1`) recorded **4,064 passed, 12 skipped, 0 failed of 4,076** across 44 assemblies. Full-parallel attempts on the same workstation hit unrelated load-sensitive flakes (ACME ALPN handshake timeout, DNS-host DoH timeout, diagnostics TLS probe timeout, ServerHost fixed-port bind, and the known `L3QuicSmokeTests` handshake timeout); affected tests passed in targeted/isolated reruns and the sequential full run was green. The separate mobile core test project's historical snapshot recorded **64 passed, 2 skipped, 0 failed of 66**. No full-suite snapshot of the current merged 102-project tip is claimed. Skipped tests are not passes. CI run `52740443952` passed all eleven jobs on main `650bcc98` (seven-job-definition workflow before `ios-native-build`; at that snapshot the workflow had eight job definitions expanding to twelve jobs; the current workflow has nine job definitions expanding to seventeen jobs); see [Status and limits](status.md) for the dated snapshot and CI evidence.

The composed server's local active-probe baseline can be reproduced with the native-gated acceptance test described in [ADR-0001](../adr/ADR-0001-anti-detect-hardening.md):

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## Repository checks

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` verifies that `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list exactly the tracked `*.csproj` files and no retired project references or directories.
- `check-docs.py` verifies that English and Chinese page sets match, relative links resolve, and both README files participate in the link check.
- `privacy-scan.py --tracked` scans tracked files for forbidden private/secret content; it must report no findings.
- `stage-msquic.py --check-manifest` validates the pinned MsQuic artifact manifest and prints supported/unsupplied RIDs without network access.

## Documentation workflow

User documentation lives in paired pages under `docs/en/` and `docs/zh-CN/`, with matching relative paths. When you add or rename a page, add or rename its counterpart, update the navigation links in [index.md](index.md), and run `python scripts/ci/check-docs.py`. Keep English and Chinese content aligned; commands, JSON field names, error codes, and limits must stay identical. Put unresolved design notes in internal issue trackers, not in public instructions.

## Release packaging (v1.0.0)

The tracked distribution pipeline lives under [`packaging/release/`](../../packaging/release/README.md). It requires Python 3.10+, the pinned .NET SDK **11.0.101**, git, and either network access for pinned MsQuic staging or a populated `tmp/native-supply-cache`. From a clean tracked checkout, build and smoke any desktop RID:

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/tsubasa-sharp-1.0.0-linux-x64 \
  --archive artifacts/release/tsubasa-sharp-1.0.0-linux-x64.tar.gz
```

`--rid` accepts `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64` and `osx-arm64`. `build.py` checks version agreement (`packaging/release/inputs.json`, `Directory.Build.props`, mobile display versions), refuses dirty tracked trees unless `--allow-dirty`, stages and hash-verifies MsQuic 2.6.5 OpenSSL through `scripts/ci/stage-msquic.py`, self-contained publishes CLI, ServerHost and Desktop (`DebugType=None`, `DebugSymbols=false`, `PublishReadyToRun=false`), replaces runtime-pack MsQuic files with the pinned set, and copies licenses, config templates and `smoke.py`. Assembly collects per-package NuGet license/notice texts and canonical SPDX texts into `licenses/NuGet/`, rejects unresolved package license metadata, and normalizes bundled text inputs/outputs to LF. Outputs go to `artifacts/release/` (ignored by git): the bundle directory, a deterministic archive (ZIP on Windows, tar.gz on Linux/macOS) and `.sha256` sidecar. The bundle contains `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, `licenses/`, `config/`, `README.md` and `smoke.py`; Windows archives also carry `smoke.ps1` and `wintun.dll` beside all apps.

The existing Windows commands remain compatibility wrappers around the same pipeline:

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
```

They default to `artifacts/windows-x64/`; `-MsQuicPath <msquic.dll>` still works and the inputs are pinned by `native/msquic/manifest.json`. Do not edit the generated bundle after manifest/checksum assembly.

`smoke.py` is dependency-free (Python standard library) and covers `SHA256SUMS` and manifest coverage, source commit/cleanliness, PE/ELF/Mach-O architecture, native MsQuic pins, Wintun on Windows, bundled NuGet license texts and non-`NOASSERTION` SBOM assertions, config-template schema, CycloneDX 1.5 SBOM consistency, archive sidecar/members/Unix executable modes, packaged CLI `help`, ServerHost `--help`, CLI `check-config` on the client template, and (unless `--skip-loopback`) a real packaged loopback flow: synthetic PKI/tokens, ephemeral listener ports, SOCKS5 -> QUIC-STREAM/1 -> TCP echo (8193 bytes), token-leak checks and cleanup. `--skip-run` is static cross-bundle validation only; `--skip-loopback` skips only the local flow. Use `--expected-commit <sha>` in CI.

Mobile preview packaging is separate and preserves explicit signing/runtime labels:

```bash
python packaging/release/package_mobile.py --kind android --apk <release-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

These commands inspect APK ZIP integrity and pinned `libmsquic.so` members or the simulator `.app`/embedded `.appex`, and emit a deterministic zip with `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, licenses and README. Android is marked `android-debug-signature` / `releaseSigned=false` / `runtimeVerified=false`; iOS is marked `unsigned-simulator` / `appleProvisioned=false` / `runtimeVerified=false`. `release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` verifies all seven archives and sidecars, copies top-level license notices, and writes `release-manifest.json` + `SHA256SUMS` with `taggedRelease=false` and `publishedRelease=false`.

CI (`ci.yml`) has nine job definitions expanding to seventeen jobs. Repository `checks` runs `python -m unittest discover -s packaging/release -p "test_*.py" -v`. The `packaging` job is a five-entry matrix (`windows-latest`, `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, `macos-15-intel`): each entry builds its RID, runs full `smoke.py` with `--expected-commit $GITHUB_SHA`, and uploads archive + sidecar. `android-build` and `ios-build` run `package_mobile.py` after their existing APK/bundle checks and upload their preview artifact. `release-index` waits for `packaging`, `android-build` and `ios-build`, verifies all seven assets, and uploads the aggregate index. A green hosted CI run for this exact slice must be recorded separately in Status/PR; no tag or GitHub Release is created automatically.

Reproducibility notes: manifest/SBOM/checksums are sorted JSON/lists with no timestamps; ZIP uses fixed 1980-01-01 entries, sorted names and fixed modes; tar.gz uses sorted entries, uid/gid 0, empty owner names, mtime 0 and deterministic 0755/0644 modes. Same staged inputs yield identical archive bytes on the same Python/zlib runtime; binaries across hosts are not claimed bit-identical. No Authenticode/notarization/Apple/Google credentials, signed installers/packages, auto-updaters, store uploads or mobile device/TUN/root qualification are delivered. Optional unsigned ServerHost service helpers (systemd unit template, launchd plist template, Windows SCM install/uninstall scripts) are bundled under `service/` but are not installed automatically and are not service-manager runtime-qualified by smoke. See [packaging/release/README.md](../../packaging/release/README.md) for inputs, archive details and limitations.

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | Libraries, CLI, server, desktop preview, and tools |
| `tests/` | Unit, loopback, and end-to-end test projects |
| `docs/en/`, `docs/zh-CN/` | Paired English and Chinese documentation |
| `scripts/ci/` | Repository checks, manifest validation, pinned native staging, and the macOS dylib build script |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `packaging/release/` | v1.0.0 portable archive pipeline (CLI/ServerHost/Desktop), mobile preview packaging, release index, smoke and unit tests |
| `packaging/windows-x64/` | Compatibility wrapper for the Windows x64 archive builder and PowerShell smoke |
| `native/` | Native-binary provenance, license texts, and pinned manifest (no MsQuic binaries committed) |
| `tools/` | Desktop/app assets and helper tooling |

## Contribution rules

- Work from your own worktree on a feature branch; do not edit another worktree.
- Keep the solution and filter in sync when adding or removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish implemented library slices, wired paths, explicit opt-ins, not-wired components, and unsupported features. Do not claim a v1.0.0 release, a complete mobile VPN app, a production-qualified L3 client, or Relay delivery. The Android client foundation is build-verified only and runtime-unverified on Android: it loads shared client-v1 configuration from app-private `files/l3`, installs a real `L3QuicTunClient`/`L3QuicClientSession` after the pinned native runtime preflight, and wires a capture-aware `VpnService` TUN path with bounded reconnect; missing/invalid configuration or a failed native preflight fails closed, and an installed client is not reloaded until the app process restarts. The iOS client foundation has an unsigned simulator build verified in CI and 55 passing managed tests; it loads operator-provisioned App Group configuration, trust roots and owner-only secret files into the shared `L3QuicTunClient`/`L3QuicClientSession`, drives a production `NETunnelProviderManager` controller and a `NEPacketTunnelProvider` over `NEPacketTunnelFlow`, and statically links CI-built pinned MsQuic/OpenSSL archives. It is not signed, provisioned, or device-tested; missing or invalid configuration fails closed before starting the tunnel, and there is no configuration import UI. QUIC-L3/1 is wired only as an explicit opt-in host path (Linux/Windows/macOS client route backends; Linux/macOS 14+ kernel server gateways plus the Windows WinDivert Model R2 gateway behind an operator-supplied WinDivert directory; the macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M)); the Windows WinDivert gateway is not a WFP kernel NAT and LGPL/release approval is pending. The Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (real TUN + `L3TunHost` + QUIC + kernel gateway + real TCP/UDP/ICMP targets, including clean `StopAsync` rollback). the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; The Windows and macOS client backends have real Wintun/utun address/route transaction gates, full-tunnel/IPv6 bypass routes are plan/fake-system only on those platforms, and macOS adds no signing or DNS takeover. See [QUIC-L3/1 host opt-in](l3-host.md). The legacy unwired Gateway, KernelGateway, Firewall, and Relay projects were removed; Relay is not delivered. QUIC-FEC/1 is opt-in on both ends, TCP-only, not wired into Desktop, and makes no performance or anti-detection superiority claim. QuicLook M4 `lookProfile: u2Look` is client-only opt-in on `http3Exit`, still about 2x slower than native MsQuic on large transfers; no speed-win or final anti-detection qualification is claimed, and the u2Look anti-detection evaluation has not passed.
- Update both English and Chinese documentation with user-visible changes, and include example configuration changes only after validating them against the current schema.
- Run the tree/docs/privacy/manifest checks plus the full Release build and test suite before committing. Run native-gated tests with the pinned runtime when your change touches transport or platform code.
- v1 has no legacy-carrier compatibility requirement; do not reintroduce TS1/HTTP-lane hosts, fallback ALPNs, or silent downgrades.

## Related pages

[Architecture](architecture.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)
