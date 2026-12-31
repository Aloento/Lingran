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

Native-gated cases are loopback tests. CI stages pinned runtimes and runs the native-gated suite on Windows x64 and Ubuntu 24.04 x64. The `macos-native` job runs the full `QuicStreams.Tests` and `CLI.Tests` projects plus the selected ServerHost native group (4 tests), on macOS 15 arm64 (`osx-arm64`) and Intel (`osx-x64`) against the pinned dylibs, with assertions that no selected test is skipped. The H3 `ServerHostHttp3NativeTests` group and Cover HTTP/3 native tests run on the Windows/Ubuntu x64 native legs but are not in the `macos-native` filter. The `build-test` macOS leg runs the managed suite, including the separate Network.framework TLS 1.3 opt-in step. CI cross-builds the `win-arm64` and `linux-arm64` CLI/ServerHost outputs with staged libraries without executing them. The Linux L3 gateway real-netns gate (`scripts/v1/l3-linux-netns-test.sh`, root-only), the recorded macOS gateway kernel gate in `src/TsubasaSharp.L3.Hosts/README.md`, and the separate `.github/workflows/v1-macos-l3-client-gate.yml` macOS client utun gate (CI run `52734662828`; passed again at main `650bcc98` in run `52740444092`) are independent of these main CI loopback jobs and are not counted in the eleven-job matrix. These tests do not exercise remote nodes, lossy networks, mobile platforms, or OpenWrt, and they are not production qualification.

This tree (iOS L3 slice with main `ced5a8bb` merged, then main `267e82ba`) has **102 projects** (95 in `TsubasaSharp.slnx`: 51 source, 44 test; plus 7 in `TsubasaSharp.Mobile.slnx`: 5 source, 2 test). Its iOS managed suite records **55 passed, 0 failed, 0 skipped**. In CI run `52771984168` (code commit `9db1e6a4`, merging main `ced5a8bb`), the workflow completed **success** with all twelve expanded jobs passing: `ios-native-build` (job `163339073560`) rebuilt and manifest-verified both pinned `ios-arm64`/`iossimulator-arm64` static archives, and `ios-build` (job `163341725214`) ran the 55 tests and built the unsigned simulator app with the embedded `.appex` statically linked against the simulator archive (12 pre-existing RuleSets.Tool warnings, 0 errors, build time 00:06:51.37). After that run the branch merged current main `267e82ba` (bounded HARQ feedback fix, no iOS changes) and documentation-only citation updates; the repository checks on that final tip run separately. The latest available local full-suite snapshot is from 2026-12-30 on the merged l3-host tree (main `79bdb9de` merged into `v1/agent/l3-host`) and predates the Windows L3 client, QuicLook M4, iOS foundation and test-synchronization merges: the desktop solution built with 0 warnings and 0 errors and its Windows x64 Debug native-gated sequential run (`TSUBASHARP_MSQUIC_INTEGRATION=1`, staged MsQuic 2.6.5 DLL, `-m:1`) recorded **4,064 passed, 12 skipped, 0 failed of 4,076** across 44 assemblies. Full-parallel attempts on the same workstation hit unrelated load-sensitive flakes (ACME ALPN handshake timeout, DNS-host DoH timeout, diagnostics TLS probe timeout, ServerHost fixed-port bind, and the known `L3QuicSmokeTests` handshake timeout); affected tests passed in targeted/isolated reruns and the sequential full run was green. The separate mobile core test project's historical snapshot recorded **64 passed, 2 skipped, 0 failed of 66**. No full-suite snapshot of the current merged 102-project tip is claimed. Skipped tests are not passes. CI run `52740443952` passed all eleven jobs on main `650bcc98` (seven-job-definition workflow before `ios-native-build`; the current workflow has eight job definitions expanding to twelve jobs); see [Status and limits](status.md) for the dated snapshot and CI evidence.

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

## Windows x64 reference packaging

The tracked reference slice under `packaging/windows-x64/` requires PowerShell 7, Python 3.10+, the pinned SDK, and an operator-supplied MsQuic 2.6.5 OpenSSL x64 input (the official NuGet package or an identical `msquic.dll`; the DLL is not committed). Build and smoke:

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage <path-to-Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg>
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 `
  -Bundle .\artifacts\windows-x64\tsubasa-sharp-<version>-win-x64
```

Outputs are generated under `artifacts/windows-x64/` (bundle directory, ZIP, and `.sha256` sidecar) and are ignored by git. The script emits `manifest.json`, `sbom.cdx.json`, and `SHA256SUMS`. The smoke script covers hash/pin verification, CLI help, `check-config`, and a loopback QUIC-STREAM/1 TCP echo flow. CI's `packaging-windows-x64` job on `windows-latest` supplies the pinned MsQuic 2.6.5 NuGet package (SHA-256 and byte-size verified), runs `build.ps1` and the full `smoke.ps1` including the loopback flow, checks the manifest provenance (`dirty=false`, commit equal to `github.sha`) and ZIP sidecar, and uploads the ZIP, sidecar, manifest and SBOM as a 14-day workflow artifact. The workflow defines eight job definitions that expand to twelve jobs: `checks`, `build-test` on three hosts, `macos-native` on two architectures, `cross-build` for `win-arm64`/`linux-arm64`, `android-build`, `ios-native-build`, `ios-build`, and `packaging-windows-x64`; `android-build` on `ubuntu-24.04` runs Android workload/SDK/JDK setup, the pinned Android MsQuic source build and native-gated tests, managed mobile tests, and the Android app project APK build with signature/16 KB alignment/badging/pinned-native/managed-runtime checks (no device or emulator). `ios-native-build` on `xcode-27` builds the pinned iOS device/simulator arm64 MsQuic/OpenSSL static archives from source, manifest-verifies them and uploads them (no device runtime). `ios-build` on `xcode-27` runs the 55 iOS managed tests and builds the unsigned simulator app with embedded packet-tunnel `.appex` statically linked against the downloaded simulator archive, checking bundle ID, extension point, principal class, architecture and static symbols (no device or simulator runtime, signing or provisioning). This is a single-platform reference slice, not an installer, a signed release, a six-platform gate, or a claim for Desktop, TUN, installer, or service coverage. See [packaging/windows-x64/README.md](../../packaging/windows-x64/README.md).

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | Libraries, CLI, server, desktop preview, and tools |
| `tests/` | Unit, loopback, and end-to-end test projects |
| `docs/en/`, `docs/zh-CN/` | Paired English and Chinese documentation |
| `scripts/ci/` | Repository checks, manifest validation, pinned native staging, and the macOS dylib build script |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `packaging/windows-x64/` | Reference Windows x64 bundle builder and smoke test |
| `native/` | Native-binary provenance, license texts, and pinned manifest (no MsQuic binaries committed) |
| `tools/` | Desktop/app assets and helper tooling |

## Contribution rules

- Work from your own worktree on a feature branch; do not edit another worktree.
- Keep the solution and filter in sync when adding or removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish implemented library slices, wired paths, explicit opt-ins, not-wired components, and unsupported features. Do not claim a v1.0.0 release, a complete mobile VPN app, a production-qualified L3 client, or Relay delivery. The Android client foundation is build-verified only and runtime-unverified on Android: it loads shared client-v1 configuration from app-private `files/l3`, installs a real `L3QuicTunClient`/`L3QuicClientSession` after the pinned native runtime preflight, and wires a capture-aware `VpnService` TUN path with bounded reconnect; missing/invalid configuration or a failed native preflight fails closed, and an installed client is not reloaded until the app process restarts. The iOS client foundation has an unsigned simulator build verified in CI and 55 passing managed tests; it loads operator-provisioned App Group configuration, trust roots and owner-only secret files into the shared `L3QuicTunClient`/`L3QuicClientSession`, drives a production `NETunnelProviderManager` controller and a `NEPacketTunnelProvider` over `NEPacketTunnelFlow`, and statically links CI-built pinned MsQuic/OpenSSL archives. It is not signed, provisioned, or device-tested; missing or invalid configuration fails closed before starting the tunnel, and there is no configuration import UI. QUIC-L3/1 is wired only as an explicit opt-in host path (Linux/Windows/macOS client route backends; Linux/macOS 14+ kernel server gateways plus the Windows WinDivert Model R2 gateway behind an operator-supplied WinDivert directory; the macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live client-TUN/QUIC E2E unproven, not accepted M2-M)); the Windows WinDivert gateway is not a WFP kernel NAT and LGPL/release approval is pending. The Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (real TUN + `L3TunHost` + QUIC + kernel gateway + real TCP/UDP/ICMP targets, including clean `StopAsync` rollback). Elevated Windows host run CI `52821799186` at reviewed tip `e16aff657` proves the partial real UDP4 socket forward path through client Wintun + QUIC + server TUN + WinDivert NAT44, policy deny, cleanup and rollback, plus an injected return to the client TUN; normal single-host socket-level echo receive, TCP4, ICMP4, ICMPv6/IPv6 host paths and Windows/macOS full-tunnel remain unproven; a complete live client OS TUN/route traffic run over the L3 host stack is not claimed on Windows or macOS. The Windows and macOS client backends have real Wintun/utun address/route transaction gates, full-tunnel/IPv6 bypass routes are plan/fake-system only on those platforms, and macOS adds no signing or DNS takeover. See [QUIC-L3/1 host opt-in](l3-host.md). The legacy unwired Gateway, KernelGateway, Firewall, and Relay projects were removed; Relay is not delivered. QUIC-FEC/1 is opt-in on both ends, TCP-only, not wired into Desktop, and makes no performance or anti-detection superiority claim. QuicLook M4 `lookProfile: u2Look` is client-only opt-in on `http3Exit`, still about 2x slower than native MsQuic on large transfers; no speed-win or final anti-detection qualification is claimed, and the u2Look anti-detection evaluation has not passed.
- Update both English and Chinese documentation with user-visible changes, and include example configuration changes only after validating them against the current schema.
- Run the tree/docs/privacy/manifest checks plus the full Release build and test suite before committing. Run native-gated tests with the pinned runtime when your change touches transport or platform code.
- v1 has no legacy-carrier compatibility requirement; do not reintroduce TS1/HTTP-lane hosts, fallback ALPNs, or silent downgrades.

## Related pages

[Architecture](architecture.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)
