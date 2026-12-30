# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

## Prerequisites

- .NET SDK **11.0.101** pinned by `global.json` (target framework `net11.0`). Use the repository-local or installed .NET SDK.
- Node.js is needed only for repository helper scripts if you run the JavaScript tooling.
- Python 3.12+ for `scripts/ci/stage-msquic.py` and the repository checks.
- For native-gated QUIC-STREAM/1 tests: a staged MsQuic **2.6.5 OpenSSL** runtime. The helper supports `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `osx-arm64` and `osx-x64` from pinned sources; native binaries are not committed. Linux packages require `libssl3t64` and `libnuma1`. macOS dylibs are self-built from pinned MsQuic v2.6.5 and OpenSSL sources by `.github/workflows/build-msquic-darwin.yml` and pinned as release assets. Android `android-arm64`/`android-x64` are `source-build` entries: build `libmsquic.so` locally from the pinned recipe in [MsQuic provenance](../../native/msquic/PROVENANCE.md#android-source-build) and stage it with `--archive <built file>`; the helper verifies it against the manifest. See [MsQuic provenance](../../native/msquic/PROVENANCE.md).

## Build and test

Stage the pinned runtime and verify its archive/member hashes (offline cache supported with `--offline`):

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=$msquic
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

Native integration cases are environment-gated. To include them:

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

On macOS, stage the pinned dylib for the host architecture (`osx-arm64` or `osx-x64`) and pass `libmsquic.dylib` (the staged aliases share identical bytes; `libmsquic.dylib` is the name `System.Net.Quic` loads on macOS, while `Http3NativeRuntime` also accepts the versioned `libmsquic.2.dylib`/`libmsquic.2.6.5.dylib` staging names):

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
```

`-p:MsQuicNativeDll` makes only the four native-test projects self-contained for the current host RID (or an explicitly supplied RID) and copies the library beside the test assembly; relative paths resolve from the repository root. Without it the build remains managed-only and native tests stay skipped. The helper verifies every archive and member against `native/msquic/manifest.json` and fails on a missing or mismatched artifact.

Native-gated cases are loopback tests; locally recorded evidence is Windows x64. CI stages pinned runtimes and runs native tests on Windows x64 and Ubuntu 24.04 x64; the `macos-native` job runs the QuicStreams (72), CLI (119) and the ServerHost native group (4) on macOS arm64 and x64 (`macos-15` and `macos-15-intel`) against the pinned dylibs, with assertions that no selected test is skipped. The H3 `ServerHostHttp3NativeTests` group (18 tests) and Cover HTTP/3 native tests run on the Windows/Ubuntu x64 native legs but are not in the `macos-native` filter. On macOS .NET 11, two ServerHost native tests gate only their positive `SslStream` TLS 1.3 cover probe (`Tls13Platform.CanAssertSslStreamTls13Client`), because SecureTransport cannot negotiate TLS 1.3 and the optional Network.framework provider has the in-process handshake bug tracked by dotnet/runtime#138774; their MsQuic TLS 1.3 handshakes, certificate reload and server lifecycle assertions still run. The `build-test` macOS leg runs the managed test suite, including the separate Network.framework TLS 1.3 opt-in step. CI cross-builds (without executing) the `win-arm64` and `linux-arm64` CLI/ServerHost outputs with the staged libraries. These tests do not exercise remote nodes, lossy networks, Android or iOS.

The composed server's local active-probe baseline (frozen v0 observations plus JSON report) is
repeatable with the native-gated acceptance test; see
[ADR-0001](../adr/ADR-0001-anti-detect-hardening.md):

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

- `check-v1-tree.py` — verifies that `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list exactly the tracked `*.csproj` files and no retired project references/directories.
- `check-docs.py` — verifies paired English/Chinese doc pages, resolvable relative links and doc-set parity.
- `stage-msquic.py --check-manifest` — validates the pinned MsQuic artifact manifest and prints the supported/unsupplied RIDs without network access.
- `privacy-scan.py --tracked` — scans tracked files for forbidden private/secret content; must report 0 findings.

## Windows x64 reference packaging

The Windows x64 reference bundle is produced by `packaging/windows-x64/build.ps1` from a clean tracked tree; see [packaging/windows-x64/README.md](../../packaging/windows-x64/README.md) for requirements, deployment layout, verification and known gaps. It needs PowerShell 7, Python 3.10+, the pinned .NET SDK (11.0.101), and the operator-supplied MsQuic 2.6.5 OpenSSL x64 input (the official NuGet package or an identical `msquic.dll`; the DLL is not committed). Build and smoke:

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPackage <path-to-Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg>
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 -Bundle .\artifacts\windows-x64\tsubasa-sharp-0.7.0-win-x64
```

Outputs are generated under `artifacts/windows-x64/` (bundle directory, ZIP and `.sha256` sidecar) and are not committed. The script emits `manifest.json`, `sbom.cdx.json` and `SHA256SUMS`; the smoke script covers hash/pin verification, CLI help, `check-config` and a loopback QUIC-STREAM/1 TCP echo flow. It is a single-platform reference slice, not a six-platform release or CI job.

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | 44 library, CLI, server, desktop and tool projects |
| `tests/` | 39 test projects (unit, loopback and end-to-end) |
| `docs/en/`, `docs/zh-CN/` | Bilingual documentation (7 paired pages) |
| `scripts/ci/`, `scripts/v1/` | Repository checks, pinned native staging and privacy scan |
| `native/` | Native-binary provenance, license texts and the pinned MsQuic manifest (no MsQuic binaries committed) |
| `tools/` | Desktop/app assets and helper tooling |

## Contribution rules

- Build and test from your own worktree on a feature branch; never edit another worktree.
- Keep the solution and filter in sync when adding/removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish implemented library slices, wired paths, explicit opt-ins, not-wired components and disabled features. Do not claim v1.0.0 is released.
- Run tree/docs/privacy/manifest checks plus the full Release build and test suite before committing.
- No legacy-carrier compatibility is required for v1; do not reintroduce TS1/HTTP-lane hosts or fallback ALPNs.

## Related documentation

- [Architecture](architecture.md) — components and flow
- [Project status](status.md) — capabilities and evidence
- [Security model](security.md) — trust boundaries and limits
- [Module reference](modules.md) — every project by role
- [Documentation index](index.md) · [README](../../README.md)
- [ADR-0001: Anti-detection hardening of QUIC-STREAM/1](../adr/ADR-0001-anti-detect-hardening.md)
- [MsQuic 2.6.5 runtime provenance](../../native/msquic/PROVENANCE.md)

---

**English** | [简体中文](../zh-CN/development.md)
