# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

This page is for contributors and operators building from source. User-facing setup lives in [Install](install.md) and [Quick start](quick-start.md).

## Prerequisites

- **.NET SDK 11.0.101** pinned by `global.json` (target framework `net11.0`).
- **Python 3.12+** for `scripts/ci/stage-msquic.py`, documentation checks, and packaging helpers.
- **PowerShell 7** (`pwsh`) for the Windows x64 packaging scripts.
- For native-gated QUIC-STREAM/1 tests: a staged **MsQuic 2.6.5 OpenSSL** runtime. `scripts/ci/stage-msquic.py` supports `win-x64`, `win-arm64`, `linux-x64`, and `linux-arm64` from pinned official sources; binaries are not committed. Linux needs `libssl3t64` and `libnuma1`. There is no pinned macOS dylib; see [MsQuic provenance](../../native/msquic/PROVENANCE.md).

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

`-p:MsQuicNativeDll` makes only the native-test projects self-contained for the current host RID (or an explicitly supplied RID) and copies the library beside the test assembly. Relative paths resolve from the repository root. Without it, the build is managed-only and native tests are skipped. The helper verifies every archive and member against `native/msquic/manifest.json` and fails on a missing or mismatched artifact.

Native-gated cases are loopback tests. CI stages pinned runtimes and runs the native-gated suite on Windows x64 and Ubuntu 24.04 x64, runs a managed-only build/test on macOS (no pinned dylib), and cross-builds the ARM64 CLI/ServerHost outputs without executing them. They do not exercise remote nodes, lossy networks, mobile platforms, or OpenWrt, and they are not production qualification.

The composed server's local active-probe baseline can be reproduced with the native-gated acceptance test described in [ADR-0001](../adr/ADR-0001-anti-detect-hardening.md):

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## Repository checks

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/check-privacy.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` verifies that `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list exactly the tracked `*.csproj` files and no retired project references or directories.
- `check-docs.py` verifies that English and Chinese page sets match, relative links resolve, and both README files participate in the link check.
- `check-privacy.py` and `privacy-scan.py --tracked` scan for forbidden private/secret content; they must report no findings.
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

Outputs are generated under `artifacts/windows-x64/` (bundle directory, ZIP, and `.sha256` sidecar) and are ignored by git. The script emits `manifest.json`, `sbom.cdx.json`, and `SHA256SUMS`. The smoke script covers hash/pin verification, CLI help, `check-config`, and a loopback QUIC-STREAM/1 TCP echo flow. This is a single-platform reference slice, not an installer, a six-platform gate, or a CI packaging job. See [packaging/windows-x64/README.md](../../packaging/windows-x64/README.md).

## Repository layout

| Directory | Purpose |
| :--- | :--- |
| `src/` | Libraries, CLI, server, desktop preview, and tools |
| `tests/` | Unit, loopback, and end-to-end test projects |
| `docs/en/`, `docs/zh-CN/` | Paired English and Chinese documentation |
| `scripts/ci/` | Repository checks, manifest validation, and pinned native staging |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `packaging/windows-x64/` | Reference Windows x64 bundle builder and smoke test |
| `native/` | Native-binary provenance, license texts, and pinned manifest (no MsQuic binaries committed) |
| `tools/` | Desktop/app assets and helper tooling |

## Contribution rules

- Work from your own worktree on a feature branch; do not edit another worktree.
- Keep the solution and filter in sync when adding or removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish implemented library slices, wired paths, explicit opt-ins, not-wired components, and unsupported features. Do not claim a v1.0.0 release, L3/gateway or Relay runtime, mobile apps, or a macOS native carrier.
- Update both English and Chinese documentation with user-visible changes, and include example configuration changes only after validating them against the current schema.
- Run the tree/docs/privacy/manifest checks plus the full Release build and test suite before committing. Run native-gated tests with the pinned runtime when your change touches transport or platform code.
- v1 has no legacy-carrier compatibility requirement; do not reintroduce TS1/HTTP-lane hosts, fallback ALPNs, or silent downgrades.

## Related pages

[Architecture](architecture.md) · [Module map](modules.md) · [Security and trust](security.md) · [Status and limits](status.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)
