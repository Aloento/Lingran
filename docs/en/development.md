# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

## Prerequisites

- .NET SDK **11.0.101** pinned by `global.json` (target framework `net11.0`). Use the repository-local or installed .NET SDK.
- Node.js is needed only for repository helper scripts if you run the JavaScript tooling.
- For native-gated QUIC-STREAM/1 tests: Windows x64 with the operator-supplied MsQuic 2.6.5 OpenSSL runtime DLL (`msquic.dll`). The binary is not committed.

## Build and test

```powershell
$msquic = '<path-to-msquic.dll>'
dotnet build TsubasaSharp.slnx -c Release -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

Native integration cases are environment-gated. To include them:

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

Native-gated cases are Windows x64 loopback tests only; they do not exercise remote nodes, lossy networks, Linux or ARM64.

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
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` — verifies that `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list exactly the tracked `*.csproj` files and no retired project references/directories.
- `check-docs.py` — verifies paired English/Chinese doc pages, resolvable relative links and doc-set parity.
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
| `src/` | 47 library, CLI, server, desktop and tool projects |
| `tests/` | 42 test projects (unit, loopback and end-to-end) |
| `docs/en/`, `docs/zh-CN/` | Bilingual documentation (6 paired pages) |
| `scripts/ci/`, `scripts/v1/` | Repository checks and privacy scan |
| `tools/` | Desktop/app assets and helper tooling |

## Contribution rules

- Build and test from your own worktree on a feature branch; never edit another worktree.
- Keep the solution and filter in sync when adding/removing projects; delete project READMEs with their project.
- Keep claims evidence-based: distinguish implemented library slices, wired paths, explicit opt-ins, not-wired components and disabled features. Do not claim v1.0.0 is released.
- Run tree/docs/privacy checks plus the full Release build and test suite before committing.
- No legacy-carrier compatibility is required for v1; do not reintroduce TS1/HTTP-lane hosts or fallback ALPNs.

## Related documentation

- [Architecture](architecture.md) — components and flow
- [Project status](status.md) — capabilities and evidence
- [Security model](security.md) — trust boundaries and limits
- [Module reference](modules.md) — every project by role
- [Documentation index](index.md) · [README](../../README.md)
- [ADR-0001: Anti-detection hardening of QUIC-STREAM/1](../adr/ADR-0001-anti-detect-hardening.md)

---

**English** | [简体中文](../zh-CN/development.md)
