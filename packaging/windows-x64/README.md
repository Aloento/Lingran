# Lingran Windows x64 smoke script

This folder holds `smoke.ps1`, the optional Windows PowerShell wrapper bundled into Windows x64 archives. Build the Windows x64 archive with the cross-platform [portable release pipeline](../release/README.md):

```powershell
python packaging/release/build.py --rid win-x64 --output-dir artifacts/windows-x64
```

The builder stages and verifies pinned MsQuic 2.6.5 OpenSSL inputs against `native/msquic/manifest.json`, produces `lingran-1.0.0-win-x64.zip` (CLI, ServerHost and Desktop preview, config templates, licenses, manifest, CycloneDX SBOM, deterministic ZIP and `.sha256` sidecar) under the output directory, and bundles this script into the archive.

`smoke.ps1` is a thin wrapper: it locates `smoke.py` next to itself in the extracted archive and forwards `-Bundle`, `-SkipLoopback`, `-SkipRun`, `-KeepTemp`, `-AllowDirty`, `-ExpectedCommit` and `-Archive` to it, plus any unrecognized arguments unchanged. Python 3.10+ is required because the cross-platform `smoke.py` is the single implementation. `smoke.py` verifies manifest/SHA256SUMS/native pins and checksum coverage, runs CLI and ServerHost help and `check-config`, and (unless `-SkipLoopback`) runs a loopback flow from the packaged client entry through the packaged ServerHost StreamCoreV1 listener (with T1/TLS-TCP fallback available on the same port) to a local TCP echo target using synthetic credentials.

```powershell
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 `
  -Bundle .\artifacts\windows-x64\lingran-1.0.0-win-x64
```

The cross-platform `packaging/release/smoke.py` is included in every archive; the Windows wrapper does not duplicate its checks and adds no separate verification path. This is an unsigned portable archive: no installer, MSI, code signing, service registration, auto-updater, TUN/root escalation or tagged GitHub Release is provided. See [the portable release pipeline](../release/README.md) for the full asset matrix and automatic pinned staging on all five desktop RIDs.
