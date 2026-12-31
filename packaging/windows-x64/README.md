# Tsubasa-Sharp Windows x64 smoke script

This folder holds `smoke.ps1`, the Windows PowerShell verification/loopback script bundled into Windows x64 archives. Build the Windows x64 archive with the cross-platform [portable release pipeline](../release/README.md):

```powershell
python packaging/release/build.py --rid win-x64 --output-dir artifacts/windows-x64
```

The builder stages and verifies pinned MsQuic 2.6.5 OpenSSL inputs against `native/msquic/manifest.json`, produces `tsubasa-sharp-1.0.0-win-x64.zip` (CLI, ServerHost and Desktop preview, config templates, licenses, manifest, CycloneDX SBOM, deterministic ZIP and `.sha256` sidecar) under the output directory, and bundles this script into the archive.

`smoke.ps1` verifies manifest/SHA256SUMS/native pins and checksum coverage, runs CLI and ServerHost help and `check-config`, and runs a loopback flow from the packaged client entry through the packaged ServerHost QUIC stream listener to a local TCP echo target using synthetic credentials; pass `-SkipLoopback` to skip the flow.

```powershell
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 `
  -Bundle .\artifacts\windows-x64\tsubasa-sharp-1.0.0-win-x64
```

The cross-platform `packaging/release/smoke.py` is included in every archive and additionally verifies the Desktop payload, config templates and archive members. This is an unsigned portable archive: no installer, MSI, code signing, service registration, auto-updater, TUN/root escalation or tagged GitHub Release is provided. See [the portable release pipeline](../release/README.md) for the full asset matrix and automatic pinned staging on all five desktop RIDs.
