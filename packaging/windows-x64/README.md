# Tsubasa-Sharp Windows x64 packaging compatibility entry point

This folder is kept for existing commands. `build.ps1` now forwards to the cross-platform
[portable release pipeline](../release/README.md) with `--rid win-x64`, producing the
`tsubasa-sharp-1.0.0-win-x64.zip` archive (CLI, ServerHost and Desktop preview, config templates,
licenses, manifest, CycloneDX SBOM, deterministic ZIP and `.sha256` sidecar) under
`artifacts/windows-x64/` by default.

The old `-MsQuicPackage <Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg>` and
`-MsQuicPath <msquic.dll>` inputs remain accepted and are still verified against the pinned
MsQuic 2.6.5 OpenSSL hash/architecture metadata. `smoke.ps1` remains a Windows PowerShell
verification/loopback script for the built bundle; the cross-platform `packaging/release/smoke.py`
is included in every archive and additionally verifies the Desktop payload, config templates and
archive members.

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
pwsh -NoProfile -File packaging/release/smoke.py `
  --bundle .\artifacts\windows-x64\tsubasa-sharp-1.0.0-win-x64 `
  --archive .\artifacts\windows-x64\tsubasa-sharp-1.0.0-win-x64.zip
```

For automatic pinned staging on all five desktop RIDs, invoke `packaging/release/build.py`
directly as documented in [the portable release pipeline](../release/README.md). This remains an
unsigned portable archive: no installer, MSI, code signing, service registration, auto-updater,
TUN/root escalation or tagged GitHub Release is provided.
