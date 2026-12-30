# Tsubasa-Sharp Windows x64 reference bundle

This directory defines the first tracked packaging slice for the v1.0.0 six-platform
readiness gate: a reproducible, self-contained **Windows x64 reference deliverable**
for the validated thin-QUIC code. It is not a signed installer, an MSI, an
auto-updating release, or evidence that the six-platform gate is closed.

The bundle carries two applications built from the same commit and version
(0.7.0 in this slice):

- `cli/tsubasa.exe` - the TsubasaSharp v1 client CLI (SOCKS5 local proxy over
  QUIC-STREAM/1).
- `server/TsubasaSharp.ServerHost.exe` - the development ServerHost with the
  Cover HTTPS listener and the optional QUIC-STREAM/1 listener.

Both are self-contained `win-x64` publishes: a .NET runtime install is not
required on the target machine. Neither application loads `wintun.dll` during
the packaging smoke (the explicit Windows TUN CLI opt-in is not exercised by
this slice); Wintun is staged for layout consistency with the release plan.
The Desktop application and live TUN data-plane validation remain out of scope
for this slice.

## Bundle layout

Unzipping `tsubasa-sharp-0.7.0-win-x64.zip` yields one top-level directory:

    tsubasa-sharp-0.7.0-win-x64/
      README.md                     this note
      smoke.ps1                     bundle verification and loopback smoke script
      manifest.json                 payload inventory, source commit, toolchain, native pins
      sbom.cdx.json                 CycloneDX 1.5 SBOM (applications, .NET/NuGet deps, native pins)
      SHA256SUMS                    SHA-256 for every file in the bundle except itself
      licenses/
        Tsubasa-Sharp-LICENSE.txt
        THIRD-PARTY-NOTICES.md
        MsQuic-LICENSE.txt
        MsQuic-THIRD-PARTY-NOTICES.txt
        Wintun-LICENSE.txt
      cli/
        tsubasa.exe
        tsubasa.dll, tsubasa.deps.json, tsubasa.runtimeconfig.json
        TsubasaSharp.RuleSets.Tool.dll  (runtime dependency of RuleSets.Feed)
        msquic.dll                    pinned MsQuic 2.6.5 (OpenSSL), x64
        wintun.dll                    pinned Wintun 0.14.1, x64 (staged; not exercised by smoke)
        ... remaining managed assemblies and runtime files
      server/
        TsubasaSharp.ServerHost.exe
        TsubasaSharp.ServerHost.dll, .deps.json, .runtimeconfig.json
        msquic.dll                    pinned MsQuic 2.6.5 (OpenSSL), x64
        wintun.dll                    pinned Wintun 0.14.1, x64 (staged; not exercised by smoke)
        ... remaining managed assemblies and runtime files

`manifest.json` records the source commit, whether tracked files were dirty, the
SDK version, the publish switches (`PublishReadyToRun=false`, no debug symbols),
and the exact size/SHA-256 of every payload file. It also pins the delivered
native binaries:

| Native | Version | Size (bytes) | SHA-256 |
| --- | --- | ---: | --- |
| `msquic.dll` (OpenSSL, x64) | 2.6.5.166610886 | 4,196,136 | `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9` |
| `wintun.dll` (x64) | 0.14.1 | 427,552 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

The `msquic.dll` binary is **not committed to this repository**. The build
takes it from an operator-supplied official NuGet package (or an identical local
file), verifies its size, SHA-256, PE machine type, FileVersion and
ProductVersion, and places it next to each executable. Its license texts are
tracked under `native/msquic/` and copied into the bundle. The Wintun 0.14.1
DLL and license are already tracked under `native/win-x64/wintun/`.

## Why the native binary is overwritten after publish

The .NET runtime pack used for self-contained `win-x64` publish carries its own
`msquic.dll` (2.5.12). The thin-QUIC hosts require MsQuic **2.6.5** and reject
other versions (`MsQuicHostRuntime.EnsureSupported`). The MsQuic loader checks
`msquic.dll` in the application directory before any other candidate on Windows.
The build therefore replaces the runtime-pack DLL in both `cli/` and `server/`
with the pinned 2.6.5 OpenSSL build and re-verifies the staged copy. Do not
replace or remove the app-local `msquic.dll`.

`ErrorOnDuplicatePublishOutputFiles=false` is passed to `dotnet publish` to
resolve the SDK's RID/non-RID output collision for the `TsubasaSharp.RuleSets.Tool`
helper project (the same switch recorded in the earlier bench build notes). The
managed `TsubasaSharp.RuleSets.Tool.dll` is a runtime dependency of
`TsubasaSharp.RuleSets.Feed` and is kept. Only the helper's unused
`TsubasaSharp.RuleSets.Tool.exe`, `.deps.json` and `.runtimeconfig.json` are
pruned from each app directory. No product source is changed by this switch.

## Building the bundle

Requirements on the build host:

- Windows x64 with PowerShell 7 (`pwsh` 7.0 or newer).
- .NET SDK **11.0.101** (the repository `global.json` pin). If it is not first on
  `PATH`, pass `-DotNet <path-to-dotnet.exe>`; the script also falls back to
  `%USERPROFILE%\.dotnet\dotnet.exe`.
- Python 3.10 or newer (standard library only), optionally passed as `-Python`.
- `git` on `PATH`, and a checkout of this repository.
- The pinned MsQuic input, either as the official NuGet package or as the
  identical DLL:

  - `Microsoft.Native.Quic.MsQuic.OpenSSL` **2.6.5** package
    (`https://www.nuget.org/packages/Microsoft.Native.Quic.MsQuic.OpenSSL/2.6.5`),
    package SHA-256
    `60b524e059bd6be05838171866f3da9f8b16746fbb4d07688836ee113415c20a`,
    member `build/native/bin/x64/msquic.dll`; or
  - a local `msquic.dll` with the SHA-256 shown in the table above (for example
    the file extracted from that package or copied from the validated thin-QUIC
    prototype).

From the repository root, with a clean tracked working tree:

    # Option A: official NuGet package (recommended, avoids picking the wrong DLL)
    pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg

    # Option B: validated local msquic.dll
    pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPath C:\path\to\msquic.dll

    # If dotnet or python is not on PATH:
    pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPackage C:\path\to\package.nupkg -DotNet "$env:USERPROFILE\.dotnet\dotnet.exe" -Python C:\path\to\python.exe

The script refuses to build if the tracked tree is dirty, so the manifest
records a clean commit. For a local trial that is not for redistribution, pass
`-AllowDirty`; the manifest and SBOM then record `dirty=true` /
`tsubasa:sourceDirty=true`. It also checks that `Directory.Build.props`
`<Version>` matches `release-inputs.json` (`0.7.0`).

Outputs are written under the git-ignored `artifacts/windows-x64/` directory:

    artifacts/windows-x64/tsubasa-sharp-0.7.0-win-x64/          assembled bundle directory
    artifacts/windows-x64/tsubasa-sharp-0.7.0-win-x64.zip       deterministic ZIP of that directory
    artifacts/windows-x64/tsubasa-sharp-0.7.0-win-x64.zip.sha256  the ZIP's SHA-256 sidecar

The script writes only under `artifacts/windows-x64/`. It builds into
`artifacts/windows-x64/.work`, and replaces the previous bundle, ZIP and
`.sha256` sidecar only after the new bundle is fully staged and assembled; a
failed build leaves any previous final outputs untouched and retains the
staging directory (`.work`) for inspection.

### Reproducibility notes

- `assemble.py` writes `manifest.json` and `sbom.cdx.json` with sorted keys and
  sorted component lists, and no timestamp fields.
- `SHA256SUMS` is sorted and excludes only itself. `manifest.json`'s `files`
  list covers the payload (everything except `manifest.json`, `sbom.cdx.json`
  and `SHA256SUMS`).
- The ZIP entries are sorted, use a fixed 1980-01-01 timestamp, fixed Unix file
  mode and maximum deflate compression, and contain no extra attributes. The
  same staged payload produces the same ZIP bytes on the same Python runtime.
- The SBOM reads NuGet license metadata from the local package cache
  (`NUGET_PACKAGES` or `%USERPROFILE%\.nuget\packages`); run the build on a host
  whose cache contains the restored packages (the publish step restores them).
  Missing nuspec metadata becomes `NOASSERTION` rather than being guessed.
- Bit-for-bit reproducibility of the compiled assemblies and ZIP across hosts
  depends on the same SDK, runtime packs and native inputs; the manifest and
  SBOM always state the exact commit, SDK and file hashes actually used.

## Verifying a bundle

Every file except `SHA256SUMS` itself is covered. From the bundle directory:

    Get-Content .\SHA256SUMS | Where-Object { $_ } | ForEach-Object {
      $hash, $relative = $_ -split '  ', 2
      if ((Get-FileHash -Algorithm SHA256 -LiteralPath $relative).Hash.ToLower() -ne $hash) { throw "mismatch: $relative" }
    }

`smoke.ps1` performs this verification itself, together with the runtime checks
below.

## Smoke test

With PowerShell 7 and the bundle directory (or an unzipped copy of it):

    pwsh -NoProfile -File .\smoke.ps1 -Bundle .\tsubasa-sharp-0.7.0-win-x64

What it checks:

1. Every file in the bundle is covered by `SHA256SUMS` and matches, the manifest
   describes exactly one `cli` and one `server` app, and both delivered
   `msquic.dll` / `wintun.dll` files match the pinned hashes and FileVersion /
   ProductVersion in the manifest.
2. `cli\tsubasa.exe help` and `server\TsubasaSharp.ServerHost.exe --help` exit 0
   and print their usage.
3. `cli\tsubasa.exe check-config --config <generated>` accepts a minimal
   QUIC-STREAM/1 client document, and `check-config --check-secrets --trust-root
   <generated root>` resolves a synthetic environment credential and reports
   `composition: accepted`. This composes the thin-QUIC host, so it proves the
   app-local MsQuic 2.6.5 OpenSSL DLL loads and passes the runtime version gate.
4. Loopback flow (skipped with `-SkipLoopback`): using a synthetic CA generated
   in a temporary directory and a token issued by the packaged ServerHost
   `token issue`, it starts the packaged ServerHost (Cover + QUIC-STREAM/1,
   ephemeral test ports) and the packaged CLI (`run`). It then sends 8,193
   pseudo-random bytes through the CLI's SOCKS5 listener, routed by an explicit
   client policy rule to a temporary TCP echo listener on the host, and verifies
   the echoed bytes match (SHA-256), the client reports
   `exit: edge-a state=Connected carrier=QUIC-STREAM/1`, and neither process
   leaks the token into stdout/stderr.

The loopback check needs one active **non-loopback IPv4** address on the test
host: loopback destinations are platform-protected and never rerouted by client
policy, so the flow uses that host address as the exit target and a temporary
TCP echo listener bound there. The generated server certificate and trust root
are synthetic and short-lived; nothing outside the temporary directory and
local listeners is touched. The script force-stops its child processes during
cleanup (it does not implement graceful Ctrl+C shutdown; that path is covered
by `tests/TsubasaSharp.Cli.Tests/CliThinQuicEndToEndTests.cs`). It does not
exercise Wintun/TUN, DNS, an upstream proxy, or a production certificate chain.
Use `-KeepTemp` to retain the temporary configs and logs, and
`-SkipLoopback` on a host without a suitable interface or when only the
offline help/config checks are wanted.

## Running from the bundle

The examples assume the current directory is the bundle root and that you have
your own certificates, CA trust root and token store.

Issue a bearer token with the packaged ServerHost (the plaintext is shown once):

    .\server\TsubasaSharp.ServerHost.exe token issue --store C:\ProgramData\TsubasaSharp\tokens --label edge-a --lifetime-days 30

Start the development ServerHost:

    .\server\TsubasaSharp.ServerHost.exe serve --config C:\ProgramData\TsubasaSharp\server.json --allow-external-certificate-files

`--allow-external-certificate-files` is required when the server config refers
to certificate/key material by file path. `--ephemeral-ports-for-testing` is
test-only and must not be used in a deployment. The Host prints the resolved
Cover and QUIC-STREAM/1 ports on startup. Run the CLI with a client config and
trust root:

    $env:TSUBASA_SMOKE_TOKEN = '<token from token issue>'
    .\cli\tsubasa.exe check-config --config C:\ProgramData\TsubasaSharp\client.json --check-secrets --trust-root C:\ProgramData\TsubasaSharp\trust.pem
    .\cli\tsubasa.exe run --config C:\ProgramData\TsubasaSharp\client.json --trust-root C:\ProgramData\TsubasaSharp\trust.pem

A client document in the shape used by the smoke test (replace endpoints,
token environment variable, ports and policy with your own values):

    {
      "version": 1,
      "localProxy": { "bind": "127.0.0.1", "port": 1080 },
      "nodes": [{
        "id": "edge-a",
        "name": "Edge A",
        "endpoint": "https://198.51.100.10:8443/",
        "serverName": "edge.example.com",
        "credential": { "kind": "environment", "name": "TSUBASA_EDGE_A_TOKEN" }
      }],
      "pools": [{ "id": "primary", "members": ["edge-a"], "selector": "failover" }],
      "policy": { "defaultPool": "primary" }
    }

A server document in the shape used by the smoke test (manual PEM paths are
examples; `quicStream.allow` must list the exit destination as seen by the
ServerHost and the port(s) the client may route there):

    {
      "version": 1,
      "domains": ["edge.example.com"],
      "listeners": [{ "id": "primary", "bind": "0.0.0.0", "port": 8443 }],
      "certificate": {
        "kind": "manualPem",
        "certificate": { "path": "C:\\ProgramData\\TsubasaSharp\\server-cert.pem" },
        "privateKey": { "path": "C:\\ProgramData\\TsubasaSharp\\server-key.pem" }
      },
      "cover": { "mode": "welcome", "welcome": { "brandName": "Example" } },
      "quicStream": {
        "bind": "0.0.0.0",
        "port": 4443,
        "tokenStoreDirectory": "<absolute path to an existing token store directory>",
        "allow": [{ "cidr": "203.0.113.0/24", "ports": [443] }],
        "congestionControl": "cubic"
      }
    }

The configuration schema is owned by the product source and tests; see
`README.md` and `docs/en/development.md` in the repository for the full schema
and security guidance. This bundle is a reference deliverable, not a
configuration generator.

## Upgrade and rollback

The bundle directory name carries the product version. Deploy a new version
alongside the old one (for example unpack
`tsubasa-sharp-0.7.0-win-x64.zip` into a new sibling directory), point your
service/launcher at the new directory, and keep the previous directory for
rollback. Do not overwrite a directory in place while its processes are
running, and do not mix `msquic.dll` files between versions. Each bundle's
`manifest.json` and `SHA256SUMS` let you confirm which build is active. There is
no installer, Windows service wrapper, or automatic updater in this slice.

## Scope and known gaps

- This is a **reference slice**, not the complete six-platform deliverable.
  macOS, Linux and Windows arm64 bundles are not built here.
- No installer/MSI, code signing, service registration, firewall rule, or
  auto-update mechanism is included.
- `wintun.dll` is staged and checked; the explicit Windows TUN CLI opt-in is
  not exercised by the packaging smoke, and TUN mode plus a real system-wide
  proxy setup are not validated by this slice.
- The Desktop application is not part of the bundle.
- CI's `packaging-windows-x64` job on `windows-latest` downloads the pinned
  official MsQuic 2.6.5 NuGet package, verifies its SHA-256 and byte size, runs
  `build.ps1` and the full `smoke.ps1` (including the loopback QUIC flow), checks
  the manifest provenance (`dirty=false`, commit equal to `github.sha`) and ZIP
  sidecar, and uploads the ZIP, `.sha256`, `manifest.json` and `sbom.cdx.json`
  as a 14-day workflow artifact. This does not change the scope limits above:
  the job is a Windows x64 CLI+ServerHost reference slice only, not a signed
  release, installer, Desktop bundle, TUN validation, or service.
- The manifest's `fileCount` and `totalBytes` describe payload files (not the
  three metadata files). Use `SHA256SUMS` for the complete file list.

The six-platform readiness report remains the authority on gate status:
`tmp/v1.0.0-run/reports/six-platform-readiness.md` at the time of this slice.
