# Install and runtime requirements

**English** | [简体中文](../zh-CN/install.md) · [Documentation index](index.md)

> [!IMPORTANT]
> There is no tagged v1.0.0 release, installer, MSI, package, or service. At present you run Tsubasa-Sharp from a **Windows x64 reference bundle**, or build and publish it from source on Windows, Linux, or macOS. The handbook's hands-on Windows x64 setup was verified with a self-contained publish and the pinned MsQuic DLL; macOS native evidence comes from CI.

## What you need

| Requirement | Notes |
| :--- | :--- |
| **.NET SDK 11.0.101** | Pinned by `global.json`; projects target `net11.0`. Needed to build or publish from source. |
| **Python 3.10+** | Used by `scripts/ci/stage-msquic.py`, the documentation check, and packaging helpers. |
| **PowerShell 7** (`pwsh`) | Needed for the Windows x64 packaging script. |
| **MsQuic 2.6.5 OpenSSL runtime** | App-local `msquic.dll` on Windows, `libmsquic.so.2` on Linux, or `libmsquic.dylib` on macOS. Not committed; stage the pinned artifact with `scripts/ci/stage-msquic.py` or supply the official Windows/Linux package. Linux also needs `libssl3t64` and `libnuma1`. The pinned macOS dylibs are self-built release assets with a macOS 13 deployment target. |
| **TLS material** | Server certificate and private key, plus a PEM trust-root bundle for clients. See [Server configuration](server.md#certificates). |
| **Wintun 0.14.1** (optional) | Only for the explicit Windows TUN mode; `wintun.dll` for the process architecture. |

### Platform status

| Platform | Current support |
| :--- | :--- |
| **Windows x64** | Runnable client and server; reference bundle and native-gated loopback tests exist. The handbook's hands-on verification was local Windows x64 only. |
| **Linux x64** | Source build, publish, and staged pinned runtime are exercised by CI native-gated tests on Ubuntu 24.04 x64. Linux operational qualification is not claimed. |
| **macOS (arm64 / x64)** | Source build and publish with the matching pinned, self-built MsQuic 2.6.5 dylib (`osx-arm64` or `osx-x64`; macOS 13 deployment target). CI runs native-gated QUIC-STREAM/1 tests on macOS 15 arm64 and Intel: the full `QuicStreams.Tests` and `CLI.Tests` projects plus the selected ServerHost native group of 4 tests, with no skips in those groups. H3 ServerHost/Cover native groups run only on Windows/Ubuntu. No macOS app bundle or installer is provided. |
| **Windows ARM64 / Linux ARM64** | Cross-build only; not executed as part of the native gate. |
| **Android, iOS, OpenWrt** | Android has a build-verified client foundation (source-built APK/AAB and recorded direct Release build, signature, alignment, manifest, managed runtime and native-library pin checks; CI run `52746219529` at `e7e0beae` passed all 11 jobs including `android-build` job `163251690655`) that is not runtime-verified on a device or emulator. It loads shared client-v1 configuration from app-private `files/l3` (`client.json`, `trust-roots.pem`, optional `secrets/<name>`), installs a real `L3QuicTunClient`/`L3QuicClientSession` after the pinned MsQuic 2.6.5 OpenSSL preflight, and applies capture-aware TUN routes and bounded runtime-fault reconnect; missing/invalid configuration or a failed native preflight fails closed, and an installed client is not reloaded until the app process restarts. iOS has a client foundation with App Group L3 configuration/trust-root/credential loading, a production `NETunnelProviderManager` controller, a NetworkExtension packet-tunnel provider over `NEPacketTunnelFlow`, and CI-built pinned static MsQuic/OpenSSL archives; its unsigned simulator app and embedded `.appex` build in CI and 55 managed tests pass. It has not run on a device or simulator, is not signed/provisioned, and the operator must place the configuration files in the App Group container (missing or invalid configuration fails closed). No complete mobile VPN app, OpenWrt app, native package, or router port is delivered. See [Android client foundation](android-client.md) and [iOS client foundation](ios-client.md). |

## Option A: Windows x64 reference bundle

The repository includes one tracked packaging slice that builds a self-contained CLI and ServerHost directory, stages pinned MsQuic and Wintun beside them, and emits a ZIP, manifest, SBOM, and checksums. It is a reference deliverable, not an installer or release gate.

From a clean tracked tree with PowerShell 7, Python 3.10+, and the pinned SDK:

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 `
  -Bundle .\artifacts\windows-x64\tsubasa-sharp-<version>-win-x64
```

You can pass `-MsQuicPath <msquic.dll>` instead of the NuGet package. Unzipping produces one top-level folder with `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, `licenses/`, `cli/`, and `server/`. `cli/` contains `tsubasa.exe`; `server/` contains `TsubasaSharp.ServerHost.exe`. Each application folder also holds its own `msquic.dll` (pinned 2.6.5 OpenSSL) and `wintun.dll` (0.14.1, staged but not exercised by the smoke script), plus the self-contained .NET runtime files. Neither application needs a separate .NET runtime install. The builder uses the repository's current version for the bundle name; there is no v1.0.0 tag. See [the packaging README](../../packaging/windows-x64/README.md) for inputs, layout, and limits.

## Option B: Build and publish from source

### 1. Build the binaries

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
```

To build only the user-facing hosts:

```powershell
dotnet build src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release
dotnet build src/TsubasaSharp.ServerHost/TsubasaSharp.ServerHost.csproj -c Release
```

### 2. Stage the pinned MsQuic runtime

Pick the runtime identifier for the machine that will execute the binaries (`win-x64`, `linux-x64`, `win-arm64`, `linux-arm64`, `osx-arm64`, or `osx-x64`). The helper verifies pinned hashes and writes into an ignored directory:

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
# Windows file: tmp/native-staged/msquic.dll
```

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
# Linux file: tmp/native-staged/libmsquic.so.2
```

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
# macOS files: libmsquic.dylib plus libmsquic.2.dylib and libmsquic.2.6.5.dylib aliases
# Use --rid osx-x64 on Intel Macs.
```

Add `--offline` to use a previously cached package, or `--archive` to supply a local archive. The native files are not committed.

### 3. Publish runnable hosts

For a self-contained Windows x64 CLI and server:

```powershell
dotnet publish src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release -r win-x64 --self-contained true -o out/cli -p:PublishReadyToRun=false -p:ErrorOnDuplicatePublishOutputFiles=false
dotnet publish src/TsubasaSharp.ServerHost/TsubasaSharp.ServerHost.csproj -c Release -r win-x64 --self-contained true -o out/server -p:PublishReadyToRun=false -p:ErrorOnDuplicatePublishOutputFiles=false
Copy-Item tmp/native-staged/msquic.dll out/cli/msquic.dll -Force
Copy-Item tmp/native-staged/msquic.dll out/server/msquic.dll -Force
```

The published executables are `out/cli/tsubasa.exe` and `out/server/TsubasaSharp.ServerHost.exe`. On Windows, a framework-dependent `dotnet run` or apphost may load an older `msquic.dll` from the .NET shared runtime before the app-local copy. Prefer a self-contained publish or the reference bundle so the pinned 2.6.5 runtime is used.

On Linux, publish with `-r linux-x64 --self-contained true` and copy `tmp/native-staged/libmsquic.so.2` beside each executable. Install `libssl3t64` and `libnuma1` first. On macOS, publish with `-r osx-arm64` or `-r osx-x64` and `--self-contained true`, staging the same RID, then copy the staged `libmsquic*.dylib` files beside each executable. The pinned macOS dylib has a macOS 13 deployment target.

## TLS assets and permissions

Before the quick start, prepare:

| File | Purpose | Permissions |
| :--- | :--- | :--- |
| `ca.pem` | Trust root bundle passed to QUIC clients as `--trust-root`. Encrypted DNS needs a separate `--dns-trust-root` bundle that trusts the DNS endpoint certificate (see [Client configuration: DNS](client.md#dns)); this file works for DNS only if it actually contains that DNS server's issuing root. UTF-8 PEM with 1–64 `CERTIFICATE` blocks, at most 1 MiB. | Protect according to your environment. |
| `server.pem` | Leaf certificate for the hostname clients connect to, including a matching SAN and `serverAuth` EKU, issued by a CA the client trusts. | Owner-only. |
| `server-key.pem` | Private key for `server.pem`. | Owner-only. |
| Token store directory | Holds digest-only `bearer-tokens.json`. | Owner-only directory. |

On Unix, run `chmod 600 <tsubasa-dir>/pki/server.pem <tsubasa-dir>/pki/server-key.pem` and `chmod 700 <tsubasa-dir>/tokens` (use your token-store path). On Windows, restrict the certificate, key, and token-store ACLs to the current user, `SYSTEM`, and `Administrators`. The copy-paste `icacls` commands for both TLS files are in [Quick start: Protect the TLS files](quick-start.md#protect-the-tls-files). ServerHost checks the permissions of both the certificate and key before loading them and refuses broad ACLs; the error can name the private key even when the certificate file is the one too open. Restricting the folder alone does not replace these file checks.

Obtain a certificate from your own CA or a public CA for this walkthrough (manual PEM files). The schema also supports `acme`, and ServerHost composes an opt-in host-owned ACME lifecycle with explicit consent settings, but public-CA issuance and live DNS verification are not qualified and there is no dedicated ACME CLI management. See [Server configuration](server.md#certificates).

## Verify the binaries

```powershell
.\tsubasa.exe help
.\TsubasaSharp.ServerHost.exe --help
```

`tsubasa` exits `0` on success or clean shutdown, `1` when configuration or runtime checks fail, and `2` for usage errors. Errors are written to stderr as `error: <code> [<json-path>]: <message>`.

## Optional extras

- **Windows TUN:** place `wintun.dll` (0.14.1) next to the executable or pass `--tun-wintun-dll` with an absolute path; run from an elevated terminal. The product does not install a driver. See [Windows TUN opt-in](windows-tun.md).
- **System proxy:** no extra binary is needed; configuration and per-run consent flags are required. Real OS proxy mutation is not verified.
- **Linux network tuning:** root plus `--consent` is required for `network-tuning apply/restore`; see [Protocols and platform helpers](protocols.md#platform-helpers-explicit-opt-in).

## Next steps

Continue with the [Quick start](quick-start.md), or read the [Server configuration](server.md) and [Client configuration](client.md) references.

---

**English** | [简体中文](../zh-CN/install.md) · [Documentation index](index.md)
