# Install and runtime requirements

**English** | [简体中文](../zh-CN/install.md) · [Documentation index](index.md)

> [!IMPORTANT]
> Version metadata is **1.0.0** and CI builds reproducible portable archives for Windows x64, Linux x64/arm64 and macOS x64/arm64, plus separately labeled Android debug-signed and iOS simulator previews. These are unsigned portable archives, not installers, MSI/DEB/RPM/PKG packages, qualified OS services, or a tagged/published GitHub Release. Desktop archives include `service/README.md` documenting optional C# ServerHost `service` commands (systemd, launchd, Windows SCM); services are not installed by the archive, and real service-manager installation/runtime is not qualified. No production qualification is claimed. The workflow definitions describe these build/packaging jobs; no hosted `ci.yml` run exists at `e5dfbe80`, so the artifacts and jobs below are unverified at this candidate. See [release notes](release-notes.md) and [release checklist](release-checklist.md).

## What you need

| Requirement | Notes |
| :--- | :--- |
| **Portable archive** | `lingran-1.0.0-<rid>.zip` on Windows x64, or `.tar.gz` on Linux/macOS. Each archive carries a self-contained CLI, ServerHost and Desktop preview at version 1.0.0, so the target machine does not need a separate .NET runtime install. |
| **.NET SDK 11.0.101** | Pinned by `global.json`; projects target `net11.0`. Needed only to build or package from source. |
| **Python 3.10+** | Used by `smoke.py` in every archive, `scripts/ci/stage-msquic.py`, documentation checks, and the packaging helpers. Standard library only for archive smoke. |
| **PowerShell 7** (`pwsh`) | Optional: only for the Windows archive `smoke.ps1` script, a thin wrapper that forwards to `smoke.py` and still requires Python 3.10+ (the cross-platform `smoke.py` uses Python). |
| **MsQuic 2.6.5 OpenSSL runtime** | Bundled app-locally in every desktop archive: `msquic.dll`, `libmsquic*.so*`, or `libmsquic*.dylib`. Not committed to git. Linux also needs system `libssl3t64` and `libnuma1` (Ubuntu 24.04 names). The pinned macOS dylibs have a macOS 13 deployment target. |
| **TLS material** | Server certificate and private key, plus a PEM trust-root bundle for clients. See [Server configuration](server.md#certificates). |
| **Wintun 0.14.1** (optional) | Windows archives stage `wintun.dll` beside each app for the explicit legacy Windows TUN opt-in; ordinary proxy use and archive smoke do not load it. The L3 Windows client backend uses the same driver through its own explicit L3 opt-in. |

### Platform status

| Platform | Distribution and support |
| :--- | :--- |
| **Windows x64** | `lingran-1.0.0-win-x64.zip` (CLI, ServerHost, Desktop preview) with app-local MsQuic 2.6.5 OpenSSL and Wintun 0.14.1. The `packaging` CI job is defined to run the full Windows archive smoke, including a loopback flow; no hosted `ci.yml` run exists at `e5dfbe80`. Not a signed installer; optional C# ServerHost `service` commands are documented in `service/README.md` (not auto-installed or runtime-qualified). |
| **Linux x64 / arm64** | `lingran-1.0.0-linux-x64.tar.gz` and `lingran-1.0.0-linux-arm64.tar.gz` (CLI, ServerHost, Desktop preview) with pinned MsQuic `.so` files and executable modes. Requires `libssl3t64` and `libnuma1`. The `packaging` CI job is defined to run both RIDs on matching Ubuntu runners; unverified at `e5dfbe80`. Optional C# ServerHost `service` systemd commands are documented in `service/README.md` (not auto-installed or runtime-qualified). Linux operational/production qualification is not claimed. |
| **macOS x64 / arm64** | `lingran-1.0.0-osx-x64.tar.gz` and `lingran-1.0.0-osx-arm64.tar.gz` (CLI, ServerHost, Desktop preview) with pinned, self-built MsQuic 2.6.5 dylibs (macOS 13 deployment target). The `packaging` CI job is defined to run both on macOS 15 arm64/Intel; unverified at `e5dfbe80`. Archives are unsigned and not notarized; no `.app` bundle or signed installer is provided. Optional C# ServerHost `service` commands can render/install a launchd LaunchDaemon (see `service/README.md`); nothing is auto-installed and real launchd installation/runtime is not qualified. |
| **Windows ARM64** | Not in the v1.0.0 distribution matrix. Source build/cross-build support remains as listed in [Development and testing](development.md). |
| **Android preview** | The workflow is defined to package the Release APK as `lingran-1.0.0-android-preview.zip`, explicitly labeled `android-debug-signature`, not release-signed and not Play-ready. Build, signature, 16 KB alignment, badging and pinned native checks only; **no hosted run exists at `e5dfbe80`, and no device or emulator runtime is claimed**. |
| **iOS simulator preview** | The workflow is defined to package the unsigned `iossimulator-arm64` `.app` and embedded packet-tunnel `.appex` as `lingran-1.0.0-ios-simulator-unsigned.zip`. Managed tests/build/static bundle checks only; **no hosted run exists at `e5dfbe80`, and no Apple signing, provisioning profile, device IPA, App Store upload, or device/simulator runtime is claimed**. |

## Option A: Use a portable archive (recommended)

The v1.0.0 packaging pipeline is tracked under [packaging/release](../../packaging/release/README.md). There is no tagged release or hosted artifact at `e5dfbe80`; after a verified CI run, take the artifact for your RID from its `release-index` output for the exact commit. The workflow defines `packaging`, `android-build` and `ios-build` uploading artifacts, and `release-index` verifying all seven assets and emitting `release-manifest.json` plus top-level `SHA256SUMS`; these jobs have not run at `e5dfbe80`.

| Target | Archive |
| :--- | :--- |
| Windows x64 | `lingran-1.0.0-win-x64.zip` |
| Linux x64 | `lingran-1.0.0-linux-x64.tar.gz` |
| Linux arm64 | `lingran-1.0.0-linux-arm64.tar.gz` |
| macOS x64 | `lingran-1.0.0-osx-x64.tar.gz` |
| macOS arm64 | `lingran-1.0.0-osx-arm64.tar.gz` |
| Android preview | `lingran-1.0.0-android-preview.zip` |
| iOS simulator preview (unsigned) | `lingran-1.0.0-ios-simulator-unsigned.zip` |

Extract the desktop archive. It yields one top-level directory named `lingran-1.0.0-<rid>/` containing:

```text
lingran-1.0.0-<rid>/
  cli/       lingran[.exe] + self-contained runtime + pinned MsQuic files
  server/    Lingran.ServerHost[.exe] + self-contained runtime + pinned MsQuic files
  desktop/   Lingran.Desktop[.exe] + self-contained runtime + pinned MsQuic files
  config/    server.example.json, client.example.json
  service/   README.md for optional C# ServerHost service commands (no helper script)
  licenses/  AGPL-3.0-only license, THIRD-PARTY-NOTICES, MsQuic/OpenSSL provenance,
             NuGet/INDEX.md + NuGet/<package>/<version>/ license texts and NOTICE.txt
  manifest.json, sbom.cdx.json, SHA256SUMS
  README.md, smoke.py
```

Windows archives also contain `smoke.ps1`; every platform's `service/` directory contains only `README.md`, which documents the C# ServerHost `service` commands. Desktop archives contain `wintun.dll` beside each Windows app. Verify inside the extracted directory:

```bash
python smoke.py
```

This checks every `SHA256SUMS` entry, manifest payload hashes, bundled per-package NuGet licenses/SBOM assertions (no `NOASSERTION`), config templates, CycloneDX SBOM references, native pins and binary architecture, then runs packaged CLI `help`, ServerHost `--help`, client-template `check-config` and a local SOCKS5 -> StreamCoreV1 -> TCP echo loopback flow using only temporary synthetic PKI/tokens. The default loopback template is StreamCoreV1 (UDP) with same-port T1/TLS-TCP fallback; smoke reads the ServerHost `streamcore:` or `tcp-fallback:` port line instead of a fixed legacy carrier string. Use `python smoke.py --skip-loopback` for static/command checks without starting local processes. The program also runs `service --help` and validates `service/README.md` (README/help only; real service installation is not exercised). The Desktop preview is statically verified here but not launched by smoke; start it from a graphical session. **Candidate status (release-prep, 2027-01-02):** the checked `smoke.py`, `smoke.ps1`, `release_index.py`, templates and bundle README match StreamCoreV1 + T1/TLS-TCP; both packaged config templates now state `profile: streamCoreV1` and `tcpFallback: true` explicitly and contain no `fastTcpRaw` block. A prior read-only audit recorded a clean local `win-x64` build and full archive smoke at `e5dfbe80`; release-prep did not rebuild that archive after its template/documentation edits. The other four desktop RIDs, the seven-archive release index, mobile packaging and hosted CI at `e5dfbe80` remain unverified, and no tag or Release has been created. Smoke does not launch the Desktop GUI or block UDP to exercise T1 fallback.

> [!WARNING]
> The packaged `server.example.json` is rendered per platform with validator-required absolute deployment paths (`/etc/lingran/...` on Linux/macOS, `C:/ProgramData/Lingran/...` on Windows). Replace `edge.example.com` and provide your own certificate/token material; if you choose another deployment root, update all three paths together. `check-config` and `serve` require absolute paths. The client template has no path fields.

The Android and iOS preview zips are separate artifacts with their own `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, `licenses/` and README. They are not part of the desktop archives. See [Android client foundation](android-client.md) and [iOS client foundation](ios-client.md).

No systemd unit, Windows service, installer, uninstaller, auto-updater, firewall rule, OS proxy mutation or DNS change is installed by any archive. The macOS L3 LaunchDaemon helper is an explicit operator command and installs nothing during extraction. Optional C# ServerHost `service install|uninstall|status` commands for systemd, launchd and Windows SCM are documented in `service/README.md` and must be run explicitly; archive smoke validates only `service/README.md` and `service --help` (C# unit tests use a fake runner/filesystem), not a real service installation or runtime. Continue with the [Quick start](quick-start.md).

## Option B: Build and package from source

### 1. Build the binaries

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
```

To build only the user-facing hosts:

```powershell
dotnet build src/Lingran.Cli/Lingran.Cli.csproj -c Release
dotnet build src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release
dotnet build src/Lingran.Desktop/Lingran.Desktop.csproj -c Release
```

### 2. Build a v1.0.0 portable archive

From a clean tracked tree with Python 3.10+ and the pinned SDK (network access, or a populated `tmp/native-supply-cache`):

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` accepts `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64` or `osx-arm64`. The builder stages and verifies pinned MsQuic inputs via `scripts/ci/stage-msquic.py`, publishes each app self-contained (`DebugType=None`, `DebugSymbols=false`, `PublishReadyToRun=false`), replaces any runtime-pack MsQuic binary with the pinned files, copies licenses/templates, and emits `manifest.json`, `sbom.cdx.json`, `SHA256SUMS`, a deterministic archive and `.sha256` sidecar. `--native-dir`, `--offline`, `--archive` and `--dotnet` are available for controlled environments. A dirty tree is refused unless `--allow-dirty` is used for a local non-redistributable trial.

The Windows x64 archive is built directly by the same builder (step 2 above):

```powershell
python packaging/release/build.py --rid win-x64 --output-dir artifacts/windows-x64
```

Outputs are ignored by git. See [packaging/release/README.md](../../packaging/release/README.md) for the asset matrix, reproducibility notes, manual native staging, mobile preview packaging and aggregate index.

### 3. Manual publish and staging (single app)

`scripts/ci/stage-msquic.py --rid <rid> --out-dir tmp/native-staged` verifies pinned hashes and writes the matching native files. To publish one app yourself:

```powershell
dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained true -o out/cli -p:PublishReadyToRun=false -p:ErrorOnDuplicatePublishOutputFiles=false
Copy-Item tmp/native-staged/msquic.dll out/cli/msquic.dll -Force
```

The published executable is `out/cli/lingran.exe` (no `.exe` on Unix). The same flags publish `Lingran.ServerHost` and `Lingran.Desktop`. On Windows, a framework-dependent `dotnet run` or apphost may load an older `msquic.dll` from the .NET shared runtime before the app-local copy; prefer a self-contained archive. On Linux copy the staged `libmsquic.so*` files beside each executable and install `libssl3t64`/`libnuma1`; on macOS copy the staged `libmsquic*.dylib` files beside each executable. Exact pinned files live in `native/msquic/manifest.json` and are staged with `scripts/ci/stage-msquic.py` (`--offline` uses the cache; `--archive` supplies a local artifact).

## TLS assets and permissions

Before the quick start, prepare:

| File | Purpose | Permissions |
| :--- | :--- | :--- |
| `ca.pem` | Trust root bundle passed to QUIC clients as `--trust-root`. Encrypted DNS needs a separate `--dns-trust-root` bundle that trusts the DNS endpoint certificate (see [Client configuration: DNS](client.md#dns)); this file works for DNS only if it actually contains that DNS server's issuing root. UTF-8 PEM with 1–64 `CERTIFICATE` blocks, at most 1 MiB. | Protect according to your environment. |
| `server.pem` | Leaf certificate for the hostname clients connect to, including a matching SAN and `serverAuth` EKU, issued by a CA the client trusts. | Owner-only. |
| `server-key.pem` | Private key for `server.pem`. | Owner-only. |
| Token store directory | Holds digest-only `bearer-tokens.json`. | Owner-only directory. |

Paths in server JSON (`certificate.certificate.path`, `certificate.privateKey.path`, `quicStream.tokenStoreDirectory`, `l3.tokenStoreDirectory`, `l3.stateDirectory`, cover `rootDirectory` and `stateDirectory` where applicable) must be **absolute**. Certificate/key paths resolve directly; they do not use `--secret-file-root`. The `token issue --store` argument must also be absolute.

On Unix, run `chmod 600 pki/server.pem pki/server-key.pem` and keep the token directory `700`. On Windows, restrict both TLS files and the token-store ACLs to the current user, `SYSTEM` and `Administrators`; ServerHost checks certificate and key permissions directly and refuses broad ACLs (the error can name the private key even when the certificate file is too open). Copy-paste `icacls` commands are in [Quick start: Protect the TLS files](quick-start.md#protect-the-tls-files).

Obtain a certificate from your own CA or a public CA for this walkthrough (manual PEM files). The schema also supports `manualPfx`, `selfSigned` (`acknowledgeRisk: true`, ephemeral and high risk) and `acme`; ServerHost composes an opt-in host-owned ACME lifecycle with explicit consent settings, but public-CA issuance and live DNS verification are not qualified and there is no dedicated ACME CLI management. See [Server configuration](server.md#certificates).

## Verify the binaries

```powershell
.\cli\lingran.exe help
.\server\Lingran.ServerHost.exe --help
```

On Unix use `./cli/lingran help` and `./server/Lingran.ServerHost --help`. `lingran` exits `0` on success or clean shutdown, `1` when configuration or runtime checks fail, and `2` for usage errors. Errors are written to stderr as `error: <code> [<json-path>]: <message>`. The full command and flag list is in the [CLI reference](cli.md).

## Optional extras

- **Windows TUN (legacy):** `wintun.dll` (0.14.1) is staged beside each Windows app; the explicit TUN mode still requires an elevated terminal, configuration and OS-side setup. It is not exercised by archive smoke. See [Windows TUN opt-in](windows-tun.md).
- **QUIC-L3/1 raw-IP host:** explicit `l3` configuration and `--l3 --l3-state-dir` on the client; on the server a Linux or macOS 14+ kernel gateway, or the Windows WinDivert Model R2 gateway with WinDivert 2.2.2. Official WinDivert 2.2.2 is LGPLv3/GPLv2 dual-licensed and approved for Windows package distribution after license/notice/source-offer/replaceable-library obligations are implemented and verified; packaging/notices are pending in this tree, so the directory remains operator-supplied until then. See [QUIC-L3/1 host opt-in](l3-host.md).
- **System proxy:** no extra binary is needed; configuration and per-run consent flags are required. Real OS proxy mutation is not verified.
- **Linux network tuning:** root plus `--consent` is required for `network-tuning apply/restore`; see the [CLI reference](cli.md).
- **System services:** none are preinstalled; ServerHost and the CLI run in the foreground. On macOS, `ServerHost service render|install|status|uninstall` is an unsigned, opt-in L3-only LaunchDaemon helper (see [L3 host](l3-host.md#macos-launchdaemon-service-helper)); its guarded real launchd ServerHost lifecycle gate passed CI `53011403330`, while routed client traffic under the daemon, signed packages and general service management remain unproven. Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd and the Windows SCM (see `service/README.md`); no shell or PowerShell helper is bundled. Real service-manager installation and runtime are not qualified by archive smoke.

## Next steps

Continue with the [Quick start](quick-start.md), look up flags in the [CLI reference](cli.md), or read the [Server configuration](server.md) and [Client configuration](client.md) references.

---

**English** | [简体中文](../zh-CN/install.md) · [Documentation index](index.md)
