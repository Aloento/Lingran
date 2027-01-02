# Install and runtime requirements

**English** | [简体中文](../zh-CN/install.md) · [Documentation index](index.md)

Lingran ships as unsigned, self-contained portable archives for Windows x64, Linux x64/arm64 and macOS x64/arm64. Each archive contains the CLI client, ServerHost and the Desktop app built from the same source tree. There is no installer, MSI/DEB/RPM/PKG, code signing, auto-updater, mobile device package in these archives, or service registered by extraction. Android and iOS packages are assembled separately.

## Requirements

| Target | Requirements |
| :--- | :--- |
| Windows x64 | Windows 10 or later, x64. The archive stages Wintun 0.14.1, WinDivert 2.2.2 (`WinDivert.dll` and `WinDivert64.sys`) and MsQuic 2.6.5 beside each app. Elevation (Administrator) is required for proxy TUN (Wintun plus NetTCPIP) and for raw FastTCP (WinDivert); ordinary proxy use does not require elevation. Interactive CLI runs and Desktop request Windows UAC when that elevation is needed, and non-interactive CLI runs print a copy-pasteable command. |
| Linux x64/arm64 | glibc-based distribution with system `libssl3t64` and `libnuma1` (Ubuntu 24.04 package names). Root is required only for privileged ports, TUN and Linux `network-tuning`. |
| macOS x64/arm64 | macOS 13 or later for the MsQuic dylibs. TUN capture needs administrator rights to open the utun device and change routes. |
| Build host | .NET SDK **11.0.101** (pinned by `global.json`), Python **3.10+**, git and network access or a populated `tmp/native-supply-cache`. PowerShell 7 is optional. |

The release pipeline targets these RIDs: `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64` and `osx-arm64`. Only the pinned MsQuic 2.6.5 OpenSSL runtime is supported; do not replace it with another version or a hardware-specific build. Self-contained apps do not require a .NET runtime on the target machine.

## Portable archive layout

Every desktop archive extracts into one top-level folder:

```text
cli/                      lingran client executable and managed dependencies
server/                   Lingran.ServerHost executable and managed dependencies
desktop/                  Lingran.Desktop app (same client runtime as the CLI)
config/                   server.example.json and client.example.json templates
service/README.md         optional ServerHost service management reference
licenses/                 license, third-party notices, native provenance, NuGet texts
README.md                 archive-specific quick start and absolute paths
smoke.py                  verification and loopback smoke script (Python 3.10+)
manifest.json             versions, source commit, native pins, payload hashes
sbom.cdx.json             CycloneDX SBOM for the bundled NuGet packages
SHA256SUMS                hashes for every payload file
```

Windows x64 archives additionally contain `smoke.ps1`, a thin PowerShell wrapper that forwards to `smoke.py` and therefore also requires Python 3.10+. The Linux and macOS archives carry the pinned MsQuic libraries app-locally; Windows carries the pinned `msquic.dll`, `wintun.dll`, `WinDivert.dll` and `WinDivert64.sys` files in `cli/`, `server/` and `desktop/`, plus `licenses/WinDivert-LICENSE.txt`, `licenses/WinDivert-NOTICE.txt`, `licenses/WinDivert-PROVENANCE.txt` and `licenses/WinDivert-SHA256SUMS`. `licenses/NuGet/INDEX.md` and `licenses/NuGet/<package-id>/<version>/` hold per-package license notices and SPDX texts.

### Why Wintun and WinDivert are both included

Wintun and WinDivert serve different Windows data paths and cannot replace each other:

- **Wintun 0.14.1** creates the TUN virtual network adapter used by proxy TUN capture on Windows (CLI, Desktop and the mobile Windows runtime). It carries IP packets for that adapter; the host applies addresses, MTU, routes and scoped ICMP firewall allowances through NetTCPIP/PowerShell and the TUN transaction journal.
- **WinDivert 2.2.2** captures and re-injects packets below the Windows network stack without creating a network adapter. It backs the raw FastTCP client/server carrier for TCP, UDP and ICMP echo. Proxy TUN does not use WinDivert.

Windows x64 archives therefore ship both unmodified official distributions beside every app. Loading either kernel driver requires an elevated Administrator token; ordinary proxy use leaves both unloaded. WinDivert is dual-licensed `LGPL-3.0-only OR GPL-2.0-only`; Lingran selects `LGPL-3.0-only` and includes the verbatim upstream license texts (LGPLv3, GPLv3 and GPLv2), attribution notice, provenance, hashes and the upstream source/written-offer statement under `licenses/`. Wintun 0.14.1 remains under the Wintun Prebuilt Binaries License. This is the implemented license record, not a formal legal review.

## Verify the archive

Work from the extracted folder and verify that every file matches `SHA256SUMS` and `manifest.json`:

```bash
python smoke.py
python smoke.py --skip-loopback   # static, manifest, SBOM and config checks only
python smoke.py --skip-run        # static/archive/format checks for a cross-built bundle
```

The full smoke needs no root and no external network access; it starts a temporary local ServerHost with synthetic PKI/tokens over loopback and checks the default StreamCore and TLS-TCP fallback path (FastTCP raw is skipped when its prerequisites are absent). `--skip-loopback` still runs help and `check-config` checks.

## Download or build

A ready-made desktop archive may be obtained from the project's published artifacts when available. To build one from source, install the pinned .NET SDK and Python, then run:

```bash
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

Replace `linux-x64` with another supported RID. The build is reproducible for identical staged inputs, refuses a dirty tracked tree unless `--allow-dirty` is passed, and records the source commit in `manifest.json`. Outputs are written to `artifacts/release/` by default and include the extracted bundle, the archive and a `.sha256` sidecar. Pre-staged native inputs can be supplied with `--native-dir <dir>`; `--offline` restricts staging to the cache, and `--archive` accepts a pre-downloaded or locally built MsQuic archive. MsQuic staging is pinned by `native/msquic/manifest.json` and performed by `scripts/ci/stage-msquic.py`.

Android and iOS packages are assembled separately:

```bash
python packaging/release/package_mobile.py --kind android --apk <debug-signed-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned-app> --output-dir dist
```

These require an already built APK or unsigned simulator app from the corresponding mobile toolchain. See [Android client](android-client.md) and [iOS client](ios-client.md) for configuration and signing limits.

## First-run setup

- **Server:** copy `config/server.example.json` to the absolute deployment path, replace the example hostname and allowlist, and issue a bearer token. Put the PKI files in place with owner-only permissions on the key. On Unix run `chmod 600` on `server.pem` and `server-key.pem`; on Windows allow only your account, `SYSTEM` and `Administrators`. See [Quick start](quick-start.md) and [Server configuration](server.md).
- **Client:** copy `config/client.example.json` to `client.json`, set the endpoint hostname, and put the token in the environment variable named by the template. For FastTCP raw, set the same `LINGRAN_FASTTCP_ADMISSION_KEY` on both ends; otherwise raw is skipped with a warning. Pass `--trust-root` with the CA that signs the server certificate. Keep `client.json` free of raw tokens and private keys. See [Client configuration](client.md).
- **Capture and optional modes:** a `tun` section with `mode: split` or `full` makes the CLI TUN host start automatically, and Desktop provides the same full/split choice; `--tun-state-dir` is optional on every platform, while `--tun-adapter`, `--tun-create` and `--tun-wintun-dll` are Windows-only optional controls. Android and iOS run a full-tunnel VPN from the same client JSON. System-proxy integration and Linux network tuning remain explicit opt-ins. FastTCP raw and `lossyWan` are part of the default single-node three-tier chain, and are skipped with a warning when the shared key or raw device/permission is unavailable. See [Protocols and modes](protocols.md), [Windows TUN](windows-tun.md) and [TUN and VPN](tun.md).

## Optional host features

- **Service management:** `ServerHost service install|uninstall|status` can register the server with systemd, launchd or the Windows Service Control Manager; this requires elevation and does not happen during extraction. See [Server configuration](server.md).
- **System proxy:** `lingran run` can apply an explicit system-proxy transaction with consent flags and journals; restore or recover with the commands in the [CLI reference](cli.md).
- **Linux network tuning:** `lingran network-tuning apply|status|restore` changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima (up to 32 MiB) and requires root plus `--consent`.
- **Raw FastTCP:** default middle tier for the single-node chain, using `lossyWan` and port `quicStream.port + 1` unless overridden, and carrying TCP, UDP and ICMPv4/ICMPv6 echo. Needs the shared `LINGRAN_FASTTCP_ADMISSION_KEY` on both ends and Linux TUN with CAP_NET_ADMIN/root or the bundled WinDivert 2.2.2 x64 DLL and driver with elevation on Windows (verified at load; an explicit `winDivertDllPath` overrides the location). Missing prerequisites produce a clear warning and automatic fallback to StreamCore/TLS-TCP; explicit `fastTcpRaw` overrides, opt-outs and the legacy raw-only mode remain supported.

## Security and limits

Portable archives are unsigned and not installers. Keep certificate files, keys, token stores and TUN state directories owner-only. Never disable certificate validation, enable legacy `--tls12-compatibility` for StreamCore/TLS-TCP, or expose the loopback proxy listener on a LAN interface. See [Security and trust](security.md) and [Known limitations in the release notes](release-notes.md) for the current scope.

## License

Lingran is licensed under AGPL-3.0-only; see [LICENSE](../../LICENSE) and [third-party notices](../legal/THIRD-PARTY-NOTICES.md). Native component provenance is in [MsQuic provenance](../legal/msquic-PROVENANCE.md) and [native provenance](../legal/native-PROVENANCE.md).

---

**English** | [简体中文](../zh-CN/install.md)
