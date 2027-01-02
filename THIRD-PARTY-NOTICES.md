# Third-Party Notices

Lingran is released under the GNU Affero General Public License v3.0 only (see [LICENSE](LICENSE)); Copyright (C) 2026 Aloento. This file summarizes third-party components and is a provenance record, not legal advice; the applicable license texts control.

## Project status and scope

Lingran is under active development and has no tagged or published v1.0.0 release yet. Version metadata is 1.0.0 and `packaging/release/build.py` generates unsigned portable archives for CLI, ServerHost and Desktop on win-x64, linux-x64, linux-arm64, osx-x64 and osx-arm64; separately labeled Android debug-signed and iOS simulator previews are packaged by `packaging/release/package_mobile.py`. None of these artifacts is a signed installer, store submission or published release. This notice covers the third-party dependencies of the projects included in the repository and the additional native assets and package pins listed below. It is a provenance record, not legal advice; the applicable license texts control. This notice makes no compatibility, feature-parity, performance-parity or non-infringement claim.

## Dependencies of the currently included projects

| Component | Version | Use | License | License text / provenance |
| --- | --- | --- | --- | --- |
| Avalonia, Avalonia.Desktop, Avalonia.Themes.Fluent, Avalonia.Fonts.Inter | 12.2.2 | UI framework and desktop host packages referenced by the Lingran.Desktop experimental shell | MIT | [src/Lingran.Desktop/Lingran.Desktop.csproj](src/Lingran.Desktop/Lingran.Desktop.csproj) and the NuGet package metadata |
| Yarp.ReverseProxy | 2.3.0 | HTTP forwarding in the Lingran.Cover reverse-proxy library | MIT | [src/Lingran.Cover/Lingran.Cover.csproj](src/Lingran.Cover/Lingran.Cover.csproj) and the NuGet package metadata |
| VpnHood.Net.TcpStack, VpnHood.Net.TcpStack.Abstractions, VpnHood.Net.Packets, VpnHood.Net.Toolkit | 9.1.908 | Managed TCP/IP stack packages referenced by the TcpStack project | LGPL-2.1-only | [src/Lingran.TcpStack/Lingran.TcpStack.csproj](src/Lingran.TcpStack/Lingran.TcpStack.csproj) and the package metadata |
| BouncyCastle.Cryptography | 2.7.0 | Managed cryptographic primitives (ML-KEM-768, X25519, hybrid TLS key-exchange components) for the experimental `Lingran.QuicLook` project and the pure-C# TLS 1.3 backend `Lingran.TlsPortable`; pinned centrally in `Directory.Packages.props`, package not committed | MIT | NuGet package `BouncyCastle.Cryptography` 2.7.0 metadata (`license type="expression">MIT`) and cached package `LICENSE.md`; SHA-512 recorded in the package cache `.nupkg.sha512` |
| Microsoft.Extensions.Configuration, Configuration.Binder, DependencyInjection, Logging, Logging.Configuration, Logging.Console, Options.ConfigurationExtensions | 11.0.1 | Transitive configuration, logging and options dependencies of VpnHood.Net.TcpStack | MIT | NuGet package metadata restored with VpnHood.Net.TcpStack 9.1.908 |
| .NET SDK and runtime | SDK 11.0.101 pinned in [global.json](global.json); runtime 11.0.1 | Build and run prerequisite. Not committed in this repository; the generated self-contained desktop bundles include the runtime files. | MIT | [global.json](global.json) and the license shipped with the .NET installation |

## Additional assets and version pins

The repository also stores the following native assets, records version pins for the listed packages and stages the operator-supplied MsQuic runtime into generated desktop bundles for the selected RID:

| Component | Version | Status | License | License text / provenance |
| --- | --- | --- | --- | --- |
| Wintun | 0.14.1 | Unmodified official prebuilt `wintun.dll` for win-x64 and win-arm64. The Windows TUN backend in `Lingran.Tun.Primitives` loads these files. Ordinary .NET builds do not copy the DLL; `packaging/release/build.py --rid win-x64` stages the verified win-x64 DLL into the generated CLI, ServerHost and Desktop directories (not wired into the hosts in this slice). | Wintun Prebuilt Binaries License (WireGuard LLC) | `native/win-x64/wintun/` and `native/win-arm64/wintun/` (`LICENSE.txt`, `PROVENANCE.txt`, `SHA256SUMS`); [native/PROVENANCE.md](native/PROVENANCE.md) |
| MsQuic (OpenSSL) | 2.6.5 | Pinned MsQuic 2.6.5 OpenSSL libraries for the five shipped desktop RIDs (win-x64, linux-x64, linux-arm64, osx-x64, osx-arm64; the manifest also pins win-arm64 for cross-builds) plus source-built static libraries for android-arm64, android-x64, ios-arm64 and iossimulator-arm64; not committed. `scripts/ci/stage-msquic.py` stages and hash-verifies them, and `packaging/release/build.py` validates and copies the desktop library app-locally with license texts into `licenses/`. Android/iOS preview packages embed the statically linked libraries after their own pinned-source builds. Ordinary builds and tests require the operator to place the matching native library beside the executable. | MIT AND Apache-2.0 | `native/msquic/LICENSE.txt`, `native/msquic/THIRD-PARTY-NOTICES.txt`, `native/msquic/PROVENANCE.txt`, `native/msquic/manifest.json` (10 targets); package metadata and [packaging/release/inputs.json](packaging/release/inputs.json) |
| WinDivert (paused) | 2.2.2 | **Not bundled, not vendored and not distributed.** Supply/provenance audit for a possible future Windows fake-TCP/gateway package is recorded in [docs/legal/WinDivert-PROVENANCE.md](docs/legal/WinDivert-PROVENANCE.md); packaging is paused and no archive, manifest or SBOM includes it. If resumed, Lingran would select LGPL-3.0-only and must add notice/source-offer integration and T2 qualification first. | LGPL-3.0-only OR GPL-2.0-only (upstream dual license; LGPL-3.0-only intended) | [docs/legal/WinDivert-PROVENANCE.md](docs/legal/WinDivert-PROVENANCE.md) (official v2.2.2 archive and license SHA-256 pins; not committed) |

## Build and test tools

| Tool | Version | Use | License |
| --- | --- | --- | --- |
| xunit | 2.9.3 | Test framework | Apache-2.0 |
| xunit.runner.visualstudio | 3.1.5 | Test runner adapter | Apache-2.0 |
| Microsoft.NET.Test.Sdk | 18.13.0 | `dotnet test` host | MIT |
| Python | 3.12 for CI checks; 3.10+ for packaging | Privacy, documentation-link and solution-graph checks; portable/mobile release packaging and smoke; standard library only | PSF License Version 2 |

## Full license texts

- Lingran itself: [LICENSE](LICENSE) (GNU AGPL v3.0 only).
- MsQuic: `native/msquic/LICENSE.txt` and `native/msquic/THIRD-PARTY-NOTICES.txt`, with provenance in [native/msquic/PROVENANCE.txt](native/msquic/PROVENANCE.txt).
- Wintun: `native/win-x64/wintun/LICENSE.txt` and `native/win-arm64/wintun/LICENSE.txt`, with provenance in [native/PROVENANCE.md](native/PROVENANCE.md).
- NuGet dependencies: the license expression/file declared in each restored `.nuspec`, its original top-level license/notice files, and canonical SPDX texts for declared identifiers (`MIT`, `LGPL-2.1-only`) vendored under `packaging/release/spdx/` with provenance in [packaging/release/spdx/README.md](packaging/release/spdx/README.md).
- Each generated desktop archive copies the Lingran license and this notice file, plus the pinned MsQuic license texts and (for Windows) the win-x64 Wintun license into `licenses/`. `licenses/NuGet/INDEX.md` and `licenses/NuGet/<package-id>/<version>/` hold per-package notices and texts for every shipped NuGet package; `manifest.json` lists them and `sbom.cdx.json` records non-`NOASSERTION` license assertions plus bundled file paths, including the file-based `LICENSE` of Avalonia.Angle.Windows.Natives. The Android and iOS preview archives include the project license, this notice file and tracked native notices relevant to their packaged runtime; they remain preview-labeled, do not use the desktop `licenses/NuGet` bundle and need a separate mobile NuGet/compliance pass before promotion. See the archive manifest and SBOM. Release owners must review the compliance posture before public/tagged distribution; this notice is not legal advice.
