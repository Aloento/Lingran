# Third-Party Notices

Tsubasa-Sharp is released under the GNU Affero General Public License v3.0 only (see [LICENSE](LICENSE)); Copyright (C) 2026 Aloento. This file summarizes third-party components and is a provenance record, not legal advice; the applicable license texts control.

## Project status and scope

Tsubasa-Sharp is under active development and has no v1.0.0 release yet. A Windows x64 reference bundle can be generated locally by `packaging/windows-x64/build.ps1`; it is not a published release. This notice covers the third-party dependencies of the projects included in the repository and the additional native assets and package pins listed below. It is a provenance record, not legal advice; the applicable license texts control. This notice makes no compatibility, feature-parity, performance-parity or non-infringement claim.

## Dependencies of the currently included projects

| Component | Version | Use | License | License text / provenance |
| --- | --- | --- | --- | --- |
| QRCoder | 1.10.0 | QR code rendering in the Qr library | MIT | [src/TsubasaSharp.Qr/TsubasaSharp.Qr.csproj](src/TsubasaSharp.Qr/TsubasaSharp.Qr.csproj) and the NuGet package metadata |
| Avalonia, Avalonia.Desktop, Avalonia.Themes.Fluent, Avalonia.Fonts.Inter | 12.2.2 | UI framework and desktop host packages referenced by the TsubasaSharp.Desktop experimental shell | MIT | [src/TsubasaSharp.Desktop/TsubasaSharp.Desktop.csproj](src/TsubasaSharp.Desktop/TsubasaSharp.Desktop.csproj) and the NuGet package metadata |
| Yarp.ReverseProxy | 2.3.0 | HTTP forwarding in the TsubasaSharp.Cover reverse-proxy library | MIT | [src/TsubasaSharp.Cover/TsubasaSharp.Cover.csproj](src/TsubasaSharp.Cover/TsubasaSharp.Cover.csproj) and the NuGet package metadata |
| VpnHood.Net.TcpStack, VpnHood.Net.TcpStack.Abstractions, VpnHood.Net.Packets, VpnHood.Net.Toolkit | 9.1.908 | Managed TCP/IP stack packages referenced by the TcpStack project | LGPL-2.1-only | [src/TsubasaSharp.TcpStack/TsubasaSharp.TcpStack.csproj](src/TsubasaSharp.TcpStack/TsubasaSharp.TcpStack.csproj) and the package metadata |
| BouncyCastle.Cryptography | 2.7.0 | Managed cryptographic primitives (ML-KEM-768, X25519, hybrid TLS key-exchange components) for the experimental `TsubasaSharp.QuicLook` project; pinned centrally in `Directory.Packages.props`, package not committed | MIT | NuGet package `BouncyCastle.Cryptography` 2.7.0 metadata (`license type="expression">MIT`) and cached package `LICENSE.md`; SHA-512 recorded in the package cache `.nupkg.sha512` |
| Microsoft.Extensions.Configuration, Configuration.Binder, DependencyInjection, Logging, Logging.Configuration, Logging.Console, Options.ConfigurationExtensions | 11.0.1 | Transitive configuration, logging and options dependencies of VpnHood.Net.TcpStack | MIT | NuGet package metadata restored with VpnHood.Net.TcpStack 9.1.908 |
| .NET SDK and runtime | SDK 11.0.101 pinned in [global.json](global.json); runtime 11.0.1 | Build and run prerequisite. Not committed in this repository; the generated self-contained Windows x64 reference bundle includes the runtime files. | MIT | [global.json](global.json) and the license shipped with the .NET installation |

## Additional assets and version pins

The repository also stores the following native assets, records version pins for the listed packages and stages the operator-supplied MsQuic runtime into the generated Windows x64 reference bundle:

| Component | Version | Status | License | License text / provenance |
| --- | --- | --- | --- | --- |
| Wintun | 0.14.1 | Unmodified official prebuilt `wintun.dll` for win-x64 and win-arm64. The Windows TUN backend in `TsubasaSharp.Tun.Primitives` loads these files. Ordinary .NET builds do not copy the DLL; `packaging/windows-x64/build.ps1` stages the win-x64 DLL into the generated Windows x64 reference bundle (not wired into the hosts in this slice). | Wintun Prebuilt Binaries License (WireGuard LLC) | `native/win-x64/wintun/` and `native/win-arm64/wintun/` (`LICENSE.txt`, `PROVENANCE.txt`, `SHA256SUMS`); [native/PROVENANCE.md](native/PROVENANCE.md) |
| MsQuic (OpenSSL, x64) | 2.6.5 | Operator-supplied `msquic.dll` from the official `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5 NuGet package; not committed. `packaging/windows-x64/build.ps1` validates and stages it app-locally in the generated Windows x64 reference bundle, with license texts copied into `licenses/`. Ordinary builds and tests require the operator to place the DLL beside the executable. | MIT AND Apache-2.0 | `native/msquic/LICENSE.txt`, `native/msquic/THIRD-PARTY-NOTICES.txt`, `native/msquic/PROVENANCE.txt`; package metadata and [packaging/windows-x64/release-inputs.json](packaging/windows-x64/release-inputs.json) |

## Build and test tools

| Tool | Version | Use | License |
| --- | --- | --- | --- |
| xunit | 2.9.3 | Test framework | Apache-2.0 |
| xunit.runner.visualstudio | 3.1.5 | Test runner adapter | Apache-2.0 |
| Microsoft.NET.Test.Sdk | 18.13.0 | `dotnet test` host | MIT |
| Python | 3.12 for CI checks; 3.10+ for packaging | Privacy, documentation-link and solution-graph checks; Windows x64 bundle assembly; standard library only | PSF License Version 2 |

## Full license texts

- Tsubasa-Sharp itself: [LICENSE](LICENSE) (GNU AGPL v3.0 only).
- MsQuic: `native/msquic/LICENSE.txt` and `native/msquic/THIRD-PARTY-NOTICES.txt`, with provenance in [native/msquic/PROVENANCE.txt](native/msquic/PROVENANCE.txt).
- Wintun: `native/win-x64/wintun/LICENSE.txt` and `native/win-arm64/wintun/LICENSE.txt`, with provenance in [native/PROVENANCE.md](native/PROVENANCE.md).
- NuGet dependencies: the license file or metadata included in each restored package.
- The generated Windows x64 reference bundle copies the Tsubasa-Sharp license, this notice file, the MsQuic license texts and the win-x64 Wintun license into its `licenses/` directory; `sbom.cdx.json` records the bundled components.
