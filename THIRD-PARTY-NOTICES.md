# Third-Party Notices

Tsubasa-Sharp is released under the GNU Affero General Public License v3.0 only (see [LICENSE](LICENSE)); Copyright (C) 2026 Aloento. This file summarizes third-party components and is a provenance record, not legal advice; the applicable license texts control.

## Status of the v1.0.0 tree

This branch is Phase 0 of a v1.0.0 rewrite. Earlier revisions of this notice described the project as an independent implementation, cited upstream protocol compatibility, and said that no upstream source was vendored. Those statements are withdrawn here pending completion of the source and provenance review. This notice makes no clean-room, non-infringement, feature-parity or performance-parity claim. The old protocol implementations, interoperability fixtures and their dependencies have been removed from the current tree; the legacy Mesh, Layer 3 VPN and Share modules and their tests were also removed completely for rebuild from new specifications. Only dependencies of the currently included projects and retained assets are listed below.

## Dependencies of the currently included projects

| Component | Version | Use | License | License text / provenance |
| --- | --- | --- | --- | --- |
| QRCoder | 1.10.0 | QR code rendering in the Qr library | MIT | [src/TsubasaSharp.Qr/TsubasaSharp.Qr.csproj](src/TsubasaSharp.Qr/TsubasaSharp.Qr.csproj) and the NuGet package metadata |
| VpnHood.Net.TcpStack, VpnHood.Net.TcpStack.Abstractions, VpnHood.Net.Packets, VpnHood.Net.Toolkit | 9.1.908 | Managed TCP/IP stack packages referenced by the TcpStack project | LGPL-2.1-only | [src/TsubasaSharp.TcpStack/TsubasaSharp.TcpStack.csproj](src/TsubasaSharp.TcpStack/TsubasaSharp.TcpStack.csproj) and the package metadata |
| Microsoft.Extensions.Configuration, Configuration.Binder, DependencyInjection, Logging, Logging.Configuration, Logging.Console, Options.ConfigurationExtensions | 11.0.1 | Transitive configuration, logging and options dependencies of VpnHood.Net.TcpStack | MIT | NuGet package metadata restored with VpnHood.Net.TcpStack 9.1.908 |
| AWS-LC | v5.19.0, commit `99ba05918ab9a80159d7404f8aefc2c21fb668ed` | AES-256-GCM native backend used by the Crypto library. Prebuilt shared libraries are checked in under `native/<rid>/`; the source tree is not vendored. Managed AES-GCM is the fallback. | New AWS-LC code: Apache-2.0 OR ISC; BoringSSL-derived code: ISC; OpenSSL-derived code: Apache-2.0 | [native/PROVENANCE.md](native/PROVENANCE.md); `LICENSE.aws-lc` and `NOTICE.aws-lc` in each RID directory |
| .NET SDK and runtime | SDK 11.0.101 pinned in [global.json](global.json); runtime 11.0.1 | Build and run prerequisite. Not bundled in this repository. | MIT | [global.json](global.json) and the license shipped with the .NET installation |
| quic-go | v0.67.0 | QUIC and HTTP/3 transport for the TsubasaSharp.V1.Edge.H3 Go sidecar | MIT | [src/TsubasaSharp.V1.Edge.H3/licenses/github.com/quic-go/quic-go/LICENSE](src/TsubasaSharp.V1.Edge.H3/licenses/github.com/quic-go/quic-go/LICENSE) and module metadata pinned by go.mod/go.sum |
| qpack | v0.6.0 | QPACK header compression used by quic-go in the TsubasaSharp.V1.Edge.H3 Go sidecar | MIT | [src/TsubasaSharp.V1.Edge.H3/licenses/github.com/quic-go/qpack/LICENSE.md](src/TsubasaSharp.V1.Edge.H3/licenses/github.com/quic-go/qpack/LICENSE.md) and module metadata pinned by go.mod/go.sum |
| golang.org/x/crypto | v0.60.0 | Transitive Go module required by quic-go in the h3-edge sidecar build | BSD-3-Clause | [src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/crypto/LICENSE](src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/crypto/LICENSE) and PATENTS; pinned by go.mod/go.sum |
| golang.org/x/net | v0.64.0 | Transitive Go module required by quic-go in the h3-edge sidecar build | BSD-3-Clause | [src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/net/LICENSE](src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/net/LICENSE) and PATENTS; pinned by go.mod/go.sum |
| golang.org/x/sys | v0.50.0 | Transitive Go module required by quic-go in the h3-edge sidecar build | BSD-3-Clause | [src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/sys/LICENSE](src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/sys/LICENSE) and PATENTS; pinned by go.mod/go.sum |
| golang.org/x/text | v0.44.0 | Transitive Go module required by quic-go in the h3-edge sidecar build | BSD-3-Clause | [src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/text/LICENSE](src/TsubasaSharp.V1.Edge.H3/licenses/golang.org/x/text/LICENSE) and PATENTS; pinned by go.mod/go.sum |

## Retained assets for preserved modules

These assets are kept for capabilities that are being migrated and are not consumed by the projects in the current solution:

| Component | Version | Status | License | License text / provenance |
| --- | --- | --- | --- | --- |
| Wintun | 0.14.1 | Unmodified official prebuilt `wintun.dll` for win-x64 and win-arm64, retained for the preserved Windows TUN backend; not copied or distributed by the current build. | Wintun Prebuilt Binaries License (WireGuard LLC) | `native/win-x64/wintun/` and `native/win-arm64/wintun/` (`LICENSE.txt`, `PROVENANCE.txt`, `SHA256SUMS`); [native/PROVENANCE.md](native/PROVENANCE.md) |
| Avalonia, Avalonia.Desktop, Avalonia.Themes.Fluent, Avalonia.Fonts.Inter | 12.2.2 | Version pins retained in [Directory.Packages.props](Directory.Packages.props) for the preserved desktop UI project; the project is outside the current solution. | MIT | NuGet package metadata |

## Build and test tools

| Tool | Version | Use | License |
| --- | --- | --- | --- |
| xunit | 2.9.3 | Test framework | Apache-2.0 |
| xunit.runner.visualstudio | 3.1.5 | Test runner adapter | Apache-2.0 |
| Microsoft.NET.Test.Sdk | 18.13.0 | `dotnet test` host | MIT |
| Python | 3.12 for CI checks | Privacy, documentation-link and solution-graph checks; standard library only | PSF License Version 2 |
| Go | 1.27.5 (go directive in `src/TsubasaSharp.V1.Edge.H3/go.mod`) | Build and test prerequisite for the TsubasaSharp.V1.Edge.H3 Go sidecar. Not bundled in this repository. | BSD-3-Clause |

## Full license texts

- Tsubasa-Sharp itself: [LICENSE](LICENSE) (GNU AGPL v3.0 only).
- AWS-LC: `LICENSE.aws-lc` and `NOTICE.aws-lc` in each directory under `native/`, with provenance in [native/PROVENANCE.md](native/PROVENANCE.md).
- Wintun: `native/win-x64/wintun/LICENSE.txt` and `native/win-arm64/wintun/LICENSE.txt`, with provenance in [native/PROVENANCE.md](native/PROVENANCE.md).
- NuGet dependencies: the license file or metadata included in each restored package.
- Go modules linked by h3-edge: [src/TsubasaSharp.V1.Edge.H3/THIRD-PARTY-NOTICES.md](src/TsubasaSharp.V1.Edge.H3/THIRD-PARTY-NOTICES.md), with license texts under [src/TsubasaSharp.V1.Edge.H3/licenses/](src/TsubasaSharp.V1.Edge.H3/licenses/). The Go toolchain is a build prerequisite, not bundled.
