# Third-Party Notices

Tsubasa-Sharp is released under the GNU Affero General Public License v3.0 only (see [LICENSE](LICENSE)); Copyright (C) 2026 Aloento. Upstream tsubasa names and copyrights belong to their respective authors. For v0.5.0, Tsubasa-Sharp is an independent implementation of the pinned latest-v2 generation and is not endorsed by or affiliated with the upstream project. No upstream source is vendored in this release; historical releases and snapshots are not represented as clean-room.

This file summarizes the third-party components and reference material that the repository uses or distributes. It is a provenance summary, not legal advice; the applicable license texts control. Where a third-party component ships its own license, that text takes precedence over this summary.

## Runtime and redistributed components

| Component | Version | Use | License | Where to find the text |
| --- | --- | --- | --- | --- |
| BouncyCastle.Cryptography | 2.7.0 | Argon2id, X25519 fallback, and ML-KEM-768 primitives used by the cryptography, protocol, and Look libraries | MIT | [Directory.Packages.props](Directory.Packages.props); the NuGet package's `LICENSE.md` |
| QRCoder | 1.10.0 | QR code rendering for `share qr` output and QR image generation | MIT | [src/TsubasaSharp.Qr/TsubasaSharp.Qr.csproj](src/TsubasaSharp.Qr/TsubasaSharp.Qr.csproj) and the package metadata |
| Avalonia, Avalonia.Desktop, Avalonia.Themes.Fluent, Avalonia.Fonts.Inter, Avalonia.Android, Avalonia.iOS | 12.2.2 | Cross-platform desktop, Android, and iOS user interface | MIT | [src/TsubasaSharp.App.Avalonia/TsubasaSharp.App.Avalonia.csproj](src/TsubasaSharp.App.Avalonia/TsubasaSharp.App.Avalonia.csproj) and the package metadata |
| AWS-LC | v5.19.0, commit `99ba05918ab9a80159d7404f8aefc2c21fb668ed` | Preferred AES-256-GCM native backend. Prebuilt shared libraries are checked in for `win-x64`, `linux-x64`, `linux-arm64`, `osx-arm64`, `android-arm64`, and `android-x64`; the source tree is not vendored. The managed cryptographic implementation is the fallback. | New AWS-LC code: Apache-2.0 OR ISC; BoringSSL-derived code: ISC; OpenSSL-derived code: Apache-2.0 | [native/PROVENANCE.md](native/PROVENANCE.md); `LICENSE.aws-lc` and `NOTICE.aws-lc` in each RID directory under `native/` |
| WinDivert | 2.2.2 | Windows x64 fake-TCP carrier: packet diversion, outbound injection, and RST suppression. Unmodified prebuilt binaries are checked in under `native/win-x64` and copied into win-x64 build/publish outputs. | LGPL-3.0-only OR GPL-2.0-only; used here under LGPL-3.0-only | [native/PROVENANCE.md](native/PROVENANCE.md); [NOTICE.WinDivert](native/win-x64/NOTICE.WinDivert) and [LICENSE.WinDivert](native/win-x64/LICENSE.WinDivert) |
| VpnHood.Net.TcpStack, VpnHood.Net.TcpStack.Abstractions, VpnHood.Net.Packets, VpnHood.Net.Toolkit | 9.1.908 | Legacy managed TCP/IP stack packages still referenced by retained source projects; v0.5.0 raw-IP TUN does not use this stack | LGPL-2.1-only | [src/TsubasaSharp.TcpStack/TsubasaSharp.TcpStack.csproj](src/TsubasaSharp.TcpStack/TsubasaSharp.TcpStack.csproj) and the package metadata |
| Microsoft.Extensions.Configuration, Microsoft.Extensions.Configuration.Binder, Microsoft.Extensions.DependencyInjection, Microsoft.Extensions.Logging, Microsoft.Extensions.Logging.Configuration, Microsoft.Extensions.Logging.Console, Microsoft.Extensions.Options.ConfigurationExtensions | 11.0.1 | Configuration, dependency injection, logging, and options support brought in with the TUN TCP stack | MIT | Transitive package metadata of VpnHood.Net.TcpStack 9.1.908 |
| .NET SDK and .NET runtime | SDK 11.0.101 (pinned in `global.json`); runtime 11.0.1 | Build and run prerequisite. The SDK and runtime are not bundled in this repository. | MIT | [global.json](global.json); the license shipped with your .NET installation |
| Wintun | 0.14.1 | Windows TUN driver DLL; unmodified official prebuilt `wintun.dll` is bundled for win-x64 and win-arm64 in Windows CLI, desktop and server archives | Wintun Prebuilt Binaries License (WireGuard LLC) | `native/win-x64/wintun/LICENSE.txt` and `native/win-arm64/wintun/LICENSE.txt`; provenance in [native/PROVENANCE.md](native/PROVENANCE.md) and per-RID `wintun/PROVENANCE.txt` |

AWS-LC, Wintun and WinDivert are distributed only as prebuilt binaries together with the unchanged or required license and notice files; see [native/PROVENANCE.md](native/PROVENANCE.md) for per-file sizes, hashes, and build or release provenance. Wintun is the unmodified official prebuilt `wintun.dll` for win-x64 and win-arm64 with its upstream license; no separate driver binary is included. WinDivert's source is available from its project; its unmodified binaries and license are redistributed next to the win-x64 executables under the LGPLv3 option. Avalonia and the VpnHood packages bring their own transitive dependencies at restore time; consult each package's metadata for those components.

## Protocol reference

For v0.5.0, the protocol target is pinned to upstream `tsubasa` commit `0fcb1e0` and `yamabiko` commit `f1d997d` (v312.25 generation). These are protocol-study, interoperability-target and benchmark references only. v0.5.0 was prepared as an independent implementation: no upstream source is vendored in this release, and no upstream code or binaries are distributed in this release or included in its runtime. Historical releases and snapshots are not represented as clean-room. Upstream names and copyrights belong to their respective authors; this notice records provenance and implies no endorsement, partnership, or complete feature parity.

Where those upstream references are licensed under the PolyForm Noncommercial License 1.0.0, they are source-available but not open source. The upstream tsubasa attribution is: `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`. v0.5.0 does not claim complete upstream feature parity. Interoperability targets and validation boundaries, including experimental Look, obfs, fake-TCP, multipath, CapHops/CapCarry and raw-IP TUN, are described in [Protocol](docs/en/protocol.md#compatibility-and-validation-boundaries).

## Build, test, and benchmark tools

These tools are not part of the runtime and are not redistributed with the product:

| Tool | Version | Use | License |
| --- | --- | --- | --- |
| xunit | 2.9.3 | Test framework | Apache-2.0 |
| xunit.runner.visualstudio | 3.1.5 | Test runner adapter | Apache-2.0 |
| Microsoft.NET.Test.Sdk | 18.13.0 | `dotnet test` host | MIT |
| Go toolchain | Current stable | Building the pinned upstream binaries and Go stream drivers for the optional interoperability harness | BSD-3-Clause |
| Python | 3.12 for CI and release workflows | Data conversion, packaging, documentation and release validation scripts. The scripts use the standard library; `check-release.py` also parses workflow YAML with PyYAML, installed by the workflows. | PSF License Version 2 |

## Full license texts

- Tsubasa-Sharp itself: [LICENSE](LICENSE) (GNU AGPL v3.0 only).
- AWS-LC: `LICENSE.aws-lc` and `NOTICE.aws-lc` in each directory under `native/`.
- WinDivert: [native/win-x64/LICENSE.WinDivert](native/win-x64/LICENSE.WinDivert) (LGPLv3/GPLv3/GPLv2 texts) and [native/win-x64/NOTICE.WinDivert](native/win-x64/NOTICE.WinDivert).
- Wintun: `native/win-x64/wintun/LICENSE.txt` and `native/win-arm64/wintun/LICENSE.txt` (the upstream Prebuilt Binaries License); provenance in `native/PROVENANCE.md` and per-RID `wintun/PROVENANCE.txt`.
- AWS-LC notices: `native/PROVENANCE.md` and per-RID files under `native/`.
- Other packages: the license file or metadata included in each NuGet package.
