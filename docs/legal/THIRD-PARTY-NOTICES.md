# Third-party notices

Lingran is licensed under the GNU Affero General Public License v3.0 only; see [LICENSE](../../LICENSE). Copyright (C) 2026 Aloento.

This file summarizes the third-party components used by Lingran and records the provenance of the native runtime assets distributed with its packages. The applicable license texts control; this summary is not legal advice.

## Dependencies

| Component | Version | Use | License |
| --- | --- | --- | --- |
| Avalonia, Avalonia.Desktop, Avalonia.Themes.Fluent, Avalonia.Fonts.Inter | 12.2.2 | Desktop UI framework and host packages used by `Lingran.Desktop`, and Avalonia UI packages for the mobile clients | MIT |
| Yarp.ReverseProxy | 2.3.0 | HTTP forwarding in the `Lingran.Cover` reverse-proxy library | MIT |
| VpnHood.Net.TcpStack, VpnHood.Net.TcpStack.Abstractions, VpnHood.Net.Packets, VpnHood.Net.Toolkit | 9.1.908 | Managed TCP/IP stack packages used by `Lingran.TcpStack` | LGPL-2.1-only |
| BouncyCastle.Cryptography | 2.7.0 | Managed cryptographic primitives for `Lingran.QuicLook` and the managed TLS 1.3 backend `Lingran.TlsPortable` | MIT |
| Microsoft.Extensions.Configuration, .Configuration.Binder, .DependencyInjection, .Logging, .Logging.Configuration, .Logging.Console, .Options.ConfigurationExtensions | 11.0.1 | Transitive configuration, logging and options dependencies of VpnHood.Net.TcpStack | MIT |
| .NET SDK and runtime | SDK 11.0.101; runtime 11.0.1 | Build and runtime prerequisite. The SDK is not part of this repository; self-contained desktop archives include the runtime files. | MIT |

Package versions are pinned in [Directory.Packages.props](../../Directory.Packages.props) and [global.json](../../global.json). The full license text for each package is the one declared in its restored `.nuspec`; the generated desktop archives also carry per-package copies under `licenses/NuGet/`.

## Native runtime assets

| Component | Version | Distribution | License |
| --- | --- | --- | --- |
| [Wintun](../../native/win-x64/wintun/LICENSE.txt) | 0.14.1 | Unmodified official prebuilt `wintun.dll` for win-x64 and win-arm64, stored under `native/win-x64/wintun/` and `native/win-arm64/wintun/` with their license, provenance and checksum files. The Windows TUN backend loads the architecture-matched DLL. | Wintun Prebuilt Binaries License (WireGuard LLC) |
| [MsQuic](../../native/msquic/LICENSE.txt) (OpenSSL) | 2.6.5 | Not stored in the repository. Pinned and hash-verified by [packaging/release/inputs.json](../../packaging/release/inputs.json) and [native/msquic/manifest.json](../../native/msquic/manifest.json) for win-x64, win-arm64, linux-x64, linux-arm64, osx-x64 and osx-arm64; the Android (arm64-v8a, x86_64) and iOS (arm64 device, arm64 simulator) clients link binaries built from the same pinned sources. | MIT AND Apache-2.0; OpenSSL under Apache-2.0 with the notices bundled in [THIRD-PARTY-NOTICES.txt](../../native/msquic/THIRD-PARTY-NOTICES.txt) |
| [WinDivert](../../native/win-x64/windivert/LICENSE.txt) | 2.2.2 | Unmodified official prebuilt x64 `WinDivert.dll` and `WinDivert64.sys`, stored under `native/win-x64/windivert/` with license, notice, provenance and checksum files and staged beside each Windows x64 application executable. Used only by explicit raw FastTCP and the Windows L3 gateway. | LGPL-3.0-only OR GPL-2.0-only (upstream dual license); Lingran selects LGPL-3.0-only |

Native provenance and pinned hashes are recorded in [msquic-PROVENANCE.md](msquic-PROVENANCE.md), [native-PROVENANCE.md](native-PROVENANCE.md), [native/win-x64/windivert/PROVENANCE.txt](../../native/win-x64/windivert/PROVENANCE.txt), [native/msquic/PROVENANCE.txt](../../native/msquic/PROVENANCE.txt) and [native/msquic/manifest.json](../../native/msquic/manifest.json).

## Build and test tools

| Tool | Version | Use | License |
| --- | --- | --- | --- |
| xunit | 2.9.3 | Test framework | Apache-2.0 |
| xunit.runner.visualstudio | 3.1.5 | Test runner adapter | Apache-2.0 |
| Microsoft.NET.Test.Sdk | 18.13.0 | `dotnet test` host | MIT |
| Python | 3.10 or later (3.12 used for checks) | Documentation and release packaging checks; standard library only | PSF License Version 2 |

## Full license texts and packaged notices

- Lingran: [LICENSE](../../LICENSE) (GNU AGPL v3.0 only).
- MsQuic and OpenSSL: [native/msquic/LICENSE.txt](../../native/msquic/LICENSE.txt), [native/msquic/OPENSSL-LICENSE.txt](../../native/msquic/OPENSSL-LICENSE.txt) and [native/msquic/THIRD-PARTY-NOTICES.txt](../../native/msquic/THIRD-PARTY-NOTICES.txt), with the upstream package record in [native/msquic/PROVENANCE.txt](../../native/msquic/PROVENANCE.txt) and build provenance in [msquic-PROVENANCE.md](msquic-PROVENANCE.md).
- Wintun: [native/win-x64/wintun/LICENSE.txt](../../native/win-x64/wintun/LICENSE.txt) and [native/win-arm64/wintun/LICENSE.txt](../../native/win-arm64/wintun/LICENSE.txt), with provenance in [native-PROVENANCE.md](native-PROVENANCE.md).
- WinDivert: [native/win-x64/windivert/LICENSE.txt](../../native/win-x64/windivert/LICENSE.txt) (verbatim upstream text containing LGPLv3, GPLv3 and GPLv2), [NOTICE.txt](../../native/win-x64/windivert/NOTICE.txt), [PROVENANCE.txt](../../native/win-x64/windivert/PROVENANCE.txt) and [SHA256SUMS](../../native/win-x64/windivert/SHA256SUMS), with upstream source and written offer recorded there and in [native-PROVENANCE.md](native-PROVENANCE.md).
- NuGet dependencies: each restored package's own license and notice files. Canonical SPDX license texts for `MIT` and `LGPL-2.1-only` are vendored under [packaging/release/spdx](../../packaging/release/spdx/).
- Desktop packages (`win-x64`, `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`) contain `licenses/Lingran-LICENSE.txt`, `licenses/THIRD-PARTY-NOTICES.md`, the pinned MsQuic license texts and, on Windows, the Wintun license plus the WinDivert license, notice, provenance and checksum files (`licenses/WinDivert-*`). `licenses/NuGet/INDEX.md` and `licenses/NuGet/<package-id>/<version>/` hold per-package notices and texts for every shipped NuGet package; `manifest.json` lists them and `sbom.cdx.json` records license assertions and bundled file paths.
- The Android and iOS packages contain the Lingran license, this notice file and the tracked native notices relevant to their packaged runtime. They do not use the desktop `licenses/NuGet` bundle.

## Attribution

- Lingran: Copyright (C) 2026 Aloento, licensed under AGPL-3.0-only.
- Wintun: WireGuard LLC, Wintun Prebuilt Binaries License.
- WinDivert: WinDivert authors (https://github.com/basil00/WinDivert), licensed under LGPL-3.0-only OR GPL-2.0-only; Lingran distributes the unmodified official binaries under LGPL-3.0-only with the upstream license text, attribution and source offer.
- MsQuic: Microsoft Corporation and contributors, MIT; OpenSSL: OpenSSL Project contributors, Apache-2.0, with additional component notices bundled inside the MsQuic OpenSSL runtime.
- NuGet packages and test tools: their respective authors and publishers, under the licenses listed above.
- Lingran.MsQuic-specific attribution is in [MsQuic-THIRD-PARTY-NOTICES.md](MsQuic-THIRD-PARTY-NOTICES.md); see also [MsQuic-Hosting-THIRD-PARTY-NOTICES.md](MsQuic-Hosting-THIRD-PARTY-NOTICES.md).
