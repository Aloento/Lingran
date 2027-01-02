# Native binaries provenance

## Wintun (win-x64 and win-arm64)

Wintun 0.14.1 is vendored from the official prebuilt release archive at https://www.wintun.net/builds/wintun-0.14.1.zip (SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`), corresponding to upstream tag 0.14.1 (commit `bfef136abfa1665c2592be09a7e383d646cdbe6e` of https://git.zx2c4.com/wintun). Each `native/<rid>/wintun/` directory holds `wintun.dll` and `LICENSE.txt` copied verbatim from that archive, plus `PROVENANCE.txt` and `SHA256SUMS`.

The archive contains no separate driver binary; the platform-specific `wintun.dll` is the complete Wintun runtime payload. The Windows TUN backend in `Lingran.Tun.Primitives` loads the architecture-matched DLL. Ordinary .NET builds do not copy `wintun.dll`; the portable win-x64 archive stages the verified win-x64 DLL into its `cli/`, `server/` and `desktop/` directories. The license is the Wintun Prebuilt Binaries License (WireGuard LLC), tracked as `native/win-x64/wintun/LICENSE.txt` and `native/win-arm64/wintun/LICENSE.txt`.

| RID | File | Archive member | Bytes | SHA-256 | PE machine |
| --- | --- | --- | ---: | --- | --- |
| win-x64 | wintun.dll | bin/amd64/wintun.dll | 427552 | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` | 0x8664 (AMD64) |
| win-arm64 | wintun.dll | bin/arm64/wintun.dll | 222488 | `f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80` | 0xaa64 (ARM64) |

## WinDivert (win-x64)

WinDivert 2.2.2 is vendored from the official prebuilt release archive at https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip (405137 bytes, SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`), tagged upstream as v2.2.2 (commit `1789526ecfb9ff5397c94f9f54c1a3dc2fb60440` of https://github.com/basil00/WinDivert). Each `native/win-x64/windivert/` directory holds `WinDivert.dll`, `WinDivert64.sys` and `LICENSE.txt` copied verbatim from that archive, plus `NOTICE.txt`, `PROVENANCE.txt` and `SHA256SUMS`.

The release contains official 32-bit and 64-bit x86 binaries only, and Lingran packages Windows for win-x64 only; no win-arm64 WinDivert payload is provided. Windows x64 portable archives stage both verified binaries beside each `cli/`, `server/` and `desktop/` executable. Raw FastTCP discovers the files there (or in a `windivert` subdirectory) unless an explicit path is configured; the Windows L3 gateway requires an explicit verified directory. `WinDivert.dll` dynamically loads `WinDivert64.sys` from the same directory and no separate installer is required.

WinDivert is dual-licensed upstream under LGPL-3.0-only OR GPL-2.0-only; Lingran selects LGPL-3.0-only and distributes the unmodified binaries under that license. The verbatim upstream `LICENSE.txt` contains LGPLv3, GPLv3 and GPLv2 texts. `NOTICE.txt`, `PROVENANCE.txt` and the archive's `licenses/WinDivert-*` copies record attribution, the upstream source location and the written offer for the corresponding source.

| RID | File | Archive member | Bytes | SHA-256 | PE machine | Authenticode |
| --- | --- | --- | ---: | --- | --- | --- |
| win-x64 | WinDivert.dll | x64/WinDivert.dll | 47616 | `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2` | 0x8664 (AMD64) | NotSigned |
| win-x64 | WinDivert64.sys | x64/WinDivert64.sys | 94144 | `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` | 0x8664 (AMD64) | Valid; signer CN=成都密思听科技有限公司, O=成都密思听科技有限公司, S=四川省, C=CN, SERIALNUMBER=91510107MA7E8Y2876 |

## MsQuic native runtime

Microsoft.Native.Quic.MsQuic.OpenSSL 2.6.5 (OpenSSL) is the pinned native runtime for the native-dependent features, including `http3Exit` and QUIC-L3. Native binaries are not committed. `scripts/ci/stage-msquic.py` downloads and SHA-256-verifies the pinned runtime for the selected RID and writes it to `tmp/native-staged/`; `packaging/release/build.py` validates and stages it into generated desktop archives. Ordinary builds and tests require the operator to supply the matching library beside the executable or pass `-p:MsQuicNativeDll=<path>`, as described in [msquic-PROVENANCE.md](msquic-PROVENANCE.md). MSBuild integration is in `native/msquic/MsQuicNative.targets`.

License texts are tracked under `native/msquic/`: `LICENSE.txt`, `OPENSSL-LICENSE.txt` and `THIRD-PARTY-NOTICES.txt`. Machine-readable pins live in [packaging/release/inputs.json](../../packaging/release/inputs.json) and [native/msquic/manifest.json](../../native/msquic/manifest.json); multi-platform hashes, staging commands and source-build recipes are in [msquic-PROVENANCE.md](msquic-PROVENANCE.md).

### Windows x64 package member

| File | Source | Bytes | SHA-256 | PE machine |
| --- | --- | ---: | --- | --- |
| msquic.dll | `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5, nupkg member `build/native/bin/x64/msquic.dll` | 4196136 | `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9` | 0x8664 (AMD64) |

Upstream package and license hashes are recorded in [native/msquic/PROVENANCE.txt](../../native/msquic/PROVENANCE.txt).
