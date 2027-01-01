# Native binaries provenance

## Wintun native binaries provenance

Wintun 0.14.1 is vendored from the official prebuilt release archive at https://www.wintun.net/builds/wintun-0.14.1.zip (SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`), corresponding to upstream tag 0.14.1 at commit `bfef136abfa1665c2592be09a7e383d646cdbe6e` of https://git.zx2c4.com/wintun. Each `native/<rid>/wintun/` directory holds `wintun.dll` and `LICENSE.txt` copied verbatim from that archive, plus `PROVENANCE.txt` and `SHA256SUMS`. The Prebuilt Binaries License permits redistribution alongside software that uses only the permitted API; the Windows TUN backend in `Lingran.Tun.Primitives` loads these Wintun entry points.

| RID | File | Archive member | Bytes | SHA-256 | PE machine |
|---|---|---|---:|---|---|
| win-x64 | wintun.dll | bin/amd64/wintun.dll | 427552 | e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce | 0x8664 (AMD64) |
| win-arm64 | wintun.dll | bin/arm64/wintun.dll | 222488 | f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80 | 0xaa64 (ARM64) |

The official archive contains no separate driver binary; the platform-specific `wintun.dll` is the complete Wintun runtime payload. The Windows TUN backend in `Lingran.Tun.Primitives` loads these files. Ordinary .NET build targets do not copy `wintun.dll`; `packaging/release/build.py --rid win-x64` copies the verified win-x64 DLL into the `cli/`, `server/` and `desktop/` directories of the generated Windows x64 portable archive only. The hosts do not wire the TUN backend in this slice.

## MsQuic native runtime (pinned; staged, not committed)

Microsoft.Native.Quic.MsQuic.OpenSSL 2.6.5 (OpenSSL, x64) is the pinned native runtime for native-gated cover (`http3Exit`) and raw-IP L3 tests, plus historical MsQuic/QUIC-STREAM native tests and cross-builds. It is not the default StreamCoreV1/T1 carrier. The DLL is **not committed**. License texts remain under `native/msquic/` (`LICENSE.txt`, `THIRD-PARTY-NOTICES.txt`, `PROVENANCE.txt`); the detailed provenance is [docs/legal/msquic-PROVENANCE.md](msquic-PROVENANCE.md) and this file. `packaging/release/build.py` validates and stages the pinned runtime for the selected RID (from the pinned supply cache or an identical local archive) into generated desktop bundles; ordinary builds and tests require the operator to place the DLL beside the executable or pass `-p:MsQuicNativeDll=<path>`. Machine-readable pins live in `packaging/release/inputs.json` and `native/msquic/manifest.json`.

| File | Source | Bytes | SHA-256 | PE machine |
|---|---|---:|---|---|
| msquic.dll | Microsoft.Native.Quic.MsQuic.OpenSSL 2.6.5 nupkg member `build/native/bin/x64/msquic.dll` | 4196136 | 7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9 | 0x8664 (AMD64) |

## Multi-platform MsQuic staging pins

Native-gated CI and local workflows use `scripts/ci/stage-msquic.py` with `native/msquic/manifest.json` to stage and SHA-256-verify pinned MsQuic 2.6.5 OpenSSL artifacts for `win-x64`, `win-arm64`, `linux-x64` and `linux-arm64`; native binaries are not committed. Windows artifacts come from the official NuGet package above; Linux artifacts come from the Ubuntu 24.04 Microsoft package feed (`libssl3t64` and `libnuma1` runtime dependencies). Android (`android-arm64`, `android-x64`) entries are `source-build` artifacts: the stripped `libmsquic.so` is built locally from the pinned MsQuic `v2.6.5` and OpenSSL sources with NDK `27.2.12479018`/CMake `3.31.6`, then passed to `stage-msquic.py --archive <file>` for manifest verification. [docs/legal/msquic-PROVENANCE.md](msquic-PROVENANCE.md) records multi-platform hashes, staging commands, the pinned macOS supply and the Android source-build recipe; `native/msquic/PROVENANCE.txt` records the Windows NuGet package provenance. `LICENSE.txt`, `OPENSSL-LICENSE.txt` and `THIRD-PARTY-NOTICES.txt` are the license texts tracked in `native/msquic/`; the desktop packaging pipeline copies them into each archive's `licenses/` directory.
