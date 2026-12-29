# Native binaries provenance

## Wintun native binaries provenance

Wintun 0.14.1 is vendored from the official prebuilt release archive at https://www.wintun.net/builds/wintun-0.14.1.zip (SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`), corresponding to upstream tag 0.14.1 at commit `bfef136abfa1665c2592be09a7e383d646cdbe6e` of https://git.zx2c4.com/wintun. Each `native/<rid>/wintun/` directory holds `wintun.dll` and `LICENSE.txt` copied verbatim from that archive, plus `PROVENANCE.txt` and `SHA256SUMS`. The Prebuilt Binaries License permits redistribution alongside software that uses only the permitted API; the Windows TUN backend in `TsubasaSharp.Tun.Primitives` loads these Wintun entry points.

| RID | File | Archive member | Bytes | SHA-256 | PE machine |
|---|---|---|---:|---|---|
| win-x64 | wintun.dll | bin/amd64/wintun.dll | 427552 | e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce | 0x8664 (AMD64) |
| win-arm64 | wintun.dll | bin/arm64/wintun.dll | 222488 | f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80 | 0xaa64 (ARM64) |

The official archive contains no separate driver binary; the platform-specific `wintun.dll` is the complete Wintun runtime payload. The Windows TUN backend in `TsubasaSharp.Tun.Primitives` loads these files. No current build target copies `wintun.dll` into the build output automatically.

## MsQuic native binaries provenance

MsQuic 2.6.5 OpenSSL runtimes are not committed. Pinned official NuGet and Microsoft package-feed sources, per-member SHA-256 values, license texts, the staging helper (`scripts/ci/stage-msquic.py`), and the macOS gap are documented in [`msquic/PROVENANCE.md`](msquic/PROVENANCE.md) and `msquic/manifest.json`.
