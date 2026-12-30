# MsQuic 2.6.5 OpenSSL runtime provenance

`scripts/ci/stage-msquic.py` stages the pinned native runtime used by the native-gated
QUIC-STREAM/1 tests and cross-builds. Native binaries are **not committed**; the
manifest (`native/msquic/manifest.json`), this provenance record, and the upstream license
texts are committed. The helper downloads the pinned archives into the ignored
`tmp/native-supply-cache/` directory, verifies the archive size and SHA-256, reads only the
listed archive members, verifies each member's size and SHA-256, and writes the runtime
plus `stage-metadata.json` into the requested output directory.

## Pinned artifacts

| RID | Upstream artifact | Archive bytes | Archive SHA-256 | Native member | Member bytes | Member SHA-256 | License |
|---|---|---:|---|---|---:|---|---|
| win-x64 | `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5+166621238, NuGet `build/native/bin/x64/msquic.dll` | 19,269,766 | `60b524e059bd6be05838171866f3da9f8b16746fbb4d07688836ee113415c20a` | `msquic.dll` | 4,196,136 | `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9` | MIT AND Apache-2.0 |
| win-arm64 | same NuGet package, `build/native/bin/arm64/msquic.dll` | 19,269,766 | `60b524e059bd6be05838171866f3da9f8b16746fbb4d07688836ee113415c20a` | `msquic.dll` | 2,994,472 | `c531d6983a24807b2625cad76abe44ba9f649c6fa9fc468b52ad553307a625ca` | MIT AND Apache-2.0 |
| linux-x64 | Ubuntu 24.04 Microsoft feed `libmsquic_2.6.5_amd64.deb`, `usr/lib/x86_64-linux-gnu/libmsquic.so.2.6.5` | 2,888,934 | `b28f00c7816375ef1983f48883ed9cdff74fa6f7504756fb85d7b8be48d24cc5` | `libmsquic.so.2.6.5` (also staged as `.so.2` and `.so`) | 7,268,672 | `0aa28245954ba7aaaf969640b959e671252c97cd7afa3f5437bdb5e7fd5664d2` | MIT |
| linux-arm64 | Ubuntu 24.04 Microsoft feed `libmsquic_2.6.5_arm64.deb`, `usr/lib/aarch64-linux-gnu/libmsquic.so.2.6.5` | 2,769,026 | `88ae3c3087cdc6774b5eeea30471d79a21beaf94347d15b44192b7c1174d48ab` | `libmsquic.so.2.6.5` (also staged as `.so.2` and `.so`) | 7,425,464 | `b6f8f5ac5bf2f750549f9f2ee2b8a0d42961e1d6de0d67218d22bae6b48c7cfe` | MIT |
| osx-arm64 | self-built `libmsquic-2.6.5-osx-arm64.dylib` from pinned MsQuic v2.6.5 + OpenSSL commit `453eaaa9...` (workflow run 52640227272) | 4,168,672 | `fab9b8dcb523eb1ec06242f6f6e52e9435b0bdf41fd3870ec88d98aa8cca38c1` | `libmsquic-2.6.5-osx-arm64.dylib` (staged as `libmsquic.2.6.5.dylib`, `libmsquic.2.dylib`, `libmsquic.dylib`) | 4,168,672 | `fab9b8dcb523eb1ec06242f6f6e52e9435b0bdf41fd3870ec88d98aa8cca38c1` | MIT AND Apache-2.0 |
| osx-x64 | self-built `libmsquic-2.6.5-osx-x64.dylib` from pinned MsQuic v2.6.5 + OpenSSL commit `453eaaa9...` (workflow run 52640227272) | 5,236,296 | `0e90f3909f1bc5b0121c1c7d0d0d81bc82fd8a5e4a6f093f261b27fc35ed60d9` | `libmsquic-2.6.5-osx-x64.dylib` (staged as `libmsquic.2.6.5.dylib`, `libmsquic.2.dylib`, `libmsquic.dylib`) | 5,236,296 | `0e90f3909f1bc5b0121c1c7d0d0d81bc82fd8a5e4a6f093f261b27fc35ed60d9` | MIT AND Apache-2.0 |

Source URLs:

- Windows NuGet: `https://api.nuget.org/v3-flatcontainer/microsoft.native.quic.msquic.openssl/2.6.5/microsoft.native.quic.msquic.openssl.2.6.5.nupkg` (nuspec repository commit `e150999398c72a5e05ef394f511a776a6c537376`; license expression `MIT AND Apache-2.0`).
- Linux x64: `https://packages.microsoft.com/ubuntu/24.04/prod/pool/main/libm/libmsquic/libmsquic_2.6.5_amd64.deb`.
- Linux arm64: `https://packages.microsoft.com/ubuntu/24.04/prod/pool/main/libm/libmsquic/libmsquic_2.6.5_arm64.deb`.
- macOS arm64: `https://github.com/Aloento/Tsubasa-Sharp/releases/download/native-msquic-2.6.5-darwin.1/libmsquic-2.6.5-osx-arm64.dylib`.
- macOS x64: `https://github.com/Aloento/Tsubasa-Sharp/releases/download/native-msquic-2.6.5-darwin.1/libmsquic-2.6.5-osx-x64.dylib`.

The Debian control metadata for both Linux packages declares `Version: 2.6.5`, `License: MIT`,
and `Depends: libssl3t64, libnuma1`. On Ubuntu 24.04 those two runtime dependencies must be
present for the staged library to load. `LICENSE.txt` and `THIRD-PARTY-NOTICES.txt` in this
directory are copied verbatim from the official NuGet package (SHA-256 `903df5512f7d02609fed0c780a9b704f5a3eeb6e4d84ebe42a29845c81899a3c`
and `c823706397513b6eab16af7bd5ca30f8e98272712c71688ac246d7aec00fa5bb`); the
Windows x64 packaging provenance is recorded separately in `PROVENANCE.txt`.

## Runtime requirements and loader behavior

- `src/TsubasaSharp.MsQuic.Hosting/MsQuicHostRuntime.cs` requires MsQuic **2.6.5** with OpenSSL
  and rejects Schannel; `src/Meziantou.Framework.MsQuic/Interop/MsQuicApi.cs` supports 64-bit
  hosts and probes Windows `msquic.dll`, Linux `libmsquic.so.2`/`libmsquic.so`, and macOS
  `libmsquic.2.dylib`/`libmsquic.dylib` in app-local and standard library directories.
- Native-gated test projects import `eng/MsQuicNative.targets`. Supplying
  `-p:MsQuicNativeDll=<staged native file>` sets a self-contained build with the SDK host RID and
  copies that file beside the test assembly, so the app-local copy wins over an older shared
  framework runtime. With no `MsQuicNativeDll`, the build stays managed-only and native tests
  remain environment-gated behind `TSUBASHARP_MSQUIC_INTEGRATION=1`.

## Staging commands

```bash
# On Windows (or use --rid win-x64 / win-arm64 / linux-x64 / linux-arm64 / osx-arm64 / osx-x64 explicitly)
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
python scripts/ci/stage-msquic.py --check-manifest

# Then pass the staged file to the test projects and enable the native tests:
#   PowerShell:
#     $env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
#     dotnet build TsubasaSharp.slnx -c Release -p:MsQuicNativeDll=tmp/native-staged/msquic.dll
#     dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/msquic.dll
#   Linux:
#     python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
#     TSUBASHARP_MSQUIC_INTEGRATION=1 dotnet build TsubasaSharp.slnx -c Release -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
#     TSUBASHARP_MSQUIC_INTEGRATION=1 dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

`--offline` uses only a previously verified cached archive. `--archive <file>` stages a
pre-downloaded archive but still verifies both archive and member hashes. A missing or
mismatched archive/member is a hard error; the helper never falls back to an unpinned runtime.

## macOS (pinned supply, self-built from pinned source)

The GitHub `v2.6.5` release publishes no macOS binary assets, and the Homebrew
`libmsquic` 2.6.5 bottle dynamically links Homebrew `openssl@4` and has no x86_64 bottle.
The two macOS artifacts are therefore built from pinned sources by
`.github/workflows/build-msquic-darwin.yml` (run
`https://github.com/Aloento/Tsubasa-Sharp/actions/runs/52640227272`) and attached to the
non-product prerelease `native-msquic-2.6.5-darwin.1`:

- MsQuic source: tag `v2.6.5`, commit `a184457bfdc955bf06591583e8b95e0c84267bcb`,
  `https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz`,
  SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`.
- OpenSSL source: commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` (the
  `submodules/openssl` pin at MsQuic v2.6.5; `VERSION.dat` reports 3.5.8-dev),
  `https://github.com/openssl/openssl/archive/453eaaa9e6bb1304730abacfbb73d51868cb6ab9.tar.gz`,
  SHA-256 `f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0`.
  Its Apache-2.0 license is tracked as `OPENSSL-LICENSE.txt`.
- Build: `scripts/ci/build-msquic-darwin.sh <arm64|x64>` extracts both archives, supplies
  the OpenSSL tree as `submodules/openssl`, and runs MsQuic's own
  `scripts/build.ps1 -Platform macos -Arch <arch> -Tls openssl -Config Release -DisableLogs -DisableTools -DisableTest -DisablePerf`.
  MsQuic's bundled OpenSSL build is configured `no-shared`, so `libssl.a`/`libcrypto.a`
  are linked into `libmsquic.2.6.5.dylib`; `otool -L` shows only CoreFoundation, Security
  and libSystem besides the dylib's own `@rpath/libmsquic.2.dylib` install name.
- Build environment: GitHub-hosted `macos-15` (arm64) and `macos-15-intel` (x64), macOS
  15.8.3 (24H241), Xcode 16.4, Apple clang 17.0.0, CMake 4.5.1 (arm64) / 4.4.3 (x64),
  PowerShell 7.6.11; deployment target macOS 13.
- Pinned outputs: `osx-arm64` 4,168,672 bytes SHA-256
  `fab9b8dcb523eb1ec06242f6f6e52e9435b0bdf41fd3870ec88d98aa8cca38c1`; `osx-x64`
  5,236,296 bytes SHA-256
  `0e90f3909f1bc5b0121c1c7d0d0d81bc82fd8a5e4a6f093f261b27fc35ed60d9`. The staging helper
  downloads these single-file release assets (`kind: file`), verifies their pinned size and
  SHA-256, and writes them as `libmsquic.2.6.5.dylib`, `libmsquic.2.dylib` and
  `libmsquic.dylib`. A rebuild on a newer runner image is not assumed byte-identical;
  changing the pinned binaries requires updating the manifest and this record together.

## Current local verification

- 2026-12-29 (after merging main `fbd23631`): the helper's manifest check passed; the pinned
  archives/members for all four supported RIDs were verified on this Windows x64 host.
- Windows x64 Release build with the staged `msquic.dll` (`-p:MsQuicNativeDll=...` on restore,
  build and test) completed with 0 warnings and 0 errors. The ungated run passed: 3,673 passed,
  67 skipped, 0 failed of 3,740 across 42 assemblies. The native-gated run
  (`TSUBASHARP_MSQUIC_INTEGRATION=1`) passed: 3,728 passed, 12 skipped, 0 failed of 3,740
  (QuicStreams 72/72, CLI 110/110, ServerHost 115 passed/1 skipped). Two earlier ungated
  attempts hit the pre-existing timing-sensitive
  `DnsHostRoutingTests.EachPoolHasAnIsolatedCacheCircuitBreakerAndBootstrapCache` failure at
  `HostRoutingTests.cs:205` (`Expected: 1, Actual: 0`); it passed individually and on the full
  rerun.
- 2026-12-30: pinned `osx-arm64`/`osx-x64` entries were added from workflow run 52640227272.
  Both dylibs were downloaded from the pinned release assets and hash-verified by
  `scripts/ci/stage-msquic.py` locally on Windows and in CI; the manifest check and staging
  pass for all six RIDs.
- CI runs native tests on Windows x64 and Ubuntu 24.04 x64, and its `macos-native` job runs
  the QuicStreams (72), CLI (119) and ServerHost QUIC-STREAM/1 native group (4) on macOS 15
  arm64 and x64 against the pinned dylibs with zero-skip assertions. The staged macOS dylib is
  passed as `libmsquic.dylib` (the name `System.Net.Quic` loads on macOS; `Http3NativeRuntime`
  also accepts the versioned `libmsquic.2.dylib`/`libmsquic.2.6.5.dylib` staging aliases). The
  H3 `ServerHostHttp3NativeTests` group (18 tests) and Cover HTTP/3 native tests run on the
  Windows/Ubuntu x64 native legs and are not in the `macos-native` filter. Linux/Windows ARM64
  remain cross-build-only without execution, and Android/iOS are not available or executed.
  Production qualification remains unverified.

## Post-cleanup addendum (2026-12-30)

After merging `v1/agent/legacy-cleanup-2` into main (`7a32d28e`), four unwired projects and their tests were removed. At that point the project count was 83 (44 source, 39 test) across 39 test assemblies; that count and the post-cleanup run below predate the L3 and QuicLook projects. The native manifest and its six pinned RID entries are unchanged. A post-cleanup Windows x64 Release native-gated run with the same pinned `msquic.dll` recorded **3,644 passed, 12 skipped, 0 failed of 3,656** (QuicStreams 72/72, CLI 119/119, Config 310/310, ServerHost 133 passed/1 skipped, Tun.Host 17/17). The earlier counts above are historical pre-cleanup runs and must not be read as the current tree total.
