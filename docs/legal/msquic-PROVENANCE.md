# MsQuic 2.6.5 OpenSSL runtime provenance

`scripts/ci/stage-msquic.py` stages the pinned MsQuic 2.6.5 OpenSSL native runtime used by the native-dependent features, including cover HTTP/3 (`http3Exit`), QUIC-L3 and native interop tests. Native binaries are **not committed**; the manifest (`native/msquic/manifest.json`), this provenance record and the upstream license texts are committed.

For download artifacts the helper verifies the archive size and SHA-256, reads only the listed archive members, verifies each member's size and SHA-256, and writes the runtime plus `stage-metadata.json` into the requested output directory. For `source-build` artifacts (Android and iOS), `scripts/ci/build-msquic-android.sh` and `scripts/ci/build-msquic-ios.sh` build the libraries from the pinned sources below and pass them with `--archive`; the helper verifies each built file against the pinned size and SHA-256 before staging.

## Pinned artifacts

| RID | Upstream artifact | Archive bytes | Archive SHA-256 | Native member | Member bytes | Member SHA-256 | License |
|---|---|---:|---|---|---:|---|---|
| win-x64 | `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5+166621238, NuGet `build/native/bin/x64/msquic.dll` | 19,269,766 | `60b524e059bd6be05838171866f3da9f8b16746fbb4d07688836ee113415c20a` | `msquic.dll` | 4,196,136 | `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9` | MIT AND Apache-2.0 |
| win-arm64 | same NuGet package, `build/native/bin/arm64/msquic.dll` | 19,269,766 | `60b524e059bd6be05838171866f3da9f8b16746fbb4d07688836ee113415c20a` | `msquic.dll` | 2,994,472 | `c531d6983a24807b2625cad76abe44ba9f649c6fa9fc468b52ad553307a625ca` | MIT AND Apache-2.0 |
| linux-x64 | Ubuntu 24.04 Microsoft feed `libmsquic_2.6.5_amd64.deb`, `usr/lib/x86_64-linux-gnu/libmsquic.so.2.6.5` | 2,888,934 | `b28f00c7816375ef1983f48883ed9cdff74fa6f7504756fb85d7b8be48d24cc5` | `libmsquic.so.2.6.5` (also staged as `.so.2` and `.so`) | 7,268,672 | `0aa28245954ba7aaaf969640b959e671252c97cd7afa3f5437bdb5e7fd5664d2` | MIT |
| linux-arm64 | Ubuntu 24.04 Microsoft feed `libmsquic_2.6.5_arm64.deb`, `usr/lib/aarch64-linux-gnu/libmsquic.so.2.6.5` | 2,769,026 | `88ae3c3087cdc6774b5eeea30471d79a21beaf94347d15b44192b7c1174d48ab` | `libmsquic.so.2.6.5` (also staged as `.so.2` and `.so`) | 7,425,464 | `b6f8f5ac5bf2f750549f9f2ee2b8a0d42961e1d6de0d67218d22bae6b48c7cfe` | MIT |
| osx-arm64 | self-built `libmsquic-2.6.5-osx-arm64.dylib` from pinned MsQuic v2.6.5 and OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` | 4,168,672 | `fab9b8dcb523eb1ec06242f6f6e52e9435b0bdf41fd3870ec88d98aa8cca38c1` | the dylib (staged as `libmsquic.2.6.5.dylib`, `libmsquic.2.dylib`, `libmsquic.dylib`) | 4,168,672 | `fab9b8dcb523eb1ec06242f6f6e52e9435b0bdf41fd3870ec88d98aa8cca38c1` | MIT AND Apache-2.0 |
| osx-x64 | self-built `libmsquic-2.6.5-osx-x64.dylib` from pinned MsQuic v2.6.5 and OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` | 5,236,296 | `0e90f3909f1bc5b0121c1c7d0d0d81bc82fd8a5e4a6f093f261b27fc35ed60d9` | the dylib (staged as `libmsquic.2.6.5.dylib`, `libmsquic.2.dylib`, `libmsquic.dylib`) | 5,236,296 | `0e90f3909f1bc5b0121c1c7d0d0d81bc82fd8a5e4a6f093f261b27fc35ed60d9` | MIT AND Apache-2.0 |

Source URLs:

- Windows NuGet: `https://api.nuget.org/v3-flatcontainer/microsoft.native.quic.msquic.openssl/2.6.5/microsoft.native.quic.msquic.openssl.2.6.5.nupkg` (nuspec repository commit `e150999398c72a5e05ef394f511a776a6c537376`; license expression `MIT AND Apache-2.0`).
- Linux x64: `https://packages.microsoft.com/ubuntu/24.04/prod/pool/main/libm/libmsquic/libmsquic_2.6.5_amd64.deb`.
- Linux arm64: `https://packages.microsoft.com/ubuntu/24.04/prod/pool/main/libm/libmsquic/libmsquic_2.6.5_arm64.deb`.
- macOS arm64: `https://github.com/Aloento/Lingran/releases/download/native-msquic-2.6.5-darwin.1/libmsquic-2.6.5-osx-arm64.dylib`.
- macOS x64: `https://github.com/Aloento/Lingran/releases/download/native-msquic-2.6.5-darwin.1/libmsquic-2.6.5-osx-x64.dylib`.

The Debian control metadata for both Linux packages declares `Version: 2.6.5`, `License: MIT`, and `Depends: libssl3t64, libnuma1`; those two runtime dependencies must be present on Ubuntu 24.04 for the staged library to load. `native/msquic/LICENSE.txt` and `native/msquic/THIRD-PARTY-NOTICES.txt` are copied verbatim from the official NuGet package (SHA-256 `903df5512f7d02609fed0c780a9b704f5a3eeb6e4d84ebe42a29845c81899a3c` and `c823706397513b6eab16af7bd5ca30f8e98272712c71688ac246d7aec00fa5bb`); the Windows x64 packaging record is `native/msquic/PROVENANCE.txt`.

## Runtime requirements and loader behavior

- `src/Lingran.MsQuic.Hosting/MsQuicHostRuntime.cs` requires MsQuic **2.6.5** with OpenSSL and rejects Schannel. `src/Meziantou.Framework.MsQuic/Interop/MsQuicApi.cs` supports 64-bit hosts and probes Windows `msquic.dll`, Linux `libmsquic.so.2`/`libmsquic.so`, and macOS `libmsquic.2.dylib`/`libmsquic.dylib` in app-local and standard library directories.
- Native-dependent test projects import `native/msquic/MsQuicNative.targets`. Passing `-p:MsQuicNativeDll=<staged native file>` sets a self-contained build with the SDK host RID and copies that file beside the test assembly so the app-local copy wins over an older shared-framework runtime. Without `MsQuicNativeDll`, the build stays managed-only and native tests remain environment-gated behind `LINGRAN_MSQUIC_INTEGRATION=1`.

## Staging commands

```bash
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
python scripts/ci/stage-msquic.py --check-manifest
```

`--offline` uses only a previously verified cached archive. `--archive <file>` stages a pre-downloaded archive or locally built library but still verifies archive and member hashes. A missing or mismatched archive or member is a hard error; the helper never falls back to an unpinned runtime. `stage-msquic.py --check-manifest` lists all ten manifest entries (six downloadable artifacts and four source-build artifacts).

## macOS pinned supply

MsQuic 2.6.5 publishes no macOS binary assets, so both macOS dylibs are built from pinned sources by `.github/workflows/build-msquic-darwin.yml` and published at the macOS URLs above:

- MsQuic source: tag `v2.6.5`, commit `a184457bfdc955bf06591583e8b95e0c84267bcb`, `https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz`, SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`.
- OpenSSL source: commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9`, the `submodules/openssl` pin of MsQuic `v2.6.5` (`VERSION.dat` reports 3.5.8-dev), `https://github.com/openssl/openssl/archive/453eaaa9e6bb1304730abacfbb73d51868cb6ab9.tar.gz`, SHA-256 `f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0`. Its Apache-2.0 license is tracked as `native/msquic/OPENSSL-LICENSE.txt`.
- Build: `scripts/ci/build-msquic-darwin.sh <arm64|x64>` extracts both archives, supplies the OpenSSL tree as `submodules/openssl`, and runs MsQuic's `scripts/build.ps1 -Platform macos -Arch <arch> -Tls openssl -Config Release -DisableLogs -DisableTools -DisableTest -DisablePerf` with deployment target macOS 13. MsQuic's bundled OpenSSL build is configured `no-shared`, so `libssl.a`/`libcrypto.a` are linked into `libmsquic.2.6.5.dylib`.
- Pinned outputs: `osx-arm64` 4,168,672 bytes SHA-256 `fab9b8dcb523eb1ec06242f6f6e52e9435b0bdf41fd3870ec88d98aa8cca38c1`; `osx-x64` 5,236,296 bytes SHA-256 `0e90f3909f1bc5b0121c1c7d0d0d81bc82fd8a5e4a6f093f261b27fc35ed60d9`. The staging helper downloads these single-file release assets (`kind: file`), verifies their pinned size and SHA-256, and writes them as `libmsquic.2.6.5.dylib`, `libmsquic.2.dylib` and `libmsquic.dylib`. A rebuild on a newer toolchain is not assumed byte-identical; changing the pinned binaries requires updating the manifest and this record together.

## Android source build (arm64-v8a, x86_64)

Android has no prebuilt Microsoft MsQuic 2.6.5 OpenSSL binary. Two `source-build` manifest entries (`android-arm64`, `android-x64`) pin the stripped `libmsquic.so` built by `scripts/ci/build-msquic-android.sh`; the binaries are **not committed**. The script:

1. runs `scripts/ci/stage-msquic.py --fetch-android-sources --cache-dir tmp/native-supply-cache`, which downloads and SHA-256 verifies both pinned source tarballs;
2. builds static `-fPIC` OpenSSL and MsQuic 2.6.5 for both ABIs with NDK `27.2.12479018` and SDK CMake `3.31.6` (Ninja);
3. strips each `libmsquic.so` with NDK `llvm-strip --strip-unneeded --remove-section=.comment`;
4. runs `stage-msquic.py --rid android-arm64|android-x64 --archive <built libmsquic.so> --out-dir tmp/native-staged/android/<abi>`, which verifies the built file's size and SHA-256 against the manifest before writing `libmsquic.so` and `stage-metadata.json`; and
5. runs `scripts/ci/verify-android-msquic.py` to recheck the staged files against the manifest, reject embedded build-host paths, and assert ELF type/machine, SONAME, `DT_NEEDED`, exported symbols and 16 KB LOAD alignment.

Without `--archive`, staging a source-build RID fails closed. The Android project picks staged libraries up from `tmp/native-staged/android/<abi>/libmsquic.so`.

### Pinned inputs

- MsQuic `v2.6.5` source tarball `https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz` (8,318,784 bytes, SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`; tag commit `a184457bfdc955bf06591583e8b95e0c84267bcb`).
- OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9`, the `submodules/openssl` pin of MsQuic `v2.6.5` (`VERSION.dat`: 3.5.8-dev; tarball `https://github.com/openssl/openssl/archive/453eaaa9e6bb1304730abacfbb73d51868cb6ab9.tar.gz`, 53,371,152 bytes, SHA-256 `f385ca52efde69c4f0d0e2f8af988c28b302e8126b3dde861a5a10a7be36f0`).
- Android NDK `27.2.12479018` (r27c, clang 18 and GNU Make 4.3), Android SDK CMake `3.31.6` (with Ninja), `ANDROID_PLATFORM=android-26`, Release configuration. Build tools are not committed.

### Build steps

```sh
ANDROID_SDK_ROOT=<android-sdk> bash scripts/ci/build-msquic-android.sh
```

Core commands run by the script for each ABI (`arm64-v8a` shown; repeat with `x86_64`, `android-x86_64`, `openssl-x86_64`, `msquic-x86_64`):

```sh
# 1. OpenSSL static libraries (-fPIC, no-shared) with a fixed synthetic, host-independent prefix.
#    No --prefix install is performed; generated build/include headers are merged over src/include.
cd <work>/build/openssl-arm64
perl <work>/src/openssl-453eaaa9e6bb1304730abacfbb73d51868cb6ab9/Configure android-arm64 \
  -D__ANDROID_API__=26 -fPIC no-shared no-tests no-apps no-docs no-zlib \
  --prefix=/lingran/openssl --openssldir=/lingran/openssl/ssl
make -j8 build_libs

# 2. MsQuic 2.6.5 shared library linked against the static OpenSSL archives.
cmake -G Ninja -S <work>/src/msquic-2.6.5 -B <work>/build/msquic-arm64 \
  -DCMAKE_MAKE_PROGRAM=<android-sdk>/cmake/3.31.6/bin/ninja \
  -DCMAKE_TOOLCHAIN_FILE=<android-sdk>/ndk/27.2.12479018/build/cmake/android.toolchain.cmake \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH \
  -DCMAKE_FIND_LIBRARY_SUFFIXES=.a \
  "-DCMAKE_C_FLAGS=-Dglob(...)=1 -Dglobfree(...)=((void)0) -ffile-prefix-map=<work>/src/msquic-2.6.5=/src/msquic-2.6.5" \
  -DQUIC_TLS_LIB=openssl -DQUIC_USE_EXTERNAL_OPENSSL=ON -DQUIC_BUILD_SHARED=ON \
  -DQUIC_BUILD_TOOLS=OFF -DQUIC_BUILD_TEST=OFF -DQUIC_BUILD_PERF=OFF \
  -DQUIC_ENABLE_LOGGING=OFF -DQUIC_EMBED_GIT_HASH=OFF \
  -DQUIC_OPENSSL_INCLUDE_DIR=<work>/build/openssl-include-arm64 \
  -DQUIC_OPENSSL_LIB_DIR=<work>/build/openssl-arm64 \
  "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384 -Wl,--build-id=none"
ninja -C <work>/build/msquic-arm64
<android-sdk>/ndk/27.2.12479018/toolchains/llvm/prebuilt/<host>/bin/llvm-strip \
  --strip-unneeded --remove-section=.comment <work>/build/msquic-arm64/bin/Release/libmsquic.so
```

Build notes:

- The synthetic OpenSSL prefix `/lingran/openssl` and `-ffile-prefix-map=<msquic-source>=/src/msquic-2.6.5` keep checkout paths out of the binary; `SOURCE_DATE_EPOCH=1735689600` fixes OpenSSL's `built on` metadata, and `-Wl,--build-id=none` keeps the stripped output independent of the checkout path.
- `CMAKE_FIND_ROOT_PATH_MODE_*=BOTH` and `CMAKE_FIND_LIBRARY_SUFFIXES=.a` are required because only static OpenSSL archives are built and linked into `libmsquic.so`; no shared `libssl`/`libcrypto` is shipped.
- `-Dglob(...)=1 -Dglobfree(...)=((void)0)` compiles out two `glob()` temporary-directory probes in MsQuic's `selfsign_openssl.c`, which Bionic does not export until API 28. No MsQuic source file is modified. `-Wl,-z,max-page-size=16384` produces 16 KB-aligned LOAD segments.
- Changing these flags or sources requires rebuilding both ABIs and updating the manifest pins, output table and this record together.

### Pinned outputs

| RID | ABI | Stripped `libmsquic.so` bytes | SHA-256 | Unstripped bytes | Unstripped SHA-256 |
|---|---|---:|---|---:|---|
| android-arm64 | arm64-v8a | 6,065,056 | `5fc1392f49da519aa91826ebd9c24d50a7d5ceee52b9f9913c457826381dc6bc` | 9,662,608 | `b098e5c8c2372c211562cc20a36d88f12337013f76dbad3b1f8ada2eec3566b5` |
| android-x64 | x86_64 | 6,464,912 | `cc718299331291969e6ab995c9ed24d6eb2264a69f3afda9dea64cb9bb0455dd` | 9,796,224 | `cedafccdf65ef96981af756751721b4d6d0b086d1a296397b40bb5874989fb1e` |

Only the stripped columns are pinned in `manifest.json`. Unstripped outputs contain DWARF build-directory metadata that varies by host, so those columns are informational. Staged libraries are ELF64 shared objects (`libmsquic.so`) exporting only the MsQuic entry points, with 16 KB-aligned LOAD segments.

## iOS source build (arm64 device, arm64 simulator)

iOS has no prebuilt Microsoft MsQuic 2.6.5 OpenSSL binary. Two `source-build` manifest entries (`ios-arm64`, `iossimulator-arm64`) pin the static `libmsquic.a` archives built by `scripts/ci/build-msquic-ios.sh`; the archives are **not committed**. They are monolithic static archives (MsQuic 2.6.5 core/platform plus OpenSSL `libssl.a`/`libcrypto.a` merged by Apple `libtool`) because iOS apps and Network Extension bundles cannot load a non-system dylib.

The script runs on macOS with Xcode and, for each RID:

1. downloads and SHA-256 verifies the pinned MsQuic `v2.6.5` tarball (8,318,784 bytes, SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`; tag commit `a184457bfdc955bf06591583e8b95e0c84267bcb`) and OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` tarball (53,371,152 bytes, SHA-256 `f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0`), cached under `tmp/native-supply-cache`;
2. configures OpenSSL with `ios64-xcrun` (device) or `iossimulator-arm64-xcrun` (simulator), `no-shared no-tests no-apps no-docs no-zlib`, fixed synthetic prefix `/lingran/ios-<rid>`, the iOS 15.0 minimum flag and `SOURCE_DATE_EPOCH=1735689600`, then runs `make build_libs`;
3. configures MsQuic with `cmake/toolchains/ios.cmake`, `PLATFORM=OS64` (device) or `SIMULATORARM64` (simulator), `DEPLOYMENT_TARGET=15.0`, `ENABLE_ARC=0`, external static OpenSSL (`QUIC_TLS_LIB=openssl`, `QUIC_USE_EXTERNAL_OPENSSL=ON`), `QUIC_BUILD_SHARED=OFF`, tools/tests/perf off, logging and embedded git hash off, Release, and builds target `msquic_lib` (output `build/.../bin/Release/libmsquic.a`);
4. normalizes each BSD `ar` member header (zeroing the build-time mtime and builder uid/gid; member contents and `__.SYMDEF SORTED` are untouched) and exports `ZERO_AR_DATE=1`, so archive bytes do not depend on build time or runner user;
5. verifies `lipo -archs` is exactly `arm64` and `nm -gU` contains `MsQuicOpenVersion`, `MsQuicClose` and `SSL_CTX_new`; and
6. copies the archive to `tmp/native-staged/ios/<rid>/libmsquic.a`.

### Pinned outputs

| RID | SDK / MsQuic target | OpenSSL target | `libmsquic.a` bytes | SHA-256 |
| --- | --- | --- | ---: | --- |
| `ios-arm64` | `iphoneos` / `OS64` | `ios64-xcrun` | 12,243,096 | `2b64a44444b3961d27f73eb819d0cbf6eb87f4031045af438df311650097a568` |
| `iossimulator-arm64` | `iphonesimulator` / `SIMULATORARM64` | `iossimulator-arm64-xcrun` | 12,361,368 | `14c3d2f350839376d6f0fbc0a9e6b637eda1e6e871f07d6b1d780ccecc6fa4ad` |

Observed toolchain: Xcode 27.3 and CMake 4.5.1 on an arm64 Mac. Archive header normalization is part of the recipe: changing it or the pinned sources requires rebuilding both artifacts and updating the manifest pins, this table and this record together.

`stage-msquic.py` validates the iOS source-build metadata (platform, build script, SDK, deployment target, architecture, MsQuic/OpenSSL targets, static linkage and both pinned source tarballs). `--check-manifest` lists all ten entries; staging an iOS RID without `--archive` or with a mismatched file fails closed. The iOS app and tunnel extension link the archive through `-p:MsQuicIosLibrary=<absolute path>` (or the staged path `tmp/native-staged/ios/<rid>/libmsquic.a`); `Lingran.Mobile.iOS.Tunnel.csproj` adds it as `NativeReference Kind="Static" ForceLoad="true"`.
