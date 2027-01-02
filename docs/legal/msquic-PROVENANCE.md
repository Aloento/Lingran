# MsQuic 2.6.5 OpenSSL runtime provenance

`scripts/ci/stage-msquic.py` stages the pinned native runtime used by the native-gated
cover (`http3Exit`) and raw-IP L3 tests, historical MsQuic/QUIC-STREAM native tests and cross-builds. It is not the default StreamCoreV1/T1 carrier. Native binaries are **not committed**; the
manifest (`native/msquic/manifest.json`), this provenance record, and the upstream license
texts are committed. For download artifacts the helper downloads the pinned archives into the
ignored `tmp/native-supply-cache/` directory, verifies the archive size and SHA-256, reads only
the listed archive members, verifies each member's size and SHA-256, and writes the runtime plus
`stage-metadata.json` into the requested output directory. For `source-build` artifacts
(Android) `scripts/ci/build-msquic-android.sh` builds from the pinned sources below (or an
operator builds them) and passes the locally built file with `--archive`; the helper verifies it
against the same pinned size/SHA-256 before staging. `--fetch-android-sources` downloads and
verifies the two pinned source tarballs for that script.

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
- macOS arm64: `https://github.com/Aloento/Lingran/releases/download/native-msquic-2.6.5-darwin.1/libmsquic-2.6.5-osx-arm64.dylib`.
- macOS x64: `https://github.com/Aloento/Lingran/releases/download/native-msquic-2.6.5-darwin.1/libmsquic-2.6.5-osx-x64.dylib`.

The Debian control metadata for both Linux packages declares `Version: 2.6.5`, `License: MIT`,
and `Depends: libssl3t64, libnuma1`. On Ubuntu 24.04 those two runtime dependencies must be
present for the staged library to load. `LICENSE.txt` and `THIRD-PARTY-NOTICES.txt` in this
directory are copied verbatim from the official NuGet package (SHA-256 `903df5512f7d02609fed0c780a9b704f5a3eeb6e4d84ebe42a29845c81899a3c`
and `c823706397513b6eab16af7bd5ca30f8e98272712c71688ac246d7aec00fa5bb`); the
Windows x64 packaging provenance is recorded separately in `PROVENANCE.txt`.

## Runtime requirements and loader behavior

- `src/Lingran.MsQuic.Hosting/MsQuicHostRuntime.cs` requires MsQuic **2.6.5** with OpenSSL
  and rejects Schannel; `src/Meziantou.Framework.MsQuic/Interop/MsQuicApi.cs` supports 64-bit
  hosts and probes Windows `msquic.dll`, Linux `libmsquic.so.2`/`libmsquic.so`, and macOS
  `libmsquic.2.dylib`/`libmsquic.dylib` in app-local and standard library directories.
- Native-gated test projects import `eng/MsQuicNative.targets`. Supplying
  `-p:MsQuicNativeDll=<staged native file>` sets a self-contained build with the SDK host RID and
  copies that file beside the test assembly, so the app-local copy wins over an older shared
  framework runtime. With no `MsQuicNativeDll`, the build stays managed-only and native tests
  remain environment-gated behind `LINGRAN_MSQUIC_INTEGRATION=1`.

## Staging commands

```bash
# On Windows (or use --rid win-x64 / win-arm64 / linux-x64 / linux-arm64 / osx-arm64 / osx-x64 explicitly)
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
python scripts/ci/stage-msquic.py --check-manifest

# Then pass the staged file to the test projects and enable the native tests:
#   PowerShell:
#     $env:LINGRAN_MSQUIC_INTEGRATION = '1'
#     dotnet build Lingran.slnx -c Release -p:MsQuicNativeDll=tmp/native-staged/msquic.dll
#     dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/msquic.dll
#   Linux:
#     python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
#     LINGRAN_MSQUIC_INTEGRATION=1 dotnet build Lingran.slnx -c Release -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
#     LINGRAN_MSQUIC_INTEGRATION=1 dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

`--offline` uses only a previously verified cached archive. `--archive <file>` stages a
pre-downloaded archive but still verifies both archive and member hashes. A missing or
mismatched archive/member is a hard error; the helper never falls back to an unpinned runtime.

## macOS (pinned supply, self-built from pinned source)

The GitHub `v2.6.5` release publishes no macOS binary assets, and the Homebrew
`libmsquic` 2.6.5 bottle dynamically links Homebrew `openssl@4` and has no x86_64 bottle.
The two macOS artifacts are therefore built from pinned sources by
`.github/workflows/build-msquic-darwin.yml` (run
`https://github.com/Aloento/Lingran/actions/runs/52640227272`) and attached to the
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

## Android source build (arm64-v8a, x86_64)

Android has no prebuilt Microsoft MsQuic 2.6.5 OpenSSL binary. Two `source-build` manifest entries
(`android-arm64`, `android-x64`) pin the stripped `libmsquic.so` built by
`scripts/ci/build-msquic-android.sh`; the binaries are **not committed**. The script:

1. runs `scripts/ci/stage-msquic.py --fetch-android-sources --cache-dir tmp/native-supply-cache`,
   which downloads and SHA-256 verifies both pinned source tarballs;
2. builds static `-fPIC` OpenSSL and MsQuic 2.6.5 for both ABIs with NDK `27.2.12479018` and SDK
   CMake `3.31.6` (Ninja);
3. strips each `libmsquic.so` with NDK `llvm-strip --strip-unneeded --remove-section=.comment`;
4. runs `stage-msquic.py --rid android-arm64|android-x64 --archive <built libmsquic.so> --out-dir
   tmp/native-staged/android/<abi>`, which verifies the built file's size and SHA-256 against the
   manifest before writing `libmsquic.so` and `stage-metadata.json`; and
5. runs `scripts/ci/verify-android-msquic.py` to recheck the staged files against the manifest,
   reject embedded work/SDK host paths, and assert ELF type/machine, SONAME, `DT_NEEDED`, exported
   symbols and 16 KB LOAD alignment.

The `android-build` CI job installs NDK/CMake, runs this script, runs the mobile tests (including the
native-gated real MsQuic loopback tests on the Linux host), builds the mobile solution and asserts
that both APK `lib/<abi>/libmsquic.so` entries exist and match the manifest. Without `--archive`,
staging a source-build RID fails closed.

### Pinned inputs

- MsQuic `v2.6.5` source tarball `https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz`
  (8,318,784 bytes, SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`;
  tag commit `a184457bfdc955bf06591583e8b95e0c84267bcb`).
- OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9`, the `submodules/openssl` pin of MsQuic
  `v2.6.5` (`VERSION.dat`: 3.5.8-dev; tarball
  `https://github.com/openssl/openssl/archive/453eaaa9e6bb1304730abacfbb73d51868cb6ab9.tar.gz`,
  53,371,152 bytes, SHA-256 `f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0`).
- Android NDK `27.2.12479018` (r27c) with its clang 18 and GNU Make 4.3; Android SDK CMake `3.31.6`
  (with Ninja); `ANDROID_PLATFORM=android-26`; Release. The pre-rename verification covered both a
  Windows x64 build host from Git for Windows Bash and the Ubuntu 24.04 GitHub Actions
  `android-build` job (run 52703543177, job 163108625934, head `b6e9468c`) under the old
  `/tsubasasharp/openssl` prefix; the pins below were refreshed for the `/lingran/openssl` prefix
  after rename `ad018742`.
- Host-only Perl workaround for OpenSSL `Configure` on Windows: Git for Windows' Perl was used with
  pure-Perl modules supplied via `PERL5LIB` (CPAN `Locale::Maketext::Simple` 0.21 and
  `ExtUtils::MakeMaker`, `Pod::Usage`, `Pod::Text`, `Pod::Simple`, `Pod::Escapes` from Strawberry Perl
  portable 5.42.3 build 2). Strawberry Perl itself cannot configure OpenSSL on Windows because its
  `IPC::Cmd::can_run` returns 8.3 backslash paths that do not match OpenSSL's NDK path regex.
  `PERL5LIB` must be relative when invoked by native `make` (absolute MSYS paths are converted to
  `C:/...` and split on `:` by Git's cygwin Perl). None of these build tools are committed. Linux
  needs `perl`, GNU make and the Perl locale module named in the CI prerequisites step.

### Build steps

```sh
# Linux (CI) or Git Bash on Windows:
ANDROID_SDK_ROOT=<android-sdk> bash scripts/ci/build-msquic-android.sh
```

Core commands run by the script for each ABI (`arm64-v8a` shown; repeat with `x86_64`,
`android-x86_64`, `openssl-x86_64`, `msquic-x86_64`):

```sh
# 1. OpenSSL static libraries (-fPIC, no-shared) with a fixed synthetic host-independent prefix.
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

- **Path normalization**: an earlier local build embedded the checkout path in MsQuic `__FILE__`
  strings and the OpenSSL install prefix in `OPENSSLDIR`/`ENGINESDIR`/`MODULESDIR`, so the pinned
  bytes could not be rebuilt from another directory. The current build passes
  `-ffile-prefix-map=<msquic-source>=/src/msquic-2.6.5`, which produces `/src/msquic-2.6.5/...`
  strings, and builds OpenSSL with the fixed synthetic prefix above (not installed), so its source
  strings remain relative (`../../src/openssl-<commit>/...`) and its configured directories are
  `/lingran/openssl/...`. On Windows Git Bash, the OpenSSL build sets `MSYS2_ARG_CONV_EXCL='*'`
  so the MSYS runtime does not rewrite those POSIX macro literals into host paths when launching
  native clang. `verify-android-msquic.py --forbid <work-dir> --forbid <sdk-root>` rejects embedded
  host paths. OpenSSL's `util/mkbuildinf.pl` honors `SOURCE_DATE_EPOCH`; the script pins it to
  `1735689600` (2025-01-01T00:00:00Z) so the embedded `built on:` metadata is reproducible as well.
  `-Wl,--build-id=none` omits the GNU build-id note: without it, the linker hashes debug paths from
  the per-checkout build directory into the note, so stripped outputs differed by those 20 bytes
  across workspace paths even though every other section matched.
  Changing these flags requires rebuilding both ABIs and updating every pinned hash here
  and in `manifest.json` together.
  - **Cross-host normalization**: OpenSSL's `Configure` probes the compiler for `__clang__` and
    appends `-Wa,--noexecstack -Qunused-arguments` on Linux. On Git Bash the probe cannot open
    `/dev/null` with the native `clang.exe` (`MSYS2_ARG_CONV_EXCL` keeps it literal), so the
    Windows build omitted those flags, embedded a different `compiler:` string in `buildinfo.h`,
    and shifted `.rodata`, `.rela.dyn` and `.text` references. The script removes those two
    probe-added flags from `CNF_CFLAGS` in the generated `Makefile` on non-Windows hosts and
    deletes `crypto/buildinf.h`, so `make` regenerates it with the same flags as Windows. The
    final strip also passes `--remove-section=.comment`, because the Linux and Windows NDK clang
    drivers emit different compiler-identification comments in that section; the manifest pins
    the result without that section. Both hosts therefore compile with the same effective flags
    and strip to the same machine code and string data.
- `CMAKE_FIND_ROOT_PATH_MODE_*=BOTH` and `CMAKE_FIND_LIBRARY_SUFFIXES=.a` are required because
  only static OpenSSL archives are built: MsQuic's external-OpenSSL block calls `find_library` for
  `crypto`/`ssl`, and the NDK toolchain otherwise re-roots the search into the sysroot and only
  considers `.so`. No shared `libssl`/`libcrypto` is shipped; OpenSSL is linked into `libmsquic.so`.
- `-Dglob(...)=1 -Dglobfree(...)=((void)0)` compiles out the two `glob()` temp-directory probes in
  `src/platform/selfsign_openssl.c`. Bionic exposes `glob_t` at API 26 but declares and exports
  `glob`/`globfree` only from API 28. The build has no self-signed-certificate temp-dir probing;
  the client role never self-signs, and server-side self-signing on Android API < 28 remains
  unsupported until upstream guards that code or the minimum API becomes 28. No MsQuic source file
  is modified by this recipe.
- `-Wl,-z,max-page-size=16384` produces 16 KB-aligned LOAD segments; `-Wl,--build-id=none` keeps
  the stripped output independent of the checkout path. Do **not** pass
  `-Wl,--exclude-libs,ALL`: it also makes MsQuic's own static libraries local and the version
  script then exports nothing. MsQuic's `src/bin/linux/exports.txt` already hides OpenSSL symbols.

### Pinned outputs

| RID | ABI | Stripped `libmsquic.so` bytes | SHA-256 | Unstripped bytes | Unstripped SHA-256 |
|---|---|---:|---|---:|---|
| android-arm64 | arm64-v8a | 6,065,056 | `5fc1392f49da519aa91826ebd9c24d50a7d5ceee52b9f9913c457826381dc6bc` | 9,662,608 | `b098e5c8c2372c211562cc20a36d88f12337013f76dbad3b1f8ada2eec3566b5` |
| android-x64 | x86_64 | 6,464,912 | `cc718299331291969e6ab995c9ed24d6eb2264a69f3afda9dea64cb9bb0455dd` | 9,796,224 | `cedafccdf65ef96981af756751721b4d6d0b086d1a296397b40bb5874989fb1e` |

Only the stripped columns are pinned in `manifest.json`. The unstripped columns record the Ubuntu
24.04 GitHub Actions build in run `53141864976` (job `164561599465`, head `1dc36de7`): DWARF
compilation-directory metadata still varies by host, so unstripped bytes and hashes are
informational only. The previous pins (`808c8902...`, `ea0106cf...`) were produced with the
pre-rename `/tsubasasharp/openssl` prefix and stopped matching when `ad018742` renamed the project
and synthetic prefix to `/lingran/openssl`. On 2027-01-02 the release-audit work (now merged into main `e5dfbe80`) updated the pins
from the CI-uploaded `android-msquic-built-libs` artifact (artifact `18401484759`), re-hashed both
stripped libraries locally, confirmed the embedded `/lingran/openssl` string and the absence of
`/tsubasasharp` or host paths, and passed `stage-msquic.py --archive` plus
`verify-android-msquic.py` against the updated manifest. Hosted CI has not yet re-run the updated
pins through the full Android job.

### Verification performed (static checks and CI build)

- Earlier verification (pre-rename, historical): `scripts/ci/build-msquic-android.sh` completed on
  the Windows x64 build host (Git Bash, NDK `27.2.12479018`, CMake `3.31.6`) and in GitHub Actions
  run 52703543177 (Ubuntu 24.04, job 163108625934) under the old prefix; the CI job also ran
  managed mobile tests (64 passed, 2 skipped), native-gated Linux-host tests (66 passed, 0 failed,
  0 skipped), built the Release mobile solution and verified both APK `libmsquic.so` entries
  against the then-current pins. In run 53141864976 (job 164561599465, head `1dc36de7`) both ABIs
  were rebuilt from the SHA-256-verified tarballs with the `/lingran/openssl` prefix: stripped
  sizes stayed 6,065,056/6,464,912 bytes and the stripped SHA-256 became
  `5fc1392f...`/`cc718299...` (artifact re-verified locally as above), while the job stopped at
  the stale-pin hash check. The updated manifest still needs a hosted Android job run to pass
  staging, APK entry checks and the native-gated tests end to end.
- `llvm-readelf -h -d -l`: ELF64 DYN; AArch64 and Advanced Micro Devices X86-64; SONAME
  `libmsquic.so`; `DT_NEEDED` only `libdl.so`, `libm.so`, `libc.so`; three LOAD segments each with
  `Align 0x4000` (16384).
- `llvm-nm -D`: only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` are exported defined
  symbols on both ABIs; no `EVP_*`/`OPENSSL_*` symbols are exported.
- `stage-msquic.py --check-manifest` lists both Android entries; `--fetch-android-sources` verifies
  both source tarballs; staging with `--archive` rejects a missing file or wrong hash; omitting
  `--archive` fails closed. Outputs land in `tmp/native-staged/android/<abi>/libmsquic.so` and are
  picked up by the Android project's optional `AndroidNativeLibrary` items.
- **Not verified on a device or emulator**: `NativeLibrary.TryLoad` loading `libmsquic.so` from the
  APK native library directory, `MsQuicOpenVersion`/API table open, the 2.6.5 runtime gate, TLS
  handshake, QUIC connection, or any VPN/TUN behavior. Loader unit tests only assert the candidate
  names produced for Android/Linux. The `android-build` CI workflow (Ubuntu 24.04) executed on
  GitHub Actions in run 52703543177 (job 163108625934, head `b6e9468c`) and succeeded, including the
  Linux-host build, native-gated tests and APK pin checks. No emulator or device job runs, so
  on-device loading and VPN/TUN behaviour remain unverified.

## iOS source build (arm64 device, arm64 simulator)

iOS has no prebuilt Microsoft MsQuic 2.6.5 OpenSSL binary in this repository. Two `source-build` manifest entries (`ios-arm64`, `iossimulator-arm64`) pin the static `libmsquic.a` archives built by `scripts/ci/build-msquic-ios.sh`; the archives are **not committed**. They are monolithic static archives (MsQuic 2.6.5 core/platform plus OpenSSL `libssl.a`/`libcrypto.a` merged by Apple `libtool`) because iOS apps and Network Extension bundles cannot load a non-system dylib.

The script runs on macOS with Xcode and, for each RID:

1. downloads and SHA-256 verifies the pinned MsQuic `v2.6.5` tarball (8,318,784 bytes, SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`; tag commit `a184457bfdc955bf06591583e8b95e0c84267bcb`) and OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` tarball (53,371,152 bytes, SHA-256 `f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0`), cached under `tmp/native-supply-cache`;
2. configures OpenSSL with `ios64-xcrun` (device) or `iossimulator-arm64-xcrun` (simulator), `no-shared no-tests no-apps no-docs no-zlib`, fixed synthetic prefix `/lingran/ios-<rid>`, the iOS 15.0 minimum flag and `SOURCE_DATE_EPOCH=1735689600`, then runs `make build_libs`;
3. configures MsQuic with `cmake/toolchains/ios.cmake`, `PLATFORM=OS64` (device) or `SIMULATORARM64` (simulator), `DEPLOYMENT_TARGET=15.0`, `ENABLE_ARC=0`, external static OpenSSL (`QUIC_TLS_LIB=openssl`, `QUIC_USE_EXTERNAL_OPENSSL=ON`), `QUIC_BUILD_SHARED=OFF`, tools/tests/perf off, logging and embedded git hash off, Release, and builds target `msquic_lib` (output `build/.../bin/Release/libmsquic.a`);
4. normalizes each BSD `ar` member header (zeroing the build-time mtime and builder uid/gid; member contents and `__.SYMDEF SORTED` are untouched) and exports `ZERO_AR_DATE=1`, so archive bytes do not depend on build time or runner user;
5. verifies `lipo -archs` is exactly `arm64` and `nm -gU` contains `MsQuicOpenVersion`, `MsQuicClose` and `SSL_CTX_new`; and
6. copies the archive to `tmp/native-staged/ios/<rid>/libmsquic.a` (CI uploads both as the `ios-msquic-2.6.5` artifact, retained 14 days).

The `ios-native-build` CI job (`xcode-27` runner, Xcode 27.3, CMake 4.5.1) runs this script, checks both archives against the manifest pins with `scripts/ci/stage-msquic.py --rid <rid> --archive <built file> --out-dir tmp/native-verify/ios/<rid>`, and uploads the artifacts. The `ios-build` job downloads them and passes `-p:MsQuicIosLibrary="$PWD/tmp/native-staged/ios/iossimulator-arm64/libmsquic.a"` to `dotnet build src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj -c Release -p:RuntimeIdentifier=iossimulator-arm64 -p:EnableCodeSigning=false`. `Lingran.Mobile.iOS.Tunnel.csproj` adds the archive as `NativeReference Kind="Static" ForceLoad="true"`; `Meziantou.Framework.MsQuic` opens the API table through `[DllImport("__Internal", EntryPoint="MsQuicOpenVersion")]` on iOS. The job also asserts that the `.appex` executable is `arm64`, has no dynamic `libmsquic` dependency, and statically contains the MsQuic/OpenSSL symbols.

`stage-msquic.py` validates the iOS source-build metadata (`platform: ios`, build script, SDK, deployment target, architecture, MsQuic/OpenSSL targets, static linkage and both pinned source tarballs). `--check-manifest` now lists all ten entries, and staging an iOS RID without `--archive` or with a mismatched file still fails closed.

### Pinned outputs

| RID | SDK / MsQuic target | OpenSSL target | `libmsquic.a` bytes | SHA-256 |
| --- | --- | --- | ---: | --- |
| `ios-arm64` | `iphoneos` / `OS64` | `ios64-xcrun` | 12,243,096 | `2b64a44444b3961d27f73eb819d0cbf6eb87f4031045af438df311650097a568` |
| `iossimulator-arm64` | `iphonesimulator` / `SIMULATORARM64` | `iossimulator-arm64-xcrun` | 12,361,368 | `14c3d2f350839376d6f0fbc0a9e6b637eda1e6e871f07d6b1d780ccecc6fa4ad` |

Observed toolchain: Xcode 27.3 and CMake 4.5.1 on the GitHub Actions `xcode-27` runner (image `xcode-27-arm64`, 2026-12-16 build), arm64 host. Earlier builds without header normalization produced the same archive sizes but different SHA-256 values because `libtool` embedded the build time and runner uid/gid in every BSD ar header, so header normalization is part of the recipe and changing it requires rebuilding both artifacts and updating the manifest pins and these hashes together. The previous pins (`8920697e...`, `7f3e025a...`) were produced with the pre-rename `/tsubasasharp/ios-<rid>` prefix and stopped matching when `ad018742` renamed it to `/lingran/ios-<rid>`. On 2027-01-02 the release-audit work (now merged into main `e5dfbe80`) updated the pins to the sizes and SHA-256 values printed by the hosted build in run `53141864976` (job `164561599421`, head `1dc36de7`) after archive normalization: 12,243,096 bytes / `2b64a444...` (device) and 12,361,368 bytes / `14c3d2f3...` (simulator). That job failed the stale-pin check before its artifact upload step, so no iOS archive artifact exists from it; the next hosted `ios-native-build` run must confirm the updated pins and upload both archives. The `$(rid)` echo bug at line 180 of the script (fixed on the release-audit branch as `$rid`) did not change archive bytes.

### Verification performed and limits

- Historical (pre-rename) verification: the archives were built by the `ios-native-build` job in CI run `52744214811` (job `163245215810`) and again from the pinned sources after header normalization. In branch CI run `52771984168` (job `163339073560`, code commit `9db1e6a4`), `stage-msquic.py --archive` verified both normalized archives against the then-current manifest pins, and the manifest check listed all ten entries. The refreshed pins above have not yet passed a hosted `ios-native-build` run; run `53141864976` failed on the stale pins and no artifact was uploaded.
- The `ios-build` job in CI run `52771984168` (job `163341725214`) ran **55/55** managed tests, linked the unsigned simulator app and embedded extension against the pinned simulator `libmsquic.a` (0 errors, 12 pre-existing `Lingran.RuleSets.Tool` host-file `PublishFolderType` warnings), and verified the app/extension plists, appex architecture (`arm64`), absence of a dynamic `libmsquic` dependency, exported `MsQuicOpenVersion` in the appex (402 exported symbols), internal `MsQuicClose` and `SSL_CTX_new` in the appex's full symbol table (42,744 lines), and exported `MsQuicOpenVersion` in the host app executable. Only `MsQuicOpenVersion` is P/Invoked directly; the rest of the MsQuic API is reached through the table it returns, so those internal symbols are local in a Release link.
- **Not verified on a device or simulator runtime**: `MsQuicOpenVersion` and the real TLS/QUIC/lease/packet flow were never executed on iOS; signing, provisioning, App Group container access, NetworkExtension permission/start/stop, and packet forwarding remain untested. The simulator artifact is unsigned (`EnableCodeSigning=false`); a real Apple Developer team, App IDs with Network Extensions and App Groups, matching provisioning profiles and certificates are required for a device archive/IPA and are not committed or tested.

## Current local verification
- 2026-12-29 (after merging main `fbd23631`): the helper's manifest check passed; the pinned
  archives/members for all four supported RIDs were verified on this Windows x64 host.
- Windows x64 Release build with the staged `msquic.dll` (`-p:MsQuicNativeDll=...` on restore,
  build and test) completed with 0 warnings and 0 errors. The ungated run passed: 3,673 passed,
  67 skipped, 0 failed of 3,740 across 42 assemblies. The native-gated run
  (`LINGRAN_MSQUIC_INTEGRATION=1`) passed: 3,728 passed, 12 skipped, 0 failed of 3,740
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
