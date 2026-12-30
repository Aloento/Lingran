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

Source URLs:

- Windows NuGet: `https://api.nuget.org/v3-flatcontainer/microsoft.native.quic.msquic.openssl/2.6.5/microsoft.native.quic.msquic.openssl.2.6.5.nupkg` (nuspec repository commit `e150999398c72a5e05ef394f511a776a6c537376`; license expression `MIT AND Apache-2.0`).
- Linux x64: `https://packages.microsoft.com/ubuntu/24.04/prod/pool/main/libm/libmsquic/libmsquic_2.6.5_amd64.deb`.
- Linux arm64: `https://packages.microsoft.com/ubuntu/24.04/prod/pool/main/libm/libmsquic/libmsquic_2.6.5_arm64.deb`.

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
# On Windows (or use --rid win-x64 / win-arm64 / linux-x64 / linux-arm64 explicitly)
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

## macOS status (not supplied)

No pinned Microsoft binary dylib was found for MsQuic 2.6.5 OpenSSL. The GitHub `v2.6.5`
release publishes no binary assets. The Homebrew `libmsquic` 2.6.5 formula has arm64 macOS
bottles, but its built dylib dynamically links Homebrew `openssl@4`
(`/opt/homebrew/opt/openssl@4/lib/libssl.4.dylib` and `libcrypto.4.dylib`) and there is no
x86_64 macOS bottle. The formula source tarball is
`https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz` (SHA-256
`9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`); a future macOS build
must pin that source and its OpenSSL dependency (or add a verified official dylib) before
adding an `osx-*` entry and a native macOS CI job. Until then the macOS CI runner is
explicitly managed build/test-only and native QUIC tests are reported as skipped.

## Current local verification

- 2026-12-30 (worktree branch `v1/agent/legacy-cleanup-2`, based on main `073d0081`; removed the
  unwired Firewall/Gateway/KernelGateway/Relay projects and tests): Windows x64 Release build
  completed with 0 warnings and 0 errors. The ungated run (no app-local MsQuic DLL staged)
  passed: 3,564 passed, 92 skipped, 0 failed of 3,656 tests across 39 assemblies.
  Environment-gated native tests were skipped; no post-cleanup native-gated pass is claimed.
- Pre-cleanup reference (main `073d0081`, before the four unwired projects were removed): an
  operator-staged MsQuic 2.6.5 OpenSSL x64 DLL native-gated run recorded 3,790 passed, 12 skipped,
  0 failed of 3,802 across 43 assemblies (QuicStreams 72/72, CLI 119/119, Config 310/310,
  ServerHost 133 passed/1 skipped, Tun.Host 17/17); an earlier ungated run recorded 3,703 passed,
  67 skipped, 0 failed of 3,770. These pre-cleanup counts are historical, not a post-cleanup
  native-gated result.
- The pinned-archive manifest check (`scripts/ci/stage-msquic.py --check-manifest`) passed on
  2026-12-30; archives/members for all four supported RIDs were hash-verified earlier on this
  Windows x64 host, and this cleanup did not change native inputs.
- A previously observed timing-sensitive pre-cleanup failure at `HostRoutingTests.cs:205`
  (`DnsHostRoutingTests.EachPoolHasAnIsolatedCacheCircuitBreakerAndBootstrapCache`, `Expected: 1, Actual: 0`)
  did not recur in the post-cleanup run.
- Linux x64/x86_64 and Linux arm64 artifacts were staged and hash-verified locally, and CI is
  wired to run native tests on Windows x64 and Ubuntu 24.04 x64 and cross-build ARM64 without
  executing. No GitHub-hosted CI run was performed from this branch; Linux/ARM64 native
  execution, macOS native execution and production qualification remain unverified.
- macOS dylibs and native tests were not available or executed.
