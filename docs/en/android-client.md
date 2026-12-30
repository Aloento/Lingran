# Android client foundation

**English** | [简体中文](../zh-CN/android-client.md) · [Documentation index](index.md)

> [!NOTE]
> **Status: build-verified scaffold, native runtime statically verified, not runtime-verified.** Release APK/AAB artifacts build and pass signature/alignment/manifest inspection, and the shared mobile core unit tests pass. A pinned MsQuic 2.6.5 OpenSSL source build now produces statically verified `libmsquic.so` libraries for arm64-v8a and x86_64; when staged they are packaged into the APK. The app has not been launched on a device or emulator, the native library has not been loaded at runtime, no VPN session has been established on Android, and no shared L3 client is wired into this build (the VPN start path fails closed).

## Toolchain lock (verified on the build host)

| Component | Version / location |
| :--- | :--- |
| .NET SDK | `11.0.101` pinned by `global.json` (`rollForward: latestFeature`) |
<!-- privacy-scan: allow-next-line ip.public reason="four-part workload set version, not an IP address" -->
| Workload set | `11.0.101.2` |
| Android workload | `android 37.2.65/11.0.100` (SDK `11.0.100`); packs `Microsoft.Android.Ref.37`, `Microsoft.Android.Runtime.37.*`, `Microsoft.Android.Sdk.Windows 37.2.65` |
| Android SDK | `platforms/android-37.0`, `build-tools/37.0.0`, `platform-tools 37.0.1`, `cmdline-tools 21.0` |
<!-- privacy-scan: allow-next-line ip.public reason="JDK version string, not an IP address" -->
| JDK | Microsoft Build of OpenJDK `21.0.13.1+2-LTS` |
| Avalonia | `Avalonia.Android`, `Avalonia`, `Avalonia.Themes.Fluent`, `Avalonia.Fonts.Inter` `12.2.2` (central `Directory.Packages.props`) |
| Android target | `net11.0-android`, `SupportedOSPlatformVersion 26.0` (minSdk 26), target/compile SDK 37 |
| ABIs | `android-arm64` (arm64-v8a) and `android-x64` (x86_64) |
| Native NDK / CMake | Android NDK `27.2.12479018` (r27c) and SDK CMake `3.31.6` (Ninja), used only to build `libmsquic.so` from pinned sources (not needed for the managed APK build) |

Provisioning commands used (the SDK/JDK directories were not present beforehand; `dotnet` was not on `PATH`):

```powershell
dotnet workload install android --verbosity normal
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj `
  -t:InstallAndroidDependencies `
  -p:AndroidSdkDirectory=$sdk `
  -p:JavaSdkDirectory=$jdk `
  -p:AcceptAndroidSDKLicenses=True -p:AndroidInstallJavaDependencies=True -p:AndroidDependencyInstallationTimeout=20
```

Set `$sdk` and `$jdk` to the Android SDK and JDK directories you provision (they are not committed).

Build and test:

```powershell
$sdk = '<Android SDK directory>'
$jdk = '<JDK directory>'
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release
dotnet build TsubasaSharp.Mobile.slnx -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
```

Optional native runtime staging (binaries are built locally from the pinned recipe in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build) and are not committed; the Android project picks up `tmp/native-staged/android/<abi>/libmsquic.so` automatically):

```powershell
python scripts/ci/stage-msquic.py --rid android-arm64 --archive <built-arm64-libmsquic.so> --out-dir tmp/native-staged/android/arm64-v8a
python scripts/ci/stage-msquic.py --rid android-x64 --archive <built-x86_64-libmsquic.so> --out-dir tmp/native-staged/android/x86_64
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
```

Pass `-p:MsQuicAndroidNativeDir=<dir>` to use a different staging root. `stage-msquic.py` verifies the supplied file's size and SHA-256 against `native/msquic/manifest.json`; without `--archive` a source-build RID fails closed.

## Projects

| Project | Role |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | Platform-neutral mobile contracts and the fd-backed TUN packet device: `IL3TunClient`, `UnavailableL3TunClient`, `VpnTunnelOffer`, `VpnTunnelPlan`, `PosixTunDevice`, plus a temporary local `TsubasaSharp.L3.IL3TunDevice` seam. |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android single-view shell, `MainActivity` with VPN consent, `TsubasaVpnService` foreground service, `AndroidTunBinder` (`VpnService.Builder` -> fd), platform UI state, and optional `AndroidNativeLibrary` items for staged `libmsquic.so`. |
| [TsubasaSharp.Mobile.Core.Tests](../../tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj) | 25 unit tests for offer/plan validation and the fail-closed client. |

`TsubasaSharp.Mobile.slnx` holds these three projects. The desktop solution `TsubasaSharp.slnx` (and `TsubasaSharp.Core.slnf`) is unchanged because desktop CI runners do not install the Android workload; `scripts/ci/check-v1-tree.py` requires every tracked `*.csproj` to be listed in exactly one of the two solutions. No CI job builds the mobile solution yet.

## Shell

`App` creates `DesktopShellServices.CreateLocal(...)` with `AndroidUiDispatcher`, a `MainWindowViewModel` and `AndroidShellViewModel` (shared localization plus Android VPN keys added to `AppLocalizerCatalog`), and sets `MobileShellView` as the single view. The shell shows the shared dashboard view model (connect/disconnect state, configuration summary and metrics), horizontal navigation for the shared pages, language and theme toggles, and an Android VPN card. Pages whose desktop views are not ported show the localized `android.module.note` placeholder while their shared view model remains loaded.

## VPN service and fd path

```text
UI Start VPN
  -> MainActivity.RequestVpnStart()
       client unavailable? -> TsubasaVpnHost.Status = Error, stop (no consent, no service, no TUN)
       else VpnService.Prepare() consent -> onActivityResult OK -> StartForegroundService(ActionStart)
  -> TsubasaVpnService (foreground service type specialUse)
       StartForegroundCompat + status Starting
       IL3TunClient.StartAsync(EstablishTun, token)   // worker task
            EstablishTun(offer, ct) is the beforeConfirm callback:
              AndroidTunBinder.Establish(this, offer, "Tsubasa Sharp")
                VpnTunnelPlan.Create(offer, sessionName)  // validates offer and derives plan
                VpnService.Builder: SetSession, SetMtu, AddAddress IPv4 /30, AddRoute 0.0.0.0/0,
                  AddAddress IPv6 /64 (offered address, or a local blackhole ULA address),
                  AddRoute ::/0, AddDnsServer (other usable host of the IPv4 /30),
                  SetBlocking(true), AddDisallowedApplication(PackageName)
                Establish() -> null => throw; DetachFd() -> PosixTunDevice(fd, "tun0", Mtu)
            returns the device; client owns it after StartAsync succeeds
       success -> status Running ("L3 lease confirmed"), foreground notification
       failure -> stop client, dispose device (closes fd), status Error, stop foreground, StopSelf
UI Stop VPN / notification Stop action -> ActionStop -> client.StopAsync, device dispose, status Stopped
OnRevoke / OnDestroy -> same cleanup path (StopSelf only on revoke)
```

Details:

- `VpnTunnelOffer` mirrors the L3 OFFER fields: `FamilyMask` (`IPv4`, optional `IPv6`), `Mtu` 1280..1500, unicast `Ipv4Address`/`Ipv6Address`. `VpnTunnelPlan` derives the /30 tunnel address and DNS server, uses the offered IPv6 address or a blackhole ULA, and validates every field.
- `PosixTunDevice` implements `IL3TunDevice` (`Name`, `Mtu`, `ReadPacketAsync`, `WritePacketAsync`, `IAsyncDisposable`) over an owned POSIX fd using libc `poll`/`read`/`write`/`close`. Reads poll in 100 ms slices and honor cancellation; `EINTR`/`EAGAIN` are handled; disposal closes the fd once. It is compiled for Android/Linux and has **not** been executed on either in this slice.
- `AddDisallowedApplication(service.PackageName!)` excludes the app itself from the VPN so the future in-process MsQuic UDP socket cannot loop back into the TUN. This is the route-exclusion choice available today because MsQuic does not expose its socket fd for `VpnService.protect()`. It must be re-verified on-device with the real L3 client.
- `TsubasaVpnHost` is the process-local seam between UI, service and client. `UnavailableL3TunClient.Instance` is the only client in this build: its `StartAsync` never invokes the tunnel callback and fails with `L3TunClientUnavailableException`, so no TUN is ever created and nothing is faked.
- `POST_NOTIFICATIONS` is declared in the manifest but the runtime permission request (Android 13+) is not implemented yet.
- The shared L3 client under construction on `v1/agent/l3-core` (`TsubasaSharp.L3.Quic`, `L3QuicClientSession` with a `beforeConfirm` callback) is not merged into this branch's base. Wiring it means: reference the real `TsubasaSharp.L3` project, delete the temporary `src/TsubasaSharp.Mobile.Core/L3/IL3TunDevice.cs` seam, implement an `IL3TunClient` adapter that calls `StartAsync` on the real session with the service's `EstablishTun` callback mapped from the real offer type, and register it with `TsubasaVpnHost.SetClient` at app start.

## Build evidence (this slice)

- `dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release`: **25 passed, 0 failed, 0 skipped**.
- `dotnet build TsubasaSharp.Mobile.slnx -c Release ...`: **0 warnings, 0 errors** (2:21.00).
- Regression checks after the `RuleSets.Tool` project change: `TsubasaSharp.RuleSets.Tool.Tests` **91 passed, 0 failed**; `TsubasaSharp.RuleSets.Feed.Tests` **26 passed, 0 failed**.
- `dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`: **0 warnings, 0 errors**. Without staged native libraries: 2:10.64, `to.aloen.tsubasasharp-Signed.apk` 59,133,051 bytes, `to.aloen.tsubasasharp-Signed.aab` 59,026,750 bytes. With both staged MsQuic libraries: 3:23.07, APK 64,236,808 bytes and signed AAB 64,131,050 bytes.
- Android MsQuic supply (this slice, static checks only): `stage-msquic.py --check-manifest` lists `android-arm64` and `android-x64` as `source-build` entries. Both stripped libraries were built from the pinned MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` sources and staged after manifest verification; omitting `--archive` fails closed. `dotnet test tests/TsubasaSharp.MsQuic.Tests/TsubasaSharp.MsQuic.Tests.csproj -c Release`: **18 passed, 0 failed, 0 skipped** (including the two new Android/Linux loader-candidate tests).
- Native build verification (both ABIs): ELF64 DYN AArch64 / x86-64; SONAME `libmsquic.so`; `DT_NEEDED` only `libdl.so`, `libm.so`, `libc.so` (OpenSSL statically linked); every LOAD segment `Align 0x4000` (16 KB); only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` exported defined symbols; no `EVP_*`/`OPENSSL_*` exports. See [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build).
- Generated manifest: `minSdkVersion 26`, `targetSdkVersion 37`, package `to.aloen.tsubasasharp`, versionName `1.0.0`; permissions `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`; `<application android:allowBackup="false">`; launcher `MainActivity` (exported, `@style/MyTheme.NoActionBar`); service `to.aloen.tsubasasharp.TsubasaVpnService` with `android:exported="false"`, `android:foregroundServiceType="specialUse"`, `android:permission="android.permission.BIND_VPN_SERVICE"`, the `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data and the `android.net.VpnService` intent filter.
- APK inspection (managed-only build): 417 zip entries; `lib/arm64-v8a/` and `lib/x86_64/` each contain `libcoreclr.so`, `libclrjit.so`, `libmonodroid.so`, `libassembly-store.so`, `libSystem.*.Native.so`, `libSkiaSharp.so`, `libHarfBuzzSharp.so` and `libxamarin-app.so` (managed assemblies are packed into `libassembly-store.so`; self-contained). With staged native runtime the APK has 419 entries and additionally contains `lib/arm64-v8a/libmsquic.so` (6,069,672 bytes, SHA-256 `9bfb9e6a97882c63064d450f3a3c6b52a7c62e7430532d42c24295edc49509c4`) and `lib/x86_64/libmsquic.so` (6,465,424 bytes, SHA-256 `6b7d118a5e0d0d7aedb3ebd40509a6de547611f8bf54c4cbca80d8cae8fc0a75`), extracted hashes unchanged; OpenSSL is inside `libmsquic.so` and no `libssl`/`libcrypto` entries exist.
- `apksigner verify --verbose --print-certs`: verified with APK Signature Scheme v2 and v3; signer `CN=Android Debug, O=Android, C=US` (default debug keystore; release distribution signing is not configured).
- `zipalign -c -P 16 -v 4` on the APK: `Verification successful` (16 KB page-size aligned).
- Not verified: native library load from the APK and `MsQuicOpenVersion`/2.6.5 runtime gate, install/launch, UI rendering on Android, VPN consent dialog, foreground service/notification behaviour, `VpnService.Builder.establish()`, POSIX TUN reads/writes, real L3 negotiation. No emulator package, system image or connected device was available, and firmware virtualization is disabled on this host (`adb devices` empty).

## Build integration notes

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool` (an `Exe` project used as a library via `InternalsVisibleTo`) triggered `NETSDK1150` (self-contained Android app referencing a framework-dependent executable) and then `NETSDK1047` (RID/SelfContained flowing into the executable). `TsubasaSharp.RuleSets.Tool.csproj` now declares `<IsRidAgnostic>true</IsRidAgnostic>` and `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` with an explanatory comment. Building/publishing the tool itself is unaffected; `RuleSets.Tool.Tests` and `RuleSets.Feed.Tests` are run to confirm.
- `TsubasaSharp.Auth` carries an ASP.NET Core shared-framework reference for its server-side handlers; it flows transitively into the Android app, which has no `Microsoft.AspNetCore.App` runtime pack (`NETSDK1082`). The Android project has a target `RemoveServerFrameworkReference` that removes the transitive `FrameworkReference` after `AddTransitiveFrameworkReferences` and before `ResolveFrameworkReferences`. No mobile code uses ASP.NET Core types.
- Release APK/AAB is signed with the auto-generated debug keystore. Configure a release keystore before distribution.

## MsQuic 2.6.5 OpenSSL on Android: pinned native supply and remaining blockers

`native/msquic/manifest.json` pins `android-arm64` and `android-x64` as `source-build` artifacts; the binaries are not committed. Each entry pins the stripped `libmsquic.so` size/SHA-256 plus the pinned MsQuic/OpenSSL sources, NDK/CMake versions and API level; the full recipe is in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build). `stage-msquic.py --archive <built file>` verifies a locally built file against the manifest before staging; without `--archive` it fails closed.

- **Build**: MsQuic `v2.6.5` (commit `a184457bfdc955bf06591583e8b95e0c84267bcb`), OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` (`3.5.8-dev`), NDK `27.2.12479018`, CMake `3.31.6`, `ANDROID_PLATFORM=android-26`, static `-fPIC` OpenSSL linked into `libmsquic.so`, `-Wl,-z,max-page-size=16384`, `llvm-strip --strip-unneeded`.
- **API 26 workaround**: `src/platform/selfsign_openssl.c` uses `glob`/`globfree`, which Bionic declares/exports only from API 28. The build compiles those two calls out with `-Dglob(...)=1 -Dglobfree(...)=((void)0)`; no MsQuic source is modified. Client use does not self-sign; server self-signing on Android API < 28 is unsupported until upstream guards it or minSdk becomes 28.
- **Static verification**: both ABIs are ELF64 DYN (AArch64 / x86-64), SONAME `libmsquic.so`, `NEEDED` only `libdl.so`, `libm.so`, `libc.so`; every LOAD segment is aligned to `0x4000` (16 KB); only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` are exported defined symbols, with no `EVP_*`/`OPENSSL_*` exports.
- **Packaging**: `TsubasaSharp.Mobile.Android.csproj` adds optional `AndroidNativeLibrary` items for `tmp/native-staged/android/arm64-v8a/libmsquic.so` and `.../x86_64/libmsquic.so` (override `MsQuicAndroidNativeDir`). With both staged, the Release APK contains both entries with hashes matching the manifest and passes `zipalign -c -P 16 4` and APK Signature Scheme v2/v3 verification.
- **Loader**: `MsQuicApi.GetLibraryCandidates` has an explicit Android branch that probes only `libmsquic.so` (no versioned `libmsquic.so.2`, which is not packaged); `TryLoadLibrary` passes `OperatingSystem.IsAndroid()`. Unit tests in `tests/TsubasaSharp.MsQuic.Tests/MsQuicAndroidLoaderTests.cs` pin the Android and Linux candidate lists. `MsQuicHostRuntime` still requires exactly 2.6.5 OpenSSL and rejects Schannel.

Remaining blockers / not verified:

1. **No runtime verification**: no device or emulator is available (`adb devices` empty; firmware virtualization disabled). Loading `libmsquic.so` from the APK native library directory, `MsQuicOpenVersion`/API table open, the 2.6.5 runtime gate, a QUIC/TLS handshake and all VPN/TUN behavior are unverified on Android.
2. **Supply is local-build only**: native binaries are not committed and the Android build recipe is not yet automated in CI. A future CI job must install NDK `27.2.12479018` + CMake `3.31.6`, build the pinned sources (or consume an approved artifact store), stage via `stage-msquic.py`, then build the mobile solution and verify the APK. The Windows Perl workaround in PROVENANCE is host-only; Linux CI needs no Perl module copying.
3. **Licence notices**: MsQuic (MIT) and OpenSSL (Apache-2.0) notices are pinned under `native/msquic/`, but no licence-notice file or screen is bundled in the APK yet.
4. **Route exclusion**: the QUIC relay UDP socket must not be captured by the VPN. This slice self-excludes the whole app via `VpnService.Builder.AddDisallowedApplication(packageName)` because MsQuic does not expose the socket fd for `VpnService.protect()`. Verify with the real client on-device that the relay reaches the server while the default route is installed.
5. **Real L3 client not wired**: the VPN start path still uses `UnavailableL3TunClient` and fails closed; `L3QuicClientSession` integration is pending the `v1/agent/l3-core` merge.


## Next actionable slice

1. When `v1/agent/l3-core` merges, replace the temporary seam with the real `TsubasaSharp.L3` project and a production `IL3TunClient` adapter around `L3QuicClientSession` (offer -> `AndroidTunBinder` in `beforeConfirm`), inject it via `TsubasaVpnHost.SetClient`, and add real connection configuration to the shell.
2. Add an emulator/device integration check: load `libmsquic.so` and check the 2.6.5 OpenSSL runtime gate, open a QUIC/TLS connection, VPN consent via `adb`, start service, verify TUN fd creation and failed-closed error path, notification action, and app self-exclusion from the tunnel.
3. Add mobile CI: install the Android workload, NDK `27.2.12479018` and CMake `3.31.6`, rebuild and stage the pinned Android MsQuic libraries, build `TsubasaSharp.Mobile.slnx`, and verify APK native entries, signature and 16 KB alignment.
4. Configure release signing, bundle MsQuic/OpenSSL licence notices, and implement the Android 13+ notification permission request; port the remaining shared pages to Android views.

---

**English** | [简体中文](../zh-CN/android-client.md)
