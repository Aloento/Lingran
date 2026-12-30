# Android client foundation

**English** | [简体中文](../zh-CN/android-client.md) · [Documentation index](index.md)

> [!NOTE]
> **Status: build-verified scaffold, not runtime-verified.** Release APK/AAB artifacts build and pass signature/alignment/manifest inspection, and the shared mobile core unit tests pass. The app has not been launched on a device or emulator, no VPN session has been established on Android, and no shared L3 client is wired into this build (the VPN start path fails closed).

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

## Projects

| Project | Role |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | Platform-neutral mobile contracts and the fd-backed TUN packet device: `IL3TunClient`, `UnavailableL3TunClient`, `VpnTunnelOffer`, `VpnTunnelPlan`, `PosixTunDevice`, plus a temporary local `TsubasaSharp.L3.IL3TunDevice` seam. |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android single-view shell, `MainActivity` with VPN consent, `TsubasaVpnService` foreground service, `AndroidTunBinder` (`VpnService.Builder` -> fd), and platform UI state. |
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
- `dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`: **0 warnings, 0 errors** (final build 2:10.64). Outputs: `to.aloen.tsubasasharp-Signed.apk` (59,133,051 bytes) and `to.aloen.tsubasasharp-Signed.aab` (59,026,750 bytes).
- Generated manifest: `minSdkVersion 26`, `targetSdkVersion 37`, package `to.aloen.tsubasasharp`, versionName `1.0.0`; permissions `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`; `<application android:allowBackup="false">`; launcher `MainActivity` (exported, `@style/MyTheme.NoActionBar`); service `to.aloen.tsubasasharp.TsubasaVpnService` with `android:exported="false"`, `android:foregroundServiceType="specialUse"`, `android:permission="android.permission.BIND_VPN_SERVICE"`, the `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data and the `android.net.VpnService` intent filter.
- APK inspection: 417 zip entries; `lib/arm64-v8a/` and `lib/x86_64/` each contain `libcoreclr.so`, `libclrjit.so`, `libmonodroid.so`, `libassembly-store.so`, `libSystem.*.Native.so`, `libSkiaSharp.so`, `libHarfBuzzSharp.so` and `libxamarin-app.so` (managed assemblies are packed into `libassembly-store.so`; self-contained). No MsQuic or OpenSSL native library is present.
- `apksigner verify --verbose --print-certs`: verified with APK Signature Scheme v2 and v3; signer `CN=Android Debug, O=Android, C=US` (default debug keystore; release distribution signing is not configured).
- `zipalign -c -P 16 -v 4` on the APK: `Verification successful` (16 KB page-size aligned).
- Not verified: install/launch, UI rendering on Android, VPN consent dialog, foreground service/notification behaviour, `VpnService.Builder.establish()`, POSIX TUN reads/writes, real L3 negotiation. No emulator package, system image or connected device was available, and firmware virtualization is disabled on this host (`adb devices` empty).

## Build integration notes

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool` (an `Exe` project used as a library via `InternalsVisibleTo`) triggered `NETSDK1150` (self-contained Android app referencing a framework-dependent executable) and then `NETSDK1047` (RID/SelfContained flowing into the executable). `TsubasaSharp.RuleSets.Tool.csproj` now declares `<IsRidAgnostic>true</IsRidAgnostic>` and `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` with an explanatory comment. Building/publishing the tool itself is unaffected; `RuleSets.Tool.Tests` and `RuleSets.Feed.Tests` are run to confirm.
- `TsubasaSharp.Auth` carries an ASP.NET Core shared-framework reference for its server-side handlers; it flows transitively into the Android app, which has no `Microsoft.AspNetCore.App` runtime pack (`NETSDK1082`). The Android project has a target `RemoveServerFrameworkReference` that removes the transitive `FrameworkReference` after `AddTransitiveFrameworkReferences` and before `ResolveFrameworkReferences`. No mobile code uses ASP.NET Core types.
- Release APK/AAB is signed with the auto-generated debug keystore. Configure a release keystore before distribution.

## MsQuic 2.6.5 OpenSSL on Android: requirements and blockers

**No Android MsQuic binary exists or is committed here.** `native/msquic/manifest.json` pins only `win-x64`, `win-arm64`, `linux-x64` and `linux-arm64`; `scripts/ci/stage-msquic.py --check-manifest` does not know an Android artifact, and no loader change for Android has been made. None of the following has been exercised on this host.

1. **Native build supply.** Build `msquic` `v2.6.5` with its OpenSSL TLS provider for `android-arm64` (ABI `arm64-v8a`) and `android-x64` (ABI `x86_64`). Android has no system OpenSSL: cross-build OpenSSL 3.x with the NDK and either link it statically into `libmsquic.so` or bundle `libssl`/`libcrypto` `.so` files in the APK (licence notices required). The pinned upstream source tarball recorded in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md) is `https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz` (SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`).
2. **NDK toolchain.** Workload `37.2.65` defaults `AndroidNdkVersion` to `27.2.12479018` (r27c, see `Xamarin.Installer.Common.props`); the NDK is not installed in this slice (`sdkmanager --list_installed` lists only build-tools 37.0.0, cmdline-tools 21.0 and platform-tools 37.0.1). Build with `$ANDROID_NDK/build/cmake/android.toolchain.cmake`, `ANDROID_ABI=arm64-v8a`/`x86_64`, `ANDROID_PLATFORM=android-26`, and link with `-Wl,-z,max-page-size=16384` so the library meets 16 KB page-size requirements on newer Android releases.
3. **Pinned supply chain.** Extend `native/msquic/manifest.json` and `PROVENANCE.md` with Android entries (source/reproducible build recipe or verified archive URL, size, SHA-256, each staged member SHA-256, upstream commit, license, OpenSSL source/version and hash), and teach `stage-msquic.py` to stage those artifacts. Never invent or commit an unverified binary.
4. **Packaging.** Add the staged `libmsquic.so` (and `libssl`/`libcrypto` if dynamically linked) as per-ABI Android native libraries so they land in `lib/arm64-v8a/` and `lib/x86_64/` of the APK. Keep `Abi` metadata explicit.
5. **Loader.** `src/Meziantou.Framework.MsQuic/Interop/MsQuicApi.cs` (`TryLoadLibrary`, `GetLibraryCandidates`) treats Android like generic Linux today: it tries `NativeLibrary.TryLoad("libmsquic.so.2", assembly, AssemblyDirectory | SafeDirectories)` and then `libmsquic.so`. Verify on a device that Android resolves the APK's native library directory for these names; if not, add an explicit Android branch using the application's native library directory and/or package the library under the name the loader probes. `src/TsubasaSharp.MsQuic.Hosting/MsQuicHostRuntime.cs` requires MsQuic exactly `2.6.5` with OpenSSL and rejects Schannel; this gate must stay.
6. **Route exclusion.** The QUIC relay UDP socket must not be captured by the VPN. This slice self-excludes the whole app via `VpnService.Builder.AddDisallowedApplication(packageName)` because MsQuic does not expose the socket fd for `VpnService.protect()`. Verify with the real client on-device that the relay reaches the server while the default route is installed.

## Next actionable slice

1. When `v1/agent/l3-core` merges, replace the temporary seam with the real `TsubasaSharp.L3` project and a production `IL3TunClient` adapter around `L3QuicClientSession` (offer -> `AndroidTunBinder` in `beforeConfirm`), inject it via `TsubasaVpnHost.SetClient`, and add real connection configuration to the shell.
2. Add an emulator/device integration check (VPN consent via `adb`, start service, verify TUN fd creation and failed-closed error path, notification action).
3. Supply and verify Android MsQuic 2.6.5 OpenSSL binaries under a pinned NDK/OpenSSL recipe, then add a CI job that installs the Android workload and builds `TsubasaSharp.Mobile.slnx`.
4. Configure release signing and the Android 13+ notification permission request; port the remaining shared pages to Android views.

---

**English** | [简体中文](../zh-CN/android-client.md)
