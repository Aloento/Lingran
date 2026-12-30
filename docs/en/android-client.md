# Android client foundation

**English** | [简体中文](../zh-CN/android-client.md) · [Documentation index](index.md)

> [!NOTE]
> **Status: build-verified foundation; pinned native runtime built and packaged; real L3 adapter wired; not runtime-verified on Android.** Release APK/AAB artifacts build and pass signature/alignment/manifest inspection, and now include real `libmsquic.so` for both ABIs built from pinned MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` sources by `scripts/ci/build-msquic-android.sh` and checked against `native/msquic/manifest.json`. The shared mobile core has both managed unit tests and native-gated real MsQuic loopback tests (run on the build host against the pinned 2.6.5 library, not on Android). `L3QuicTunClient` wraps the reviewed `L3QuicClientSession` and a `DeferredTunDevice` bound inside the session's `beforeConfirm` hook; the old unavailable client and local `IL3TunDevice` mirror are gone. The app has not been launched on a device or emulator, `libmsquic.so` has not been loaded on Android, no VPN session has been established on Android, and `TsubasaVpnHost.Client` remains `null` until a shared L3 connection-configuration path lands, so the UI/service keep failing closed.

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
| Native NDK / CMake | Android NDK `27.2.12479018` (r27c) and SDK CMake `3.31.6` (Ninja), provisioned in CI and used by `scripts/ci/build-msquic-android.sh` to build `libmsquic.so` from pinned sources |

Provisioning commands used (the SDK/JDK directories were not present beforehand; `dotnet` was not on `PATH`):

```powershell
dotnet workload install android --verbosity normal
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj `
  -t:InstallAndroidDependencies `
  -p:AndroidSdkDirectory=$sdk `
  -p:JavaSdkDirectory=$jdk `
  -p:AcceptAndroidSDKLicenses=True -p:AndroidInstallJavaDependencies=True -p:AndroidDependencyInstallationTimeout=20
sdkmanager --sdk_root=$sdk "ndk;27.2.12479018" "cmake;3.31.6"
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

Real MsQuic loopback tests for the mobile adapter are gated like the L3.Quic tests: stage a host MsQuic 2.6.5 OpenSSL library and set `TSUBASHARP_MSQUIC_INTEGRATION=1` with `-p:MsQuicNativeDll=<staged file>` (for example `tmp/native-staged/win-x64/msquic.dll` on Windows or `tmp/native-staged/libmsquic.so.2` after `stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged` on Linux); without the env variable they are reported as skipped, not passed.

Pinned Android native build (binaries are built from the pinned recipe in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64) and are not committed):

```bash
ANDROID_SDK_ROOT=<android-sdk> bash scripts/ci/build-msquic-android.sh
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=<android-sdk> -p:JavaSdkDirectory=<jdk>
```

The script verifies and extracts the pinned sources through `stage-msquic.py --fetch-android-sources`, builds both ABIs with NDK `27.2.12479018` and SDK CMake `3.31.6`, verifies each built file against `native/msquic/manifest.json` through `stage-msquic.py --archive`, and stages into `tmp/native-staged/android/<abi>/libmsquic.so` (plus `stage-metadata.json`) before running `scripts/ci/verify-android-msquic.py`. The Android project picks up those staged files automatically; pass `-p:MsQuicAndroidNativeDir=<dir>` to use a different staging root. A mismatched or missing built file fails closed, and binaries are never downloaded from an unpinned source.

## Projects

| Project | Role |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | Platform-neutral mobile contracts plus the fd-backed TUN packet device: `IL3TunClient`, the real `L3QuicTunClient` adapter over `L3QuicClientSession`, `DeferredTunDevice`, `VpnTunnelPlan` (from the real `L3LeaseSnapshot`), `PosixTunDevice`, and the foreground lifecycle controller `VpnServiceController` with its `IVpnServicePlatform` boundary (duplicate-start coalescing, latest start-id bookkeeping, prompt stop cancellation); references `TsubasaSharp.L3` and `TsubasaSharp.L3.Quic`. |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android single-view shell, `MainActivity` with VPN consent, `TsubasaVpnService` foreground service delegating lifecycle to `VpnServiceController`, `AndroidTunBinder` (`VpnService.Builder` -> fd), nullable `TsubasaVpnHost`, platform UI state, and optional `AndroidNativeLibrary` items for staged `libmsquic.so`. |
| [TsubasaSharp.Mobile.Core.Tests](../../tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj) | 64 managed unit tests (plan validation, deferred TUN, adapter lifecycle/cancellation with a fake session/TUN, controller duplicate-start/stop-during-handshake/foreground start-id cases including ActionStart/ActionStop delivered start ids, fresh ActionStop and no-id lifecycle fallback, adapter-controller runtime fault cleanup, and real-adapter pending Stop handshake cancellation) plus 2 native-gated real MsQuic loopback tests (`L3QuicServer` + `L3QuicTunClient`). |

`TsubasaSharp.Mobile.slnx` holds these three projects. The desktop solution `TsubasaSharp.slnx` (and `TsubasaSharp.Core.slnf`) does not include mobile projects because desktop CI runners do not install the Android workload; `scripts/ci/check-v1-tree.py` requires every tracked `*.csproj` to be listed in exactly one of the two solutions. The `android-build` job in `.github/workflows/ci.yml` (Ubuntu 24.04) installs the Android workload/SDK/JDK, installs NDK `27.2.12479018` and CMake `3.31.6` with `sdkmanager`, runs the managed mobile tests, builds and stages both Android MsQuic libraries from pinned sources, runs the native-gated mobile tests against the pinned Linux host MsQuic library, builds `TsubasaSharp.Mobile.slnx`, and verifies APK signature, 16 KB alignment, badging (`package: name='to.aloen.tsubasasharp'`, `minSdkVersion:'26'` and `targetSdkVersion:'37'` as three independent anchored assertions), managed runtime entries, and both `lib/<abi>/libmsquic.so` entries against the manifest pins. GitHub Actions run 52703543177 (head `b6e9468c`) executed the full native `android-build` job (163108625934) successfully: NDK/CMake provisioning, pinned-source build and staging, managed tests (64 passed, 2 skipped), native-gated Linux-host tests (66 passed, 0 failed, 0 skipped), Release build, and APK signature/alignment/badging/pin checks. The earlier pre-native run 52685677953 (head `f84e7be1`) is retained as historical managed-scaffold evidence only; no device or emulator qualification follows either run. The privacy gate run 52703543296 also succeeded.

## Shell

`App` creates `DesktopShellServices.CreateLocal(...)` with `AndroidUiDispatcher`, a `MainWindowViewModel` and `AndroidShellViewModel` (shared localization plus Android VPN keys added to `AppLocalizerCatalog`), and sets `MobileShellView` as the single view. The shell shows the shared dashboard view model (connect/disconnect state, configuration summary and metrics), horizontal navigation for the shared pages, language and theme toggles, and an Android VPN card. Pages whose desktop views are not ported show the localized `android.module.note` placeholder while their shared view model remains loaded. The VPN card note and Start action are explicitly fail-closed while shared L3 server settings are not configured.

## VPN service, real L3 adapter and fd path

```text
UI Start VPN
  -> MainActivity.RequestVpnStart()
       TsubasaVpnHost.Client is null? -> status Error (NotConfiguredMessage), stop (no consent, no service, no TUN)
       else VpnService.Prepare() consent -> onActivityResult OK -> StartForegroundService(ActionStart)
  -> TsubasaVpnService (foreground service type specialUse)
       VpnServiceController.StartAsync(startId)
         latest start id recorded on every Start command; duplicate Start while Starting/Running/Stopping is
           coalesced/rejected: no second session, status and notification are not reset, and StartForeground is
           re-asserted with the current notification text
         accepted start: StartForegroundCompat(Starting) + status Starting synchronously
         client = TsubasaVpnHost.Client; subscribe StatusChanged
         client.StartAsync(EstablishTun, token) on the serialized lifecycle queue
            resolves L3QuicClientOptions; creates DeferredTunDevice + real L3QuicClientSession(options, deferred, beforeConfirm)
            real session: TLS 1.3/ALPN -> TS1Q admission -> stream 4 HELLO/OFFER -> validates OFFER
              beforeConfirm(lease Reserved):
                EstablishTun(lease, ct):
                  AndroidTunBinder.Establish(this, lease, "Tsubasa Sharp")
                    VpnTunnelPlan.Create(lease, sessionName)   // IPv4 required; /32 + /128; offered MTU; fail-closed DNS
                    VpnService.Builder: SetSession, SetMtu, AddAddress IPv4 /32, AddAddress IPv6 /128
                      (offered lease or local blackhole ULA), AddRoute 0.0.0.0/0, AddRoute ::/0,
                      AddDnsServer (documentation placeholder captured by the default route),
                      SetBlocking(true), AddDisallowedApplication(PackageName)
                    Establish() -> null throws; DetachFd() -> PosixTunDevice(fd, "tun0", plan.Mtu)
                  returns device -> deferred.Bind(device)   // throws before CONFIRM on any failure
              real session sends CONFIRM -> CONFIRMED -> Active -> starts TUN read/write pumps on the bound device
       success -> adapter Running, controller status Running, notification updated
       failure -> adapter disposes session + bound TUN and publishes Faulted; controller calls client.StopAsync,
                  status Error, stops foreground, StopService(latest start id)
       unexpected session termination -> adapter observes Closed, disposes session + TUN, publishes Faulted;
                  controller schedules cleanup off the adapter event thread, status Error, stops foreground,
                  StopService(latest start id)
UI Stop VPN / notification Stop action -> StartService/PendingIntent ActionStop with new latest startId=N
  -> TsubasaVpnService.OnStartCommand passes N to VpnServiceController.StopAsync(N, "Stopped by user.", true)
       records N as the latest delivered start id before any state change; cancels the in-flight start token
       synchronously, then queued cleanup: client.StopAsync (BYE, session dispose, TUN fd dispose), status Stopped,
       stops foreground, StopSelf(N) (accepted because N is Android's latest start id)
OnRevoke -> lifecycle stop without a newly delivered id: keeps the latest recorded id for StopSelf(id), or calls
            StopSelf() (no id) when no OnStartCommand id was ever delivered
OnDestroy -> same cancellation and cleanup path without StopService
```

Details:

- `L3QuicTunClient` accepts `L3QuicClientOptions` or a `Func<L3QuicClientOptions>` factory (for the future shared configuration path). Each `StartAsync` creates a fresh real `L3QuicClientSession` with a `DeferredTunDevice` placeholder and a `beforeConfirm` hook that calls the platform `establishTun` callback and binds the returned device before CONFIRM. If the callback throws, returns null, binding fails, CONFIRM/start fails, or the session activates without a bound TUN, the adapter disposes the session/device, publishes `Faulted`, and rethrows. `StopAsync` sends BYE via `CloseAsync`, disposes the session and then the TUN device; `DisposeAsync` is idempotent; a session `Closed` completion while Running is treated as a fault, cleaned up and published as `Faulted`. `StopAsync`/`DisposeAsync` cancel the active start CTS (and bump a stop epoch) before waiting for the adapter gate, so an in-flight `StartAsync` is cancelled promptly; a start that returns success after Stop was requested is converted to cancellation, disposes session/TUN and publishes `Stopped` with `Tunnel start was cancelled.`
- `DeferredTunDevice` implements the real `TsubasaSharp.L3.IL3TunDevice`. Before `Bind` it reports name `tun-pending`, MTU `0`, and throws `InvalidOperationException` on read/write rather than pretending to carry traffic. `Bind` is single-use; `DisposeAsync` is idempotent and disposes the bound device once.
- `VpnTunnelPlan` is built from the real `L3LeaseSnapshot`: the family mask must be valid and include IPv4 (an IPv6-only offer is rejected inside `beforeConfirm`, so no CONFIRM is sent); MTU must be 1280..1500; leased addresses must be usable unicast. L3 pools are arbitrary and the lease carries no prefix or gateway, so the plan uses `/32` IPv4 and `/128` IPv6 interface prefixes plus default routes instead of the old `/30` DNS derivation. IPv6 is always captured: the offered IPv6 address when present, otherwise a local blackhole ULA. The DNS server is `192.0.2.53` (RFC 5737 documentation address): it is routed into the tunnel by the default route where L3 server policy drops special destinations, so DNS fails closed and never falls back to an underlying-network resolver. The L3 stack has no DNS proxy.
- `PosixTunDevice` implements `TsubasaSharp.L3.IL3TunDevice` (`Name`, `Mtu`, `ReadPacketAsync`, `WritePacketAsync`, `IAsyncDisposable`) over an owned POSIX fd using libc `poll`/`read`/`write`/`close`. Reads poll in 100 ms slices and honor cancellation; `EINTR`/`EAGAIN` are handled; disposal closes the fd once. It is compiled for Android/Linux; it has **not** been executed on Android or against a real Linux TUN device in this slice (the native-gated CI tests use host loopback/fake TUN devices).
- `AddDisallowedApplication(service.PackageName!)` excludes the whole app from the VPN so the in-process MsQuic QUIC relay UDP socket bypasses the TUN and cannot loop into the default route. MsQuic does not expose its socket fd for `VpnService.protect()`, so self-exclusion is the chosen mechanism; it must be verified on a real device/emulator with the real adapter before shipping.
- `TsubasaVpnHost` is the process-local seam between UI, service and client. `Client` is nullable and is `null` until the shared L3 config/credential path constructs an `L3QuicTunClient` and calls `TsubasaVpnHost.SetClient`. Null is an explicit unconfigured fail-closed state: `MainActivity` shows `NotConfiguredMessage` without requesting consent or starting the service, and the service never establishes a TUN without a configured client. There is no mobile-only JSON schema and no fake direct fallback.
- `VpnServiceController` (in `TsubasaSharp.Mobile.Core`, platform boundary `IVpnServicePlatform`) owns the foreground service lifecycle. It holds a short lock only for state, foreground and start-id bookkeeping; client operations are serialized on a tail queue and the controller never holds a lock across the L3 handshake. `StartAsync(int startId)` records the latest start id for every ActionStart command and coalesces duplicates while Starting/Running/Stopping, re-asserting the foreground notification with the current text so a duplicate never resets a running tunnel to Starting. `StopAsync(int startId, reason, stopService)` handles every ActionStop delivered to `OnStartCommand` (UI Stop and notification Stop use `StartService`/`PendingIntent.GetService`, which deliver ActionStop with a new latest start id): it records that id under the lock before any state change, then cancels the in-flight start token synchronously and runs queued cleanup. This closes the start-id gap where Android's `getLastStartId()` had advanced to the ActionStop id while the controller remembered only the older ActionStart id and its `StopSelf(oldId)` was silently rejected; a fresh ActionStop with no prior start also records its id and stops with `StopSelf(N)`. Lifecycle callbacks without a newly delivered start id (`OnRevoke`, `OnDestroy`) keep the latest recorded id and call `StopSelf()` (no id) on explicit revoke when no OnStartCommand id was ever delivered; `OnDestroy` does not call StopSelf. Every failure/fault/Stop path calls `StopService` with the latest delivered start id when known, or the no-id fallback. `StopAsync` cancels the in-flight start token synchronously before queued cleanup runs, so Stop/revoke/destroy cancel a stalled handshake promptly; a late success cannot transition to Running. Runtime `Faulted` events from the adapter schedule cleanup asynchronously because the adapter publishes them while holding its gate. `TsubasaVpnService` supplies only Android operations (notification/foreground, `StopSelf(startId)`/`StopSelf()`, status publication and `AndroidTunBinder` TUN establishment); the controller state machine is covered by deterministic host tests that model Android's latest-delivered-id enforcement.
- `POST_NOTIFICATIONS` is declared in the manifest but the runtime permission request (Android 13+) is not implemented yet.

## Build evidence (native supply slice and post-merge sanity)

- `dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release`: **64 passed, 0 failed, 2 skipped** (the two real MsQuic tests are skipped without the env gate). With `TSUBASHARP_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=tmp/host-staged/msquic.dll` (win-x64 staged via `stage-msquic.py --rid win-x64 --out-dir tmp/host-staged`): **66 passed, 0 failed, 0 skipped**. The managed tests include duplicate Start while Starting/Running/Stopping, later fault/Stop using the latest start id, ActionStart→ActionStop delivered-id ordering (including under a pending handshake, duplicate ActionStart while ActionStop cleanup is waiting, and a fresh ActionStop with no prior start), lifecycle no-id StopSelf fallback, Stop/revoke/destroy during a pending handshake (token cancelled before waiting), late success after Stop, unconfigured fail-closed, adapter `StopAsync`/`DisposeAsync` canceling a pending start, real-adapter fault cleanup through the controller, and ActionStop during a stalled handshake through the real adapter and controller layers. The fake platform models Android's rule that `StopSelf(id)` is rejected unless `id` equals the latest start id delivered to `OnStartCommand`, and records such rejections separately from accepted stops. The native tests run `L3QuicTunClient` over a real `L3QuicServer`/`L3QuicClientSession` MsQuic loopback: the callback observes a Reserved lease with server reserved=1/active=0 before CONFIRM, accepted MTU 1400 reaches the plan/TUN, StopAsync releases the lease and closes the TUN; a host callback failure yields `L3QuicException` (`TunnelUnavailable`), adapter `Faulted`, and a released server reservation. These native-gated tests passed on the Windows build host (66 passed, 0 failed, 0 skipped) and on the Linux CI host in run 52703543177 (66 passed, 0 failed, 0 skipped); the managed suite passed there with 64 passed, 0 failed, 2 skipped. Native supply evidence was recorded on top of `main` `f84e7be1`, then on `b6e9468c` after merging `main` `fb2a1bd0` (L3 M2, QUIC-FEC, Windows packaging CI).
- `dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`: **0 warnings, 0 errors** (3:17.35).
- `dotnet build TsubasaSharp.Mobile.slnx -c Release ...`: **0 warnings, 0 errors** (3:09.44 after merging `main` `fb2a1bd0` and normalizing the native flags). With both staged Android MsQuic libraries, the merged solution-built `to.aloen.tsubasasharp-Signed.apk` is 78,892,296 bytes (SHA-256 `decc6b825a3bf4a9a40ebfc3f291a048a172b69e5251a8dad141065da6727bf1`) and signed AAB is 78,785,735 bytes (SHA-256 `e4bf2f27fb9fa67449813006ce9b6d1cbbace4da04dd88366e17535583376280`), 419 APK zip entries (423 in the AAB); `lib/arm64-v8a/libmsquic.so` and `lib/x86_64/libmsquic.so` match the manifest hashes, no `libssl`/`libcrypto` entries; `apksigner verify` passes APK Signature Scheme v2 and v3; `zipalign -c -P 16 4` exits 0.
- Android MsQuic supply (static checks only): `stage-msquic.py --check-manifest` lists `android-arm64` and `android-x64` as `source-build` entries. Both stripped libraries were built from the pinned MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` sources and staged after manifest verification; omitting `--archive` fails closed. Native build verification (both ABIs): ELF64 DYN AArch64 / x86-64; SONAME `libmsquic.so`; `DT_NEEDED` only `libdl.so`, `libm.so`, `libc.so` (OpenSSL statically linked); every LOAD segment `Align 0x4000` (16 KB); only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` exported defined symbols; no `EVP_*`/`OPENSSL_*` exports. A second full build from a different workspace directory reproduced both stripped byte sizes and SHA-256 hashes exactly. `verify-android-msquic.py` rejects a mismatched hash, an embedded host path or missing staging, and staging with a wrong `--archive` hash fails without writing an output file. See [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64).
- Generated manifest (unchanged from the previous slice): `minSdkVersion 26`, `targetSdkVersion 37`, package `to.aloen.tsubasasharp`, versionName `1.0.0`; permissions `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`; `<application android:allowBackup="false">`; launcher `MainActivity` (exported, `@style/MyTheme.NoActionBar`); service `to.aloen.tsubasasharp.TsubasaVpnService` with `android:exported="false"`, `android:foregroundServiceType="specialUse"`, `android:permission="android.permission.BIND_VPN_SERVICE"`, the `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data and the `android.net.VpnService` intent filter.
- Repository guards on the current merged tree (main `3b614d6c`): `scripts/ci/check-v1-tree.py` ok (**102 projects**: 95 in `TsubasaSharp.slnx` plus 7 in `TsubasaSharp.Mobile.slnx`, 56 source and 46 test; no removed legacy project references); `scripts/ci/check-docs.py` ok (**17 paired pages**, links resolve); privacy scan reports 0 findings. The `android-build` badging assertions were exercised locally against actual `aapt2 dump badging` output (pass) and mutated package/minSdk/target outputs (each mutation exits 1). GitHub Actions CI run 52703543177 (head `b6e9468c`) passed all 10 jobs, including the native `android-build` job 163108625934 (Linux pinned-source build matching both manifest pins, 64 passed/2 skipped managed tests, 66 passed/0 failed/0 skipped native-gated tests, Release build, APK signature/alignment/badging and both manifest-pin checks) and the Windows x64 reference package; privacy gate run 52703543296 succeeded. At main `3b614d6c`, CI run 52734972263 passed the Android build and APK checks job; the run as a whole failed one QuicLook test on the Ubuntu native leg. The earlier run 52685677953 (head `f84e7be1`) is retained as historical pre-native managed-scaffold evidence. Current-tree guard counts and iOS evidence are in [Status and limits](status.md) and [iOS client foundation](ios-client.md).
- Not verified on Android: installing/launching the APK, native `libmsquic.so` load and 2.6.5 runtime gate, UI rendering, VPN consent dialog, foreground service/notification behaviour, `VpnService.Builder.establish()`, POSIX TUN reads/writes, real L3 negotiation on Android, and app self-exclusion under an installed default route. No emulator package, system image or connected device is available (`adb devices` empty; firmware virtualization disabled).

## Build integration notes

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool` (an `Exe` project used as a library via `InternalsVisibleTo`) triggered `NETSDK1150` and then `NETSDK1047`. `TsubasaSharp.RuleSets.Tool.csproj` declares `<IsRidAgnostic>true</IsRidAgnostic>` and `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` with an explanatory comment; `RuleSets.Tool.Tests` and `RuleSets.Feed.Tests` were rerun in the previous slice.
- `TsubasaSharp.Auth` carries an ASP.NET Core shared-framework reference for its server-side handlers; it flows transitively into the Android app, which has no `Microsoft.AspNetCore.App` runtime pack (`NETSDK1082`). `TsubasaSharp.Mobile.Android.csproj` removes that transitive `FrameworkReference` in `RemoveServerFrameworkReference`; no mobile path uses ASP.NET Core types. `TsubasaSharp.Mobile.Core` now references `TsubasaSharp.L3` and `TsubasaSharp.L3.Quic` (which brings MsQuic, MsQuic.Hosting and Auth transitively).
- Release APK/AAB is signed with the auto-generated debug keystore. Configure a release keystore before distribution.

## MsQuic 2.6.5 OpenSSL on Android: pinned native supply and remaining blockers

`native/msquic/manifest.json` pins `android-arm64` and `android-x64` as `source-build` artifacts; the binaries are not committed. Each entry pins the stripped `libmsquic.so` size/SHA-256 plus the pinned MsQuic/OpenSSL sources, NDK/CMake versions, API level, `scripts/ci/build-msquic-android.sh` and `scripts/ci/verify-android-msquic.py`; the full recipe is in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64). `stage-msquic.py --fetch-android-sources` downloads and verifies both source tarballs; `--archive <built file>` verifies a built file against the manifest before staging, and omitting it fails closed.

- **Build**: MsQuic `v2.6.5` (commit `a184457bfdc955bf06591583e8b95e0c84267bcb`), OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` (`3.5.8-dev`), NDK `27.2.12479018`, CMake `3.31.6`, `ANDROID_PLATFORM=android-26`, static `-fPIC` OpenSSL linked into `libmsquic.so`, `-Wl,-z,max-page-size=16384`, `-Wl,--build-id=none`, `llvm-strip --strip-unneeded --remove-section=.comment`. The build is path-normalized: `-ffile-prefix-map=<msquic-source>=/src/msquic-2.6.5`, OpenSSL configured with the fixed synthetic `/tsubasasharp/openssl` prefix (not installed; generated headers merged over the source headers), and `SOURCE_DATE_EPOCH=1735689600` fixes OpenSSL's `built on:` metadata. Host-specific OpenSSL clang probe flags (`-Wa,--noexecstack`, `-Qunused-arguments`) are removed from the generated Makefile on Unix so both hosts compile with the same flags and regenerate the same `buildinfo.h`; the `.comment` section is removed at strip time so NDK clang-driver identification strings do not differ by build host. Script metadata and rationale are in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64).
- **API 26 workaround**: `src/platform/selfsign_openssl.c` uses `glob`/`globfree`, which Bionic declares/exports only from API 28. The build compiles those two calls out with `-Dglob(...)=1 -Dglobfree(...)=((void)0)`; no MsQuic source is modified. Client use does not self-sign; server self-signing on Android API < 28 is unsupported until upstream guards it or minSdk becomes 28.
- **Static verification**: `scripts/ci/verify-android-msquic.py` rechecks the manifest pins and embedded-path absence (no work/SDK host path) and asserts both ABIs are ELF64 DYN (AArch64 / x86-64), SONAME `libmsquic.so`, `NEEDED` only `libdl.so`, `libm.so`, `libc.so`; every LOAD segment aligned to `0x4000` (16 KB); only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` exported defined symbols, with no `EVP_*`/`OPENSSL_*` exports.
- **Packaging**: `TsubasaSharp.Mobile.Android.csproj` adds optional `AndroidNativeLibrary` items for `tmp/native-staged/android/arm64-v8a/libmsquic.so` and `.../x86_64/libmsquic.so` (override `MsQuicAndroidNativeDir`). With both staged, the Release APK contains both entries with hashes matching the manifest and passes `zipalign -c -P 16 4` and APK Signature Scheme v2/v3 verification; the `android-build` CI step additionally asserts both APK entries against the manifest pins.
- **Loader**: `MsQuicApi.GetLibraryCandidates` has an explicit Android branch that probes only `libmsquic.so` (no versioned `libmsquic.so.2`, which is not packaged); `TryLoadLibrary` passes `OperatingSystem.IsAndroid()`. Unit tests in `tests/TsubasaSharp.MsQuic.Tests/MsQuicAndroidLoaderTests.cs` pin the Android and Linux candidate lists. `MsQuicHostRuntime` still requires exactly 2.6.5 OpenSSL and rejects Schannel.

Remaining blockers / not verified:

1. **No Android runtime verification**: no device or emulator is available (`adb devices` empty; firmware virtualization disabled). Loading `libmsquic.so` from the APK native library directory, `MsQuicOpenVersion`/API table open, the 2.6.5 runtime gate, a QUIC/TLS handshake, `VpnService.Builder.establish()`, POSIX TUN reads/writes, VPN consent/foreground notifications and a real Android VPN session are unverified on Android. The Windows-host and Linux CI native loopback tests validate the adapter against the real reviewed session but are not Android runtime evidence.
2. **Shared L3 configuration is not wired**: `TsubasaVpnHost.Client` stays `null` and the VPN Start action fails closed with `NotConfiguredMessage`. Building `L3QuicClientOptions` requires shared `RemoteEndPoint`, `ServerName`, trust roots and a bearer token; no common L3 config/credential path or Android Keystore storage exists yet. This slice deliberately adds no isolated mobile-only JSON schema and no fake fallback.
3. **Real gateway/DNS/UDP data path**: the L3 core is the session/reassembly layer with in-memory TUN tests. `TsubasaSharp.L3.Hosts` now provides the explicit opt-in L3 host path wired into CLI and ServerHost: `L3TunHost`, Linux and Windows client route/address platforms (the Windows Wintun backend has an elevated real-Wintun address/route transaction gate, not a live `L3TunHost` + QUIC + Wintun run), and Linux/macOS 14+ kernel gateway backends (macOS is partial IPv4-only; Linux has a recorded real netns gate). It is not wired into Android, which still has no shared L3 configuration or VPN session; the macOS client backend and Windows server gateway are not implemented, and no live client OS TUN/route run over the L3 host stack is claimed. DNS interception is not implemented in the L3 stack. Android DNS is a fail-closed in-tunnel documentation placeholder until a shared DNS design lands, and a real on-device tunnel cannot be end-to-end verified against the current slices.
4. **Android runtime still unverified**: the native `android-build` CI job is automated and passed on GitHub Actions in run 52703543177 (job 163108625934, head `b6e9468c`): Linux NDK/CMake provisioning, pinned-source build/stage matching both manifest pins, 64 passed/2 skipped managed tests, 66 passed/0 failed/0 skipped native-gated tests, APK pin checks; privacy gate run 52703543296 also passed. There is no emulator/device CI job, so on-device loading and VPN/TUN behaviour remain unverified. The Windows Git Bash Perl workaround in PROVENANCE is host-only; Linux CI installs `liblocale-maketext-simple-perl` when missing.
5. **Licence notices**: MsQuic (MIT) and OpenSSL (Apache-2.0) notices are pinned under `native/msquic/`, but no licence-notice file or screen is bundled in the APK yet.
6. **Route exclusion**: the QUIC relay UDP socket must not be captured by the VPN. This slice self-excludes the whole app via `VpnService.Builder.AddDisallowedApplication(packageName)` because MsQuic does not expose the socket fd for `VpnService.protect()`. Verify with the real client on-device that the relay reaches the server while the default route is installed.

## Next actionable slice

1. Wire shared L3 connection configuration once the L3/Config owner adds common fields: store the bearer token in Android Keystore, load endpoint/server name/trust roots from shared settings, construct `L3QuicTunClient` and register it via `TsubasaVpnHost.SetClient` at app start, and expose configuration/status on the mobile shell. Keep `null` fail-closed until configuration is valid.
2. Add an emulator/device integration check (API 26 and API 34-37 images where available): load the staged `libmsquic.so`, check the 2.6.5 OpenSSL runtime gate, open a real QUIC-L3/1 session against a reachable server/gateway, complete VPN consent via `adb`, start the service, verify TUN fd creation, IPv4/IPv6 default routes, fail-closed DNS, Stop/revoke/fault cleanup, notification Stop action, and app self-exclusion from the tunnel.
3. Add an emulator/device CI job that installs and launches the APK and exercises the VPN path (API 26 and API 34-37 images where available). The native `android-build` workflow is now validated on Linux in GitHub Actions run 52703543177 (job 163108625934); no emulator/device job exists yet.
4. Configure release signing, bundle MsQuic/OpenSSL licence notices, implement the Android 13+ notification permission request, and port the remaining shared pages to Android views.

---

**English** | [简体中文](../zh-CN/android-client.md)
