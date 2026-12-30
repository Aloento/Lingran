# Android client foundation

**English** | [简体中文](../zh-CN/android-client.md) · [Documentation index](index.md)

> [!NOTE]
> **Status: build-verified Android L3 client path; real configuration loading, capture-aware TUN planning and bounded reconnect are wired; device runtime remains unverified.** The app now loads the shared client v1 document from its app-private `files/l3/` directory (`client.json`, `trust-roots.pem`, optional `secrets/<name>` for file credentials), validates it with the shared `TsubasaSharp.Config` parser/validator, refuses to start when the pinned native `libmsquic.so` fails the `MsQuicHostRuntime` 2.6.5 OpenSSL gate, and otherwise installs a real `L3QuicTunClient` (wrapping the reviewed `L3QuicClientSession`, ALPN `ts1-quic-l3/1`, strict TLS/admission) into `TsubasaVpnHost`. The foreground service drives `VpnService.Builder.establish()` inside the session `beforeConfirm` hook, applies full or split capture routes and DNS policy, reconnects a bounded number of times after a runtime fault, and cleans up on Stop/revoke/destroy. Managed tests and native-gated host loopback tests pass; the Release APK/AAB build with both pinned Android `libmsquic.so` libraries. **No device or emulator is available**: APK install/launch, native loading on Android, UI, VPN consent, foreground notifications, `Builder.establish()`, POSIX TUN I/O and the real on-device handshake remain unverified.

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

Real MsQuic loopback tests for the mobile adapter and config-to-session path are gated like the L3.Quic tests: stage a host MsQuic 2.6.5 OpenSSL library and set `TSUBASHARP_MSQUIC_INTEGRATION=1` with `-p:MsQuicNativeDll=<staged file>` (for example `tmp/host-staged/msquic.dll` on Windows or `tmp/native-staged/libmsquic.so.2` after `stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged` on Linux); without the env variable they are reported as skipped, not passed.

Pinned Android native build (binaries are built from the pinned recipe in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64) and are not committed):

```bash
ANDROID_SDK_ROOT=<android-sdk> bash scripts/ci/build-msquic-android.sh
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=<android-sdk> -p:JavaSdkDirectory=<jdk>
```

The script verifies and extracts the pinned sources through `stage-msquic.py --fetch-android-sources`, builds both ABIs with NDK `27.2.12479018` and SDK CMake `3.31.6`, verifies each built file against `native/msquic/manifest.json` through `stage-msquic.py --archive`, and stages into `tmp/native-staged/android/<abi>/libmsquic.so` (plus `stage-metadata.json`) before running `scripts/ci/verify-android-msquic.py`. The Android project picks up those staged files automatically; pass `-p:MsQuicAndroidNativeDir=<dir>` to use a different staging root. A mismatched or missing built file fails closed, and binaries are never downloaded from an unpinned source.

## Projects

| Project | Role |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | Platform-neutral mobile contracts and logic: `IL3TunClient`, the real `L3QuicTunClient` adapter over `L3QuicClientSession`, `DeferredTunDevice`, `PosixTunDevice`, `MobileL3ConfigurationLoader` (shared client v1 + trust roots + env/file credentials -> typed `L3QuicClientOptions` and capture plan), `VpnRoute`/`VpnCapturePlan`/capture-aware `VpnTunnelPlan`, `VpnReconnectPolicy`, and the foreground lifecycle controller `VpnServiceController` with its `IVpnServicePlatform` boundary. References `TsubasaSharp.Config`, `TsubasaSharp.L3` and `TsubasaSharp.L3.Quic`. |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android single-view shell, `MainActivity` with config reload + VPN consent, `AndroidL3ClientRuntime` (app-private `files/l3` config loader, native runtime preflight, `TsubasaVpnHost.Install`), `TsubasaVpnService` foreground service delegating lifecycle to `VpnServiceController` with `VpnReconnectPolicy.AndroidDefault`, capture-aware `AndroidTunBinder` (`VpnService.Builder` -> fd), `TsubasaVpnHost` (nullable client + installed capture plan + owned config), platform UI state, and optional `AndroidNativeLibrary` items for staged `libmsquic.so`. |
| [TsubasaSharp.Mobile.Core.Tests](../../tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj) | 106 managed unit tests and 4 native-gated MsQuic loopback tests: capture/route plan validation, loader security/validation (missing/invalid config, trust roots, env/file credentials, split capture, relay resolution), deferred TUN, adapter lifecycle/cancellation with fakes, controller duplicate-start/stop-during-handshake/start-id cases, runtime-fault reconnect success/exhaustion/cancellation/coalescing, plus real `L3QuicServer` loopback tests for the adapter and for the loader -> real session path. |

`TsubasaSharp.Mobile.slnx` holds the mobile projects (Android, iOS and mobile core/tests). The desktop solution `TsubasaSharp.slnx` (and `TsubasaSharp.Core.slnf`) does not include mobile projects because desktop CI runners do not install the Android workload; `scripts/ci/check-v1-tree.py` requires every tracked `*.csproj` to be listed in exactly one of the two solutions. The `android-build` job in `.github/workflows/ci.yml` (Ubuntu 24.04) installs the Android workload/SDK/JDK, installs NDK `27.2.12479018` and CMake `3.31.6` with `sdkmanager`, runs the managed mobile tests, builds and stages both Android MsQuic libraries from pinned sources, runs the native-gated mobile tests against the pinned Linux host MsQuic library, builds `TsubasaSharp.Mobile.slnx`, and verifies APK signature, 16 KB alignment, badging (`package: name='to.aloen.tsubasasharp'`, `minSdkVersion:'26'` and `targetSdkVersion:'37'` as three independent anchored assertions), managed runtime entries, and both `lib/<abi>/libmsquic.so` entries against the manifest pins. The workflow has not yet run on this L3-wiring slice; historical native-supply evidence is recorded below.

## Shell

`App` creates `DesktopShellServices.CreateLocal(...)` with `AndroidUiDispatcher`, a `MainWindowViewModel` and `AndroidShellViewModel` (shared localization plus Android VPN keys in `AppLocalizerCatalog`), and sets `MobileShellView` as the single view. The shell shows the shared dashboard view model (connect/disconnect state, configuration summary and metrics), horizontal navigation for the shared pages, language and theme toggles, and an Android VPN card. Pages whose desktop views are not ported show the localized `android.module.note` placeholder while their shared view model remains loaded. The VPN card shows the live service phase/message (`TsubasaVpnHost.Status`, polled every 500 ms) and Start/Stop actions; its note explains the app-private configuration layout and reconnect behavior. There is no configuration editor, file picker or Android Keystore integration in the UI yet.

## Configuration, credentials and capture

`AndroidL3ClientRuntime` loads configuration from the app-private directory `files/l3/` at `MainActivity.OnCreate` and lazily on Start when no client is installed:

```text
files/l3/client.json          shared client v1 document; must contain an l3 section
files/l3/trust-roots.pem      1..32 public CERTIFICATE blocks used as L3 TLS anchors
files/l3/secrets/<name>       optional credential files for node.credential.kind = "file"
```

- **Shared schema only**: the loader uses `ConfigCodec.ParseClient` and `ConfigValidator.Validate` on the shared client v1 document (no mobile-only JSON schema). It requires an `l3` section whose `nodeId` references a configured node with an absolute HTTPS endpoint; the relay address is the node endpoint host (or node `serverName` for TLS/SNI), and the UDP port is `l3.port` (the node endpoint port is not used for L3, matching the CLI). Hostnames resolve to unicast addresses with IPv4 preferred, then IPv6; IPv4-mapped results are unwrapped; any/unspecified, broadcast and IPv4/IPv6 multicast results fail closed with `mobile.l3.relay_invalid`.
- **Capture**: `l3.capture.mode = "full"` requires both IPv4 and IPv6 leases and installs `0.0.0.0/0` and `::/0` with the fail-closed in-tunnel DNS placeholder (`192.0.2.53`); `l3.capture.mode = "split"` accepts 1..128 canonical unique non-default CIDR routes (rejects `/0` and IPv6-only lists, requires at least one IPv4 route), installs only those routes, captures only the families present in the routes, and does not configure a VPN DNS server so system DNS stays untouched. The lease offered in `beforeConfirm` must match the capture plan's required families exactly, otherwise the plan throws before CONFIRM and the TUN is never established.
- **Credentials**: `node.credential.kind = "environment"` reads the process environment (or an injected dictionary in tests); `"file"` reads a single filename under `files/l3/secrets/` with no separators/traversal/control characters, regular non-reparse file, at most 4096 bytes, strict UTF-8 with trailing CR/LF trimmed. `"store"` is rejected fail-closed until an Android Keystore-backed credential store exists. The resolved value must be a canonical 43-character bearer token (`BearerTokenFormat.IsWellFormed`). Diagnostics contain stable codes/paths and generic messages only; tokens and credential reference names are never included.
- **Trust roots**: `trust-roots.pem` must be strict UTF-8 (optional BOM), at most 1 MiB, containing only 1..32 PEM `CERTIFICATE` blocks that import successfully; any other labels (for example a private key block), extra text, invalid data or excess blocks fail closed.
- **Native preflight and failures**: after configuration parses, `MsQuicHostRuntime.EnsureSupported()` must accept the loaded native runtime as exactly 2.6.5 OpenSSL before `L3QuicTunClient` is created and installed. Every failure keeps `TsubasaVpnHost` fail-closed with a safe status (`mobile.l3.config_missing` shows `NotConfiguredMessage`; other failures show `L3 configuration error (<code>): <message>` or the native runtime error); no consent is requested and no service/TUN is started.
- **Provisioning**: the files must be placed into the app-private directory by device tooling or a future provisioning flow; there is no UI import and no Android Keystore store reference yet.

## VPN service, real L3 adapter and fd path

```text
UI Start VPN
  -> MainActivity.RequestVpnStart()
       TsubasaVpnHost.Client is null -> status Starting (Loading L3 configuration...) -> AndroidL3ClientRuntime.ReloadAsync()
         invalid/missing config or failed native runtime gate -> status Error, stop (no consent, no service, no TUN)
         valid -> RequestVpnStartCore()
       Client installed -> VpnService.Prepare() consent -> onActivityResult OK -> StartForegroundService(ActionStart)
  -> TsubasaVpnService (foreground service type specialUse; controller uses VpnReconnectPolicy.AndroidDefault)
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
                  AndroidTunBinder.Establish(this, lease, TsubasaVpnHost.CapturePlan, "Tsubasa Sharp")
                    VpnTunnelPlan.Create(lease, capturePlan, sessionName)
                      capture full: lease must be IPv4+IPv6; routes 0.0.0.0/0 + ::/0; DNS placeholder
                      capture split: lease families must match route families; only listed routes; no DNS server
                    VpnService.Builder: SetSession, SetMtu(accepted MTU), AddAddress IPv4 /32 and IPv6 /128 when captured,
                      AddRoute for each plan route, AddDnsServer only when ConfigureDnsServer,
                      SetBlocking(true), AddDisallowedApplication(PackageName)
                    Establish() -> null throws; DetachFd() -> PosixTunDevice(fd, "tun0", plan.Mtu)
                  returns device -> deferred.Bind(device)   // throws before CONFIRM on any failure
              real session sends CONFIRM -> CONFIRMED -> Active -> starts TUN read/write pumps on the bound device
       success -> adapter Running, controller status Running, notification updated
       initial failure -> adapter disposes session + bound TUN and publishes Faulted; controller calls client.StopAsync,
                          status Error, stops foreground, StopService(latest start id); no reconnect on initial failure
       unexpected session termination while Running -> adapter observes Closed, disposes session + TUN, publishes Faulted;
                          controller runs the bounded reconnect policy (or fail-closed cleanup when disabled)
UI Stop VPN / notification Stop action -> StartService/PendingIntent ActionStop with new latest startId=N
  -> TsubasaVpnService.OnStartCommand passes N to VpnServiceController.StopAsync(N, "Stopped by user.", true)
       records N as the latest delivered start id before any state change; cancels the in-flight start/reconnect token
       synchronously, then queued cleanup: client.StopAsync (BYE, session dispose, TUN fd dispose), status Stopped,
       stops foreground, StopSelf(N) (accepted because N is Android's latest start id)
OnRevoke -> lifecycle stop without a newly delivered id: keeps the latest recorded id for StopSelf(id), or calls
            StopSelf() (no id) when no OnStartCommand id was ever delivered
OnDestroy -> same cancellation and cleanup path without StopService
```

Details:

- `L3QuicTunClient` accepts `L3QuicClientOptions` or a `Func<L3QuicClientOptions>` factory (Android installs `() => configuration.ClientOptions`). Each `StartAsync` creates a fresh real `L3QuicClientSession` with a `DeferredTunDevice` placeholder and a `beforeConfirm` hook that calls the platform `establishTun` callback and binds the returned device before CONFIRM. If the callback throws, returns null, binding fails, CONFIRM/start fails, or the session activates without a bound TUN, the adapter disposes the session/device, publishes `Faulted`, and rethrows. `StopAsync` sends BYE via `CloseAsync`, disposes the session and then the TUN device; `DisposeAsync` is idempotent; a session `Closed` completion while Running is treated as a fault, cleaned up and published as `Faulted`. `StopAsync`/`DisposeAsync` cancel the active start CTS (and bump a stop epoch) before waiting for the adapter gate, so an in-flight `StartAsync` is cancelled promptly; a start that returns success after Stop was requested is converted to cancellation, disposes session/TUN and publishes `Stopped` with `Tunnel start was cancelled.`
- `DeferredTunDevice` implements the real `TsubasaSharp.L3.IL3TunDevice`. Before `Bind` it reports name `tun-pending`, MTU `0`, and throws `InvalidOperationException` on read/write rather than pretending to carry traffic. `Bind` is single-use; `DisposeAsync` is idempotent and disposes the bound device once.
- `VpnRoute`/`VpnCapturePlan`/`VpnTunnelPlan` are built from the real `L3LeaseSnapshot`. Canonical CIDR parsing rejects host bits, non-canonical forms and IPv4-mapped IPv6. Full capture requires a dual-stack lease and uses `/32` IPv4 and `/128` IPv6 interface prefixes plus default routes; split capture uses the configured non-default routes and the matching lease families only. IPs come from the accepted offer; MTU is 1280..1500 and passed to both builder and `PosixTunDevice`. Full-capture DNS is `192.0.2.53` (RFC 5737 documentation address) routed into the tunnel where L3 server policy drops special destinations, so DNS fails closed and never falls back to an underlying resolver; split capture adds no DNS server. The L3 stack has no DNS proxy.
- `PosixTunDevice` implements `TsubasaSharp.L3.IL3TunDevice` (`Name`, `Mtu`, `ReadPacketAsync`, `WritePacketAsync`, `IAsyncDisposable`) over an owned POSIX fd using libc `poll`/`read`/`write`/`close`. Reads poll in 100 ms slices and honor cancellation; `EINTR`/`EAGAIN` are handled; disposal closes the fd once. It compiles for Android/Linux; it has **not** been executed on Android or against a real Linux TUN device in this slice (the native-gated tests use host loopback/fake TUN devices).
- `AddDisallowedApplication(service.PackageName!)` excludes the whole app from the VPN so the in-process MsQuic QUIC relay UDP socket bypasses the TUN and cannot loop into a default route. MsQuic does not expose its socket fd for `VpnService.protect()`, so self-exclusion is the chosen mechanism; it must be verified on a real device/emulator with the real adapter before shipping.
- `TsubasaVpnHost` is the process-local seam between UI, service and client. It atomically holds the nullable client, the installed `VpnCapturePlan` and the owned `MobileL3ClientConfiguration` (trust anchors). `AndroidL3ClientRuntime.ReloadAsync` installs a client only after config/native preflight succeeds; `null` is the explicit unconfigured fail-closed state. `SetClient` remains for simple hosts/tests (full capture). There is no mobile-only JSON schema and no fake direct fallback.
- `AndroidL3ClientRuntime` holds a gate around reload, returns early if a client is already installed (never swapping configuration under a running service), and publishes safe diagnostics on every failure. `AndroidTunBinder` is isolated behind `TsubasaVpnHost.CapturePlan` and passes capture flags/routes/DNS to `VpnService.Builder`.
- `VpnServiceController` (in `TsubasaSharp.Mobile.Core`, platform boundary `IVpnServicePlatform`) owns the foreground service lifecycle. It holds a short lock only for state, foreground and start-id bookkeeping; client operations are serialized on a tail queue and the controller never holds a lock across the L3 handshake. `StartAsync(int startId)` records the latest start id for every ActionStart command and coalesces duplicates while Starting/Running/Stopping, re-asserting the foreground notification with the current text so a duplicate never resets a running tunnel to Starting. `StopAsync(int startId, reason, stopService)` handles every ActionStop delivered to `OnStartCommand` (UI Stop and notification Stop use `StartService`/`PendingIntent.GetService`, which deliver ActionStop with a new latest start id): it records that id under the lock before any state change, then cancels the in-flight start/reconnect token synchronously and runs queued cleanup. A fresh ActionStop with no prior start also records its id and stops with `StopSelf(N)`. Lifecycle callbacks without a newly delivered start id (`OnRevoke`, `OnDestroy`) keep the latest recorded id and call `StopSelf()` (no id) on explicit revoke when no OnStartCommand id was ever delivered; `OnDestroy` does not call StopSelf. Every failure/fault/Stop path calls `StopService` with the latest delivered start id when known, or the no-id fallback. `StopAsync` cancels the in-flight token synchronously before queued cleanup runs, so Stop/revoke/destroy cancel a stalled handshake or reconnect promptly; a late success cannot transition to Running. Runtime `Faulted` events from the adapter schedule cleanup/reconnect asynchronously because the adapter publishes them while holding its gate. `TsubasaVpnService` supplies only Android operations (notification/foreground, `StopSelf(startId)`/`StopSelf()`, status publication and capture-aware `AndroidTunBinder` TUN establishment).
- `POST_NOTIFICATIONS` is declared in the manifest but the runtime permission request (Android 13+) is not implemented yet.

## Reconnect policy

- `VpnReconnectPolicy` is disabled by default (`MaxAttempts = 0`) so a controller constructed with the original constructor keeps fail-closed runtime-fault cleanup. `TsubasaVpnService` opts into `VpnReconnectPolicy.AndroidDefault`: `MaxAttempts = 3`, exponential backoff `1s`, `2s`, `4s`, capped at `15s`; `Validate()` bounds attempts to 0..10, initial delay to `(0, 1m]`, max delay to `[initial, 10m]`.
- Only an unexpected `Faulted` event while Running starts reconnect. Initial start failures (bad config, handshake/auth failure, TUN establishment failure) remain immediately fail-closed with `Error`, `StopForeground` and `StopSelf(latest start id)`; they never auto-retry.
- On a runtime fault the controller stops the old client, publishes `Starting` with `Reconnecting the L3 tunnel after a fault (attempt n/N): <message>` and updates the notification (`Reconnecting Tsubasa VPN…`), waits the backoff, then calls the same `L3QuicTunClient.StartAsync(EstablishTun, token)` (fresh session and fresh TUN from beforeConfirm). Success returns to `Running` and `RunningNotification`. Exhausting all attempts publishes `Error` with `L3 tunnel terminated after N reconnect attempt(s): <last message>`, removes the foreground notification and stops with the latest delivered start id. Duplicate ActionStart commands during reconnect coalesce without starting a second session.
- Stop, ActionStop (UI or notification), revoke and destroy set `Stopping`/cancel the shared run token synchronously; an in-flight backoff or retry handshake observes cancellation and returns so the queued Stop cleanup owns final `Stopped` publication, foreground removal and stop id. Late retry success after Stop cannot transition to Running.
- The Android service creates its controller with `VpnReconnectPolicy.AndroidDefault`; all other callers (tests, future hosts) get the disabled policy unless they opt in explicitly.

## Build evidence (mobile L3 wiring slice)

- `dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release`: **106 passed, 0 failed, 4 skipped** (the four real MsQuic tests are skipped without the env gate). With `TSUBASHARP_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=tmp/host-staged/msquic.dll` (win-x64 staged via `stage-msquic.py --rid win-x64 --out-dir tmp/host-staged`): **110 passed, 0 failed, 0 skipped**. Managed coverage now includes capture/route plan semantics, configuration/trust-root/credential security and diagnostics, relay resolution (IPv4 preferred, IPv6, mapped unwrap, any/broadcast/multicast/unresolvable rejection), split/full capture mapping, controller duplicate-start/stop-during-handshake/start-id regressions, and reconnect success/exhaustion/backoff cancellation/handshake cancellation/duplicate start. Native-gated coverage includes the two existing adapter loopback tests plus two new loader-to-session tests: a real `L3QuicServer` on loopback receives a session configured from `client.json` + `trust-roots.pem` + `secrets/l3-token.txt` (full capture, Reserved lease observed with server reserved=1/active=0 during callback, plan MTU 1400 and default routes, Running, lease released/TUN closed on Stop) and rejects a wrong file token before any TUN callback.
- An earlier direct Android app Release project build (`dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`) also passed with **0 warnings, 0 errors** (2:38.67) and produced an APK with 419 entries, the same pinned `libmsquic.so` hashes, no `libssl`/`libcrypto`, valid v2/v3 signatures, `zipalign -c -P 16 4` exit 0 and the same badging. It was superseded by the final solution build below after the final privacy-only loader refactor (ternary to switch expression in `MobileL3ConfigurationLoader`); the earlier artifacts' size/hash values are intentionally not carried forward.
- `dotnet build TsubasaSharp.Mobile.slnx -c Release ...` on the final source: **0 warnings, 0 errors** (2:07.14). The final artifacts are `to.aloen.tsubasasharp-Signed.apk` 79,109,384 bytes (SHA-256 `4b6d33bf83574b067733b6a7a0dec5880d45cbc24bc04e8e2ecebd9c45ce54b8`) and signed AAB 79,001,305 bytes (SHA-256 `bb828e46180777ae58fdab25d4859e6f5a72ee62e5f0dcda741473fb80716f6c`); the final APK has 419 entries, both pinned `libmsquic.so` hashes (`lib/arm64-v8a/libmsquic.so` 6,065,056 bytes, SHA-256 `808c8902426a819b436741804a2000c774fcab8daea750937aadc53b3b1ef3cf`; `lib/x86_64/libmsquic.so` 6,464,912 bytes, SHA-256 `ea0106cf13812df679c3e5a1cccf8dfef9a2f5e02c19754bdbd38f4a5c11d53f`) matching `native/msquic/manifest.json`, no `libssl`/`libcrypto` entries, valid v2/v3 signatures (debug keystore), `zipalign -c -P 16 4` exit 0 and badging package `to.aloen.tsubasasharp`, `minSdkVersion:'26'`, `targetSdkVersion:'37'`. The solution build emits some shared dependencies into their `bin/Debug` paths (existing solution configuration quirk).
- Generated manifest: `minSdkVersion 26`, `targetSdkVersion 37`, package `to.aloen.tsubasasharp`, versionName `1.0.0`; permissions `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`; `<application android:allowBackup="false">`; launcher `MainActivity` (exported, `@style/MyTheme.NoActionBar`); service `to.aloen.tsubasasharp.TsubasaVpnService` with `android:exported="false"`, `android:foregroundServiceType="specialUse"`, `android:permission="android.permission.BIND_VPN_SERVICE"`, the `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data and the `android.net.VpnService` intent filter.
- Android MsQuic supply (static checks only): `stage-msquic.py --check-manifest` lists `android-arm64` and `android-x64` as `source-build` entries. Both stripped libraries were built from the pinned MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` sources and staged after manifest verification; omitting `--archive` fails closed. Native build verification (both ABIs): ELF64 DYN AArch64 / x86-64; SONAME `libmsquic.so`; `DT_NEEDED` only `libdl.so`, `libm.so`, `libc.so` (OpenSSL statically linked); every LOAD segment `Align 0x4000` (16 KB); only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` exported defined symbols; no `EVP_*`/`OPENSSL_*` exports. A second full build from a different workspace directory reproduced both stripped byte sizes and SHA-256 hashes exactly. `verify-android-msquic.py` rejects a mismatched hash, an embedded host path or missing staging, and staging with a wrong `--archive` hash fails without writing an output file. See [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64).
- Historical CI evidence (pre-L3-wiring): GitHub Actions run 52703543177 (head `b6e9468c`) passed all 10 jobs, including the native `android-build` job 163108625934 (Linux pinned-source build matching both manifest pins, 64 passed/2 skipped managed tests, 66 passed/0 failed/0 skipped native-gated tests, Release build, APK signature/alignment/badging and both manifest-pin checks); privacy gate run 52703543296 succeeded. The earlier run 52685677953 (head `f84e7be1`) is retained as historical pre-native managed-scaffold evidence. These runs predate this slice's configuration loader, capture-aware TUN plan and reconnect policy; the current branch has not yet been observed in GitHub Actions.
- Not verified on Android: installing/launching the APK, native `libmsquic.so` load from the APK and the 2.6.5 runtime gate on Android, UI rendering, VPN consent dialog, foreground service/notification behaviour, `VpnService.Builder.establish()`, POSIX TUN reads/writes, real L3 TLS/ALPN/TS1Q negotiation on Android, reconnect on a real network fault, and app self-exclusion under an installed default route. No emulator package, system image or connected device is available (`adb devices` empty; firmware virtualization disabled).

## Build integration notes

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool` (an `Exe` project used as a library via `InternalsVisibleTo`) triggered `NETSDK1150` and then `NETSDK1047`. `TsubasaSharp.RuleSets.Tool.csproj` declares `<IsRidAgnostic>true</IsRidAgnostic>` and `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` with an explanatory comment; `RuleSets.Tool.Tests` and `RuleSets.Feed.Tests` were rerun in the native-supply slice.
- `TsubasaSharp.Auth` carries an ASP.NET Core shared-framework reference for its server-side handlers; it flows transitively into the Android app, which has no `Microsoft.AspNetCore.App` runtime pack (`NETSDK1082`). `TsubasaSharp.Mobile.Android.csproj` removes that transitive `FrameworkReference` in `RemoveServerFrameworkReference`; no mobile path uses ASP.NET Core types. `TsubasaSharp.Mobile.Core` references `TsubasaSharp.Config`, `TsubasaSharp.L3` and `TsubasaSharp.L3.Quic` (which brings MsQuic, MsQuic.Hosting and Auth transitively).
- Release APK/AAB is signed with the auto-generated debug keystore. Configure a release keystore before distribution.

## MsQuic 2.6.5 OpenSSL on Android: pinned native supply and remaining blockers

`native/msquic/manifest.json` pins `android-arm64` and `android-x64` as `source-build` artifacts; the binaries are not committed. Each entry pins the stripped `libmsquic.so` size/SHA-256 plus the pinned MsQuic/OpenSSL sources, NDK/CMake versions, API level, `scripts/ci/build-msquic-android.sh` and `scripts/ci/verify-android-msquic.py`; the full recipe is in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64). `stage-msquic.py --fetch-android-sources` downloads and verifies both source tarballs; `--archive <built file>` verifies a built file against the manifest before staging, and omitting it fails closed.

- **Build**: MsQuic `v2.6.5` (commit `a184457bfdc955bf06591583e8b95e0c84267bcb`), OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` (`3.5.8-dev`), NDK `27.2.12479018`, CMake `3.31.6`, `ANDROID_PLATFORM=android-26`, static `-fPIC` OpenSSL linked into `libmsquic.so`, `-Wl,-z,max-page-size=16384`, `-Wl,--build-id=none`, `llvm-strip --strip-unneeded --remove-section=.comment`. The build is path-normalized: `-ffile-prefix-map=<msquic-source>=/src/msquic-2.6.5`, OpenSSL configured with the fixed synthetic `/tsubasasharp/openssl` prefix (not installed; generated headers merged over the source headers), and `SOURCE_DATE_EPOCH=1735689600` fixes OpenSSL's `built on:` metadata. Host-specific OpenSSL clang probe flags (`-Wa,--noexecstack`, `-Qunused-arguments`) are removed from the generated Makefile on Unix so both hosts compile with the same flags and regenerate the same `buildinfo.h`; the `.comment` section is removed at strip time so NDK clang-driver identification strings do not differ by build host. Script metadata and rationale are in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64).
- **API 26 workaround**: `src/platform/selfsign_openssl.c` uses `glob`/`globfree`, which Bionic declares/exports only from API 28. The build compiles those two calls out with `-Dglob(...)=1 -Dglobfree(...)=((void)0)`; no MsQuic source is modified. Client use does not self-sign; server self-signing on Android API < 28 is unsupported until upstream guards it or minSdk becomes 28.
- **Static verification**: `scripts/ci/verify-android-msquic.py` rechecks the manifest pins and embedded-path absence (no work/SDK host path) and asserts both ABIs are ELF64 DYN (AArch64 / x86-64), SONAME `libmsquic.so`, `NEEDED` only `libdl.so`, `libm.so`, `libc.so`; every LOAD segment aligned to `0x4000` (16 KB); only `MsQuicOpenVersion@@msquic` and `MsQuicClose@@msquic` exported defined symbols, with no `EVP_*`/`OPENSSL_*` exports.
- **Packaging**: `TsubasaSharp.Mobile.Android.csproj` adds optional `AndroidNativeLibrary` items for `tmp/native-staged/android/arm64-v8a/libmsquic.so` and `.../x86_64/libmsquic.so` (override `MsQuicAndroidNativeDir`). With both staged, the Release APK contains both entries with hashes matching the manifest and passes `zipalign -c -P 16 4` and APK Signature Scheme v2/v3 verification; the `android-build` CI step additionally asserts both APK entries against the manifest pins.
- **Loader**: `MsQuicApi.GetLibraryCandidates` has an explicit Android branch that probes only `libmsquic.so` (no versioned `libmsquic.so.2`, which is not packaged); `TryLoadLibrary` passes `OperatingSystem.IsAndroid()`. Unit tests in `tests/TsubasaSharp.MsQuic.Tests/MsQuicAndroidLoaderTests.cs` pin the Android and Linux candidate lists. `MsQuicHostRuntime` still requires exactly 2.6.5 OpenSSL and rejects Schannel; Android calls it as a preflight before installing a client.

Remaining blockers / not verified:

1. **No Android runtime verification**: no device or emulator is available (`adb devices` empty; firmware virtualization disabled). Loading `libmsquic.so` from the APK native library directory, `MsQuicOpenVersion`/API table open, the 2.6.5 runtime gate, a QUIC/TLS/ALPN/TS1Q handshake, `VpnService.Builder.establish()`, POSIX TUN reads/writes, VPN consent/foreground notifications, runtime-fault reconnect and app self-exclusion on a real Android VPN are unverified. The Windows-host native loopback tests validate the loader/session/adapter against the real reviewed session but are not Android runtime evidence.
2. **Provisioning and credential storage**: configuration is read from app-private `files/l3/` and must be provisioned by device tooling or a future flow; there is no UI import/file picker, no Android Keystore-backed credential store (`SecretReferenceKind.Store` is rejected fail-closed), and custom environment variables are usually unavailable to Android apps, so file credentials under `files/l3/secrets/` are the expected provisioning path today. No mobile-only JSON schema is introduced and no fake fallback exists.
3. **Real gateway/DNS/UDP data path**: the Android client speaks QUIC-L3/1 to an L3 server and can now be configured from the shared document, but DNS interception is not implemented in the L3 stack. Full capture uses the fail-closed in-tunnel documentation DNS placeholder; split capture leaves system DNS untouched. The Linux L3 gateway backend in `TsubasaSharp.L3.Hosts` (M2-L) is not wired into Android, and no on-device end-to-end tunnel against a reachable server/gateway has been run; Windows/macOS gateway backends remain incomplete.
4. **No device/emulator CI**: the native `android-build` job is automated and previously passed on GitHub Actions in run 52703543177 (head `b6e9468c`, before this slice): Linux NDK/CMake provisioning, pinned-source build/stage matching both manifest pins, 64 passed/2 skipped managed tests, 66 passed/0 skipped native-gated tests, APK pin checks; privacy gate run 52703543296 also passed. This slice's managed/native host tests and local builds are listed above; the workflow has not been observed on this commit, and there is no emulator/device CI job. The Windows Git Bash Perl workaround in PROVENANCE is host-only; Linux CI installs `liblocale-maketext-simple-perl` when missing.
5. **Licence notices**: MsQuic (MIT) and OpenSSL (Apache-2.0) notices are pinned under `native/msquic/`, but no licence-notice file or screen is bundled in the APK yet.
6. **Route exclusion**: the QUIC relay UDP socket must not be captured by the VPN. This slice self-excludes the whole app via `VpnService.Builder.AddDisallowedApplication(packageName)` because MsQuic does not expose the socket fd for `VpnService.protect()`. Verify with the real client on-device that the relay reaches the server while a default route is installed.
7. **Notification permission**: `POST_NOTIFICATIONS` runtime request (Android 13+) and release signing remain to be implemented.

## Next actionable slice

1. Run a real-device/emulator integration pass: provision `files/l3/client.json`, `trust-roots.pem` and `secrets/<name>` (debug tooling), install the APK, verify libmsquic.so load + 2.6.5 OpenSSL gate, UI, VPN consent, foreground notification, `Builder.establish()`, full/split routes and DNS behaviour, POSIX TUN I/O, Stop/revoke/fault/reconnect, notification Stop action and self-exclusion against a reachable L3 server/gateway.
2. Add a secure provisioning/credential flow (Android Keystore-backed store or shared settings import), expose configuration diagnostics/status in the shell, and implement the Android 13+ notification permission request.
3. Add an emulator/device CI job (API 26 and API 34-37 images where available) and run this branch's `android-build` workflow; configure release signing and bundle MsQuic/OpenSSL licence notices; port the remaining shared pages to Android views.

---

**English** | [简体中文](../zh-CN/android-client.md)
