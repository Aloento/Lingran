# TsubasaSharp.Mobile.Android

Avalonia.Android 12.2.2 single-view shell for Tsubasa Sharp, reusing `TsubasaSharp.Desktop.Core` view models through `DesktopShellServices.CreateLocal` with an Android UI dispatcher.

- `MainActivity` hosts the Avalonia activity, requests VPN consent (`VpnService.Prepare`) and starts `TsubasaVpnService` with `StartForegroundService`.
- `Platforms/Android/TsubasaVpnService.cs` is a `specialUse` foreground service. It calls `IL3TunClient.StartAsync(EstablishTun, token)`; `EstablishTun` is the beforeConfirm callback that calls `AndroidTunBinder.Establish`, runs `VpnService.Builder.establish()` and wraps the detached fd in `PosixTunDevice`.
- `Platforms/Android/TsubasaVpnHost.cs` holds the process-local client and status. The only client in this build is `UnavailableL3TunClient`, so starting the VPN fails closed without creating a TUN.
- No shared `TsubasaSharp.L3.Quic` client is referenced yet, so the VPN still fails closed with `UnavailableL3TunClient`.
- Android MsQuic 2.6.5 OpenSSL (`libmsquic.so`, static OpenSSL, 16 KB-aligned) is not committed. Build it from the pinned recipe in [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build) and stage it into `tmp/native-staged/android/<abi>/` (or pass `-p:MsQuicAndroidNativeDir=<dir>`); the project then adds it as an `AndroidNativeLibrary` for `arm64-v8a`/`x86_64`.

See [docs/en/android-client.md](../../docs/en/android-client.md) (and [docs/zh-CN/android-client.md](../../docs/zh-CN/android-client.md)) for toolchain versions, build commands, verified APK/manifest evidence, Android MsQuic supply status and next steps.
