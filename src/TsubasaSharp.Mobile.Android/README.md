# TsubasaSharp.Mobile.Android

Avalonia.Android 12.2.2 single-view shell for Tsubasa Sharp, reusing `TsubasaSharp.Desktop.Core` view models through `DesktopShellServices.CreateLocal` with an Android UI dispatcher.

- `MainActivity` hosts the Avalonia activity, requests VPN consent (`VpnService.Prepare`) and starts `TsubasaVpnService` with `StartForegroundService`.
- `Platforms/Android/TsubasaVpnService.cs` is a `specialUse` foreground service. It calls `IL3TunClient.StartAsync(EstablishTun, token)`; `EstablishTun` is the beforeConfirm callback that calls `AndroidTunBinder.Establish`, runs `VpnService.Builder.establish()` and wraps the detached fd in `PosixTunDevice`.
- `Platforms/Android/TsubasaVpnHost.cs` holds the process-local client and status. The only client in this build is `UnavailableL3TunClient`, so starting the VPN fails closed without creating a TUN.
- No shared `TsubasaSharp.L3.Quic` client is referenced yet and no Android MsQuic/OpenSSL native library is packaged.

See [docs/en/android-client.md](../../docs/en/android-client.md) (and [docs/zh-CN/android-client.md](../../docs/zh-CN/android-client.md)) for toolchain versions, build commands, verified APK/manifest evidence, MsQuic NDK requirements and next steps.
