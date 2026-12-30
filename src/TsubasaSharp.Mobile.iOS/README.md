# TsubasaSharp.Mobile.iOS

Avalonia.iOS 12.2.2 shell for Tsubasa Sharp. `App` reuses `DesktopShellServices.CreateLocal`, the shared `MainWindowViewModel` and `AppLocalizer` through `IosShellViewModel`/`IosShellView`. `AppDelegate` is the iOS entry point.

## VPN status

The app contains a real `NEPacketTunnelProvider` extension project (`TsubasaSharp.Mobile.iOS.Tunnel`, embedded under `PlugIns`). The app-side `TsubasaVpnHost` has no `IIosVpnController` configured yet: pressing Start records the explicit fail-closed status and does not request a tunnel. Shared L3 server settings and a `NETunnelProviderManager` controller are not wired yet.

## Build (macOS with Xcode required for packaging)

```bash
dotnet workload install ios
dotnet build src/TsubasaSharp.Mobile.iOS/TsubasaSharp.Mobile.iOS.csproj -c Release -p:RuntimeIdentifier=iossimulator-arm64
```

The simulator build is unsigned: `EnableCodeSigning=false` is required in the CI command (see `.github/workflows/ci.yml`). Simulator builds do not provision Network Extensions or verify packet-tunnel runtime. Device runs require an Apple Developer account, App IDs with Network Extensions, provisioning profiles and signing; no Team IDs, certificates or secrets belong in this repository. See the bilingual iOS client documentation for the verified CI boundary.
