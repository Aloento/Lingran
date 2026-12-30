# TsubasaSharp.Mobile.iOS

Avalonia.iOS 12.2.2 shell for Tsubasa Sharp. `App` reuses `DesktopShellServices.CreateLocal`, the shared `MainWindowViewModel` and `AppLocalizer` through `IosShellViewModel`/`IosShellView`. `AppDelegate` is the iOS entry point.

## VPN status

The app contains a real `NEPacketTunnelProvider` extension project (`TsubasaSharp.Mobile.iOS.Tunnel`, embedded under `PlugIns`). `TsubasaVpnHost` defaults to `IosVpnProviderController`, which validates the shared App Group configuration and starts/stops the extension through `NETunnelProviderManager`/`NETunnelProviderSession`. The extension loads the same operator-supplied profile, trust roots and credential files from the `group.to.aloen.tsubasasharp` container, builds the real `L3QuicTunClient`/`L3QuicClientSession` and bridges `NEPacketTunnelFlow` packets through the shared `IL3TunClient` contract. Missing or invalid configuration fails closed before any tunnel request or fake success; no server settings, Team IDs, certificates or secrets are committed.

The extension statically links the pinned iOS MsQuic/OpenSSL archive built by `scripts/ci/build-msquic-ios.sh` (CI uploads it as a build artifact and passes `-p:MsQuicIosLibrary=<absolute path to libmsquic.a>`; no binary is committed). This path is compile/CI-build verified only: it has not been signed, provisioned, launched or exercised on a device or simulator.

## Build (macOS with Xcode required for packaging)

```bash
dotnet workload install ios
bash scripts/ci/build-msquic-ios.sh
dotnet build src/TsubasaSharp.Mobile.iOS/TsubasaSharp.Mobile.iOS.csproj -c Release \
  -p:RuntimeIdentifier=iossimulator-arm64 -p:EnableCodeSigning=false \
  -p:MsQuicIosLibrary="$PWD/tmp/native-staged/ios/iossimulator-arm64/libmsquic.a"
```

The simulator build is unsigned and needs no Apple signing identity, though the embedded NetworkExtension still cannot be provisioned or runtime-verified that way (see `.github/workflows/ci.yml`). The extension will fail closed at runtime until the operator writes the App Group files described in the bilingual iOS client documentation. Device runs require an Apple Developer account, App IDs with Network Extensions and App Groups, provisioning profiles and signing; simulator packet-tunnel behavior is not verified.