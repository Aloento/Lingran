# iOS client foundation

**English** | [简体中文](../zh-CN/ios-client.md) · [Documentation index](index.md)

> [!IMPORTANT]
> This is a **foundation scaffold**, not a finished iOS VPN client. The unsigned simulator app builds in CI and the managed planning/lifecycle tests pass, but the packet tunnel has not run on a device, is not signed or provisioned, and does not yet have shared L3 server configuration. Do not treat this page as evidence that Tsubasa-Sharp v1.0.0 or an iOS VPN is complete. See [Status and limits](status.md).

## What is in the branch

| Layer | Project | What it does |
| :--- | :--- | :--- |
| Pure C# planning and lifecycle | `src/TsubasaSharp.Mobile.iOS.Core` (`net11.0`) | `IosTunnelPlan` derives the NetworkExtension settings from the negotiated L3 OFFER; `IosIpv4Mask` and `IosPacketProtocol` handle IPv4 masks and Darwin address-family numbers; `IosTunnelSession`/`IIosTunnelPlatform` implement start, stop, reassert, fault cleanup and generation ownership. |
| NetworkExtension packet-tunnel extension | `src/TsubasaSharp.Mobile.iOS.Tunnel` (`net11.0-ios`, `OutputType=Library`, `IsAppExtension=true`) | `PacketTunnelFlowDevice` implements `IL3TunDevice` over `NEPacketTunnelFlow`; `NetworkExtensionTunnelPlatform` builds and applies `NEPacketTunnelNetworkSettings`; `TsubasaTunnelProvider : NEPacketTunnelProvider` drives the session with the shared `L3QuicTunClient`. |
| Avalonia.iOS shell | `src/TsubasaSharp.Mobile.iOS` (`net11.0-ios`, `Avalonia.iOS` 12.2.2) | `AppDelegate : AvaloniaAppDelegate<App>` starts the app; `App` calls `DesktopShellServices.CreateLocal(...)` with `IosUiDispatcher` and the shared `MainWindowViewModel`; `IosShellViewModel`/`IosShellView` add iOS VPN labels and presentation over the shared shell. |
| Managed tests | `tests/TsubasaSharp.Mobile.iOS.Tests` (`net11.0`) | 37 xUnit tests for plans, validation, protocol numbers and lifecycle/state ownership without NetworkExtension runtime. |

Both `TsubasaSharp.Mobile.iOS` and its `TsubasaSharp.Mobile.iOS.Tunnel` extension are listed in `TsubasaSharp.Mobile.slnx`; the app references the extension with `IsAppExtension=true`, and the SDK embeds its `.appex` under the app's `PlugIns` directory. The app and extension bundle identifiers are `to.aloen.tsubasasharp` and `to.aloen.tsubasasharp.tunnel`.

## Tunnel plan from the real L3 offer

- The extension uses the shared `IL3TunClient`/`IL3TunDevice` contract. It never reuses `PosixTunDevice`: iOS exposes no raw TUN file descriptor. `L3QuicTunClient` calls the platform's establish callback with the validated `L3LeaseSnapshot` while the lease is still Reserved, before CONFIRM.
- IPv4 is required; an IPv6-only or invalid address-family offer is rejected before CONFIRM. The IPv4 local interface address is installed as /32.
- IPv6 is always captured. When the offer includes IPv6, its unicast address is installed as /128; otherwise a local-only blackhole ULA is assigned so IPv6 traffic cannot leak outside the tunnel.
- Included routes for NetworkExtension are `0.0.0.0/0` and `::/0`. MTU strictly follows the negotiated offer and must be within the L3 1280–1500 range.
- DNS uses an RFC 5737 documentation placeholder captured by the default route and dropped by the L3 policy (fail-closed; there is no DNS proxy yet). `TunnelRemoteAddress` is an RFC 5737 virtual label required by the API, not a real gateway. `Validate()` rejects unsafe route, prefix, family, MTU, DNS and IPv6-leak overrides.

## Packet flow and lifecycle

- `PacketTunnelFlowDevice.ReadPacketAsync` returns exactly one complete packet (or 0 when closed). A single outstanding `NEPacketTunnelFlow.ReadPackets` callback feeds a Channel; packets larger than the caller's buffer are rejected rather than truncated. Callback protocol numbers (Darwin `AF_INET=2`, `AF_INET6=30`) must match the IP header version.
- `WritePacketAsync` validates the IP header, serializes writes, converts to NSData and calls `WritePackets`; a `false` return becomes an `IOException`, never a silent success. There is no native cancel for `ReadPackets`; disposal completes the queue, releases the pump and ignores late callbacks.
- `StartTunnel` creates a session and, in the background, waits for `StartAsync`. The session applies `SetTunnelNetworkSettings` and waits for its completion callback before creating the flow device and returning it before CONFIRM. With no configured client factory it throws `NotConfiguredMessage`; the provider calls `completionHandler` with an `NSError`, never with nil, and installs no routes.
- `StopTunnel` stops the shared client, clears settings with `SetTunnelNetworkSettings(nil)`, resets `Reasserting`, disposes the session and only then calls the stop completion handler. An in-flight start is cancelled synchronously and its generation cannot publish Running afterward; an abandoned start completing late cannot clear a newer tunnel's settings (covered by a regression test).
- `ReassertAsync` is accepted only for a Running session with an applied plan: it sets `Reasserting`, re-applies the same plan, then clears the flag; stop supersedes it and failure tears down. Path-change monitoring and automatic reassert triggers are **not** implemented; the provider currently exposes reassert through the `"reassert"` app message and its `ReassertAsync` method.
- `HandleAppMessage` also accepts `"status"`. It is a small control channel, not a configuration or secret channel.

## Fail-closed configuration boundary

The extension starts with `TsubasaTunnelProvider.ConfigureClientFactory == null`, so it cannot establish a tunnel. Wiring shared L3 server settings (endpoint, server name, trust roots, bearer token, offered families), the iOS native MsQuic runtime and a real `NETunnelProviderManager` controller in the app is still future work. The app-side `TsubasaVpnHost` has no `IIosVpnController` by default: pressing Start shows an explicit fail-closed status and sends no NetworkExtension request. No Team IDs, certificates, keys or fabricated server settings are committed.

## Verified evidence (2026-12-30)

- **Local Windows .NET 11.0.101 with iOS workload 27.3.11109**: `dotnet test tests/TsubasaSharp.Mobile.iOS.Tests/TsubasaSharp.Mobile.iOS.Tests.csproj -c Release` passed **37 of 37** (0 failed, 0 skipped). The app and extension passed `dotnet build ... -t:Compile -p:RuntimeIdentifier=iossimulator-arm64` with 0 warnings and 0 errors. A plain Windows build returns exit 0 but skips Xcode native link/packaging, so it is not bundle evidence.
- **GitHub Actions `ios-build` job passed** in CI run [52701458120](https://github.com/Aloento/Tsubasa-Sharp/actions/runs/52701458120) (job [163101950791](https://github.com/Aloento/Tsubasa-Sharp/actions/jobs/163101950791)), commit `4ca80cb3`, on the GitHub-hosted `xcode-27` runner with **Xcode 27.3** selected.
- The job ran the same **37/37** managed tests, then built the app and extension with `dotnet build src/TsubasaSharp.Mobile.iOS/TsubasaSharp.Mobile.iOS.csproj -c Release -p:RuntimeIdentifier=iossimulator-arm64 -p:EnableCodeSigning=false`. Result: **Build succeeded, 0 errors, 12 warnings**; all 12 warnings are from the transitive `TsubasaSharp.RuleSets.Tool` host apphost/runtimeconfig/deps files not being copied into the app bundle. The build took about 8 minutes.
- A verification step asserted the `.app` bundle, the embedded `PlugIns/TsubasaSharp.Mobile.iOS.Tunnel.appex`, both `Info.plist` bundle identifiers and the extension point `com.apple.networkextension.tunnel-provider`. The artifact is an **unsigned simulator build**; it was not installed or launched.
- **Toolchain findings**: `macos-latest` currently provides Xcode 26.6, while workload 27.3.11109 requires Xcode 27.3; `xcode-27` includes 27.3 but selected 27.1 until the job ran `xcode-select`. The iOS 27 SDK expects `UIApplicationSceneManifest` (MT7199); Avalonia.iOS 12.2.2 provides its scene delegate dynamically, so the app manifest declares a single scene without a statically named configuration. The simulator build otherwise attempted to look up an Apple signing key, so CI explicitly sets `EnableCodeSigning=false`; device/archive builds still need real signing.
- The `android-build` job builds the Android project directly instead of the whole mobile solution, because the mobile solution now also contains the iOS app and extension. Repository checks on this branch report **99 projects** (54 source, 45 test: 92 in `TsubasaSharp.slnx` and 7 in `TsubasaSharp.Mobile.slnx`), **15 paired documentation pages**, and 0 privacy findings.

## Not verified and required next

- No device, simulator launch, UI runtime check, packet send/receive, DNS behavior or NetworkExtension system integration was exercised. The simulator is not claimed to run packet-tunnel providers.
- Apple Developer account requirements: registered App IDs with the Network Extensions capability, provisioning profiles for the app and extension, signing certificates/team configuration, and a properly entitled archive/IPA. None of this is committed or tested.
- A signed device test must confirm `setTunnelNetworkSettings` acceptance, `NEPacketTunnelFlow` read/write behavior, tunnel permission prompts, reasserting during network changes and actual IPv4/IPv6 routing; shared L3 configuration and the iOS native MsQuic runtime must be supplied first.
- App Store distribution and production qualification are not claimed. This branch is still a foundation; it does not make v1.0.0 complete.

See also the [Android client foundation](android-client.md) for the parallel Android scaffold and its distinct POSIX-fd design.
