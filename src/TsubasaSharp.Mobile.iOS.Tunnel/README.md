# TsubasaSharp.Mobile.iOS.Tunnel

`NEPacketTunnelProvider` app extension (bundle id `to.aloen.tsubasasharp.tunnel`, extension point `com.apple.networkextension.packet-tunnel`, principal class `TsubasaTunnelProvider`).

- `PacketTunnelFlowDevice`: single-packet `IL3TunDevice` over `NEPacketTunnelFlow.ReadPackets`/`WritePackets` (no raw TUN fd); inbound packets use a bounded 64-packet channel with backpressure.
- `NetworkExtensionTunnelPlatform`: maps `IosTunnelPlan` to `NEPacketTunnelNetworkSettings` and applies/clears settings.
- `TsubasaTunnelProvider`: drives `IosTunnelSession` + `L3QuicTunClient`; `ConfigureClientFactory` is null by default, so StartTunnel completes with an `NSError` (fail-closed). A failed start clears/disposes its session so a later start is not rejected as already active. A runtime `Faulted` status after a successful start calls `NEPacketTunnelProvider.CancelTunnel(NSError)` so NetworkExtension stops the tunnel. `StopTunnel` clears the session reference synchronously and awaits any retired-session disposal before calling its completion handler.
- `HandleAppMessage` accepts `status` and `reassert` UTF-8 commands; it is not a general configuration channel.
- `Info.plist` and `Entitlements.plist` contain no Team ID, signing certificate or secret. A real Apple provisioning profile with Network Extensions is required for device use.

These types are compiled against the .NET 11 iOS bindings; they have not been exercised on a device or a signed build. Simulator builds cannot validate packet-tunnel data flow.
