# TsubasaSharp.Mobile.iOS.Core

Platform-neutral iOS tunnel foundation logic, testable without Xcode or NetworkExtension bindings:

- `IosTunnelPlan` builds the IPv4/IPv6 packet-tunnel plan from the real L3 lease inside the shared client's `beforeConfirm` hook. IPv4 is required; IPv6 is always captured (offered address or local blackhole ULA); interface prefixes are `/32` and `/128`; `0.0.0.0/0` and `::/0` included routes, offered MTU and the in-tunnel fail-closed DNS placeholder are exposed for the NetworkExtension binder.
- `IosTunnelSession` owns start/stop/reassert/fault orchestration over `IIosTunnelPlatform` and the shared `IL3TunClient`. It refuses to start without a configured client, applies tunnel settings before returning the `NEPacketTunnelFlow` device to the L3 client (before CONFIRM), tears settings down on every failure/stop, and never publishes Running after Stop.
- `IosPacketProtocol` and `IosIpv4Mask` contain the packet-family and route-mask conversions needed by the extension (including Darwin `AF_INET6 == 30`, not the .NET enum value).

The Avalonia app and NetworkExtension provider live in `src/TsubasaSharp.Mobile.iOS` and `src/TsubasaSharp.Mobile.iOS.Tunnel`.