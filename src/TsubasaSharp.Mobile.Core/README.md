# TsubasaSharp.Mobile.Core

Platform-neutral building blocks shared by the mobile clients (Android today; iOS can reuse them).

- `TsubasaSharp.L3.IL3TunDevice` (`L3/IL3TunDevice.cs`) is a temporary local mirror of the frozen interface on `v1/agent/l3-core`; delete it and reference the real `TsubasaSharp.L3` project when that branch merges.
- `TsubasaSharp.Mobile.Core.L3.IL3TunClient` / `UnavailableL3TunClient` is the offer-driven seam between the VPN foreground service and the shared L3 session client. `StartAsync` receives a `beforeConfirm`-style callback that must build the TUN device from the validated OFFER before CONFIRM; the unavailable client never calls it and fails closed.
- `Tun/VpnTunnelOffer.cs` and `Tun/VpnTunnelPlan.cs` validate the offered family mask, MTU and addresses and derive the `/30` tunnel/DNS pair and optional IPv6 address.
- `Tun/PosixTunDevice.cs` exposes an owned POSIX TUN fd (from `VpnService.Builder.establish()` on Android) as an `IL3TunDevice` using libc `poll`/`read`/`write`/`close`.

See [docs/en/android-client.md](../../docs/en/android-client.md) for the full Android slice description and verified evidence.
