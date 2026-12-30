# TsubasaSharp.Mobile.Core

Platform-neutral building blocks shared by the mobile clients (Android today; iOS can reuse them).

- `TsubasaSharp.Mobile.Core.L3.IL3TunClient` is the lifecycle seam between the VPN foreground service and the shared ts1-quic-l3/1 client. `StartAsync` receives a `Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>>` callback invoked from the real session's `beforeConfirm` hook.
- `TsubasaSharp.Mobile.Core.L3.L3QuicTunClient` wraps the reviewed `TsubasaSharp.L3.Quic.L3QuicClientSession` from `TsubasaSharp.L3.Quic` (options injected by constructor or factory). It passes a `DeferredTunDevice` placeholder to the session, binds the device returned by the platform callback inside `beforeConfirm` before CONFIRM, and releases session + TUN on start failure, unexpected termination, stop and dispose. `StopAsync`/`DisposeAsync` cancel an in-flight start before waiting for the adapter gate; a late success after Stop is treated as cancellation and cleaned up.
- `TsubasaSharp.Mobile.Core.L3.VpnServiceController` (with `IVpnServicePlatform`) is the platform-neutral foreground lifecycle state machine: duplicate Start commands are coalesced while starting/running/stopping, every path stops with the latest delivered start id, and Stop/revoke/destroy cancel an in-flight start token synchronously before queued cleanup runs.
- `Tun/VpnTunnelPlan.cs` builds the Android plan from the real `L3LeaseSnapshot`: IPv4 is required (IPv6-only offers are rejected before CONFIRM), MTU comes from the accepted offer (1280..1500), interface prefixes are `/32` and `/128` with default routes (L3 pools are arbitrary; no `/30` or gateway derivation), IPv6 is always captured (offered address or a local blackhole ULA), and DNS is a fail-closed in-tunnel documentation placeholder until a shared DNS proxy exists.
- `Tun/DeferredTunDevice.cs` is the unbound `IL3TunDevice` placeholder: packet access fails closed until one real device is bound; disposal is idempotent and disposes the bound device once.
- `Tun/PosixTunDevice.cs` exposes an owned POSIX TUN fd (from `VpnService.Builder.establish()` on Android) as the real `TsubasaSharp.L3.IL3TunDevice` using libc `poll`/`read`/`write`/`close`.

See [docs/en/android-client.md](../../docs/en/android-client.md) for the full Android description and verified evidence.
