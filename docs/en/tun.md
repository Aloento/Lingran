# TUN and VPN

**English** | [简体中文](../zh-CN/tun.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

Lingran captures system traffic through one shared proxy TUN stack on every platform. CLI and Desktop offer global (`full`) and split capture; Android and iOS run a full-tunnel VPN. Captured TCP, UDP and ICMPv4/ICMPv6 echo are carried by the same three carriers used by the loopback proxy — StreamCore, FastTCP raw and TLS-TCP — with fail-closed policy enforcement and no direct fallback.

## What TUN and VPN capture

TUN mode is not a separate data plane, carrier or policy engine. The host opens a platform TUN device, applies capture routes, terminates TCP in an in-process user-space stack, and feeds TCP, UDP and ICMP flows into the shared `ClientHost` composition. There is no separate legacy raw-IP host and no raw-IP passthrough: all captured traffic is evaluated by the client policy, a fresh exit health check and the selected connected exit. If no usable carrier or exit exists, captured flows fail closed.

DNS sent to UDP/53 inside the tunnel is ordinary tunneled UDP payload, not a local DNS proxy. The TUN host does not intercept DNS, implement Fake-IP, perform domain resolution or change system DNS or system proxy settings.

## Configuration

A `tun` section configures capture on every platform:

| Field | Default | Rules |
| :--- | :--- | :--- |
| `mode` | `disabled` | `disabled`, `split` or `full`. `disabled` accepts no custom routes and requires `includeIpv6` to be false; `split` requires 1–128 canonical unique CIDR `routes`; `full` accepts no custom `routes` and captures all IPv4 plus IPv6 when enabled. |
| `includeIpv6` | `true` for an enabled `tun` section; `false` for `disabled` when omitted | Boolean. IPv6 routes require it to be true. Full capture includes IPv6 only when it is true. |
| `routes` | none | Capture CIDRs for `split` mode only. Entries must be canonical unique CIDRs; IPv6 entries require `includeIpv6: true`. `full` must omit this field. |
| `bypassLan` | `true` | Boolean. When true (default), private LAN ranges — RFC1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, CGNAT `100.64.0.0/10` and IPv6 ULA `fc00::/7` — are never captured, even in `full` mode, and explicit `split` routes covering them are reduced to bypasses. Setting it to `false` is the explicit opt-in for the previous remote-private capture behaviour. Loopback, link-local (`169.254.0.0/16`, `fe80::/10`), multicast, broadcast, local interface addresses and relay endpoints are always excluded regardless of this switch. If no effective capture route remains (for example a split list containing only private ranges while `bypassLan` is true), startup fails closed with `tun.no_effective_capture`. |
| `mtu` | `1400` | Interface MTU from `1280` to `1500`. The default leaves headroom for native FastTCP datagram encapsulation; the value is applied to the adapter and used as the packet boundary. |

```json
"tun": {
  "mode": "split",
  "includeIpv6": true,
  "routes": ["203.0.113.0/24", "2001:db8:1::/48"],
  "bypassLan": true,
  "mtu": 1400
}
```

`mode: full` omits `routes`; `mode: disabled` keeps the TUN host off and leaves the loopback proxy-only host in use. `bypassLan` defaults to `true`, so a full tunnel captures public destinations only while LAN, link-local and multicast traffic stays on the physical network; omit the field for the default. Configurations that relied on the old full-mode capture of private ranges must set `bypassLan: false` explicitly. Unknown fields and removed legacy sections, carrier profile names or look fields fail validation. Example addresses are documentation ranges.

## How traffic is carried

```text
TUN device (IPv4 and optionally IPv6, capture gate)
  → shared TunPipeline
      ├─ TCP → in-process user-space TCP stack
      ├─ UDP → proxy UDP adapter
      └─ ICMPv4/ICMPv6 echo → proxy ICMP echo adapter
  → ClientHost policy + fresh exit health + selected connected exit
  → StreamCore / FastTCP raw / TLS-TCP
```

The pipeline checks packet validity and drops unsupported or fragmented packets. TCP, UDP and ICMP echo are not separate tunnels: each captured flow is matched by policy, then opened on the selected carrier through the shared `ClientHost` APIs. Protected, blocked and rejected destinations never become a direct bypass.

| Carrier | TCP | UDP | ICMPv4/ICMPv6 echo | Role |
| :--- | :--- | :--- | :--- | :--- |
| StreamCore | TLS 1.3 StreamCore session | Native unreliable encrypted datagrams on the shared UDP listener | Native encrypted datagrams over portless authenticated control associations | Default primary; fastest native datagram path for UDP and ICMP |
| FastTCP raw | FastTCP session | Native unreliable appearance datagram channel, the native UDP fast path | Native appearance datagram associations | Optional middle tier; needs the shared admission key and a raw device on both ends |
| TLS-TCP | Credit-windowed multiplexed TLS-TCP flows | Bounded FIFO message stream inside one TLS-TCP flow per UDP association (UDP-over-TLS-TCP style fallback), best-effort ordered with bounded queues | Serialized inside one TLS-TCP flow; timeout closes the flow | Slower than native datagrams but remains available when only TCP works |

- **Default tier order:** StreamCore → FastTCP raw → TLS-TCP. Tiers are tried best-first; a lower tier is used only when a better one is unavailable or lost. Recovery probes switch only new flows. Existing TCP, UDP and ICMP flows stay owned by their original carrier and fail if it dies; there is no migration or replay. Switching the active carrier closes existing UDP and ICMP associations. When all tiers are down, new flows fail closed. There is no DIRECT path.
- **Native datagram limit:** StreamCore carries at most 65468 UDP payload bytes (65507 on the wire). FastTCP raw fits each datagram inside its pseudo-TCP MTU: 1413 payload bytes for IPv4 and 1393 for IPv6 at a 1500-byte MTU (1401/1381 with TCP timestamps). Larger datagrams are dropped on the native paths; there is no protocol fragmentation. TLS-TCP carries UDP inside a bounded flow stream instead of using this native datagram path. The shared proxy TUN defaults to MTU 1400 so full-size captured UDP and ICMP packets fit both native lanes without IP fragmentation.
- **FastTCP raw prerequisites:** both peers need the same `LINGRAN_FASTTCP_ADMISSION_KEY` (at least 16 bytes, base64/base64url/hex), an existing Linux TUN interface with CAP_NET_ADMIN/root or, on Windows, the bundled WinDivert 2.2.2 x64 DLL and driver with elevation. If the key, device or permission is unavailable, raw is skipped with a warning and traffic continues on StreamCore → TLS-TCP. Raw is the native UDP fast path when available.
- **TLS-TCP fallback:** TLS-TCP is slower than native datagrams but usable on TCP-only networks. When StreamCore UDP fails or is lost, only new flows move to TLS-TCP; new UDP associations then use its bounded message streams and new ICMP echo flows are serialized inside a single flow. Existing flows are not migrated.
- **Exit allowlist:** server `allow` rules are shared by all three carriers. TCP and UDP require both a destination CIDR match and a listed port; ICMPv4/ICMPv6 echo has no port and is allowed only when the destination address is inside a configured CIDR. Default is deny, and the exit performs no DNS lookup.

## Platforms and permissions

| Platform | Capture | Permissions and backend |
| :--- | :--- | :--- |
| Windows CLI/Desktop | Full or split | Administrator elevation to open Wintun 0.14.1 and change adapter, address, MTU, route or scoped inbound ICMP firewall state. The bundled `wintun.dll` sits beside the executable; `--tun-wintun-dll` overrides it with another official copy. Routes use NetTCPIP through a PowerShell worker. Default adapter name is `Lingran`. See [Windows TUN](windows-tun.md). |
| Linux CLI/Desktop | Full or split | Platform TUN and route backend. Opening the TUN device and changing routes require root or the equivalent network-admin capability; privileged ports and raw FastTCP have their own permission requirements. Windows-only TUN flags are rejected. |
| macOS CLI/Desktop | Full or split | Platform TUN (utun) and route backend. Administrator/sudo rights are needed to open the device and change routes. Windows-only TUN flags are rejected. |
| Android | Full VPN only | `VpnService` with user consent; foreground service (`specialUse`). Split capture is rejected with `mobile.config.tun_split_unsupported`. Debug-signed APK. See [Android client](android-client.md). |
| iOS | Full VPN only | NetworkExtension packet tunnel through `NEPacketTunnelFlow`; no raw TUN file descriptor. Split capture is rejected with `mobile.config.tun_split_unsupported`. Unsigned simulator build; device signing is operator-supplied. See [iOS client](ios-client.md). |

**CLI behavior.** Setting `tun.mode` to `split` or `full` makes `run` enter the proxy TUN host automatically; no separate opt-in flag is required. `run` still needs `--trust-root` and at least one connected direct relay endpoint (`cli.tun_relay_unavailable` otherwise). `check-config` validates the TUN section, routes and options without opening a device, creating the state directory, changing routes or elevating. `--tun-state-dir` is optional on every platform and defaults to LocalApplicationData/Lingran/tun with a safe temporary fallback. `--tun-adapter <name>` (default `Lingran`), `--tun-create` and `--tun-wintun-dll <file>` are Windows-only optional controls; Linux and macOS select the platform TUN device automatically and reject them (`cli.tun_windows_only_option`). Passing them without an enabled TUN mode fails with `cli.tun_config_required`.

**Desktop behavior.** Desktop exposes a structured editor for `tun.mode`, `tun.includeIpv6` and `tun.routes` inside the existing client JSON while preserving other sections. Its runtime runs the same `ProxyTunHost` for full or split capture, observes faults so rollback completes, and blocks a conflicting system DNS takeover when TUN is enabled. Android and iOS read the same standard client JSON from app-private storage or the App Group container and run `ProxyTunClient` as a full tunnel.

**Conflicts.** TUN rejects `systemProxy.enabled`. DNS traffic to UDP/53 captured by TUN is ordinary tunneled UDP payload when `dns.mode` is `system`; custom DNS, Fake-IP, `--rule-set-store` and `--system-dns` support on the TUN path is described in the DNS and rule-set sections. LAN sharing (`lanShare.enabled`) remains unsupported.

## Capture, protections and journal

- **Full and split:** full mode captures public IPv4 and, when `includeIpv6` is true, public IPv6 for policy dispatch; by default private LAN ranges, link-local and multicast stay bypassed. Split mode captures only the configured public CIDRs and captures IPv6 only when IPv6 routes are present and enabled. Setting `tun.bypassLan: false` opts private ranges (RFC1918, CGNAT, IPv6 ULA) back into capture; mandatory protections still win.
- **Protected destinations:** the host protects actual connected relay endpoints reported by the live exit, local host addresses and subnet broadcasts, tunnel addresses, loopback, link-local, multicast, broadcast and configured platform-reserved prefixes. If no connected direct relay endpoint exists, startup is refused.
- **Private ranges:** with `bypassLan: true` (default) private destinations stay bypassed in both full and split mode; relay endpoints, local hosts, loopback, link-local, multicast and broadcast are always bypassed. `bypassLan: false` keeps the legacy explicit remote-private opt-in (full mode opts in non-protected private addresses; split routes covering private ranges opt in only the covered part). Capture routes are fragmented around protected prefixes and bypass routes are emitted for protected, default-private and out-of-scope destinations. If no effective capture remains after protection, startup is refused.
- **State directory and journals:** the host uses an exclusive lock for its lifetime and durable, validated, atomically replaced route-transaction journals in the state directory. Startup recovers stale journals while the adapter exists, newest first. Normal stop, Ctrl+C or unexpected pipeline exit rolls the route transaction back while the adapter is still open. Start failures roll back or retain the journal; a failed rollback enters `Faulted`, keeps the journal and exits nonzero.
- **No daemon:** TUN is a foreground host. There is no Windows service, watchdog, crash auto-restore or background daemon. If the process is killed, routes remain until a later explicit run with the same state directory recovers the journal while the adapter exists. Never delete an active state directory or journal.
- **Bounds and backpressure:** defaults include MTU 1280–1500 with 1400 default (FastTCP datagram headroom), IPv4 tunnel address `10.77.0.1`, IPv6 tunnel address `fd00::1`, at most 1024 UDP flows, a 1024-entry UDP receive queue, at most 64 concurrent ICMP echoes with a 5 s timeout, and a 10 s flow-open timeout. Queues are bounded; overflow or timeout is handled fail-closed or by drop according to flow type, without direct fallback.

## Mobile VPN

- **Storage:** Android loads `client.json`, `trust-roots.pem` and optional `secrets/<name>` from app-private `FilesDir`; iOS loads them from App Group `group.to.aloen.lingran`. Both apps provide in-app import for configuration JSON and trust roots with validation and atomic replacement; credentials and private keys are never imported.
- **Full tunnel only:** mobile VPNs always capture all traffic. `tun.mode: full` is required when TUN is enabled; `tun.mode: split` fails with `mobile.config.tun_split_unsupported` ("Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.").
- **Android service:** VPN consent is requested through `VpnService.prepare`. A foreground service (`specialUse`) establishes the TUN and installs `/32` IPv4 and `/128` IPv6 interface addresses with default routes. The app excludes itself with `AddDisallowedApplication` so its own carrier sockets bypass the TUN.
- **iOS extension:** the packet-tunnel extension loads the same files independently, uses `NEPacketTunnelFlow` without a raw TUN file descriptor, installs `/32` IPv4 and `/128` IPv6 interface addresses with default routes `0.0.0.0/0` and `::/0`, and applies settings through `SetTunnelNetworkSettings`. Stop, reassert and fault cleanup are serialized so stale cleanup cannot clear a newer tunnel.
- **Fail-closed DNS:** both mobile VPNs use the RFC 5737 placeholder `192.0.2.53` as the tunnel DNS server. DNS packets to UDP/53 are captured and carried only as ordinary tunneled UDP payload through the selected carriers; there is no local DNS proxy and no fallback to an outside resolver.
- **Credentials and limits:** file credentials must be owner-only regular files of at most 4096 bytes under `secrets/`; trust roots are strict UTF-8 PEM files of 1–32 CERTIFICATE blocks up to 1 MiB. There is no Keystore/Keychain-backed secret store, QR onboarding, bundled credentials, LAN sharing or system proxy integration. Android APKs are debug-signed; iOS simulator builds are unsigned, and no signed IPA is delivered.

## Validation status and limits

- **Covered by tests:** Windows Wintun/NetTCPIP/firewall, Linux and macOS route backends, the TUN host pipeline, CLI TUN options and mobile configuration logic have code and fake-backend or managed unit tests.
- **Not yet validated end to end:** real Windows elevation, real Wintun/NetTCPIP/firewall changes, real Linux/macOS TUN devices and routes, real-device Android VPN and real-device iOS packet tunnel have not been verified end to end. Treat platform TUN/VPN as requiring your own device and elevation validation before production use.
- **WinDivert is not proxy TUN:** Windows x64 archives stage Wintun 0.14.1 for proxy TUN and WinDivert 2.2.2 for the raw FastTCP client/server carrier only. Raw FastTCP is skipped when its prerequisites are missing. See [Install and runtime requirements](install.md) and [Protocols and modes](protocols.md).
- **No system-wide kill switch:** TUN has no OS-wide kill switch, Fake-IP, DNS proxy, local DNS listener, service auto-start or automatic crash recovery. Journal rollback or recovery errors must be resolved before restarting. System DNS takeover changes resolver settings only and cannot combine with TUN.

## Related pages

- [CLI reference](cli.md) for TUN flags, elevation and exit codes.
- [Client configuration](client.md) for `tun`, policy, nodes and trust.
- [Server configuration](server.md) for `quicStream`, FastTCP raw and allowlists.
- [Protocols and modes](protocols.md) for StreamCore, FastTCP raw and TLS-TCP details.
- [Windows TUN](windows-tun.md) for Wintun, NetTCPIP, firewall and journal specifics.
- [Android client](android-client.md) and [iOS client](ios-client.md) for mobile VPN deployment.
- [Security and trust](security.md) and [Troubleshooting](troubleshooting.md) for boundaries and error codes.

---

**English** | [简体中文](../zh-CN/tun.md) · [Documentation index](index.md)
