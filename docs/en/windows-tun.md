# Windows TUN and Wintun

**English** | [简体中文](../zh-CN/windows-tun.md) · [Documentation index](index.md) · [Protocols](protocols.md)

> [!IMPORTANT]
> Windows proxy TUN captures TCP, UDP and ICMPv4/ICMPv6 echo for global (`full`) or split traffic through Wintun. It is a foreground host started by `run` when `tun.mode` is `split` or `full`; it is not a Windows service, installer or background daemon. Windows x64 archives include the official Wintun 0.14.1 `wintun.dll`; use `--tun-wintun-dll` only to override it. Opening the adapter and applying routes need Administrator elevation.

## What it does

`run` composes the shared proxy TUN host on Windows when the client configuration enables TUN. Wintun delivers IPv4 packets, plus IPv6 packets when `tun.includeIpv6` is enabled, for the planned capture routes. TCP is terminated by the in-process user-space TCP stack; UDP and ICMPv4/ICMPv6 echo use bounded proxy adapters. All three flow types are dispatched through the same `ClientHost` policy, fresh exit health and selected connected carrier as proxy flows — StreamCore, FastTCP raw or TLS-TCP. There is no second policy engine, no direct fallback and no extra carrier.

```text
IPv4/IPv6 packet in Wintun
  → TunPipeline (capture gate; checksums checked; unsupported/fragmented packets dropped)
  → TCP user-space stack or bounded UDP / ICMP echo adapter
  → ClientHost policy evaluation + fresh exit health + selected exit
  → StreamCore (UDP), FastTCP raw (next port) or TLS-TCP fallback
```

The loopback proxy still runs in the same process and uses the same carriers. Captured TCP, UDP and ICMPv4/ICMPv6 echo flows all fail closed when the selected carrier and its fallbacks are unavailable. Existing flows are not migrated to another carrier, and no direct transport is used.

## Requirements and usage

1. **Windows x64** with the official Wintun **0.14.1** `wintun.dll` for the process architecture next to the executable (included in the Windows x64 archive), or another official copy through its absolute path in `--tun-wintun-dll <file>`. The application does not run a separate installer.
2. A valid client configuration (default `quicStream.profile: streamCore`, `tcpFallback: true`) with a node, credential, trust root for `run`, and an enabled `tun` section:

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` requires 1–128 CIDR routes; `full` accepts no custom `routes` and captures all IPv4 and, when `includeIpv6` is true, IPv6. For an enabled `tun` section `includeIpv6` defaults to `true`; IPv6 routes require it. TUN rejects custom DNS, `systemProxy.enabled`, `--rule-set-store` and `--system-dns` before startup.
3. An optional **absolute, non-root state directory** for the exclusive host lock and durable route-transaction journals, passed as `--tun-state-dir <dir>`. When omitted it defaults to LocalApplicationData/Lingran/tun with a safe temporary fallback. If supplied it must be an absolute non-reparse path; the host creates it when needed and rejects a filesystem root, an existing file or a reparse-point journal directory.
4. An **elevated Administrator token** to open or create Wintun and to change adapter, address, MTU, route or scoped ICMP firewall state. For an interactive run that needs it, the CLI requests UAC on demand; non-interactive runs print a copy-pasteable elevated command, and `LINGRAN_NO_ELEVATION=1` disables automatic requests. The route backend uses the Windows NetTCPIP cmdlets through a PowerShell worker.

```powershell
lingran run --config client.json --trust-root C:\ProgramData\Lingran\pki\ca.pem
```

No separate TUN opt-in flag is required: `tun.mode` `split` or `full` makes `run` enter the proxy TUN host automatically, while `check-config` validates the same configuration without opening a device, creating the state directory, changing routes or elevating. `--tun-adapter <name>` selects the Wintun adapter name (default `Lingran`); omit `--tun-create` to open an existing adapter or pass it to create the adapter. `--tun-state-dir` is optional on every platform; `--tun-adapter`, `--tun-create` and `--tun-wintun-dll` are Windows-only optional controls and are rejected on Linux and macOS. Supplying any of them without an enabled `tun` section fails with `cli.tun_config_required`.

On success the CLI prints the usual listening, carrier and TUN status lines (`tun: configured`, `tun: ready`, `run: listening on 127.0.0.1:7890`, `carrier: ...`). It runs in the foreground until Ctrl+C.

## Capture and protection

- The host protects actual connected relay endpoints reported by the live exit, local host addresses and subnet broadcasts, the tunnel addresses, loopback, link-local, multicast, broadcast and configured platform-reserved prefixes. If no connected direct relay endpoint exists, startup is refused (`cli.tun_relay_unavailable`).
- Private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`) are bypassed by default in `split` mode and become opt-in only where an explicit capture route covers them. `full` opts in non-protected private addresses as well as public addresses; mandatory protections stay bypassed.
- Capture routes are fragmented around protected prefixes; bypass routes are emitted for protected, private-default and out-of-scope destinations. If nothing effective remains after protection, startup is refused (`tun.no_effective_capture`).
- No DNS interception, Fake-IP, domain resolution, local DNS listener, LAN sharing or system-proxy management is provided by the TUN host. Destinations are numeric addresses covered by policy. DNS sent to UDP/53 is ordinary tunneled UDP payload. Windows adapter/address/MTU/route changes and scoped inbound ICMP firewall allowances belong to the TUN transaction and journal; Lingran does not modify system DNS, system proxy, WFP or foreign firewall rules.

## Lifecycle, journal and cleanup

1. Startup validates options, opens or creates Wintun, recovers stale transactions, builds the capture plan, applies the journaled adapter/address/route transaction, then starts the packet pipeline and proxy adapters.
2. Recovery runs while the adapter exists, newest first and scoped to the current adapter when the backend supports it. Incomplete journals are restored; leftover applied journals for that adapter are rolled back; prepared journals that never wrote state are marked rolled back. Unresolved recovery fails startup and retains the journal.
3. An exclusive lock in the state directory is held for the host lifetime; a second host using the same directory is refused. Journals are content-validated, size-bounded and atomically replaced. Malformed, oversized, non-canonical or duplicate-key journals fail closed.
4. On normal stop, Ctrl+C/cancellation or unexpected pipeline exit, the host stops the pipeline and rolls the route transaction back **while the adapter is still open**, then disposes the pipeline and device. A clean Ctrl+C exits 0; an unexpected pipeline fault exits nonzero.
5. Start failures clean up acquired resources and roll back applied routes. If rollback fails, the host enters `Faulted`, keeps the durable journal and exits nonzero. There is no service, watchdog, crash auto-restore or background daemon: if the process is killed, routes remain until a later explicit run with the same state directory recovers the journal while the adapter exists.

## Bounds and backpressure

- The pipeline processes packets through bounded queues; it does not queue packets without bound. Defaults include MTU 1500 (range 1280–1500), tunnel IPv4 address `10.77.0.1` and IPv6 address `fd00::1`, at most 1024 UDP flows, a 1024-entry UDP receive queue, at most 64 concurrent ICMP echoes with a 5 s ICMP timeout, and a 10 s flow-open timeout.
- TCP is terminated by the bounded in-process user-space stack and relayed over the selected carrier. Overflow or timeout is handled fail-closed or by drop according to the flow type; there is no unbounded buffering and no direct fallback.
- TUN dispatch uses the shared `ClientHost` policy and flow limits. The loopback proxy listener remains available on loopback only.

## Wintun and WinDivert

Windows x64 archives include both Wintun 0.14.1 (`wintun.dll`) and WinDivert 2.2.2 (`WinDivert.dll` and `WinDivert64.sys`). Wintun creates the TUN virtual adapter used by proxy TUN (and the mobile Windows runtime); proxy TUN loads only Wintun. WinDivert captures and re-injects packets without an adapter and backs the raw FastTCP client/server carrier for TCP, UDP and ICMP echo; it is not used by proxy TUN. They serve different data paths and neither replaces the other. See [Install and runtime requirements](install.md) for bundled WinDivert licensing, source offer and elevation requirements.

## Limits

- Windows proxy TUN carries numeric IPv4 and, when enabled, IPv6 traffic for TCP, UDP and ICMPv4/ICMPv6 echo covered by policy. It provides no DNS proxy, Fake-IP, domain resolution, LAN sharing or system-proxy management; DNS to UDP/53 is ordinary tunneled UDP payload.
- It does not install or sign a driver, register a Windows service or run in the background. There is no automatic crash recovery or watchdog; journals must be recovered explicitly with the adapter present.
- Windows Wintun, NetTCPIP route and firewall backend code is covered by unit and fake-backend tests; real elevation and real-device TUN/VPN paths have not been validated end to end. For shared TUN/VPN behavior, other platforms and status see [TUN and VPN](tun.md).

## Related pages

- [Client configuration](client.md) for policy, nodes, trust and the `tun` section.
- [Protocols and modes](protocols.md) for StreamCore, FastTCP raw and TLS-TCP fallback.
- [Security and trust](security.md) for permissions and trust boundaries.
- [TUN and VPN](tun.md) for the cross-platform TUN pipeline and mobile full tunnel.
- [Troubleshooting](troubleshooting.md#tun-system-proxy-system-dns-and-tuning) for TUN error codes.

---

**English** | [简体中文](../zh-CN/windows-tun.md) · [Documentation index](index.md)
