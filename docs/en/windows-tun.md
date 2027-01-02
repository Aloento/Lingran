# Windows TUN (explicit opt-in)

**English** | [简体中文](../zh-CN/windows-tun.md) · [Documentation index](index.md) · [Protocols](protocols.md)

> [!IMPORTANT]
> This is a foreground, explicit opt-in mode for numeric IPv4 TCP capture through Wintun. It is not a Windows service, installer, VPN client or system-wide network host. Windows x64 archives include the official Wintun 0.14.1 `wintun.dll`; use `--tun-wintun-dll` only to override it. Run from an elevated terminal; UDP, DNS, IPv6, firewall integration and automatic crash recovery are not provided.

## What it does

`run --tun-adapter <name> --tun-state-dir <dir>` attaches the CLI to a Wintun adapter. Accepted IPv4 TCP packets are terminated by the bounded TCP stack and dispatched through the same `ClientHost` policy and selected connected StreamCore/TLS-TCP client-host exit as proxy flows. There is no second policy engine, no direct fallback and no new carrier.

```text
IPv4 TCP packet in Wintun
  → TunPipeline (IPv4 only; checksums checked; fragments/IPv6/protected destinations dropped)
  → TCP terminator
  → ClientHost policy evaluation + fresh exit health + selected exit
  → selected ClientHost exit (StreamCore over UDP, or same-port TLS-TCP fallback)
```

The TUN data path is **numeric IPv4 TCP only**. UDP (including UDP/53), ICMP, fragments, IPv6 and protected destinations are dropped or rejected. The loopback proxy still runs in the same process: it can carry TCP exits and, only while StreamCore is the active carrier, native UDP via SOCKS5 UDP ASSOCIATE over its loopback socket. TUN capture itself does not carry UDP/DNS.

## Requirements and usage

1. **Windows** with the official Wintun **0.14.1** `wintun.dll` for the process architecture next to the executable (included in the Windows x64 archive), or another official copy through its absolute path in `--tun-wintun-dll <file>`. The application does not run a separate installer.
2. A valid client configuration (default `quicStream.profile: streamCore`, `tcpFallback: true`) with a StreamCore node, credential, trust root for `run`, and a `tun` section:

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` requires 1–128 IPv4 CIDR routes; `full` maps to the explicit IPv4 capture `0.0.0.0/0`. `includeIpv6` must be `false`. TUN rejects custom DNS, `systemProxy.enabled` and `--rule-set-store` before startup.
3. An **absolute, non-root state directory** for the exclusive host lock and durable route-transaction journals. The host creates it if needed and rejects a filesystem root, an existing file, or a reparse-point journal directory.
4. Run from an **elevated terminal** when creating an adapter or changing adapter or route state. For an interactive run that needs it, the CLI requests UAC on demand; non-interactive runs print a copy-pasteable elevated command, and `LINGRAN_NO_ELEVATION=1` disables automatic requests. The route backend uses the Windows NetTCPIP cmdlets.

```powershell
lingran run --config client.json --trust-root ./pki/ca.pem `
  --tun-adapter ts-tun0 --tun-state-dir C:\ProgramData\Lingran\tun --tun-create
```

The archived `wintun.dll` beside the executable is used by default. Add `--tun-wintun-dll C:\path\to\wintun.dll` only to override it with another official Wintun 0.14.1 copy.

Omit `--tun-create` to open an existing Wintun adapter with that name. `--tun-adapter` and `--tun-state-dir` must be supplied together and are accepted only by `run`. Plain `run` and `check-config` reject a configuration containing `tun` (`client_host.unsupported_capability`).

On success the CLI prints the usual listening and carrier lines plus `tun: starting ...`, `tun: ready adapter=... mtu=... capture-routes=... bypass-routes=...`, and `tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured`. It runs in the foreground until Ctrl+C.

## Capture and protection

- The host protects actual connected relay endpoints (reported by the live exit), local host addresses and subnet broadcasts, the tunnel `/32`, loopback, link-local, multicast, broadcast and configured platform-reserved prefixes. If no connected relay endpoint exists, startup is refused (`cli.tun_relay_unavailable`).
- Private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`) are bypassed by default in `split` mode and become opt-in only where an explicit capture route covers them. `full` maps to `0.0.0.0/0`, so it opts in non-protected private IPv4 as well as public IPv4; mandatory protections stay bypassed.
- Capture routes are fragmented around protected prefixes; bypass routes are emitted for protected, private-default and out-of-scope destinations. If nothing effective remains after protection, startup is refused (`tun.no_effective_capture`).
- IPv6 capture, DNS interception, Fake-IP, domain resolution, a local DNS listener, LAN sharing, firewall/WFP rules and system-proxy management are not provided on this path. Destinations must be numeric IPv4 addresses covered by policy.

## Lifecycle, journal and cleanup

1. Startup validates options, opens or creates Wintun, recovers stale transactions, builds the split-TUN plan, applies the journaled adapter/route transaction, then starts the packet pipeline and TCP terminator.
2. Recovery runs while the adapter exists, newest first and scoped to the current adapter alias when the backend supports it. Incomplete journals are restored; leftover `Applied` journals for that adapter are rolled back; `Prepared` journals that never wrote state are marked rolled back. Unresolved recovery fails startup (`tun.recovery_failed`) and retains the journal.
3. `<state-dir>/tun-host.lock` is held exclusively for the host lifetime (`tun.state_locked` for a second host). Journals live under `journals/` with canonical SHA-256(transaction id) names, validated content, a size bound of 8 MiB and atomic replacement. Malformed, oversized, non-canonical or duplicate-key journals fail closed (`tun.journal_corrupt`).
4. On normal stop, Ctrl+C/cancellation or unexpected pipeline exit, the host stops the pipeline, disposes the terminator, rolls the route transaction back **while the adapter is still open**, then disposes the pipeline and device. A clean Ctrl+C exits 0; an unexpected pipeline fault exits nonzero.
5. Start failures clean up acquired resources and roll back applied routes. If rollback fails, the host enters `Faulted`, keeps the durable journal and exits nonzero. There is no service, watchdog, crash auto-restore or background daemon: if the process is killed, routes remain until a later explicit run with the same state directory recovers the journal while the adapter exists.

## Bounds and backpressure

- `TunPipeline` uses one read buffer, processes one packet at a time and serializes device writes; it does not queue packets without bound.
- TCP terminator defaults: at most 256 concurrent flows, an emitted-packet queue of 512 packets or 2 MiB, 16 KiB relay buffers per direction and a 30 s handler timeout. Overflow is drop-on-full and counted in host status.
- TUN dispatch calls `ClientHost.DispatchTunTcpAsync` directly and does not inherit the loopback listener's connection limits. TUN concurrency is bounded by the terminator bounds above and the client policy flow limits.

## Wintun and WinDivert

Windows x64 archives include both Wintun 0.14.1 (`wintun.dll`) and WinDivert 2.2.2 (`WinDivert.dll` and `WinDivert64.sys`). Wintun creates the TUN virtual network adapter used by this mode and by the Windows L3 client; WinDivert captures and re-injects packets without an adapter for raw FastTCP and the Windows L3 gateway/NAT. They serve different data paths and neither can replace the other. This TUN mode loads only Wintun; see [Install and runtime requirements](install.md) for the bundled WinDivert license, source offer and elevation requirements.

## Limits

- The host carries only numeric IPv4 TCP for destinations covered by policy; it provides no DNS proxy, Fake-IP, UDP relay, IPv6 capture, firewall/WFP rules or system-proxy management.
- It does not install or sign a driver, register a Windows service or run in the background; elevation is requested on demand for interactive runs that need it, and there is no automatic crash recovery.
- Desktop and ServerHost do not expose this TUN mode. For IPv4/IPv6 raw-IP capture and kernel forwarding, use the separate explicit [QUIC-L3 host](l3-host.md) mode instead; do not combine `tun` with `l3`.

## Related pages

- [Client configuration](client.md) for policy, nodes and trust.
- [Protocols and modes](protocols.md) for StreamCore and TLS-TCP fallback.
- [Security and trust](security.md) for permissions and trust boundaries.
- [Troubleshooting](troubleshooting.md#tun-system-proxy-system-dns-and-tuning) for TUN error codes.

---

**English** | [简体中文](../zh-CN/windows-tun.md) · [Documentation index](index.md)
