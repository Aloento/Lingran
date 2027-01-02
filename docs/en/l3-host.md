# QUIC-L3 host (raw IP)

<!-- privacy-scan: allow-file ip.public reason="Documentation examples use public destination prefixes (8.8.8.0/24) to illustrate allowlist configuration; no real endpoint is contacted" -->
<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

**English** | [简体中文](../zh-CN/l3-host.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

QUIC-L3/1 is an **explicit opt-in, off-by-default** raw-IP TUN host path. It is separate from the Windows `tun` mode and does not replace or change the default StreamCore/FastTCP raw/TLS-TCP proxy paths. Configuring `l3` requires `--l3 --l3-state-dir <absolute-directory>` on the client; server and client must both be configured for L3. Full flags are in the [CLI reference](cli.md).

## Scope

- TLS 1.3 only, standard ALPN `h3`, StreamCore admission, QUIC DATAGRAM raw-IP transport with dynamic leases, and no fallback to StreamCore, FastTCP raw, TLS-TCP, HTTP/3 or UDP exit.
- Linux and macOS 14+ kernel gateways handle forwarding, IPv4/IPv6 NAT and kernel ICMP/ICMPv6 errors. The macOS gateway adds a scoped, bounded C# IPv4 Fragmentation Needed fallback. The Windows WinDivert Model R2 gateway is a bounded C# engine over the bundled or configured WinDivert 2.2.2 x64 DLL and driver for NAT, allowlist, state and translation of kernel-emitted ICMP errors; it is not WFP kernel NAT and does not synthesize ICMP replies itself.
- On the server, `l3` and `quicStream` are mutually exclusive. `--tls12-compatibility` is rejected with `l3` (`host.l3_tls12_conflict`). Unsupported platforms fail closed (`host.l3_platform_unsupported`).
- Desktop does not expose L3. In L3 mode the client never edits OS DNS, `/etc/resolv.conf` or system-proxy settings.

## Platform requirements

| Platform | Client backend | Server gateway |
| :--- | :--- | :--- |
| **Linux** | TUN route/address backend; root or CAP_NET_ADMIN as needed. | Kernel gateway using nftables, conntrack and iproute2; root; IPv4 and IPv6. |
| **Windows** | Wintun backend with elevation; owns scoped inbound ICMP firewall allowances for its tunnel adapter. | WinDivert Model R2 gateway using Windows' bundled WinDivert 2.2.2 x64 DLL/driver (or an explicit `winDivertDllDirectory`); Administrator. |
| **macOS** | utun backend with privileges; route changes are journaled. | macOS 14+ kernel gateway with PF anchors and IPv4/IPv6 NAT; root. |

## Server configuration

Add an `l3` section to an otherwise valid version-1 server document instead of `quicStream`. Replace the example token store, interface, state directory, pools and allowlist for your host.

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/lingran/tokens",
    "allow": [
      { "cidr": "8.8.8.0/24", "protocols": ["tcp", "udp"], "ports": [443] }
    ],
    "egressInterface": "eth0",
    "stateDirectory": "/var/lib/lingran/l3",
    "includeIpv6": true,
    "ipv4Pool": "203.0.113.0/24",
    "ipv4Gateway": "203.0.113.1",
    "ipv6Pool": "2001:db8:10::/64",
    "ipv6Gateway": "2001:db8:10::1",
    "maxSessions": 8,
    "mtu": 1500,
    "ttlSeconds": 60
  }
}
```

| Field | Rule |
| :--- | :--- |
| `bind`, `port` | Canonical IP literal and UDP port 1–65535 for the dedicated QUIC-L3 listener. `--ephemeral-ports-for-testing` binds port 0 only for tests. |
| `tokenStoreDirectory` | Existing absolute bearer-token store. Tokens are checked by StreamCore admission; lease cleanup runs per session. |
| `allow` | 1–256 explicit destination rules shared by the gateway and QUIC server; unmatched destinations are denied. `protocols` is a non-empty subset of `tcp`, `udp`, `icmp`, `icmpv6`. Rules that include TCP/UDP require either `anyPorts: true` or explicit `ports` 1–65535, not both; `anyPorts` is valid only on rules that include TCP/UDP, and ICMP/ICMPv6-only rules carry neither ports nor `anyPorts`. Use canonical CIDRs; a rule entirely inside a special-purpose range is rejected by host mapping. Special, local, pool and gateway destinations are dropped before allow rules during evaluation. |
| `egressInterface` | Existing host egress interface for kernel forwarding/NAT, or the Windows adapter alias. It must differ from the TUN. |
| `stateDirectory` | Absolute dedicated state directory for the gateway lock and durable journal/recovery data. |
| `includeIpv6` | Default `true`. When true, both `ipv6Pool` and `ipv6Gateway` are required; when false, both must be absent and IPv6 leases/NAT are disabled. |
| `ipv4Pool`, `ipv4Gateway` | Required canonical IPv4 pool (no host bits) and gateway address. With IPv6 included, `ipv6Pool` and `ipv6Gateway` are required canonical values. Pools must not overlap host or egress subnets. |
| `maxSessions`, `mtu`, `ttlSeconds` | 1–32 sessions, MTU 1280–1500, TTL 1–300 seconds (defaults 8, 1500, 60). `mtu` is the server maximum: a client `requestedMtu` above it is rejected with `0x1204`; otherwise the OFFER uses the accepted requested value and never exceeds it. |
| `tunName` | Optional. Linux default `tsl3s0`; macOS default `auto` (kernel-assigned `utunN`) or an explicit `utun0`–`utun65534`. |
| `pfAnchorName` | macOS 14+ PF filter anchor, default `tsl3gw` (`[a-z][a-z0-9_]{0,18}`; NAT anchor `<name>_nat`, scrub anchor `<name>_scrub`). Valid with IPv4-only or dual-stack; rejected on Linux. |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | Linux-only gateway overrides; defaults `tsl3`, `4242`, `4240`, `/usr/sbin/ip`, `/usr/sbin/nft`. Non-default values on macOS are rejected. |

`allow` is default-deny. The example permits only port 443 to one public destination prefix; add explicit rules for ICMP/ICMPv6 or other ports, for example `{ "cidr": "8.8.8.0/24", "protocols": ["icmp"] }`. ICMP/ICMPv6 rules must not carry ports or `anyPorts`; `anyPorts` is valid only on rules that include TCP or UDP. A rule entirely inside a special-purpose range (private, loopback, link-local, CGNAT, documentation, benchmarking, multicast, etc.) is rejected by host mapping; wider prefixes that overlap public space still match only public destinations.

Server commands:

```text
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost serve --config /abs/path/server.json --allow-external-certificate-files
```

On Linux or macOS 14+ the host selects that platform's kernel backend. On Windows it selects the WinDivert Model R2 gateway when `l3` supplies an adapter-alias `egressInterface` and an absolute `winDivertDllDirectory`. Windows x64 archives stage the official WinDivert 2.2.2 x64 files in `server/`, so that extracted directory (or another verified copy) can be used as the value. `serve` verifies the pinned WinDivert 2.2.2 DLL/SYS SHA-256 hashes and driver Authenticode before mutating TUN, routing or forwarding state. Missing or invalid Windows WinDivert supply fails closed (`host.l3_platform_unsupported` or a backend preflight error). Startup failure rolls back owned state; shutdown disposes the QUIC server before gateway rollback. Failed lease cleanup quarantines the lease.

## Windows WinDivert server fields

On Windows the `l3` section additionally needs these fields. Windows x64 archives include the unmodified official WinDivert 2.2.2 x64 `WinDivert.dll` and `WinDivert64.sys` beside the server executable (with license, notice, provenance and checksums under `licenses/`); the gateway still takes the verified directory explicitly through `winDivertDllDirectory`.

| Field | Rule and default |
| :--- | :--- |
| `winDivertDllDirectory` | Required absolute, non-trailing directory path containing the pinned WinDivert 2.2.2 DLL/SYS (for example the extracted `server` directory). `check-config` checks syntax only; `serve` verifies pinned DLL/SYS SHA-256 hashes and driver Authenticode before any TUN/WFP/route/forwarding mutation. |
| `winDivertExternalIpv4`, `winDivertExternalIpv6` | Optional address literals; if omitted, the backend auto-selects usable egress-adapter addresses. `winDivertExternalIpv6` is forbidden when `includeIpv6` is false. |
| `winDivertUdpIdleSeconds`, `winDivertTcpIdleSeconds`, `winDivertIcmpIdleSeconds` | Idle timeouts; defaults 60, 300 and 60 seconds. |
| `winDivertPortRangeStart`, `winDivertPortRangeEnd` | NAT port range; defaults 49152 and 65535. |
| `winDivertWfpSublayerWeight` | WFP sublayer weight; default 32768. |

The Windows gateway does not manage firewall/WFP kernel NAT: client-to-egress PMTU is delegated to the Windows kernel, while the shared `L3QuicServer` synthesizes sender-directed downstream PMTU errors (see [Downstream PMTU signaling](#downstream-pmtu-signaling)) and the WinDivert forward error path admits only those exact type/code values.

## macOS LaunchDaemon service helper

`ServerHost service` is a focused LaunchDaemon helper for the macOS L3 gateway. It is not a general service manager and does not ship a signed PKG.

```text
Lingran.ServerHost service render    --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]
Lingran.ServerHost service install   --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]
Lingran.ServerHost service status    [--label <label>]
Lingran.ServerHost service uninstall [--label <label>]
```

- `render` and `install` run the same strict server document, certificate, token-store and macOS gateway option checks as `check-config`. `render` writes only the plist XML to stdout with diagnostics on stderr; `--server-executable` is a render-only override. `install` uses the running self-contained ServerHost executable. Configuration, executable, logs, token store and gateway state are not copied or removed by uninstall.
- Default label `com.lingran.l3-gateway`; plist `/Library/LaunchDaemons/<label>.plist`; ownership record (schema version, label, plist SHA-256) at `/Library/Application Support/Lingran/launchd/<label>.json`. The daemon runs as `root:wheel` with `RunAtLoad`, `KeepAlive`, `ThrottleInterval=10`, `Umask=0077`, logs under `/Library/Logs/Lingran/` and `DOTNET_EnableDiagnostics=0`.
- `install`, `status` and `uninstall` require root and use the system launchd domain. A fresh install or automatic repair of a missing owned plist requires `launchctl print` to report the label not loaded; an already-loaded label fails closed with `l3.macos_launchd_unmanaged` before writing or deleting files. Install writes the ownership record first, validates with `plutil -lint`, bootstraps, then verifies the label; on failure it removes only files and jobs created by this attempt and reports `l3.macos_launchd_rollback_failed` if rollback cannot be verified.
- Existing unowned or modified files are never overwritten, unloaded or deleted. An owned service with a different definition is refused (`l3.macos_launchd_definition_changed`); run `service uninstall` before installing a changed definition. `uninstall` boots out a loaded service, verifies it unloaded, then removes only the owned plist and record.
- Generic systemd/launchd/SCM service management for `serve` uses `--name` or another generic option; see [Server configuration](server.md#service-management). Omitting generic options on macOS selects this L3 helper. The helper manages the launchd job only; DNS, firewall rules for clients and route state remain separate.

## Client configuration and commands

Add an `l3` section to a valid client document. The referenced node supplies the endpoint host, optional `serverName` and bearer-token `credential`. This full-capture example captures both address families:

```json
{
  "l3": {
    "nodeId": "edge-a",
    "port": 4433,
    "capture": { "mode": "full" },
    "requestedMtu": 1500,
    "captureTable": 51820,
    "bypassRuleBasePriority": 16000,
    "dispatchRulePriority": 17000
  }
}
```

For split capture, replace `capture` with an explicit non-empty list (1–128 canonical unique IPv4/IPv6 CIDRs; `/0` is allowed):

```json
"capture": { "mode": "split", "routes": ["203.0.113.0/24", "2001:db8:10::/64"] }
```

| Field | Rule |
| :--- | :--- |
| `nodeId`, `port` | `nodeId` must reference a configured node; `port` is 1–65535 and is combined with the node endpoint host for the dedicated QUIC-L3 UDP endpoint. |
| `capture.mode` | `split` (default) captures only listed `routes`; `full` captures both `0.0.0.0/0` and `::/0` and forbids `routes`. The required lease family mask comes from the capture plan. |
| `capture.routes` | Split only: 1–128 canonical unique CIDRs. Full mode: omitted or empty. |
| `interfaceName` | Optional TUN name (1–127 characters, no control characters or `\|`). Linux default `tsl3c0`. |
| `requestedMtu` | 1280–1500, default 1500. The client's maximum acceptable MTU; it must not exceed the server `mtu` (otherwise the server rejects the request with `0x1204`). When accepted, the server OFFER carries exactly this value and the client rejects a larger OFFER. The accepted OFFER MTU is bound to the TUN and used for interface/route setup. |
| `captureTable`, `bypassRuleBasePriority`, `dispatchRulePriority` | Linux policy-routing inputs. Table default `51820` (1–2,000,000,000, excluding 253/254/255); bypass base default `16000` and dispatch default `17000`, both 1–32765 with bypass strictly below dispatch. |

Client rules and commands:

- `--l3` and `--l3-state-dir` must be supplied together and only with an `l3` section. `run` also requires `--trust-root <file>`. There is no implicit fallback to another transport.
- The client captures only explicit split CIDRs or both default prefixes in explicit full mode. Protection bypasses for the relay endpoint, local interfaces and platform-reserved prefixes are added before dispatch rules. Routes and rules are applied transactionally with a durable journal.
- On unexpected session closure the host enters `Faulted` and retains the TUN and routes until an explicit stop, so captured traffic cannot silently leak. `StopAsync` sends BYE/Close, disposes the session and rolls back while the TUN is still open. Rollback failure retains the journal/TUN and reports `l3.rollback_failed`; an incomplete prior transaction is refused at startup with `l3.recovery_failed`.
- `l3` conflicts with a configured `tun`, custom DNS, Fake-IP, `systemProxy.enabled`, `--tun-*` flags and `--rule-set-store` (`cli.l3_conflict` and related diagnostics). DNS and OS proxy settings are never touched.
- Windows client: the platform owns and journals scoped inbound ICMPv4 type 3 / ICMPv6 type 1 firewall allowances on its tunnel adapter and lease. Split mode leaves protected bypass prefixes unrouted when an address family has no non-Wintun default; compact full-tunnel installs explicit protected non-TUN bypasses before defaults and fails closed when a relay path, metric or coverage cannot be verified. These are scoped firewall rules, not WFP integration.
- macOS client: eligible full-family captures are applied as local `/1` half-defaults after protected bypass routes, without installing or replacing a default route; otherwise the platform falls back to carved effective routes. Route baselines, bypass paths and flags are verified after apply, with journaled rollback on failure. IPv4-only configurations do not require an `inet6` route table.

```text
lingran check-config --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
lingran run --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
```

## Downstream PMTU signaling

`L3QuicServer` keeps the gateway TUN at the server-configured `mtu`. When a complete downstream packet read from that TUN targets an active lease and is larger than the accepted lease MTU, the server drops it and, when eligible, synthesizes one standard sender-directed error through `L3PmtuSignal`: IPv4 ICMP Destination Unreachable / Fragmentation Needed and DF Set (type 3 code 4) with next-hop MTU = lease MTU and total length at most 576 bytes (quote truncated to 548 bytes), or ICMPv6 Packet Too Big (type 2 code 0) with MTU = lease MTU and total length at most 1280 bytes (quote truncated to 1232 bytes). The error's outer source is the lease address (pre-NAT source), and it is written back through the gateway TUN so the existing lease-to-egress policy/NAT path routes it to the original sender. IPv4 header, ICMP and ICMPv6 pseudo-header checksums are computed by the server.

Eligibility is fail-closed: the original must be a complete, valid, unfragmented IPv4/IPv6 packet of at most 1500 bytes for an enabled family, addressed to the lease, with a non-special, non-pool source different from the lease. Only direct TCP (plausible data offset), UDP (matching length field), IPv4 ICMP echo types 0/8 or ICMPv6 echo types 128/129 produce a signal. Fragments, IGMP, unknown or unsupported next protocols, IPv6 extension headers, ICMP error types, malformed transport headers and spoofed/pool/special sources are dropped without a signal.

Bounds: a per-lease token bucket starts full with burst 8 and refills 8 signals per second; at most 32 leases are tracked, buckets idle for more than 120 seconds are pruned, the least-recently-used bucket is evicted at the cap and lease cleanup removes its bucket. Signals use one bounded 64-entry channel drained by a single writer. Gateway rules that do not already allow the family ICMP protocol gain only one exact allowance for these types/codes from the lease pool to the allowed destination (Linux nftables with `ct state related`, macOS PF with matching type/code and state rules, Windows WinDivert forward policy checks). Other ICMP error types/codes stay denied on TCP/UDP-only rules.

Counter names include `OversizedPacketsDropped`, `PmtuSignalsGenerated`, `PmtuSignalsSkipped`, `PmtuSignalsRateLimited`, `PmtuSignalsQueueDropped` and `TunWriteFailures`. Kernel gateways and the Windows WinDivert engine still bound packets at the gateway TUN MTU before the server can read them, and the server does not refragment oversized IPv4 packets.

## Limits

- **Verified (2027-01-02):** on x86_64 Linux (Ubuntu 24.04.5, kernel 6.8.0-155-generic, .NET SDK 11.0.101, MsQuic 2.6.5 OpenSSL), the unchanged `scripts/v1/l3-linux-e2e-test.sh` from main passed with both `standard` and `LINGRAN_L3_E2E_SCENARIO=pmtu` (exit code 0; client, gateway and target PMTU-probe roles all 1/1). The topology was a real client TUN → MsQuic QUIC-L3 → kernel nftables/NAT gateway TUN → target namespace; it covered IPv4/IPv6 TCP, UDP, ICMP/ICMPv6 echo, kernel ICMP errors for closed UDP ports, policy-denied ports and destinations, the Faulted blackhole after shutdown, explicit-stop rollback and MTU 1280 IPv4 Fragmentation Needed / IPv6 Packet Too Big. External packet captures and kernel snapshots were retained as local verification evidence and are not committed. That host had no public Internet egress, so real public destinations were not exercised.
- Windows client to Windows WinDivert server L3 and macOS full-tunnel capture on a real route table have not been validated end to end; test your topology before relying on them. Windows client compact full-tunnel is exercised only against a WSL2 Linux kernel gateway.
- The Windows client owns only its scoped inbound ICMP firewall allowances; the Windows WinDivert server gateway does not manage firewall or WFP state.
- No L3 mode provides DNS proxying, system DNS takeover, an OS-wide kill switch or system-proxy integration. Desktop does not expose L3; Android and iOS configure L3 from app-private JSON.
- WinDivert 2.2.2 is distributed unmodified with Windows x64 archives and is loaded only by explicit raw FastTCP and Windows L3 gateway paths; Lingran selects LGPL-3.0-only from the upstream LGPL-3.0-only OR GPL-2.0-only dual license and includes license, notice, provenance and source-offer files under `licenses/`. The macOS LaunchDaemon helper produces an unsigned plist and is not a signed installer.

## Related pages

- [Protocols and modes](protocols.md) for how L3 relates to the StreamCore/FastTCP raw/TLS-TCP profiles.
- [Client configuration](client.md) and [Server configuration](server.md) for shared fields and non-L3 setup.
- [Security and trust](security.md) for permissions and trust boundaries.
- [Troubleshooting](troubleshooting.md) for `cli.l3_*`, `host.l3_*` and rollback errors.

---

**English** | [简体中文](../zh-CN/l3-host.md) · [Documentation index](index.md)
