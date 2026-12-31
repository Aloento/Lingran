# QUIC-L3/1 host opt-in (raw IP)

<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

**English** | [简体中文](../zh-CN/l3-host.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

QUIC-L3/1 is an **explicit opt-in, off-by-default** raw-IP TUN host path. It is separate from the legacy `tun`/Windows TUN slice and does not replace or change the QUIC-STREAM/1 or UDP proxy paths. Configuring `l3` requires `--l3 --l3-state-dir <absolute-directory>` on the client; the server and client must both be configured for L3. This page covers the user-facing contract and the evidence boundary. Full flags are in the [CLI reference](cli.md). This is not a claim of complete or cross-platform-qualified L3.

## Scope and design

- TLS 1.3 only, ALPN `ts1-quic-l3/1`, TS1Q bearer admission, QUIC DATAGRAM raw-IP transport with dynamic leases, and no fallback to QUIC-STREAM/1, HTTP/3, or UDP exit.
- Linux and macOS 14+ kernel gateways handle forwarding, NAT (IPv4 and IPv6), and kernel ICMP/ICMPv6 errors. The macOS gateway adds a scoped, bounded C# IPv4 Fragmentation Needed (type 3 code 4) fallback for an XNU dropped-error bug; it does no other user-space NAT, forwarding, or ICMP. The Windows WinDivert Model R2 gateway is a bounded C# engine over the signed WinDivert driver for NAT/allowlist/state and translation of kernel-emitted ICMP errors/PTBs. It is not WFP kernel NAT and does not synthesize ICMP replies.
- On the server, `l3` and `quicStream` are mutually exclusive. `--tls12-compatibility` is rejected with `l3` (`host.l3_tls12_conflict`). Unsupported platforms fail closed (`host.l3_platform_unsupported`).
- Desktop is not wired to `l3`. The client never edits OS DNS, `/etc/resolv.conf`, or system-proxy settings in L3 mode.

## Platform requirements

| Platform | Client backend | Server gateway |
| :--- | :--- | :--- |
| **Linux** | Linux TUN route/address backend. Full-path E2E passed at reviewed tip `0b99e044` on 2026-12-30 with real TUN, `L3TunHost`, QUIC, kernel gateway, TCP/UDP/ICMP targets, and clean `StopAsync` rollback. | Linux kernel gateway (`L3LinuxGatewayBackend`), root, nftables/conntrack/iproute2, IPv4+IPv6. |
| **Windows** | Wintun backend with elevation; real address/route transaction gate passed. Dual-stack socket-level E2E over a WSL2 Linux kernel gateway passed in CI `52966391122` (tip `afe19e14`) and CI `52969721498` after merge. The production client platform now owns and journals scoped inbound ICMPv4 type 3 / ICMPv6 type 1 firewall allowances on its own tunnel adapter and lease; the updated elevated WSL2 E2E passed runs `52994456547` (dual-stack) and `52994456584` (IPv4) at tip `1802a6bd`; at tip `c1cf6380`, CI run `53023443714` passed both split-dualstack and production compact full-tunnel modes (74 focused managed tests, Windows E2E 1/1 and Linux `GatewayRole` 1/1 in each job, full-tunnel apply 4048 ms within the 10 s reservation). | WinDivert Model R2 gateway (`L3WindowsWinDivertGatewayBackend`) with operator-supplied WinDivert 2.2.2 directory. Real dual-stack host-path gate with a WSL2 Linux client passed in CI `52957182717` (tip `10541758`) and CI `52969721541`. Not WFP kernel NAT; release/LGPL approval pending. |
| **macOS** | utun backend with privileges; real address/route gate passed (CI `52734662828`: 157/157 unprivileged + 3/3 privileged tests; rerun `52740444092` at main `650bcc98`). | macOS 14+ kernel gateway with dual-stack NAT44/NAT66, PF anchors, and the scoped IPv4 Fragmentation Needed fallback (real gate run `52879994546`; live server-gateway + MsQuic client-session raw-packet slice passed in run `52956904443`). |

## Server configuration

Add an `l3` section to an otherwise valid version-1 server document instead of `quicStream`. The complete minimal `l3` section below uses documentation values; replace the token store, interface, state directory, pools, and allowlist for your host.

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/tsubasa/tokens",
    "allow": [
      { "cidr": "0.0.0.0/0", "protocols": ["tcp", "udp"], "ports": [443] },
      { "cidr": "0.0.0.0/0", "protocols": ["icmp"] },
      { "cidr": "::/0", "protocols": ["icmpv6"] }
    ],
    "egressInterface": "eth0",
    "stateDirectory": "/var/lib/tsubasa/l3",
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
| `bind`, `port` | Canonical IP literal and UDP port 1–65535 for the dedicated QUIC-L3/1 listener. `--ephemeral-ports-for-testing` binds port 0 only for tests. |
| `tokenStoreDirectory` | Existing absolute bearer-token store. Tokens are checked by TS1Q admission; lease cleanup runs per session. |
| `allow` | 1–256 explicit destination rules shared by the gateway and QUIC server. `protocols` is a non-empty subset of `tcp`, `udp`, `icmp`, `icmpv6`. TCP/UDP rules require either `anyPorts: true` or explicit `ports` 1–65535, not both; ICMP rules carry no ports. Use canonical CIDRs. Special, local, pool, and gateway destinations are dropped before allow rules. The example uses broad placeholders; narrow them for real use. |
| `egressInterface` | Existing host egress interface for kernel forwarding/NAT, or the Windows adapter alias. It must differ from the TUN. |
| `stateDirectory` | Absolute dedicated state directory for the gateway lock and durable journal/recovery data. |
| `includeIpv6` | Default `true`. When true, both `ipv6Pool` and `ipv6Gateway` are required; when false, both must be absent and IPv6 leases/NAT are disabled. |
| `ipv4Pool`, `ipv4Gateway` | Required canonical IPv4 pool (no host bits) and gateway address. With IPv6 included, `ipv6Pool` and `ipv6Gateway` are required canonical values. Pools must not overlap host/egress subnets. |
| `maxSessions`, `mtu`, `ttlSeconds` | 1–32 sessions, MTU 1280–1500, TTL 1–300 seconds (defaults 8, 1500, 60). |
| `tunName` | Optional. Linux default `tsl3s0`; macOS default `auto` (kernel-assigned `utunN`) or an explicit `utun0`–`utun65534`. |
| `pfAnchorName` | macOS 14+ PF filter anchor, default `tsl3gw` (`[a-z][a-z0-9_]{0,18}`; NAT anchor `<name>_nat`, scrub anchor `<name>_scrub`). Valid with IPv4-only or dual-stack; rejected on Linux. |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | Linux-only gateway overrides; defaults `tsl3`, `4242`, `4240`, `/usr/sbin/ip`, `/usr/sbin/nft`. Non-default values on macOS are rejected. |

Server commands:

```text
TsubasaSharp.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
TsubasaSharp.ServerHost serve --config /abs/path/server.json --allow-external-certificate-files
```

On Linux or macOS 14+ the host selects that platform's kernel backend. On Windows, the host selects the WinDivert Model R2 gateway when the `l3` section supplies an adapter-alias `egressInterface` and an absolute `winDivertDllDirectory`; `serve` then verifies the operator-supplied WinDivert 2.2.2 DLL/SYS hashes and driver Authenticode before mutating TUN/WFP/routing state. Missing or invalid Windows WinDivert supply fails closed. Other hosts, or Windows documents without a usable WinDivert configuration, report `host.l3_platform_unsupported` (or the specific backend preflight error) unless an embedding caller supplies the documented test/embedding factory. Startup failure rolls back owned state; shutdown disposes the QUIC server before gateway rollback. A failed lease cleanup quarantines the lease rather than silently forgetting it.

## Client configuration and commands

Add an `l3` section to an otherwise valid client document. The referenced node supplies the endpoint host, optional `serverName`, and bearer-token `credential`. This full-capture example captures both address families:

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
| `nodeId`, `port` | `nodeId` must reference a configured node; `port` is 1–65535 and is combined with the node endpoint host for the dedicated QUIC-L3/1 UDP endpoint. |
| `capture.mode` | `split` (default) captures only listed `routes`; `full` captures both `0.0.0.0/0` and `::/0` and forbids `routes`. The required lease family mask comes from the capture plan. |
| `capture.routes` | Split only: 1–128 canonical unique CIDRs. Full mode: omitted or empty. |
| `interfaceName` | Optional TUN name (1–127 characters, no control characters or `\|`). Linux default `tsl3c0`. |
| `requestedMtu` | 1280–1500, default 1500. The server OFFER must be at least 1280 and must not exceed the request; the accepted OFFER MTU is bound to the TUN and used for interface/route setup. |
| `captureTable`, `bypassRuleBasePriority`, `dispatchRulePriority` | Linux policy-routing inputs. Table default `51820` (1–2,000,000,000, excluding 253/254/255); bypass base default `16000` and dispatch default `17000`, both 1–32765 with bypass strictly below dispatch. |

Client rules and commands:

- `--l3` and `--l3-state-dir` must be supplied together and only with an `l3` section. `run` also requires `--trust-root <file>`. There is no implicit fallback to another transport.
- The client captures only explicit split CIDRs or both default prefixes in explicit full mode. Protection bypasses for the relay endpoint, local interfaces, and platform-reserved prefixes are added before dispatch rules. Routes/rules are applied transactionally with a durable journal.
- On unexpected session closure the host enters `Faulted` and retains the TUN and routes until an explicit stop, so traffic cannot silently leak outside the tunnel. `StopAsync` sends BYE/Close, disposes the session, and rolls back while the TUN is still open. Rollback failure retains the journal/TUN and reports `l3.rollback_failed`; an incomplete prior transaction is refused at startup with `l3.recovery_failed`.
- `l3` conflicts with a configured `tun`, custom DNS, Fake-IP, `systemProxy.enabled`, `--tun-*` flags, and `--rule-set-store` (`cli.l3_conflict` and related diagnostics). DNS and OS proxy settings are never touched.

```text
tsubasa check-config --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
tsubasa run --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
```

## Windows client ICMP firewall allowances

The production Windows L3 client TUN platform now owns the two scoped inbound allowances needed for translated ICMP errors: ICMPv4 type 3 and ICMPv6 type 1, bound to its tunnel adapter alias and lease address. They are part of the same durable `PlatformTunTransactionManager` journal as routes and addresses: apply plans and verifies them; rollback removes them before routes/addresses and verifies absence; partial-apply and rollback failures compensate or recover while retaining the journal when needed. A stale owned-prefix rule, inaccessible firewall state, or replaced rule fails closed without mutation (a replaced rule is refused rather than deleted).

In full-tunnel mode the Windows client platform realizes the semantic carved plan compactly: one `0.0.0.0/0` and one `::/0` NetMgmt capture route on its Wintun adapter (interface metric capped at 4, lowered further when an observed physical default would otherwise tie, and fail-closed when it cannot win), with every protected bypass installed before the defaults as an explicit more-specific non-TUN route (or reused only when existing non-TUN coverage is verified). Existing non-TUN routes outside the protected bypass set, a missing relay path, and post-apply metric or coverage drift are refused; post-apply verification also proves every bypass prefix is covered, and rollback removes the defaults and owned bypass routes and verifies no owned residue.

Evidence: local non-elevated verification on branch `v1/agent/l3-windows-fulltunnel2` at `c1cf63804a76c6110faf46ca8d910399e713ac73` passed 74/74 `WindowsL3ClientTun` tests and 305/305 `TsubasaSharp.L3.Hosts.Tests` tests with a 0 warnings/0 errors build. The elevated WSL2 E2E matrix at the same tip passed CI run `53023443714` (workflow `.github/workflows/l3-win-client-v6-wsl-e2e.yml`) in both modes: `split-dualstack` (`elapsed_ms=2801`) and `full-tunnel` (`elapsed_ms=4048`, `tun_effective_metric_v4=5 tun_effective_metric_v6=5`, `bypass_plan_prefixes=14 bypass_routes_owned_added=9 all_bypass_prefixes_covered=True`, `target_more_specific_non_tun_routes=0`), with Windows E2E 1/1, Linux `GatewayRole` 1/1 and 74 focused managed tests in each job. Real socket UDP/TCP/ICMP v4+v6 echo/NAT44/NAT66, translated errors surfaced as `WSAECONNRESET`, and policy-deny traffic was verified. Product-owned `TsubasaSharp-L3-63d41c2a4923e2de-ICMPv4` type 3 and `...-ICMPv6` type 1 rules were added with `temporary=False owner=windows_l3_client_platform`, and rollback removed and verified absent both rules and full-tunnel routes: `WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED bypass_owned_routes_removed=9 capture_tun_routes_removed=True no_owned_route_residue=True`, `WSL_E2E_CLIENT_ROLLBACK_VERIFIED ... product_owned_firewall_rules_removed=True`, and `WSL_E2E_FULL_VERIFIED ... firewall_allowance=product_owned_scoped_icmpv4_type3_and_icmpv6_type1`. Earlier runs at tip `1802a6bd` (`52994456547` dual-stack, `52994456584` IPv4, 58 focused tests) proved the same ownership; `52966391122` used test-created rules.

WFP, DNS takeover, an OS-wide kill switch and installer/service packaging remain unmanaged/unproven; these allowances are scoped firewall rules, not a WFP integration. The Windows client full-tunnel slice is qualified only for Windows client → WSL2 Linux kernel gateway: the Faulted blackhole proof covers retained captured destinations (`WSL_E2E_CAPTURE_BLACKHOLE_NO_LEAK_VERIFIED scope=captured_destinations`), not DNS, bypassed destinations or traffic outside capture, and no installer/service firewall provisioning exists for the server or arbitrary translated-ICMP hosts. Same-topology Windows client → Windows WinDivert server remains unproven and needs a second Windows stack/VM.

## Windows WinDivert server fields

On Windows the server needs an operator-supplied WinDivert 2.2.2 directory and these `l3` fields in addition to the common fields above:

| Field | Rule and default |
| :--- | :--- |
| `winDivertDllDirectory` | Required absolute, non-trailing directory path containing the WinDivert DLL/SYS. `check-config` checks syntax only; `serve` verifies pinned DLL/SYS SHA-256 hashes and driver Authenticode before any TUN/WFP/route/forwarding mutation. |
| `winDivertExternalIpv4`, `winDivertExternalIpv6` | Optional address literals; if omitted, the backend auto-selects usable egress-adapter addresses. `winDivertExternalIpv6` is forbidden when `includeIpv6` is false. |
| `winDivertUdpIdleSeconds`, `winDivertTcpIdleSeconds`, `winDivertIcmpIdleSeconds` | Idle timeouts; defaults 60, 300, and 60 seconds. |
| `winDivertPortRangeStart`, `winDivertPortRangeEnd` | NAT port range; defaults 49152 and 65535. |
| `winDivertWfpSublayerWeight` | WFP sublayer weight; default 32768. |

WinDivert is not WFP kernel NAT. Release/LGPL approval is pending, and no synthetic ICMP is generated.

## Evidence and remaining gaps

| Claim or path | Status |
| :--- | :--- |
| Linux client full path | Passed reviewed tip `0b99e044` on 2026-12-30, including clean `StopAsync` rollback (journal `RolledBack`, 265 entries). |
| Windows client Wintun backend | Elevated real address/route transaction gate passed. Dual-stack E2E against a WSL2 Linux kernel gateway passed in CI `52966391122` (tip `afe19e14`) and CI `52969721498` after merge; that run used test-created scoped ICMPv4 type 3/ICMPv6 type 1 firewall rules. The production client platform now owns and journals those allowances (see above); the updated elevated E2E passed runs `52994456547` (dual-stack) and `52994456584` (IPv4) at tip `1802a6bd` with 58 focused tests. At tip `c1cf6380`, CI run `53023443714` passed both split-dualstack and compact full-tunnel modes against the WSL2 Linux kernel gateway: explicit non-TUN bypass coverage, compact defaults, no more-specific non-TUN target route, real traffic/deny and rollback with no owned route residue (`WSL_E2E_FULL_TUNNEL_ROUTES_VERIFIED`, `WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED`), 74 focused tests in each job. |
| Windows WinDivert server gateway | Real dual-stack host-path gate with a WSL2 Linux client passed in CI `52957182717` (tip `10541758`) and CI `52969721541`, with policy deny and client/gateway rollback. |
| Windows client → Windows WinDivert server, same topology | **Unproven.** Hosted containers reject Wintun/WinDivert; a single Windows host lease shadows the server TUN. A second host/VM is needed to test this path. |
| Windows/macOS full-tunnel routes | **Windows client full-tunnel only partially qualified**: CI `53023443714` (tip `c1cf6380`) passed compact Wintun defaults plus explicit protected bypasses, route readback, socket TCP/UDP/ICMP v4+v6 echo/NAT44/NAT66, policy deny and clean rollback against a WSL2 Linux kernel gateway; apply took 4048 ms within the 10 s reservation. Faulted state retains capture routes and real socket probes time out for captured destinations (scoped blackhole; not DNS or an OS-wide kill switch). macOS full-tunnel qualification remains unproven. |
| macOS client backend | Privileged real-utun address/route gate passed (CI `52734662828`: 157/157 unprivileged + 3/3 privileged; rerun `52740444092` at main `650bcc98`). |
| macOS server gateway | Dual-stack with scoped bounded C# IPv4 Fragmentation Needed fallback for XNU (real gate run `52879994546`); live server-gateway + MsQuic client-session raw-packet slice passed run `52956904443`. Routed `L3TunHost` client + gateway E2E on one macOS host is blocked by the single XNU FIB and LaunchDaemon packaging/signing is unproven. Not accepted as M2-M. |
| Windows WinDivert release terms | Operator supplies the driver; release/LGPL approval is pending. The Windows L3 client platform owns only its scoped inbound ICMP firewall allowances; the Windows WinDivert server gateway does not manage firewall/WFP and does not synthesize ICMP. |
| Legacy Windows `tun` slice | Separate from L3; injected-double tests only and no live Wintun/route mutation. See [Windows TUN opt-in](windows-tun.md). |

## Related pages

- [Protocols and modes](protocols.md) for how L3 relates to the QUIC-STREAM/1 profiles.
- [Client configuration](client.md) and [Server configuration](server.md) for shared fields and non-L3 setup.
- [Status and limits](status.md) for the overall delivery boundary.
- [Troubleshooting](troubleshooting.md) for `cli.l3_*`, `host.l3_*`, and rollback errors.

---

**English** | [简体中文](../zh-CN/l3-host.md) · [Documentation index](index.md)