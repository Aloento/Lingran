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
| **Windows** | Wintun backend with elevation; real address/route transaction gate passed. Dual-stack socket-level E2E over a WSL2 Linux kernel gateway passed in CI `52966391122` (tip `afe19e14`) and CI `52969721498` after merge. The production client platform owns and journals scoped inbound ICMPv4 type 3 / ICMPv6 type 1 firewall allowances on its own tunnel adapter and lease, verifies owned-rule identity by rule Name/Description/exact suffix, and leaves non-relay protected bypass prefixes unrouted when an address family lacks a non-Wintun default (relay endpoints fail closed). The updated elevated WSL2 E2E passed runs `53005375937` (dual-stack) and `53006158244` (IPv4) at tip `ca387695` and run `53006749549` at tip `7082db93`, with 68 focused tests and no test-owned firewall rules or IPv6 default-path fixture (`WSL_E2E_IPV6_DEFAULT_PATH_NOT_ADDED`). At tip `c1cf6380`, CI run `53023443714` passed both split-dualstack and compact full-tunnel modes with 74 focused managed tests, Windows E2E 1/1 and Linux `GatewayRole` 1/1 in each job (full-tunnel apply 4048 ms within the 10 s reservation). On the merged tree, local verification passes 74/74 `WindowsL3ClientTun` and 334/334 `L3.Hosts.Tests` with a 0 warnings/0 errors rebuild. | WinDivert Model R2 gateway (`L3WindowsWinDivertGatewayBackend`) with operator-supplied WinDivert 2.2.2 directory. Real dual-stack host-path gate with a WSL2 Linux client passed in CI `52957182717` (tip `10541758`) and CI `52969721541`. Not WFP kernel NAT; release/LGPL approval pending. |
| **macOS** | utun backend with privileges; real address/route gate passed (CI `52734662828`: 157/157 unprivileged + 3/3 privileged tests; rerun `52740444092` at main `650bcc98`). The production client platform plans eligible full-family captures as compact local `/1` half-defaults after protected bypass routes, records configured-family default and target-utun route baselines before apply, and verifies default/target-utun route identities, usable bypass paths and flags after apply with journaled rollback; local fake-runner tests pass (`L3.Hosts.Tests` 350/350, `MacOsL3ClientTunPlatformTests` 34/34) but this path has not been run on a real macOS route table. | macOS 14+ kernel gateway with dual-stack NAT44/NAT66, PF anchors, and the scoped IPv4 Fragmentation Needed fallback (real gate run `52879994546`; live server-gateway + MsQuic client-session raw-packet slice passed in run `52956904443`). The unsigned C# LaunchDaemon helper and guarded real root ServerHost launchd lifecycle gate passed CI `53011403330` at tip `ab9f1072` (see below). |

## Server configuration

Add an `l3` section to an otherwise valid version-1 server document instead of `quicStream`. The complete minimal `l3` section below uses documentation values; replace the token store, interface, state directory, pools, and allowlist for your host.

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/lingran/tokens",
    "allow": [
      { "cidr": "0.0.0.0/0", "protocols": ["tcp", "udp"], "ports": [443] },
      { "cidr": "0.0.0.0/0", "protocols": ["icmp"] },
      { "cidr": "::/0", "protocols": ["icmpv6"] }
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
| `bind`, `port` | Canonical IP literal and UDP port 1–65535 for the dedicated QUIC-L3/1 listener. `--ephemeral-ports-for-testing` binds port 0 only for tests. |
| `tokenStoreDirectory` | Existing absolute bearer-token store. Tokens are checked by TS1Q admission; lease cleanup runs per session. |
| `allow` | 1–256 explicit destination rules shared by the gateway and QUIC server. `protocols` is a non-empty subset of `tcp`, `udp`, `icmp`, `icmpv6`. TCP/UDP rules require either `anyPorts: true` or explicit `ports` 1–65535, not both; ICMP rules carry no ports. Use canonical CIDRs. Special, local, pool, and gateway destinations are dropped before allow rules. The example uses broad placeholders; narrow them for real use. |
| `egressInterface` | Existing host egress interface for kernel forwarding/NAT, or the Windows adapter alias. It must differ from the TUN. |
| `stateDirectory` | Absolute dedicated state directory for the gateway lock and durable journal/recovery data. |
| `includeIpv6` | Default `true`. When true, both `ipv6Pool` and `ipv6Gateway` are required; when false, both must be absent and IPv6 leases/NAT are disabled. |
| `ipv4Pool`, `ipv4Gateway` | Required canonical IPv4 pool (no host bits) and gateway address. With IPv6 included, `ipv6Pool` and `ipv6Gateway` are required canonical values. Pools must not overlap host/egress subnets. |
| `maxSessions`, `mtu`, `ttlSeconds` | 1–32 sessions, MTU 1280–1500, TTL 1–300 seconds (defaults 8, 1500, 60). `mtu` is the server's maximum: a client `requestedMtu` above it is rejected with `0x1204`; otherwise the OFFER uses the accepted requested value and never exceeds it. |
| `tunName` | Optional. Linux default `tsl3s0`; macOS default `auto` (kernel-assigned `utunN`) or an explicit `utun0`–`utun65534`. |
| `pfAnchorName` | macOS 14+ PF filter anchor, default `tsl3gw` (`[a-z][a-z0-9_]{0,18}`; NAT anchor `<name>_nat`, scrub anchor `<name>_scrub`). Valid with IPv4-only or dual-stack; rejected on Linux. |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | Linux-only gateway overrides; defaults `tsl3`, `4242`, `4240`, `/usr/sbin/ip`, `/usr/sbin/nft`. Non-default values on macOS are rejected. |

Server commands:

```text
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost serve --config /abs/path/server.json --allow-external-certificate-files
```

On Linux or macOS 14+ the host selects that platform's kernel backend. On Windows, the host selects the WinDivert Model R2 gateway when the `l3` section supplies an adapter-alias `egressInterface` and an absolute `winDivertDllDirectory`; `serve` then verifies the operator-supplied WinDivert 2.2.2 DLL/SYS hashes and driver Authenticode before mutating TUN/WFP/routing state. Missing or invalid Windows WinDivert supply fails closed. Other hosts, or Windows documents without a usable WinDivert configuration, report `host.l3_platform_unsupported` (or the specific backend preflight error) unless an embedding caller supplies the documented test/embedding factory. Startup failure rolls back owned state; shutdown disposes the QUIC server before gateway rollback. A failed lease cleanup quarantines the lease rather than silently forgetting it.

## macOS LaunchDaemon service helper

`ServerHost service` is a focused, unsigned LaunchDaemon helper for the macOS L3 gateway. It is not a general service manager and does not install a PKG.

```text
Lingran.ServerHost service render    --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]
Lingran.ServerHost service install   --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]
Lingran.ServerHost service status    [--label <label>]
Lingran.ServerHost service uninstall [--label <label>]
```

- `render` and `install` run the same strict server document, certificate, token-store and macOS gateway option mapping checks as `check-config`. `render` validates first, writes only the plist XML to stdout, and sends warnings/diagnostics to stderr; `--server-executable` is a render-only override. `install` uses the running self-contained ServerHost executable. Both require canonical absolute macOS paths; the config file and executable are not copied, and uninstall does not remove configuration, logs, token store or gateway state.
- The default label is `com.lingran.l3-gateway`, the plist is `/Library/LaunchDaemons/<label>.plist`, and the ownership record (schema version, label, plist SHA-256) is `/Library/Application Support/Lingran/launchd/<label>.json`. The daemon runs as `root:wheel` with `RunAtLoad`, `KeepAlive`, `ThrottleInterval=10`, `Umask=0077`, standard logs under `/Library/Logs/Lingran/`, and `DOTNET_EnableDiagnostics=0`.
- `install`, `status` and `uninstall` require root on macOS and use the system launchd domain. Fresh install and automatic repair of a missing owned plist first require `launchctl print` to report the label not loaded; an already-loaded label fails closed with `l3.macos_launchd_unmanaged` before any file is written or deleted. A fresh install writes the ownership record before the plist, validates with `plutil -lint`, bootstraps with `launchctl bootstrap system <plist>`, and verifies the label with `launchctl print`. If installation or post-bootstrap verification fails it bootouts only a job whose bootstrap succeeded in this attempt and removes only the newly written owned pair; a failed bootstrap never unloads a pre-existing loaded job that may use the same label. If rollback cannot be verified it retains the ownership record and fails with `l3.macos_launchd_rollback_failed`.
- Existing unowned or modified files are never overwritten, unloaded or deleted. An owned service with a different definition is refused (`l3.macos_launchd_definition_changed`); run `service uninstall` explicitly before installing a changed definition. `uninstall` bootouts a loaded service, verifies it is unloaded, then removes only the owned plist and ownership record.
- The contract is covered by fake-launchctl unit tests and the guarded real-launchctl workflow `.github/workflows/l3-macos-service.yml`. That gate installs a uniquely labeled generated plist running `/bin/sleep` to prove plist acceptance, mode/ownership, live status, modified-plist refusal and clean uninstall; it also runs the published self-contained ServerHost as root under launchd with a synthetic PKI, bearer token store and IPv4 L3 config. The real ServerHost gate verifies `launchctl print` running state/PID, root-owned `serve --config` arguments, bound TCP cover (LISTEN) and UDP L3 sockets, `serve: listening`/listener/`carrier: QUIC-L3/1`/`quic-l3` logs, graceful SIGTERM `serve: stopping`/`stopped`, clean uninstall and process/listener disappearance. It deliberately does not assert a TCP TLS 1.3 cover handshake: on macOS .NET 11 `SslStream` defaults to SecureTransport (TLS 1.2 maximum), while the Network.framework TLS 1.3 opt-in has an in-process handshake stall tracked by `dotnet/runtime#138774` and fixed only in .NET 12. The gate does not route client `L3TunHost` traffic through the daemon, prove a signed/notarized PKG or claim full supervisor qualification.
- Passing evidence: run `53011403330` (macOS 26.7.3 arm64, .NET SDK 11.0.101) at tip `ab9f1072` passed `L3.Hosts.Tests` 307/307, `ServerHostMacOsServiceTests` 7/7, the privileged `/bin/sleep` launchctl gate 1/1, the gated render gate 1/1, and the real ServerHost under launchd 1/1 (marker `[macos-service-gate] real-serverhost-under-launchd completed`). The retained artifact `macos-l3-service-gate-53011403330-1` records launchd running pid `2201`, root-owned `serve --config` arguments, TCP cover LISTEN `127.0.0.1:49237`, UDP L3 socket `:59151` (macOS lsof renders MsQuic's socket as IPv6 wildcard `*:59151`; server logs report `127.0.0.1:59151`), protocol logs, `bootoutExit=0`, graceful `serve: stopping`/`stopped`, `uninstallExit=0`, final `plist=false record=false ownership=absent loaded=false`, `pidGone=true`, `portsFreed=true`, and always-run cleanup with no test plist, ownership record, log or root-host staging directory left.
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
| `requestedMtu` | 1280–1500, default 1500. The client's maximum acceptable MTU; it must not exceed the server `mtu` (otherwise the server rejects the request with `0x1204`). When accepted, the server OFFER carries exactly this value, and the client rejects an OFFER above it before `beforeConfirm`. The accepted OFFER MTU is bound to the TUN and used for interface/route setup. |
| `captureTable`, `bypassRuleBasePriority`, `dispatchRulePriority` | Linux policy-routing inputs. Table default `51820` (1–2,000,000,000, excluding 253/254/255); bypass base default `16000` and dispatch default `17000`, both 1–32765 with bypass strictly below dispatch. |

Client rules and commands:

- `--l3` and `--l3-state-dir` must be supplied together and only with an `l3` section. `run` also requires `--trust-root <file>`. There is no implicit fallback to another transport.
- The client captures only explicit split CIDRs or both default prefixes in explicit full mode. Protection bypasses for the relay endpoint, local interfaces, and platform-reserved prefixes are added before dispatch rules. Routes/rules are applied transactionally with a durable journal.
- On unexpected session closure the host enters `Faulted` and retains the TUN and routes until an explicit stop, so traffic cannot silently leak outside the tunnel. `StopAsync` sends BYE/Close, disposes the session, and rolls back while the TUN is still open. Rollback failure retains the journal/TUN and reports `l3.rollback_failed`; an incomplete prior transaction is refused at startup with `l3.recovery_failed`.
- `l3` conflicts with a configured `tun`, custom DNS, Fake-IP, `systemProxy.enabled`, `--tun-*` flags, and `--rule-set-store` (`cli.l3_conflict` and related diagnostics). DNS and OS proxy settings are never touched.
- The Windows client platform owns and journals scoped inbound ICMPv4 type 3 / ICMPv6 type 1 firewall allowances on its tunnel adapter and lease (see below). In non-compact split mode, when an address family has no non-Wintun default route, the Windows planner records non-relay protected bypass prefixes as `unrouted-no-physical-default` rather than installing bypass routes; carved capture routes are already validated disjoint, so those prefixes stay outside TUN. In compact full-tunnel mode it instead installs explicit protected bypass routes before the defaults using verified existing non-TUN coverage or an on-link path on a non-Wintun adapter when no physical default exists (the elevated full-tunnel E2E exercises this without a test-owned IPv6 default fixture); relay endpoints remain host-route requirements and fail closed (`route.no-physical-default`) without a non-TUN path.

```text
lingran check-config --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
lingran run --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
```

## Windows client ICMP firewall allowances

The production Windows L3 client TUN platform now owns the two scoped inbound allowances needed for translated ICMP errors: ICMPv4 type 3 and ICMPv6 type 1, bound to its tunnel adapter alias and lease address. They are part of the same durable `PlatformTunTransactionManager` journal as routes and addresses: apply plans and verifies them; rollback removes them before routes/addresses and verifies absence; partial-apply and rollback failures compensate or recover while retaining the journal when needed. A stale owned-prefix rule, inaccessible firewall state, or replaced rule fails closed without mutation (a replaced rule is refused rather than deleted).

In compact full-tunnel mode, the Windows client platform realizes the semantic carved plan as one `0.0.0.0/0` and one `::/0` NetMgmt capture route on its Wintun adapter (interface metric capped at 4 and lowered further when an observed non-TUN default would tie or win; apply fails closed before mutation when it cannot win). Every protected bypass is installed before the defaults as an explicit more-specific non-TUN route, using verified existing coverage or an on-link bypass route on a non-Wintun adapter where no physical default exists; relay endpoints still fail closed without a non-TUN default. Existing non-TUN routes outside the protected bypass set, missing relay paths and post-apply metric or coverage drift are refused, post-apply verification proves every bypass prefix is covered, and rollback removes the defaults and owned bypass routes and verifies no owned route residue.

Evidence: local non-elevated verification passed 68/68 `WindowsL3ClientTun` tests with a 0 warnings/0 errors build (and 299/299 `L3.Hosts` tests in the same slice). Production-owned rules were first verified by elevated runs `52995656838` (dual-stack) and `52995656884` (IPv4) at tip `337656ce` with 58 focused tests. The hardened readback/identity and IPv6 no-default bypass changes at tip `ca387695` passed elevated runs `53005375937` (dual-stack) and `53006158244` (IPv4-only), and final tip `7082db93` passed run `53006749549` (workflow `.github/workflows/l3-win-client-v6-wsl-e2e.yml`: Windows E2E 1/1, Linux `GatewayRole` 1/1 and 68 focused managed tests; `elapsed_ms=2678`, `timeout_overrides=none`). The E2E test now relies on product-owned rules only, asserts both the product snapshot and raw Windows Firewall readback with rule Name/Description/exact identity, emits `WSL_E2E_CLIENT_FIREWALL_RULE_ADDED ... temporary=False owner=windows_l3_client_platform`, `WSL_E2E_CLIENT_FIREWALL_RULE_REMOVED ... absent=True owner=windows_l3_client_platform`, `WSL_E2E_CLIENT_ROLLBACK_VERIFIED ... product_owned_firewall_rules_removed=True`, and no longer installs a test-owned IPv6 default-path fixture (`WSL_E2E_IPV6_DEFAULT_PATH_NOT_ADDED production_bypass_policy=True test_owned_route=False test_owned_address=False`). Translated errors surfaced as `WSAECONNRESET` (`nat44`/`nat66`). The earlier run `52966391122` (tip `afe19e14`) used test-created rules and a test-owned IPv6 default-path fixture and remains historical evidence. At tip `c1cf6380`, elevated CI run `53023443714` passed both split-dualstack (`elapsed_ms=2801`) and compact full-tunnel (`elapsed_ms=4048`, `tun_effective_metric_v4=5 tun_effective_metric_v6=5`, `bypass_plan_prefixes=14 bypass_routes_owned_added=9 all_bypass_prefixes_covered=True`, `target_more_specific_non_tun_routes=0`) jobs with Windows E2E 1/1, Linux `GatewayRole` 1/1 and 74 focused managed tests each. Full-tunnel rollback restored baseline Wintun metric 5 with `AutomaticMetric=Enabled` and removed 9 owned bypass routes (`WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED bypass_owned_routes_removed=9 capture_tun_routes_removed=True no_owned_route_residue=True`), and the platform worker splits base `Set-NetIPInterface` restore properties from metric/automatic-metric restoration and launches from a per-session temp PowerShell script instead of `-EncodedCommand`. After merging main `3fb1b395`, local verification passes 74/74 focused tests and 334/334 `L3.Hosts.Tests` with a 0 warnings/0 errors rebuild.

WFP, DNS takeover, an OS-wide kill switch, installer/service packaging and server/arbitrary-host translated-ICMP firewall provisioning remain unmanaged/unproven; these allowances are scoped firewall rules, not a WFP integration. Compact Windows full-tunnel is qualified only for Windows client → WSL2 Linux kernel gateway: the Faulted blackhole proof covers retained captured destinations (`WSL_E2E_CAPTURE_BLACKHOLE_NO_LEAK_VERIFIED ... scope=captured_destinations`), not DNS, bypassed destinations or traffic outside capture. Same-topology Windows client -> Windows WinDivert server remains unproven.

## macOS client compact full-tunnel routes

The production macOS client TUN platform (`MacOsTunPlatformBackend` / `MacOsL3ClientTunPlatform`) can realize a full-family capture as one pair of local `/1` capture routes per eligible address family (`0.0.0.0/1` + `128.0.0.0/1`, `::/1` + `8000::/1`) instead of hundreds of host-route-carved prefixes, while never installing or replacing an IPv4/IPv6 default route. A family qualifies only when its effective captures plus protected bypasses partition the whole family, the target utun has no route in that family, every existing non-default route is wholly inside a protected bypass prefix, and each protected bypass either has exactly one usable, supported non-TUN route for its exact prefix (left unowned) or has one unique usable non-TUN original path. Multiple exact routes, a reject/blackhole exact route, unsupported original paths, missing paths or ambiguous original paths make the family ineligible, so the platform falls back to the existing carved effective routes and leaves those original paths untouched. In carved mode a missing bypass path or an ambiguous/unsupported original path that overlaps an effective capture fails closed before mutation (`route.bypass-unrealizable`, `route.ambiguous-original`, `route.unsupported-original`); if no effective capture covers that bypass, the original paths remain untouched. A more-specific route outside every bypass or an existing route on the target utun makes the family ineligible and, when it overlaps a carved capture or planned bypass, fails closed before mutation (`route.collision`).

Protected bypass routes are installed before the compact `/1` captures. Before writing, the platform reads only the configured families (those with capture or interface-address requirements) and records their default-route identities (prefix, gateway, interface and flags), the pre-existing target-utun routes and the expected usable non-TUN route for every protected bypass. Post-apply readback also covers only configured families: default routes must match the baseline including flags and must not be reject/blackhole; each compact family must have both owned `/1` halves as direct routes on the target utun with usable flags; pre-existing target-utun routes must be unchanged and no other route may appear on that utun except the two owned halves and the exact planned interface-address host route (unexpected routes, including more-specific routes inside a bypass, are rejected); no non-TUN route more specific than `/1` may exist outside a protected bypass; and every bypass must still be matched by its single expected usable non-TUN direct-or-gateway route, verifying prefix, interface, gateway and flags (wrong gateway/interface, direct-vs-gateway changes and reject/blackhole flags are rejected). IPv4-only configurations do not read or require an `inet6` route table. Any failure compensates through the same durable journal and reports `l3.apply_verify_failed`; if compensation also fails the journal is retained for explicit recovery and `l3.rollback_failed` is reported. DNS and OS proxy settings remain untouched, and this is not an OS-wide kill switch.

Evidence: local fake-runner verification (2027-01-01, Windows workstation, .NET SDK 11.0.101) passed `L3.Hosts.Tests` 350/350, including 34 `MacOsL3ClientTunPlatformTests` covering compact dual-stack/IPv4-only planning, bypass-before-capture order, carved fallback when compact is ineligible, pre-apply fail-closed collisions, post-apply leak/default/bypass-coverage readback rejection with rollback, rollback-failure journal retention/retry, and exact route/MTU/address restoration. The added verification cases cover an unexpected route injected on the target utun inside a bypass, a pre-existing bypass replaced with a wrong gateway/interface, an owned relay bypass whose gateway changes (apply verification fails, rollback refuses the changed owned route, and a retry rolls back after ownership is restored), blackhole/reject flags on a bypass route, a physical default route or an owned `/1` half-default, and IPv4-only planning without reading or requiring an `inet6` table. No macOS host/CI run has exercised the compact full-tunnel path on a real utun route table yet; the existing privileged macOS gate still covers only non-default split capture prefixes, and macOS full-tunnel qualification and live `L3TunHost` traffic remain unproven.

## Downstream PMTU signaling

`L3QuicServer` keeps the gateway TUN at the server-configured `mtu` (the shared device never changes per session). When a complete downstream packet read from that TUN is addressed to an active lease and is larger than the accepted lease MTU, the server does not forward it and never sends an ICMP error through QUIC to the client TUN. Instead it drops the original packet and, when eligible, synthesizes one standard sender-directed error through `L3PmtuSignal`: IPv4 ICMP Destination Unreachable / Fragmentation Needed and DF Set (type 3 code 4) with next-hop MTU = lease MTU and total length at most 576 bytes (quote truncated to 548 bytes), or ICMPv6 Packet Too Big (type 2 code 0) with MTU = lease MTU and total length at most 1280 bytes (quote truncated to 1232 bytes). The error destination is the original sender S; its outer source is the lease address (the pre-NAT source), and it is written back through the gateway TUN so the existing lease-to-egress policy/NAT path routes it to S with the gateway external address. IPv4 header, ICMP and ICMPv6 pseudo-header checksums are computed by the server.

Exact server counter names: `OversizedPacketsDropped`, `PmtuSignalsGenerated`, `PmtuSignalsSkipped`, `PmtuSignalsRateLimited`, `PmtuSignalsQueueDropped`; TUN write errors count in `TunWriteFailures`. Eligibility is fail-closed: the original must be a complete, valid, unfragmented IPv4/IPv6 packet of at most 1500 bytes for an enabled family, destined to the lease, with a non-special, non-pool source different from the lease; only direct TCP (plausible data offset), UDP (matching length field), IPv4 ICMP echo types 0/8 or ICMPv6 echo types 128/129 produce a signal. Fragments, IGMP, unknown or unsupported next protocols, IPv6 extension headers, ICMP error types, malformed transport headers and spoofed/pool/special sources are dropped without a signal.

Bounds are fixed: a per-lease token bucket starts full with burst 8 and refills 8 signals per second; at most `LeaseOptions.MaxSessions` (at most 32) leases are tracked, buckets idle for more than 120 seconds are pruned, the least-recently-used bucket is evicted at the cap, and lease cleanup removes its bucket. Signals enter one bounded 64-entry channel drained by a single writer that shares a write gate with the client-to-TUN writer; the TUN reader never blocks on the device write. Gateway policy rules that do not already allow the family ICMP protocol gain only one exact allowance: Linux nftables adds a forward accept for IPv4 type 3 code 4 or IPv6 type 2 code 0 from the lease pool to that allowed destination with `ct state related`; macOS PF adds exact `icmp-type 3 code 4` or `icmp6-type 2 code 0` inbound `no state` and outbound `keep state (if-bound)` passes; the Windows WinDivert forward ICMP-error policy check admits only those exact types/codes for an allowlisted destination (mandatory special/pool/local denials still win), after which the existing error translation rewrites the outer source and quoted destination/port/id to the external mapping. Rules that already allow ICMP/ICMPv6 are unchanged, and every other ICMP error type/code stays denied on TCP/UDP-only rules.

Evidence (2027-01-01, Windows workstation, .NET SDK 11.0.101, staged MsQuic 2.6.5 OpenSSL): Release build 0 warnings/0 errors; `L3.Tests` 79/79, `L3.Hosts.Tests` 354/354, native `L3.Quic.Tests` 59/59 with `LINGRAN_MSQUIC_INTEGRATION=1` (all 0 skipped). Tests cover 1500/1280 and 1500/1400 asymmetry for IPv4/IPv6 and TCP/UDP/ICMP echo, checksums/quote/next-hop MTU, exact-MTU forwarding, IGMP/unknown/ICMP-error/extension-header/spoof boundaries, per-lease burst/refill/cleanup, concurrent leases with independent MTUs, the bounded queue while a TUN write is blocked, and exact fail-closed gateway rules. Limitations: no privileged real OS TUN, nft, PF or WinDivert data path was rerun in this round; Linux nft syntax plus conntrack `related`/SNAT handling of quoted errors, macOS PF parsing/stateful translation and live Windows WinDivert interception of the synthetic error are covered only by generated-plan and unit tests. Kernel gateways still bound packets above the server-configured TUN MTU by kernel/device behavior, and the Windows WinDivert engine still drops return packets above its TUN MTU before the server can read them, so a server `mtu` below 1500 keeps those pre-existing bounds. The server does not refragment oversized IPv4 packets; eligible complete packets receive Fragmentation Needed or Packet Too Big for the negotiated lease MTU.

## Windows WinDivert server fields

On Windows the server needs an operator-supplied WinDivert 2.2.2 directory and these `l3` fields in addition to the common fields above:

| Field | Rule and default |
| :--- | :--- |
| `winDivertDllDirectory` | Required absolute, non-trailing directory path containing the WinDivert DLL/SYS. `check-config` checks syntax only; `serve` verifies pinned DLL/SYS SHA-256 hashes and driver Authenticode before any TUN/WFP/route/forwarding mutation. |
| `winDivertExternalIpv4`, `winDivertExternalIpv6` | Optional address literals; if omitted, the backend auto-selects usable egress-adapter addresses. `winDivertExternalIpv6` is forbidden when `includeIpv6` is false. |
| `winDivertUdpIdleSeconds`, `winDivertTcpIdleSeconds`, `winDivertIcmpIdleSeconds` | Idle timeouts; defaults 60, 300, and 60 seconds. |
| `winDivertPortRangeStart`, `winDivertPortRangeEnd` | NAT port range; defaults 49152 and 65535. |
| `winDivertWfpSublayerWeight` | WFP sublayer weight; default 32768. |

WinDivert is not WFP kernel NAT. Release/LGPL approval is pending. The WinDivert engine itself does not synthesize ICMP: client-to-egress PMTU is still delegated to the Windows kernel, while the shared `L3QuicServer` separately synthesizes sender-directed downstream PMTU errors and the WinDivert forward error path admits only those exact type/code values (see [Downstream PMTU signaling](#downstream-pmtu-signaling)).

## Evidence and remaining gaps

| Claim or path | Status |
| :--- | :--- |
| Linux client full path | Passed reviewed tip `0b99e044` on 2026-12-30, including clean `StopAsync` rollback (journal `RolledBack`, 265 entries). |
| L3 MTU negotiation and OFFER bound | Local verification (2027-01-01, Windows workstation, .NET SDK 11.0.101, staged MsQuic 2.6.5 OpenSSL): `L3.Tests` 68/68, native `L3.Quic.Tests` 54/54 with `LINGRAN_MSQUIC_INTEGRATION=1`, and `L3.Hosts.Tests` 351/351 at the OFFER-bound fix. Before the fix the server still offered its configured `mtu` when `requestedMtu` was lower (for example requested 1280/1400 with configured 1500), while `L3TunHost` rejected that OFFER with `l3.offer_mtu_invalid`, so asymmetric client/server MTU values could never complete the handshake. The server now offers the accepted requested value (`1280 ≤ requestedMtu ≤ mtu`), and the client session rejects an OFFER above its request with a `ProtocolViolation` before `beforeConfirm`. New native cases cover the 1500/1280 asymmetric negotiation, refusal of a 1281-byte packet, and a raw peer offering 1500 to a 1280 request; a new host case rejects OFFER 1401 against requested 1400 before platform apply and releases the owned TUN/platform; filtered consumer L3 tests also pass: `Cli.Tests` 14/14, `ServerHost.Tests` 17/17 and `Mobile.Core.Tests` 26/26. Current follow-up run (same date/toolchain): `L3.Tests` 79/79, native `L3.Quic.Tests` 59/59 and `L3.Hosts.Tests` 354/354, with the gateway TUN MTU still kept at the server-configured value while oversized downstream packets now produce sender-directed PMTU signals as described in [Downstream PMTU signaling](#downstream-pmtu-signaling). No real OS TUN or privileged path was rerun. |
| Windows client Wintun backend | Elevated real address/route transaction gate passed. Dual-stack E2E against a WSL2 Linux kernel gateway passed in CI `52966391122` (tip `afe19e14`) and CI `52969721498` after merge; that run used test-created scoped ICMPv4 type 3/ICMPv6 type 1 firewall rules. The production client platform now owns and journals those allowances and hardens their readback/identity (see above). Elevated E2E passed runs `53005375937` (dual-stack) and `53006158244` (IPv4) at tip `ca387695` and run `53006749549` at tip `7082db93` with 68 focused tests, no test-owned firewall rules and no IPv6 default-path fixture. At tip `c1cf6380`, elevated CI run `53023443714` passed both split-dualstack and compact full-tunnel jobs (74 focused tests, Windows E2E 1/1 and Linux `GatewayRole` 1/1 each; compact defaults plus explicit protected bypass coverage with rollback residue checks); after merging main `3fb1b395`, local focused tests pass 74/74 and `L3.Hosts.Tests` 334/334. |
| Windows WinDivert server gateway | Real dual-stack host-path gate with a WSL2 Linux client passed in CI `52957182717` (tip `10541758`) and CI `52969721541`, with policy deny and client/gateway rollback. |
| Windows client → Windows WinDivert server, same topology | **Unproven.** Hosted containers reject Wintun/WinDivert; a single Windows host lease shadows the server TUN. A second host/VM is needed to test this path. |
| Windows/macOS full-tunnel routes | **Windows client full-tunnel only partially qualified**: elevated CI `53023443714` at tip `c1cf6380` passed compact Wintun defaults (`0.0.0.0/0`, `::/0`) plus explicit protected non-TUN bypasses (including on-link bypass paths where the runner has no non-Wintun IPv6 default), route readback, socket TCP/UDP/ICMP v4+v6 echo/NAT44/NAT66, policy deny, captured-destination blackhole probes and clean rollback against a WSL2 Linux kernel gateway; apply took 4048 ms within the 10 s reservation. Faulted state retains capture routes and real TCP probes to captured destinations time out (scoped blackhole, not DNS or an OS-wide kill switch). macOS full-tunnel route qualification remains unproven: the production macOS client platform now has compact full-tunnel half-default planning/apply/readback/rollback code with fake-system unit coverage only (local `L3.Hosts.Tests` 350/350 on 2027-01-01, including 34 `MacOsL3ClientTunPlatformTests` with strict target-utun baseline verification, expected bypass path/flags verification, default-route flags and configured-family reads), and no real macOS route-table run of compact full-tunnel or IPv6 bypass routes has been performed. |
| macOS client backend | Privileged real-utun address/route gate passed (CI `52734662828`: 157/157 unprivileged + 3/3 privileged; rerun `52740444092` at main `650bcc98`). |
| macOS server gateway | Dual-stack with scoped bounded C# IPv4 Fragmentation Needed fallback for XNU (real gate run `52879994546`); live server-gateway + MsQuic client-session raw-packet slice passed run `52956904443`. Routed `L3TunHost` client + gateway E2E on one macOS host is blocked by the single XNU FIB, and signed LaunchDaemon packaging is unproven. Not accepted as M2-M. |
| macOS LaunchDaemon ServerHost gate | **Passed** in run `53011403330` at tip `ab9f1072` (macOS 26.7.3 arm64, .NET SDK 11.0.101; workflow `.github/workflows/l3-macos-service.yml`): unprivileged `L3.Hosts.Tests` 307/307 and `ServerHostMacOsServiceTests` 7/7; privileged `/bin/sleep` launchctl gate 1/1, gated render 1/1, and real ServerHost under launchd 1/1. The production C# installer installed a root-owned published ServerHost with a synthetic PKI, bearer token store and IPv4 L3 config; retained evidence shows `launchctl print` running pid `2201`, root-owned `serve --config` arguments, TCP cover LISTEN `127.0.0.1:49237`, UDP L3 socket `:59151` (lsof IPv6 wildcard `*:59151`; server log `quic-l3: address=127.0.0.1 port=59151`), `serve: listening`/listener/`carrier: QUIC-L3/1` logs, graceful SIGTERM `serve: stopping`/`stopped`, published `service uninstall`/`status` clean state, process/listener disappearance and always-run cleanup with no test plist, ownership record, log or staging directory left. Artifact `macos-l3-service-gate-53011403330-1`. It deliberately does not assert a TCP TLS 1.3 cover handshake (macOS .NET 11 defaults `SslStream` to SecureTransport, TLS 1.2 maximum; the Network.framework TLS 1.3 opt-in has `dotnet/runtime#138774` in-process handshake stall fixed in .NET 12), route client `L3TunHost` traffic through the daemon, or prove a signed/notarized PKG or full supervisor qualification. |
| Windows WinDivert release terms | Operator supplies the driver; release/LGPL approval is pending. The Windows L3 client platform owns only its scoped inbound ICMP firewall allowances; the Windows WinDivert server gateway does not manage firewall/WFP and the engine does not synthesize ICMP itself, though it admits the shared server's exact sender-directed PMTU error types (see [Downstream PMTU signaling](#downstream-pmtu-signaling)). |
| Legacy Windows `tun` slice | Separate from L3; injected-double tests only and no live Wintun/route mutation. See [Windows TUN opt-in](windows-tun.md). |

## Related pages

- [Protocols and modes](protocols.md) for how L3 relates to the QUIC-STREAM/1 profiles.
- [Client configuration](client.md) and [Server configuration](server.md) for shared fields and non-L3 setup.
- [Status and limits](status.md) for the overall delivery boundary.
- [Troubleshooting](troubleshooting.md) for `cli.l3_*`, `host.l3_*`, and rollback errors.

---

**English** | [简体中文](../zh-CN/l3-host.md) · [Documentation index](index.md)
