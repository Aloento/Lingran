# TsubasaSharp.L3.Hosts

Platform host slice for the self-owned QUIC-L3/1 path. This project contains the **Linux kernel gateway
backend**, the **macOS (Darwin) kernel gateway backend (pre-fix snapshot; see the warning in its section)**,
the shared host lifecycle, the reusable platform TUN adapter, the explicit opt-in client host (`L3TunHost`) and
its Linux client route/address transaction backend. CLI and ServerHost compose this project only when `l3`
is explicitly configured; see [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md). It does not use any legacy
gateway, relay, firewall or TunPipeline code.

## What is implemented (M2-L, review-fixed slice)

- `L3PlatformTunDevice`: adapts `TsubasaSharp.Client.Net.ITunDevice` (Linux `/dev/net/tun`, Windows Wintun,
  macOS utun) to `IL3TunDevice`; packet boundaries are preserved, write sizes are checked against MTU, and
  ownership of the underlying device is explicit.
- `L3LinuxGatewayOptions`: explicit owned names/numbers (TUN, nft table, private routing table, rule priority, state
  directory, command paths, lease options, shared `L3PolicyTable`). Names are constrained to safe character sets.
- `L3LinuxNftables.BuildPlan/BuildScript(options, egressMtu)`: renders one owned `inet` nftables table:
  - `input`: drops everything arriving on the TUN interface (no host-service access from clients).
  - `forward`: policy `accept` for unrelated host traffic; drops TUN→TUN, invalid TUN conntrack, then mandatory
    public-only drops (all special/source-sink prefixes from `L3SpecialAddresses.GetSpecialPrefixes()`, the lease
    pools and gateways, plus `fib daddr type local`) **before** any accept rule; permits only allowlisted
    destinations/protocols/ports from lease-pool source addresses to the configured egress interface; final drop for
    any other TUN-originated traffic; accepts only conntrack `established,related` returns from egress to TUN; drops
    other traffic to TUN.
  - Conditional MSS clamp in both directions: `tcp option maxseg size gt X tcp option maxseg size set X`, where X =
    `min(TUN MTU, egress MTU) - 40` for IPv4 and `- 60` for IPv6 (536..1460 / 1220..1440). A smaller advertised MSS
    is never raised. The plan is probed with `nft -c -f` at startup; unsupported syntax fails closed.
  - `postrouting`: source NAT (`masquerade`) only from the lease pool, only TUN→egress interface, for every
    enabled family (NAT44 and NAT66).
  - No default route or global forwarding policy is changed. Every rule has a stable `tsl3:v1:<chain>:<index>`
    comment used as the read-back manifest.
- `L3GatewayJournal` v2 records the complete deployment identity: TUN/egress/table/rule names and numbers, enabled
  families, pools and gateways for enabled families, MaxSessions, MTU, TTL, recorded egress MTU and derived MSS values,
  and the exact sysctl key/value pairs (restricted to the fixed allowed key set). Recovery/rollback uses the recorded
  identities, never current options.
- `L3LinuxGatewayBackend`:
  - takes an exclusive state-directory lock;
  - recovers an orphan journal on startup by rolling back only the recorded owned objects (fails closed if the
    journal belongs to different options, is corrupt, or rollback cannot be verified). A private FIB table that a
    fresh namespace has never allocated reports `FIB table does not exist`; both preflight and rollback/recovery
    treat only that exact error as an empty owned table, while every other route-read error keeps the journal and
    faults closed;
  - preflights egress link state/MTU/usable address/default route, pool overlaps with local addresses and egress
    subnets, TUN absence, nft table availability, free rule priority/private route table, readable global sysctls and
    the `nft -c -f` feature probe before mutating anything. Per-TUN sysctls are read only after TUN creation;
  - opens the TUN, applies MTU/link/addresses, forwarding and TUN sysctls (each entry journaled before write),
    private-table pool routes, policy rules, nftables, clears stale pool conntrack and verifies the applied state by
    real readback: sysctl values, TUN link/addresses, exactly one owned route and rule at the owned priority, and
    `nft -j list table inet` chain/rule manifest, verdict counts and MSS clamp values;
  - rolls back automatically if apply/verify fails, including failures before the first pool route is created in a
    fresh namespace; rollback removes only the recorded nft table, rule/route identities (never flushes a table or
    deletes a foreign route at the same prefix), restores only journaled sysctls (tolerating per-TUN keys that vanished
    after a crash), and retries TUN close if dispose fails; any failure other than the exact fresh-table
    `FIB table does not exist` result keeps the journal and faults closed;
  - `ClearLeaseAsync` validates the snapshot and every enabled-family address before invoking cleanup (never clears
    one family then fails the other; disabled-family placeholders are ignored), clears only enabled families through
    the conntrack cleaner and returns false on failure/timeout; a false result causes `L3QuicServer` to leave the
    lease QUARANTINED. Reserved, never-activated leases skip the cleaner via an explicit activation flag.
- `L3NetlinkConntrackCleaner`: minimal ctnetlink (`NETLINK_NETFILTER`) client, no external binary and no shell:
  - sends an `IPCTNL_MSG_CT_GET|NLM_F_DUMP` request and parses bounded multipart `IPCTNL_MSG_CT_NEW` replies with
    strict length/sequence/error/overrun checks;
  - parses `CTA_TUPLE_ORIG/REPLY/MASTER` and `CTA_ZONE` with exact UAPI numbers (:14/:18), validates origin/reply
    tuples, builds delete payloads from nfgen + orig + reply + zone only (no status/timeout/timestamp);
  - resolves related entries through `CTA_TUPLE_MASTER` up to 16 hops (cycles/over-deep chains fail closed), deletes
    related entries before masters by exact tuple, requires a per-request ACK (error 0 or -2 ENOENT), then re-dumps
    and requires zero selected residual entries. Any failure/timeout/cancellation returns false.
  - internal `CountAddressAsync(address)` uses the same ctnetlink dump/selection path as a read-only diagnostic for
    the real-kernel gate (returns -1 on netlink/parse failure, never a false zero). Linux 7.0 no longer exposes
    `/proc/net/nf_conntrack`, so the gate reads presence/absence through ctnetlink instead of procfs.
- `L3GatewayHost`: starts the backend and then `L3QuicServer` on the backend's non-owning TUN adapter with the
  backend as `IL3LeaseCleaner`; shutdown disposes the server first, then rolls back platform state. Lease options
  (pools/gateways/MTU/families) and the `L3PolicyTable` instance must match between gateway and server.

## Client host, Linux client platform and CLI/ServerHost wiring (M2-H)

- `L3TunHost` / `L3TunHostOptions`: owns the explicit opt-in client lifecycle. It opens the OS TUN via
  `TunDeviceFactory` (or an injected seam), wraps it in `L3OfferedTunDevice`, and composes the real
  `L3QuicClientSession` (TLS 1.3, ALPN `ts1-quic-l3/1`, TS1Q bearer admission). A `BeforeConfirmAsync` hook
  validates the OFFER family mask, addresses and MTU range (the offered MTU must be 1280..requested and all
  required families must be present), builds the protection/capture/platform plan from the accepted lease, and
  applies the platform transaction before binding the offered MTU and confirming. Only OFFER/lease addresses
  and MTU are configured; no local address guess is used. Any validation/apply failure rolls back owned state.
- Unexpected session closure moves the host to `Faulted` and keeps the TUN/routes until an explicit stop, so
  traffic cannot silently leak outside the tunnel. `StopAsync` sends BYE/Close, disposes the session, then
  rolls back the platform transaction while the TUN is still open. Rollback failure keeps the journal/TUN
  (`l3.rollback_failed`); an incomplete prior transaction is refused at startup (`l3.recovery_failed`).
- `IL3ClientTunPlatform`, `LinuxL3ClientTunPlatform` and `L3ClientTunPlatforms`: platform-owned
  address/route/protection transaction. The Linux implementation wraps the existing
  `PlatformTunTransactionManager`, `LinuxTunPlatformBackend` and durable file journal and verifies the journal
  reaches `RolledBack` before clearing it. DNS and OS proxy settings are deliberately outside this contract.
  `L3ClientTunPlatforms` reports Linux only in this branch and `Create` throws
  `PlatformNotSupportedException` elsewhere; `L3TunHost` checks this before opening a TUN so unsupported
  platforms fail closed instead of starting a partial tunnel. Windows/macOS client route/address/protection
  backends are separate dedicated branches, not wired here.
- `L3OfferedTunDevice`: binds the accepted OFFER MTU once before pumps start, checks read lengths and bounds
  writes to the accepted MTU, and surfaces a closed TUN as an I/O error.
- Config/CLI/ServerHost wiring: strict `l3` schema (client/server) and validation live in `TsubasaSharp.Config`;
  `TsubasaSharp.Cli` maps `l3` + `--l3 --l3-state-dir`, trust roots and bearer credentials into `L3TunHost`
  and keeps fatal faults applied until explicit Ctrl+C cleanup; `TsubasaSharp.ServerHost` maps `l3` to the
  Linux or macOS gateway options, shares one `L3PolicyTable` and lease options with the QUIC server via
  `L3GatewayHost`, selects the platform backend (or an embedding factory) and rejects both factories or
  cross-platform overrides. Unsupported platforms fail closed with `host.l3_platform_unsupported`.
- Tests: `TsubasaSharp.ServerHost.Tests/ServerHostL3Tests.cs` covers Linux/macOS option mapping and native-gated
  loopback composition; `TsubasaSharp.Cli.Tests/CliL3Tests.cs` covers offline checks and gates;
  `TsubasaSharp.Cli.Tests/CliL3EndToEndTests.cs` drives the actual server CLI and client CLI over loopback
  MsQuic with injected gateway/certificate/TUN/platform seams (it does not exercise a real client OS TUN or
  real kernel NAT/ICMP). See [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) for the evidence boundary.

## macOS (Darwin) server gateway backend (M2-M, pre-fix snapshot)

> [!WARNING]
> The macOS backend merged here is the **pre-fix snapshot**. Independent review returned **NEEDS-CHANGES**
> (blockers include overlapping lease-pool route detection, PF floating-state egress pinning, and
> incomplete/overclaiming IPv6/ICMPv6/MSS gates). Fixes are in progress on a separate branch and must be merged
> before claiming M2-M/macOS gateway verification. The evidence statements below are copied from the pre-fix
> branch README as historical context, not accepted final verification for this branch. CLI strict-config
> wiring is now done in `ServerHost`; LaunchDaemon packaging is still not included.

`L3MacOsGatewayBackend` implements `IL3GatewayBackend` for macOS 14+ (root / LaunchDaemon), using only C# and
macOS OS interfaces (`MacOsUtunDevice`, `/sbin/ifconfig`, `/sbin/route`, `/sbin/pfctl`, Darwin `sysctlbyname`):

- **utun**: opens `MacOsUtunDevice` with `TunName = "auto"` (kernel-assigned exclusive `utunN`) or an explicit canonical
  `utunN`; refuses an existing interface. Configures MTU 1280..1500, gateway `/32` and `/128` on the utun, and exposes the
  non-owning `L3PlatformTunDevice` adapter to the QUIC server. The four-byte AF header stays inside `MacOsUtunDevice`.
- **Routing/forwarding**: adds only the enabled lease-pool prefix route(s) via `route -n add -net ... -interface utunN`
  (IPv6 `-inet6`); preflight refuses an existing exact pool route or a pool overlapping any host/egress address subnet.
  It never changes the default route and verifies the recorded default gateway/interface is unchanged after apply.
  Only `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding` are read, journaled before write, set to 1 and read back;
  rollback restores only journaled originals after confirming the current value is still ours. The Darwin sysctl reader
  uses `sysctlbyname`, not shell parsing.
- **PF filter anchor** (`PfAnchorName`, default `tsl3gw`): mounted by a journaled insertion into the exact system
  `pf.conf` (`nat-anchor "<name>_nat"` before translation directives, `anchor "<name>"` before filtering directives) and
  loaded with `pfctl -a <name> -f`. Rules in order: mandatory drops of ICMP redirects (type 5), ICMPv6 RA/redirect
  (134/137), DHCPv4/v6 ports from the tunnel, every host address (`to self`), all `L3SpecialAddresses` prefixes, the full
  lease pool and gateway, **before** any allow rule; then the public-only allowlist expressed as stateless inbound pass
  rules plus stateful `pass out quick on <egress>` rules (`flags S/SA keep state` for TCP, `keep state` for UDP/ICMP).
  State is deliberately created only on the egress outbound rule so the egress interface is part of flow admission;
  pool-sourced packets that do not match an egress allow rule are dropped on every interface. Unsolicited
  egress-to-pool traffic is dropped at the egress inbound hook when it has no PF state (the real gate confirmed via
  PF rule counters and tcpdump that stateful returns bypass that drop and that macOS PF re-evaluates translated
  returns at the tunnel outbound hook, so no blanket outbound quick block is installed on the tunnel). Every rule
  carries a `label "tsl3:v1:f:NNN"` manifest read back from `pfctl -a <name> -sr`; labels are compared in order
  (distinct first occurrence; PF expands `self` and port lists sharing the label). No user-space packet processing,
  NAT, forwarding or ICMP synthesis exists in the backend.
- **PF NAT anchor** (`<name>_nat`): `nat on <egress> inet from <pool4> to any -> (<egress>)` and the inet6 NAT66+
  equivalent, read back with `pfctl -a <name>_nat -sn` (macOS pfctl rejects labels on nat rules, so readback checks the
  rule count and normalized `nat on ... -> (...)` signatures). No rdr/binat/full-cone/hairpin rule is installed.
- **PF enable reference**: uses `pfctl -E` and records the returned token in the journal before continuing; rollback
  releases only that token with `pfctl -X`, preserving any other PF enable reference. If `-E` fails without a token the
  flag is cleared; if it was accepted ambiguously without a journaled token, recovery fails closed and requires manual
  cleanup rather than guessing or globally disabling PF.
- **Per-lease PF state cleanup** (`L3MacOsPfStateCleaner`): parses `pfctl -ss` for exact lease/pool addresses, runs
  `pfctl -k <address>` only for residual target addresses, re-reads `pfctl -ss`, and returns false on any timeout,
  residual or command error so `L3QuicServer` keeps the lease QUARANTINED. Startup clears all residual pool states before
  the listener binds; rollback flushes only the owned anchors, clears pool states and removes only verified-owned routes.
- **Journal/recovery**: `L3MacOsGatewayJournal` v1 records requested/actual TUN name, egress, anchor names, pools,
  families, MTU/TTL/EgressMtu, exact original `pf.conf` bytes + SHA-256, planned applied hash, touched/enable flags, PF
  token and original/applied forwarding sysctls. Tampered, mismatched or foreign journals fail closed. Recovery flushes
  anchors, restores `pf.conf` only when its current hash is our applied or original hash (never over a foreign edit),
  clears states, restores sysctls, removes owned routes, disposes the TUN and releases the token; failures keep the
  journal and set Faulted for retry.
- **Preflight**: root/macOS version check, egress existence/UP/RUNNING/MTU/usable address and default route per enabled
  family, local-address/pool conflicts, no existing exact pool route/TUN/anchor/hook, anchor reads empty, state table
  readable, `pfctl -n -f` check of the modified complete ruleset and both anchor rule files. No system object is changed
  before preflight succeeds.

### Pre-fix macOS evidence statements (not accepted final verification)

- Unit/fake-kernel tests (cross-platform) cover options, PF plan/order/NAT, hook injection, journal validation,
  ifconfig/route parsers, PF state parser/cleaner and full apply/rollback/recovery/quarantine state machines with the
  exact command sequences. These run on Windows and in the CI unit step.
- The guarded `macos-gateway` CI job runs on GitHub-hosted macOS (`macos-latest`) with passwordless sudo, a backup and
  EXIT-trap restore of `/etc/pf.conf`, unique test pool `100.64.10.0/24`, anchors `tsl3gate`/`tsl3gate_nat`, and never
  modifies the default route. **Proven by the real kernel gate on 2026-12-30 (run 52697637427, macOS 26 arm64,
  tests 2/2 passed; unit tests 83/83):** anchor hook insertion/load/readback, IPv4 forwarding set/readback, owned pool
  route, kernel ICMPv4 echo request/reply through NAT44 state, raw TCP SYN -> translated SYN-ACK, host-service
  isolation and mandatory destination drops under an allow-all policy, per-lease PF state removal with residual
  readback, and rollback restoring `/etc/pf.conf` bytes, forwarding sysctls, initial PF status, default route and
  removing the TUN/owned route. `Real_macos_gateway_translates_kernel_icmp_errors_for_nat44` proved kernel-generated
  ICMPv4 Destination Unreachable / Port Unreachable (type 3, code 3 from 1.1.1.1 for a closed UDP port) matched the
  PF NAT44 state and was translated back to the lease, including the outer destination and quoted inner IPv4/UDP
  tuple (outer 1.1.1.1 -> 100.64.10.2, inner source egress address:port -> 100.64.10.2:40403, inner destination
  1.1.1.1:33434).
- **Remaining unproven/hard gaps to track honestly:** IPv6/NAT66 real-kernel traffic is opt-in
  (`TSUBASHARP_L3_MACOS_GATEWAY_IPV6_TEST=1`) because GitHub's macOS runners have no global IPv6 egress/default route;
  the IPv6 test must be run on a dual-stack macOS host (it throws an explicit not-proven message when enabled on the
  current runner). Deterministic IPv4 Fragmentation Needed (type 3 code 4) / IPv6 Packet Too Big (type 2) / Time
  Exceeded translation is expected from the same PF stateful NAT path but has not been exercised on a controlled
  network: hosted runners provide no controlled path MTU, and TTL=2 / TTL=1 UDP probes drew no Time-Exceeded reply
  on this runner. TCP MSS clamping is not implemented in the PF plan (PF scrub max-mss is not wired; Linux nft covers
  its baseline). Recovery after a crash in the tiny window between `pfctl -E` returning and its token being journaled
fails closed with manual-cleanup guidance. LaunchDaemon packaging/CLI strict-config wiring belongs to host wiring and
is not in this project yet.

## Explicitly not in this slice / still open

- Windows and macOS **client** route/address/protection backends are not in this branch; dedicated
  client-backend work is integrated separately. `L3TunHost` fails closed before opening a TUN on unsupported
  platforms.
- Real privileged client OS runs (Linux `/dev/net/tun` + route/rule apply, Windows Wintun, macOS utun) have not
  been executed in this branch; client composition tests use injected TUN/platform doubles with real loopback
  MsQuic.
- The macOS server gateway in this branch is a pre-fix snapshot under review (NEEDS-CHANGES; see warning above);
  fixes must be merged before any macOS M2-M/verification claim. The Windows (Wintun + kernel forwarding + WFP +
  WinNAT/RRAS) gateway backend is a separate slice and is not implemented in this branch. Linux and macOS real
  gates are not by themselves v1 completion.
- Desktop UI does not expose or wire `l3`; there is no installer or service manager yet.
- No OS-level kill switch (D1 open).
- The real-root Linux netns gate is verified on A1 (Ubuntu aarch64 kernel 7.0.0-1013-oracle, 4 cores, root
  passwordless sudo, iproute2 6.19.0, nftables 1.1.6): `Real_linux_netns_gateway_handles_l3_icmp_nat_policy_mss_conntrack_and_recovery`
  passed (1 passed, 0 failed, ~7 s) on 2026-12-30 against the branch slice. The gate script has not yet been run on
  the Windows workstation itself (no WSL/root there); Linux M2-L only is not v1 server completion.

## Tests

Normal unit tests (cross-platform, no privileges):

```
dotnet test tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj -c Release
```

In the branch's 2026-12-30 local Windows x64 Debug run, **86/86** tests passed (all cross-platform/fake-kernel tests; the macOS snapshot tests are pre-fix and under review, and real Linux/macOS gates remain separately gated).

They cover nftables script/plan generation (mandatory special drops before accept, conditional MSS at 1280/1400/1500
and with a smaller TUN MTU, family validation), journal v2 identity/pools/families/sysctl-key validation, ctnetlink
dump/related-entry/ACK/residual/error paths with malformed-input cases, platform TUN adapter behavior, backend
apply/verify/rollback/journal recovery/per-TUN sysctl tolerance/preflight conflicts/state lock/TUN dispose retry,
early-failure rollback and orphan recovery on a fresh (never-allocated) FIB table plus rejection of non-missing route
read errors, lease cleanup family handling, and host configuration matching. Fake kernel/sysctl/TUN/conntrack seams
exercise the exact command sequences and failure paths; the fake kernel returns the real iproute2 missing-FIB error
until a table is allocated by its first route.

Real Linux kernel gate (root, disposable Linux VM/host with nftables, conntrack and python3):

```
sudo DOTNET=/path/to/dotnet bash scripts/v1/l3-linux-netns-test.sh
```

The script creates fresh `tsl3gw` and `tsl3peer` network namespaces (and refuses to touch pre-existing ones), pins the
gateway namespace's forwarding baseline to 0 (new namespaces can inherit `1` from the host), builds the test project,
and runs `LinuxGatewayIntegrationTests` inside the gateway namespace. The gate executes real TUN + nftables +
conntrack traffic: IPv4/IPv6 ICMP echo, NAT44/NAT66 (peer has no route to the pool), ICMP/ICMPv6 port-unreachable
error delivery, allowlist denial, mandatory special/pool/local drops even under 0.0.0.0/0 and ::/0, per-lease
conntrack cleanup with presence and post-delete absence readback through ctnetlink (`CountAddressAsync`, because
Linux 7.0 ships no `/proc/net/nf_conntrack`), MSS clamp on SYN and SYN-ACK at egress MTUs 1280/1400/1500 (raw packet
verification on the peer and the returning SYN-ACK), clean rollback, and crash recovery from an orphan journal + nft
table/rules/global sysctls with no TUN. Phase E additionally proves on real iproute2/nft that private tables that were
never allocated (4251/4252, unlike 4250 used by earlier phases) fail `route show table` with `FIB table does not
exist`: an injected failure before the first route is rolled back automatically and the same backend retries to Running,
and a fresh-table orphan journal + rules + nft table + global sysctls recovers, re-applies and rolls back cleanly.
Unset `TSUBASHARP_L3_LINUX_GATEWAY_TEST` makes the test return immediately so regular unit runs need no privileges.

Real-kernel findings fixed after the first A1 run: `ip route show table <N>` exits 2 with `FIB table does not
exist` for a fresh table (preflight, rollback and recovery treat only that exact kernel message as an empty owned
table; other errors still fail closed); Linux 7.0 has no
`/proc/net/nf_conntrack` (gate diagnostics use ctnetlink); the kernel emits IPv6 multicast/link-local control reports
(MLD/RS/NS to `ff02::/16`) on the gateway TUN itself, which are not responses to any client packet and are dropped by
`L3QuicServer` because no lease owns that destination; the gate's silent assertion therefore only fails on packets
addressed into the client pools. On hosts where an IPv4-only resolver shim is needed to build .NET, run the build
with the shim but run the gate test process without it: `nft` crashes in `ip6addr_type_parse` when `getaddrinfo`
returns an IPv4 address for an IPv6 literal.

## Server lease-cleanup seam

`L3QuicServer.StartWithTunAsync(options, tun, leaseCleaner, ct)` is public. A platform gateway passes a non-owning
TUN adapter and an `IL3LeaseCleaner`; the cleaner is awaited (bounded by `ShutdownTimeout`) after the session's pumps
stopped/TUN drained and before lease address release, and only for leases that were actually activated. Any
false/exception/timeout quarantines the lease. The existing in-memory TUN overload behavior is unchanged when no
cleaner is supplied.
