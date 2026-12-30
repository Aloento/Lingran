# TsubasaSharp.L3.Hosts

Platform host slice for the self-owned QUIC-L3/1 path. This project currently contains the **Linux kernel gateway
backend and host lifecycle** plus the reusable platform TUN adapter. It does not use any legacy gateway, relay,
firewall or TunPipeline code.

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

## Explicitly not in this slice / still open

- No CLI or strict JSON config wiring yet; options are constructed in code. `L3GatewayHost` is the embedding seam.
- No production client host (`L3TunHost`) yet; QUIC-L3/1 client session exists in `TsubasaSharp.L3.Quic` and can use
  the platform TUN adapter, but client route/protection/journal/lifecycle wiring is the next slice.
- Windows has a partial, fail-closed backend (L3WindowsGatewayBackend; see the Windows section below); macOS (utun +
  PF NAT/state cleanup) is not implemented. Linux is the first full proof, not v1 completion.
- No OS-level kill switch (D1 open).
- The real-root Linux netns gate is verified on A1 (Ubuntu aarch64 kernel 7.0.0-1013-oracle, 4 cores, root
  passwordless sudo, iproute2 6.19.0, nftables 1.1.6): `Real_linux_netns_gateway_handles_l3_icmp_nat_policy_mss_conntrack_and_recovery`
  passed (1 passed, 0 failed, ~7 s) on 2026-12-30 against the branch slice. The gate script has not yet been run on
  the Windows workstation itself (no WSL/root there); Linux M2-L only is not v1 server completion because M2-W and
  M2-M remain open.

## Windows gateway backend (partial, fail-closed)

L3WindowsGatewayBackend implements IL3GatewayBackend using Wintun (TunDeviceFactory, Create mode, exclusive preflight
name check), Windows kernel forwarding, owned pool routes (next hop 0.0.0.0/::), WinNAT and a WFP provider/sublayer with
deny-only filters, journaled before mutation in a version-1 Windows journal (recovered on startup, rollback verified by
readback). No user-space NAT or synthetic ICMP. Real elevated windows-latest run (Windows Server 2025, image
windows-2025-vs2026, High Mandatory Level, 2026-12-30): https://github.com/Aloento/Tsubasa-Sharp/actions/runs/52699088580
(workflow .github/workflows/l3-win-gateway.yml). IPv4-only start/readback/rollback passed against real Wintun, WFP
(provider + sublayer + 34 filters), WinNAT and NetTCPIP cmdlets; a non-empty policy failed closed before mutation;
ClearLeaseAsync returned true for an active lease with no WinNAT session.

OS limits found on that runner (fail closed, not faked):
- WinNAT rejects IPv6 with "New-NetNat : IPV6 is not supported." Stateful NAT66 and ICMPv6 error/PTB translation are
  therefore unavailable through WinNAT; dual-stack apply fails and rolls back. The dual-stack end-to-end test was also
  skipped because the runner had no usable IPv6 egress (no ::/0 route with a global address).
- Static user-mode WFP filters at FWPM_LAYER_IPFORWARD_V4/V6 expose only address/interface conditions (no L4
  protocol/port, no stateful match). Any non-empty L3PolicyTable is rejected by L3WindowsPolicyGate with an explanatory
  error; only an empty (deny-all) policy can be applied. Allowlists and stateful return need a kernel-mode WFP callout.
- WinNAT has no per-session delete API: ClearLeaseAsync returns false when a WinNAT session still references the lease
  address, so the server quarantines it instead of reusing it. Journal/recovery/rollback failure paths are covered only
  by fake-host tests locally.

NAT44 data-plane translation, returned/translated ICMP errors and PMTU, WFP/WinNAT ordering and per-lease cleanup are
not exercised end-to-end. Local non-elevated tests cover options, PowerShell command building, WFP planning/structs,
journal, apply/rollback/failure injection and orphan recovery (108 passing). Real gates require an elevated process and
TSUBASHARP_L3_WINDOWS_GATEWAY_TEST=1; see the workflow for evidence-marker checks and artifacts.

## Tests

Normal unit tests (cross-platform, no privileges):

```
dotnet test tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj -c Release
```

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
