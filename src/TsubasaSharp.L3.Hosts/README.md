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
    journal belongs to different options, is corrupt, or rollback cannot be verified);
  - preflights egress link state/MTU/usable address/default route, pool overlaps with local addresses and egress
    subnets, TUN absence, nft table availability, free rule priority/private route table, readable global sysctls and
    the `nft -c -f` feature probe before mutating anything. Per-TUN sysctls are read only after TUN creation;
  - opens the TUN, applies MTU/link/addresses, forwarding and TUN sysctls (each entry journaled before write),
    private-table pool routes, policy rules, nftables, clears stale pool conntrack and verifies the applied state by
    real readback: sysctl values, TUN link/addresses, exactly one owned route and rule at the owned priority, and
    `nft -j list table inet` chain/rule manifest, verdict counts and MSS clamp values;
  - rolls back automatically if apply/verify fails; rollback removes only the recorded nft table, rule/route identities
    (never flushes a table or deletes a foreign route at the same prefix), restores only journaled sysctls (tolerating
    per-TUN keys that vanished after a crash), and retries TUN close if dispose fails; any failure keeps the journal
    and faults closed;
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
- `L3GatewayHost`: starts the backend and then `L3QuicServer` on the backend's non-owning TUN adapter with the
  backend as `IL3LeaseCleaner`; shutdown disposes the server first, then rolls back platform state. Lease options
  (pools/gateways/MTU/families) and the `L3PolicyTable` instance must match between gateway and server.

## Explicitly not in this slice / still open

- No CLI or strict JSON config wiring yet; options are constructed in code. `L3GatewayHost` is the embedding seam.
- No production client host (`L3TunHost`) yet; QUIC-L3/1 client session exists in `TsubasaSharp.L3.Quic` and can use
  the platform TUN adapter, but client route/protection/journal/lifecycle wiring is the next slice.
- Windows (Wintun + kernel forwarding + WFP + WinNAT/RRAS) and macOS (utun + PF NAT/state cleanup) gateway backends
  are not implemented; Linux is the first proof, not v1 completion.
- No OS-level kill switch (D1 open).
- The real-root Linux netns gate has not yet been executed from this Windows workstation (no WSL, no root, no Linux
  VM here); it must be run on A1/a Linux VM before Linux M2-L can be called verified.

## Tests

Normal unit tests (cross-platform, no privileges):

```
dotnet test tests/TsubasaSharp.L3.Hosts.Tests/TsubasaSharp.L3.Hosts.Tests.csproj -c Release
```

They cover nftables script/plan generation (mandatory special drops before accept, conditional MSS at 1280/1400/1500
and with a smaller TUN MTU, family validation), journal v2 identity/pools/families/sysctl-key validation, ctnetlink
dump/related-entry/ACK/residual/error paths with malformed-input cases, platform TUN adapter behavior, backend
apply/verify/rollback/journal recovery/per-TUN sysctl tolerance/preflight conflicts/state lock/TUN dispose retry,
lease cleanup family handling, and host configuration matching. Fake kernel/sysctl/TUN/conntrack seams exercise the
exact command sequences and failure paths.

Real Linux kernel gate (root, disposable Linux VM/host with nftables, conntrack and python3):

```
sudo DOTNET=/path/to/dotnet bash scripts/v1/l3-linux-netns-test.sh
```

The script creates fresh `tsl3gw` and `tsl3peer` network namespaces (and refuses to touch pre-existing ones), builds
the test project, and runs `LinuxGatewayIntegrationTests` inside the gateway namespace. The gate executes real
TUN + nftables + conntrack traffic: IPv4/IPv6 ICMP echo, NAT44/NAT66 (peer has no route to the pool), ICMP/ICMPv6
port-unreachable error delivery, allowlist denial, mandatory special/pool/local drops even under 0.0.0.0/0 and ::/0,
per-lease conntrack cleanup with absence readback from `/proc/net/nf_conntrack`, MSS clamp on SYN and SYN-ACK at
egress MTUs 1280/1400/1500 (raw packet verification on the peer and the returning SYN-ACK), clean rollback, and crash
recovery from an orphan journal + nft table/rules/global sysctls with no TUN. Unset `TSUBASHARP_L3_LINUX_GATEWAY_TEST`
makes the test return immediately so regular unit runs need no privileges.

## Server lease-cleanup seam

`L3QuicServer.StartWithTunAsync(options, tun, leaseCleaner, ct)` is public. A platform gateway passes a non-owning
TUN adapter and an `IL3LeaseCleaner`; the cleaner is awaited (bounded by `ShutdownTimeout`) after the session's pumps
stopped/TUN drained and before lease address release, and only for leases that were actually activated. Any
false/exception/timeout quarantines the lease. The existing in-memory TUN overload behavior is unchanged when no
cleaner is supplied.
