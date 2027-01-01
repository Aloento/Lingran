# Lingran.L3.Hosts

Platform host slice for the self-owned QUIC-L3/1 path. This project contains the **Linux kernel gateway
backend**, the **Windows WinDivert Model R2 gateway backend** (plus the partial phase-1 WFP/WinNAT slice),
the **macOS (Darwin) IPv4+IPv6 dual-stack gateway backend (including the root-authorized scoped C# IPv4 DF PMTU fallback for the XNU Fragmentation Needed defect; see its section)**,
the shared host lifecycle, the reusable platform TUN adapter, the explicit opt-in client host (`L3TunHost`),
its **Linux, Windows and macOS client route/address transaction backends**, and the CLI/ServerHost composition
seams. CLI and ServerHost compose this project only when `l3` is explicitly configured; see
[QUIC-L3/1 host opt-in](../../docs/en/l3-host.md). The Linux client full-path E2E gate (real `/dev/net/tun` + `L3TunHost` + QUIC + kernel gateway + real
TCP/UDP/ICMP targets) passed at reviewed tip `0b99e044` on 2026-12-30, including clean `StopAsync` rollback.
The macOS client backend passed its privileged real-utun address/route gate; the macOS server gateway also passed
a live `L3GatewayHost` + `L3MacOsGatewayBackend` + `L3QuicServer` + `L3QuicClientSession` (MsQuic) raw-packet slice
in real-kernel run `52956904443` (`Real_macos_live_quic_gateway_dual_stack_and_pmtu_fallback`), including dual-stack
TCP/UDP/ICMP echo, kernel/translated errors, scoped IPv4 Fragmentation Needed and IPv6 PTB over the live QUIC return
path, lease cleanup and rollback. A routed `L3TunHost` client + server gateway on one macOS host is blocked by XNU's
single FIB (see the macOS section); macOS full-tunnel and IPv6 bypass routes are plan/fake-system coverage only, and it
adds no signing or DNS takeover. The separate unsigned macOS LaunchDaemon helper (`L3MacOsLaunchDaemonDefinition`/`L3MacOsLaunchDaemonInstaller` and `ServerHost service`) renders/installs/owns the plist lifecycle and starts the configured ServerHost under launchd; a guarded macOS CI gate ran the published real ServerHost under launchd (`ab9f1072`, run `53011403330`) and verified listeners, protocol logs, graceful SIGTERM stop and clean uninstall (no routed L3 traffic or TLS 1.3 cover handshake assertion); see “macOS LaunchDaemon helper” below.
An elevated Windows host run (CI run `52821799186` at reviewed tip `e16aff657`) remains historical partial evidence for the
single-host Windows WinDivert topology (real UDP4 socket forward through client Wintun, QUIC, server TUN and WinDivert NAT44,
policy deny, per-lease cleanup and rollback, plus an injected return to the client TUN). Later real gates: the Windows client over
a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` (tip `afe19e14`), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` (tip `10541758`); the Windows client -> Windows server same-topology path and macOS full-tunnel remain unproven. The Windows client compact full-tunnel path passed elevated CI `53023443714` at tip `c1cf6380` against a WSL2 Linux kernel gateway (see below). It does
not use any legacy gateway, relay, firewall or TunPipeline code.

## What is implemented (gateway backends and shared host)

- `L3PlatformTunDevice`: adapts `Lingran.Client.Net.ITunDevice` (Linux `/dev/net/tun`, Windows Wintun,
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
    other traffic to TUN. When a policy rule does not already allow the family ICMP protocol, one additional forward
    accept admits only the exact server-synthesized downstream PMTU error (IPv4 ICMP type 3 code 4 / IPv6 ICMPv6
    type 2 code 0) from the lease pool to that rule's destination with `ct state related`, so it can pass masquerade
    to the original sender; rules that already allow ICMP/ICMPv6 are unchanged.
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
  (pools/gateways/MTU/families) and the `L3PolicyTable` instance must match between gateway and server; the
  generic `StartAsync(IL3GatewayBackend, ...)` seam reads `IL3GatewayBackend.LeaseOptions`/`Policy` and rejects a
  mismatched backend before starting it, so an embedding factory cannot drift from the QUIC server.

## Client host, Linux/Windows/macOS client platforms and CLI/ServerHost wiring (M2-H)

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
- `IL3ClientTunPlatform`, `LinuxL3ClientTunPlatform`, `WindowsL3ClientTunPlatform`,
  `MacOsL3ClientTunPlatform` and `L3ClientTunPlatforms`: platform-owned address/route/protection transaction.
  `L3ClientTunPlatforms` selects Linux, Windows or macOS for the current platform, and `L3TunHost` checks
  support before opening a TUN so unsupported platforms fail closed instead of starting a partial tunnel.
  The Linux implementation wraps the existing `PlatformTunTransactionManager`, `LinuxTunPlatformBackend` and
  durable file journal and verifies the journal reaches `RolledBack` before clearing it. In that Linux
  adapter, prepare and route readback treat only the exact `FIB table does not exist` result of an
  unallocated capture table as empty (first apply and crash recovery in a fresh namespace); every other ip
  read error still fails closed. The Windows
  implementation drives the opened Wintun adapter through its address/route transaction with a durable
  journal, rollback and crash-recovery verification; it passed its elevated real-Wintun gate for that
  transaction (dual-stack lease addresses, IPv4 capture/bypass routes, rollback and crash recovery;
  `L3.Hosts` 131/131 in that slice). The macOS implementation drives the opened utun through its
  MTU/address/bypass/capture route transaction with a durable journal, rollback and crash-recovery
  verification, without replacing the default route; CI run `52734662828` (job `163212601790`) recorded
  157/157 unprivileged `L3.Hosts` tests and 3/3 privileged `MacOsL3ClientIntegrationTests` for dual-stack
  non-default capture prefixes, kernel-reported utun readback, existing-route collision fail-closed and
  partial-apply compensation/journaled rollback; privacy run `52734662893` succeeded. The gate passed again
  on main `650bcc98` in run `52740444092` (157/157 unprivileged tests and all three privileged markers);
  same-SHA privacy run `52740443994` succeeded. On Linux, the full client-TUN -> QUIC -> kernel gateway -> target path passed at reviewed tip `0b99e044`
  on 2026-12-30 (see the Linux E2E section below). On Windows, the elevated host run described under
  “Windows client-to-gateway host evidence (partial)” additionally proves the partial real UDP4 socket forward path
  through client Wintun, QUIC, server TUN and WinDivert NAT44, policy deny, cleanup and rollback plus an
  injected return to the client TUN; normal single-host socket-level echo receive, TCP4, ICMP4, ICMPv6/IPv6
  host paths remain unproven, and macOS remains an address/route gate only. The Windows client compact full-tunnel route
  slice passed elevated CI `53023443714` at tip `c1cf6380` (one `0.0.0.0/0` and one `::/0` NetMgmt capture route on
  Wintun, explicit protected non-TUN bypass coverage including on-link paths where no non-Wintun IPv6 default exists,
  metric/readback checks, real socket traffic and residue-free rollback); after merging main `3fb1b395`, local
  verification passes 74/74 focused tests and 334/334 `L3.Hosts.Tests` with a 0 warnings/0 errors rebuild. macOS
  full-tunnel routes and IPv6 bypass routes are plan/fake-system coverage only, and macOS adds no signing (the separate
  unsigned LaunchDaemon helper is documented under “macOS LaunchDaemon helper”). DNS and OS proxy settings are
  deliberately outside this contract.
- `L3OfferedTunDevice`: binds the accepted OFFER MTU once before pumps start, checks read lengths and bounds
  writes to the accepted MTU, and surfaces a closed TUN as an I/O error.
- Config/CLI/ServerHost wiring: strict `l3` schema (client/server) and validation live in `Lingran.Config`;
  `Lingran.Cli` maps `l3` + `--l3 --l3-state-dir`, trust roots and bearer credentials into `L3TunHost`
  and keeps fatal faults applied until explicit Ctrl+C cleanup; `Lingran.ServerHost` maps `l3` to the
  Linux (dual-stack), Windows WinDivert gateway (explicit operator-supplied absolute non-trailing
  `winDivertDllDirectory` and Windows adapter alias egress; optional external IPv4/IPv6 addresses are
  auto-selected from the egress adapter when omitted; option syntax errors fail closed before construction,
  while directory existence, pinned DLL/SYS SHA-256 and driver Authenticode are verified at backend start
  after construction and before any TUN/WFP/route/forwarding mutation) or dual-stack macOS gateway options. macOS honours `includeIpv6: true` (IPv4-only when false) together with an
  optional `pfAnchorName`; it shares one `L3PolicyTable` and lease options
  with the QUIC server via `L3GatewayHost`, selects the platform backend (or an embedding factory) and rejects
  multiple factories or cross-platform overrides. Unsupported platforms fail closed with
  `host.l3_platform_unsupported`.
- Tests: `Lingran.ServerHost.Tests/ServerHostL3Tests.cs` covers Linux/Windows/macOS option mapping, native-gated
  loopback composition, and the production retained-host start failure path; `L3TunHostFailedStartTests` in
  `Lingran.L3.Hosts.Tests` covers rollback/dispose retry through `L3TunHostStartException.RetainedHost`;
  `Lingran.Cli.Tests/CliL3Tests.cs` covers offline checks and gates;
  `Lingran.Cli.Tests/CliL3EndToEndTests.cs` drives the actual server CLI and client CLI over loopback
  MsQuic with injected gateway/certificate/TUN/platform seams including CLI retry/disposal of a retained host
  (it does not exercise a real client OS TUN or real kernel NAT/ICMP). `MacOsL3ClientTunPlatformTests` and
  `L3TunHostMacOsLifetimeTests` cover macOS platform plans, readback, collision/recovery and host lifetime;
  privileged `MacOsL3ClientIntegrationTests` run only on macOS with `LINGRAN_MACOS_L3_GATE=1` as root. The
  `WindowsL3EndToEndTests` under `.github/workflows/l3-win-e2e.yml` exercise an elevated Windows partial
  host run (historical single-host forward plus injected return) and a real socket-interface probe. The Windows client
  dual-stack E2E is `WindowsL3WslClientEndToEndTests` (`.github/workflows/l3-win-client-v6-wsl-e2e.yml`, historical CI `52966391122`; compact full-tunnel and split-dualstack matrix CI `53023443714` at tip `c1cf6380`, both jobs passing with 74 focused managed tests each),
  and the Windows WinDivert server host gate is `WindowsWinDivertWslClientEndToEndTests` (`.github/workflows/l3-win-windivert-wsl-e2e.yml`, CI `52957182717`); same-topology Windows client/server and macOS full-tunnel remain unproven. The macOS gate does not
  exercise live CLI/QUIC tunnel traffic. See [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) for the
  evidence boundary.

## Real Linux end-to-end L3 gate (client TUN -> QUIC -> gateway -> target)

`scripts/v1/l3-linux-e2e-test.sh` creates three fresh network namespaces (`tsl3e2ecli`, `tsl3e2egw`,
`tsl3e2etarget`) and runs the two `L3LinuxEndToEndIntegrationTests` roles in the client and gateway
namespaces while `scripts/v1/l3-linux-e2e-target.py` provides real TCP/UDP responders in the target
namespace. No client TUN/platform, gateway backend or QUIC server factory is injected:

- The client role uses `L3TunHost` with the real `TunDeviceFactory` (`/dev/net/tun`), the real
  `LinuxL3ClientTunPlatform` and `L3QuicClientSession` with full-tunnel capture (TUN `tsl3e2c0`, capture
  table 51830, bypass priorities from 16200, dispatch priority 17200, relay bypass to `198.51.100.1`).
- The gateway role uses `L3GatewayHost` + `L3LinuxGatewayBackend` + `L3QuicServer` on the real MsQuic
  transport (gateway TUN `tsl3e2s0`, nft table `tsl3e2e`, route table/rule priority 4260, egress
  `e2e-egress` with NAT44 and NAT66). The synthetic CA, bearer token and listener port are published in
  an owner-only state directory so the two role processes meet without injected transport seams.
- Traffic proves IPv4 and IPv6 ICMP echo (56-byte and 1400-byte payloads; the large echo crosses the
  1400-byte QUIC-L3 DATAGRAM chunk boundary and is reassembled), TCP 8080 greeting/echo, UDP 5353 echo,
  ICMP/ICMPv6 port-unreachable delivery to a connected UDP socket (UDP port 9), and NAT translation to
  the egress addresses `203.0.113.1` / `fd00:300::1` (target log and greetings must not contain pool
  addresses). Policy-denied TCP port 8081, UDP port 5354 and denied destinations `1.1.1.1` /
  `2606:4700:4700::1112` must be dropped; the target helper additionally listens on the denied
  destinations and the target log must contain no `denied-*` event. The gateway role requires
  `PolicyDenied > 0`, accepted/active session and lease counts, forwarding counters and zero
  authentication failures.

  **Scenarios (`LINGRAN_L3_E2E_SCENARIO`, default `standard`).** The C# role tests read this environment
  variable. `scripts/v1/l3-linux-e2e-test.sh` is used unchanged: it forwards the caller environment (minus
  `LD_PRELOAD`) to both `dotnet test` roles, so prefixing the existing command with
  `LINGRAN_L3_E2E_SCENARIO=pmtu` selects the scenario without any script or target-helper change.

  - `standard` (default): server `mtu=1500`, client `requestedMtu=1500`. Runs the full matrix above,
    including the 1400-byte IPv4/IPv6 echo payloads that cross the 1400-byte QUIC-L3 DATAGRAM chunk boundary
    and are reassembled (client `FragmentsSent > 0` is required).
  - `pmtu`: server `mtu=1500`, client `requestedMtu=1280`, so the accepted lease MTU is 1280 while the shared
    gateway TUN remains 1500. The 1400-byte echoes are replaced by exact-maximum IPv4 payload 1252
    (1280-byte packet) and IPv6 payload 1232 (1280-byte packet) pings; the rest of the TCP/UDP/ICMP echo,
    port-unreachable, NAT and policy-deny matrix is unchanged, and client `FragmentsSent` is not required.
    The client runs a C#-only target-side PMTU probe
    (`TargetProbeRole_observes_target_emsgsize_route_mtu_and_small_recovery`). The gateway role starts that
    fact inside the existing target namespace with `ip netns exec tsl3e2etarget env -u LD_PRELOAD ...
    "$DOTNET" test ... --no-build --no-restore --filter FullyQualifiedName~TargetProbeRole` (using exported
    `DOTNET` or a `dotnet` fallback), after the unchanged target helper is ready and before publishing
    `ready.json`. The probe binds UDP port 5355 on the existing allowed IPv4/IPv6 target addresses (the test
    policy allows UDP 5355 on those destinations), enables Linux `IP_PMTUDISC_DO`/`IPV6_PMTUDISC_DO`, publishes
    `target-probe-ready`, and measures three requests per family from one client UDP socket: attempt 1 sends a
    1306-byte downstream reply while the target route MTU is still 1500 (the gateway drops it and synthesizes
    the PMTU signal); attempt 2 reads `IP_MTU`/`IPV6_MTU` and expects the 1306-byte reply send to return
    `EMSGSIZE` with path MTU 1280; attempt 3 sends a 32-byte recovery reply (60-byte IPv4 / 80-byte IPv6 IP
    packet). On Linux the connected UDP socket may first report the queued ICMP error as a pending
    `EMSGSIZE` on the next receive rather than only from the send; the probe consumes and records that as an
    auxiliary `receive_emsgsize` event, then receives the next request and measures the send path as well.
    The probe writes camelCase `target-probe.jsonl` events (`sent`, `receive_emsgsize`, `emsgsize`, `small_sent`). The
    gateway waits for the probe to exit (20 s), asserts exit code 0 and the complete per-family event contract,
    and terminates the probe process tree on failure or cleanup; the client asserts attempts 1/2 time out
    (1500 ms) and attempt 3 returns the 32-byte reply. This probe replaces the earlier pmtu-scenario helper
    big-reply drop check. In the old check the unchanged Python helper sent a 1306-byte reply from its
    default-PMTU socket; after the probe lowers the target route PMTU to 1280, Linux can fragment that reply
    into fragments that each fit the lease MTU, so the gateway forwards and the client reassembles it. The
    probe instead deterministically proves the gateway drops the first oversized replies and that the target
    socket observes EMSGSIZE with route MTU 1280 and then recovers. Normal TCP/UDP echo, port-unreachable, NAT
    and the policy-deny matrix (including small UDP echo to helper port 5353) remain.
    The gateway role asserts `OversizedPacketsDropped >= 2`, `PmtuSignalsGenerated >= 2`, zero
    skipped/rate-limited/queue-dropped signals and zero TUN write failures. It also reads the target
    helper's `/proc/<pid>/net/snmp` and `/proc/<pid>/net/snmp6` (using the pid published in
    `target-ready.json`) before client start and after the checks, and requires the target namespace's
    `Icmp InDestUnreachs` and `Icmp6InPktTooBigs`/`Icmp6InType2` counters to increase, proving the
    synthesized IPv4 Fragmentation Needed / IPv6 Packet Too Big actually traversed the gateway kernel/NAT
    path and reached the target namespace. The target helper log still verifies TCP/UDP NAT peers and no
    denied events, but no longer asserts `bytes=1252`/`1232` events in pmtu mode. Limits: the target probe
    has offline coverage through the managed payload/event-contract test
    (`Pmtu_probe_event_contract_requires_emsgsize_route_mtu_and_small_recovery`, now including the auxiliary
    `receive_emsgsize` event) and the early-return role fact on Windows. A generic Linux x86_64 privileged run
    (below) passed the unchanged pmtu script with target IPv4/IPv6 socket EMSGSIZE, `IP_MTU`=1280 and recovery.
    TCP/UDP-only conntrack-related PMTU isolation is still not proven. The test policy still has explicit ICMP/ICMPv6 allow rules for these
    destinations, so it does not isolate the conntrack-related PMTU nftables rule either (generated rules and
    ordering are covered by `NftAndOptionsTests`, and server synthesis by
    `tests/Lingran.L3.Quic.Tests/L3QuicPmtuTests.cs`).
- The lifecycle phase disposes the gateway host: the server closes the client session with
  `ServerShutdown`/0x1004, cleans lease conntrack, and rolls back the kernel gateway; the gateway role
  verifies journal/nft table/TUN/rule/route-table/sysctl cleanliness before writing a marker. The client
  role then verifies `L3TunHostState.Faulted` with `PlatformApplied == true`, retained TUN/capture routes
  and blackholed TCP/ICMP, then calls `StopAsync` and verifies the TUN, owned policy rules and capture
  route table are removed and the state is `Stopped`.
  **Pre-state and cleanup.** The unchanged script refuses to start if an owned namespace or root link already
  exists, and its `EXIT` trap terminates tracked role processes, deletes the owned namespaces and root links,
  and removes the owner-only state directory (`/tmp/tsl3-e2e.XXXXXX`) only after a clean success; on failure
  or with `LINGRAN_L3_E2E_KEEP=1` it prints the retained directory for diagnosis. The C# roles add no pre-state
  snapshot. For a manual audit around a handoff run, record `ip netns list`, `ip -br link`, `nft list tables`,
  `ip -4 rule show`, `ip -6 rule show` and `ls -d /tmp/tsl3-e2e.*` before and after, and remove only the
  retained directory printed by the script.
- Run (root, Linux host/VM with `/dev/net/tun`, iproute2, nftables, python3, nf_conntrack/nf_nat,
  IPv4+IPv6 in fresh namespaces, and a staged MsQuic 2.6.5 OpenSSL library):

```
# standard scenario (unchanged baseline matrix, including fragmented 1400-byte echoes)
LINGRAN_L3_E2E_MSQUIC_DLL=/path/to/libmsquic.so.2 \
  bash scripts/v1/l3-linux-e2e-test.sh
# asymmetric-MTU PMTU scenario, after the standard run has cleaned up:
LINGRAN_L3_E2E_SCENARIO=pmtu LINGRAN_L3_E2E_SKIP_BUILD=1 \
LINGRAN_L3_E2E_MSQUIC_DLL=/path/to/libmsquic.so.2 \
  bash scripts/v1/l3-linux-e2e-test.sh
# already built: add LINGRAN_L3_E2E_SKIP_BUILD=1; keep LINGRAN_L3_E2E_KEEP=1 to retain logs
```

  The build step keeps the caller environment, while the target helper and both `dotnet test` roles
  drop `LD_PRELOAD` (an IPv4-only resolver shim makes `nft` fail IPv6 literal parsing). On A1, prebuild
  under the shim and then run with `LINGRAN_L3_E2E_SKIP_BUILD=1` and the same
  `LINGRAN_L3_E2E_MSQUIC_DLL` value. The test facts return immediately unless `LINGRAN_L3_E2E_TEST=1`.

  `Lingran.L3.Hosts.Tests.csproj` imports `eng/MsQuicNative.targets`, so a build with
  `-p:MsQuicNativeDll=<path>` (as wired from `LINGRAN_L3_E2E_MSQUIC_DLL`) places the test assembly and
  native MsQuic library together in the host RID output directory (`bin/Release/net11.0/<rid>/`).

  **Acceptance status (2027-01-01, A1 Ubuntu 26.04 aarch64, kernel 7.0.0-1013-oracle, .NET SDK 11.0.101):**
  both scenarios passed on the real Linux host with the unchanged scripts, at main
  `0a98108c21035931a8c917714104af967c43f148` with the manifest-pinned MsQuic 2.6.5 arm64 runtime staged
  offline from the existing `/tmp/l3-msquic-arm64.deb` (sha256 `88ae3c3087cdc6774b5eeea30471d79a21beaf94347d15b44192b7c1174d48ab`;
  staged `libmsquic.so.2` sha256 `b6f8f5ac5bf2f750549f9f2ee2b8a0d42961e1d6de0d67218d22bae6b48c7cfe`). The test
  project was restored and built separately (`dotnet restore ... -p:NuGetAudit=false`, then `dotnet build -c Release
  --no-restore`, 0 warnings/0 errors) and both scripts ran with `LINGRAN_L3_E2E_SKIP_BUILD=1`.
  - `standard`: script exit 0; GatewayRole 1/1 (27 s), ClientRole 1/1 (25 s); target log contained 4 TCP/UDP
    events with NAT peers.
  - `pmtu`: script exit 0; GatewayRole 1/1 (31 s), ClientRole 1/1 (28 s); gateway PMTU counters, zero
    skipped/rate-limited/queue-dropped signals, zero TUN write failures and the target namespace's
    `Icmp InDestUnreachs` plus `Icmp6InPktTooBigs`/`Icmp6InType2` increments all passed. The target log
    contained IPv4 `bytes=1252` and IPv6 `bytes=1232` UDP events plus a 25-byte post-drop UDP event for
    each family, all with gateway NAT peers.
  The offline managed tests (`Scenario_selection_and_pmtu_payload_bounds_are_explicit`,
  `Proc_icmp_counter_parser_reads_v4_columns_and_v6_named_or_per_type_counters` and
  `Pmtu_probe_event_contract_requires_emsgsize_route_mtu_and_small_recovery`) pass on the Windows workstation
  (filtered Linux E2E run: 7/7; full local `L3.Hosts.Tests`: 358/358 and `L3.Tests`: 79/79; the privileged
  `TargetProbeRole` fact returns early on Windows and therefore is not a privileged pass). Both A1 runs copied their own retained state directories for
  log collection, removed them, and verified no owned namespaces, links, TUNs, routes, qdiscs, nft tables or
  compiler processes remained; the four pre-existing `/tmp/tsl3-e2e.*` directories were left untouched.
  Limits remain as listed above: TCP/UDP-only nftables `related` isolation and Windows/macOS privileged paths
  are not proven by these Linux runs. The new C# target probe passed on generic Linux x86_64 (below); that
  A1 standard/pmtu record above is from the pre-probe revision and no A1 rerun is claimed for it.

  **Generic Linux x86_64 privileged run (PASS, 2027-01-01, `ubuntu@172.16.0.137`; Ubuntu 24.04.5, kernel 6.8.0-155-generic, x86_64):** .NET SDK 11.0.101 was staged into the owned directory `/home/ubuntu/l3-real-pmtu-test-20270101`, MsQuic 2.6.5 x64 was verified and staged with the unchanged `scripts/ci/stage-msquic.py` from the pinned amd64 deb (sha256 `b28f00c7816375ef1983f48883ed9cdff74fa6f7504756fb85d7b8be48d24cc5`), and the single target test project was built with 0 warnings/0 errors. The host began with ~3.3 GiB available memory, briefly went unreachable/restarted, and was upgraded to 7.7 GiB/58 GiB free (7.265 GiB available) before the final run. The unchanged script ran with exported `DOTNET`, `LINGRAN_L3_E2E_SCENARIO=pmtu`, `LINGRAN_L3_E2E_SKIP_BUILD=1`, `LINGRAN_L3_E2E_MSQUIC_DLL=<staged libmsquic.so.2>` and `LINGRAN_L3_E2E_KEEP=1`.
  - Final run: script exit 0; GatewayRole 1/1 (33 s), ClientRole 1/1 (30 s), TargetProbeRole 1/1 (26 s); markers `phase1-done`, `gateway-stopped`, `client-done` present. `target-probe.jsonl`: IPv4 `sent`(1306), `emsgsize`(1306, mtu=1280), `small_sent`(60); IPv6 `sent`(1306), `receive_emsgsize`(1306, mtu=1280), `emsgsize`(1306, mtu=1280), `small_sent`(80). `target.jsonl` contains TCP/UDP events with gateway NAT peers `203.0.113.1`/`fd00:300::1` and no denied events. Gateway assertions passed, including `OversizedPacketsDropped >= 2`, `PmtuSignalsGenerated >= 2`, zero skipped/rate-limited/queue-dropped signals, zero TUN write failures, target-namespace `Icmp InDestUnreachs` and `Icmp6InPktTooBigs`/`Icmp6InType2` increases, gateway cleanup, client fault blackhole and clean `StopAsync` rollback.
  - Two real findings were fixed before the final pass: (1) after the first oversized reply and synthesized IPv6 Packet Too Big, Linux reported the queued `EMSGSIZE` on the connected socket's next `ReceiveAsync` (`SocketException : Message too long`); the probe now consumes and records `receive_emsgsize`, then receives the next request and observes `EMSGSIZE` from the send path too. (2) Once the probe lowered the target route PMTU to 1280, Linux default PMTU discovery fragmented the unchanged Python helper's 1306-byte reply so the client reassembled 1278 bytes; the obsolete helper big-reply drop check was removed from pmtu mode in C# tests only (`scripts/` and target helper remain unchanged).
  - Evidence was archived and downloaded to `C:/Codes/Lingran/tmp/v1.0.0-run/reports/l3-real-pmtu-test-20270101/` (final-run raw logs, `target-probe.jsonl`, evidence tarballs, pre/post state snapshots). Cleanup verified after archiving: removed own `/tmp/tsl3-e2e.INDrAp` and `/home/ubuntu/l3-real-pmtu-test-20270101`; `ip netns list` empty, links only `lo`/`enp0s3`, IPv4/IPv6 rules only the default entries, `nft list tables` empty, no `/tmp/tsl3-e2e.*`, no dotnet/VBCSCompiler/MSBuild/l3 processes, no own `/home/ubuntu/l3-*` directories, forwarding sysctls unchanged at 0; the host was released to anti-detect.
  - Remaining limits: TCP/UDP-only nftables `related` PMTU isolation is still unproven (the policy has explicit ICMP/ICMPv6 allow rules); Windows/macOS privileged full-tunnel, DNS takeover/OS kill switch, same-topology Windows server and signed/packaged service qualification remain open. No A1 rerun is needed for the target probe; the earlier A1 standard/pmtu evidence at `0a98108c` remains from the pre-probe revision.

**Execution status:** four real Linux attempts have run on A1. The first (`9e86fa9e`) failed before any traffic
assertion because the gateway role could not load app-local `libmsquic.so.2` (the test project lacked the
`MsQuicNative.targets` import; fixed in `579f1a09`). The second (`579f1a09`) reached real client TUN configuration
and exposed the first real gate finding: Linux auto-assigns IPv6 link-local `fe80::/64` when the TUN link comes
up, which `LinuxTunPlatformBackend` treated as conflicting lease-address state and rollback then expected the
lease address instead. That was fixed in `06ba1418` (kernel-managed IPv6 link-local is ignored for managed
address state and never removed; rollback removes only the exact journaled lease address) with fake-runner
link-up and rollback regressions. The third attempt (`06ba1418`) passed the real traffic assertions (IPv4/IPv6
ICMP echo including the 1400-byte fragmented packet, TCP and UDP echo through kernel NAT44/NAT66,
ICMP/ICMPv6 port-unreachable delivery, policy-denied silence, gateway shutdown/cleanup, and the client fault
blackhole check; the target helper recorded the gateway NAT addresses for both families) but stopped at client
`StopAsync` rollback because `ip rule show` prints host selectors as bare addresses (`255.255.255.255` instead
of `/32`), which the adapter rejected at priority 16211. That second real finding was fixed in `0b99e044`:
rule selectors are normalized to kernel-canonical form for readback and comparison, `ip rule add` keeps CIDR
syntax, host route destinations in `ip route show` are parsed in both bare and CIDR form, and the fake runner
prints kernel-style output with deterministic apply/readback/rollback regressions for full-tunnel host bypass
rules (`255.255.255.255`, `198.51.100.x`, IPv6 hosts) and host capture routes.

**Final result (PASS at reviewed tip `0b99e044`):** the fourth attempt ran once on A1 as a bounded run on
2026-12-30 19:51:16–19:51:47Z (Ubuntu aarch64 kernel 7.0.0-1013-oracle, 4 cores). The prebuild used the exact
staged MsQuic path (0 warnings/0 errors, 31.64 s) and the app-local `libmsquic.so.2` hash matched. Both role
tests passed: `ClientRole_real_client_tun_quic_gateway_traffic_and_blackhole` (26.73 s) and
`GatewayRole_real_gateway_quic_server_and_target_complete_cleanup` (28.93 s). The target recorded TCP/UDP
connections for both families with gateway NAT peers `203.0.113.1` and `fd00:300::1`; markers `phase1-done`,
`gateway-stopped` and `client-done` were present. Client `StopAsync` rolled back cleanly: the journal is
`RolledBack`, has 265 entries and `needsRecovery=False`; the gateway state directory has no journal after
cleanup. A post-run check (19:52:33Z) found no owned namespaces, links, nft tables, rules, route entries or
processes, and the host sysctl baseline was restored. Evidence is retained at
`tmp/l3-e2e-0b99e044-evidence` (`notes.md`, `final-summary.md`, `run-gate.log`, both
role logs, `target.jsonl`, source and state archives). The separate Windows host gates cover: the Windows client over
WSL2 Linux kernel gateway dual-stack IPv4+IPv6 socket-level E2E (CI `52966391122` at tip `afe19e14`; UDP/TCP/ICMP echo and
translated errors, policy deny, rollback, test-scoped IPv6 default-path fixture and firewall rules removed), and the Windows
WinDivert Model R2 server gateway host-path gate with a WSL2 Linux client (CI `52957182717` at tip `10541758`; same protocol
coverage, policy deny, client/gateway rollback). On branch `v1/agent/l3-windows-fulltunnel2` at tip `c1cf6380`, CI `53023443714` passed both split-dualstack and compact full-tunnel Windows-client modes against the WSL2 Linux kernel gateway, including compact default captures, 14 plan bypass prefixes covered by 9 owned added non-TUN routes, real socket traffic, policy deny, captured-destination blackhole probes and residue-free rollback. They are not a Windows client -> Windows server same-topology run; the
macOS gateway implements the scoped C# IPv4 DF PMTU fallback described below for the XNU Fragmentation Needed defect (all other L3 flows use kernel/PF); cross-platform full-path acceptance is not claimed here.

## macOS (Darwin) gateway backend — IPv4+IPv6 dual-stack with scoped IPv4 Fragmentation Needed fallback

`L3MacOsGatewayBackend` implements `IL3GatewayBackend` for macOS 14+ (root / LaunchDaemon), using C# and
macOS OS interfaces (`MacOsUtunDevice`, `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/netstat`, `/sbin/pfctl`, Darwin
`sysctlbyname`). IPv4+IPv6 dual-stack, stateful PF NAT44/NAT66, ICMPv6 Packet Too Big/Time Exceeded, kernel ICMPv4
local Time Exceeded, upstream ICMP error translation and TCP MSS clamping are implemented and exercised on the real
macOS 26 kernel. The XNU kernel discards its own IPv4 Fragmentation Needed error before PF/ICMP output because of an
`ip_forward()` `m_dup_pkthdr()` return-value bug (exact source references and CI evidence below). Root review
authorized a **scoped C# IPv4 DF PMTU fallback** for this one missing signal: `L3MacOsPmtuFallbackTunDevice` sits in
front of the backend TUN and synthesizes only RFC 792 Destination Unreachable / Fragmentation Needed and DF Set
(type 3, code 4), only for policy-allowed oversized IPv4 DF lease packets, never forwards/NATs/rewrites/relays in user
space, and synthesizes no other ICMP. NAT, forwarding, IPv6 PTB/ICMPv6 errors, Time Exceeded and every other ICMP
remain kernel/PF.

- **utun**: opens `MacOsUtunDevice` with `TunName = "auto"` (kernel-assigned exclusive `utunN`) or an explicit canonical
  `utunN`; refuses an existing interface. Configures MTU 1280..1500 and the enabled IPv4 gateway `/32` and/or IPv6
  gateway `/128` on the utun, and exposes the non-owning `L3PlatformTunDevice` adapter to the QUIC server. The four-byte
  AF header stays inside `MacOsUtunDevice`. The server-facing TUN is `L3MacOsPmtuFallbackTunDevice` (non-owning,
  wrapping the platform adapter); it also runs a single background pump that merges inner kernel TUN reads with its
  bounded synthetic-response queue for `ReadPacketAsync`.
- **Scoped IPv4 PMTU fallback** (`L3MacOsPmtuFallback.cs`): only a complete, structurally valid, unfragmented IPv4
  packet (valid header checksum, total length == buffer length, IHL 20..60) from an allocatable address of the
  configured lease pool (in pool, not gateway/network/broadcast) with DF set and total length above the validated
  egress MTU (re-read after apply; any egress MTU change fails closed) enters the gate. If the destination is a local
  host address, the gateway, any lease pool address, special/denied by `L3PolicyTable`, or the TCP/UDP destination
  port or ICMP protocol is not allowed by the policy rules, the oversized packet is dropped before the kernel and no
  ICMP is produced. Only policy-allowed TCP, UDP and ICMPv4 echo-request packets receive one
  `L3MacOsPmtuPacket.BuildIpv4FragmentationNeeded` response: outer IPv4 from the configured gateway to the lease,
  TTL 64, protocol 1, valid header checksum; ICMP type 3 code 4, valid ICMP checksum, next-hop MTU = actual
  validated egress MTU, zero unused word, and quote of the invoking packet's full IPv4 header (including options) plus
  first 8 payload bytes. The oversized original is never written to the kernel TUN. All other packets (non-DF,
  fragments, length <= egress MTU, IPv6, malformed, non-lease source) pass to the inner platform TUN unchanged.
  Per-lease state is bounded: token bucket burst 16 / refill 8 per second, at most 16 queued responses per lease,
  at most `MaxSessions` tracked leases (LRU eviction), total outbound channel capacity 1024 messages, synthetic
  response TTL 5 s, idle state TTL 120 s. Responses are queued with a lease-state identity and timestamp; reading
  drops responses whose lease state was cleared/replaced/expired. `ClearLeaseAsync` removes that lease's state and
  queued responses before returning; rollback and dispose cancel the pump and complete/clear the queue. No packet
  payloads or addresses are logged. `L3QuicServer` (`L3QuicGatewayReturn.cs`) permits a normally rejected
  pool/special-source return packet only when it is a gateway-sourced ICMP error for the owning lease:
  `IsGatewayIcmpError` accepts IPv4 type 3 code 4 (the scoped fallback, with valid ICMP and quoted-IPv4 header
  checksums, next-hop MTU 576..lease MTU, quoted source == lease, quoted destination non-pool and policy-allowed),
  IPv4 Time Exceeded type 11 code 0/1 and Parameter Problem type 12 code 0, or IPv6 Packet Too Big type 2 code 0
  (MTU 1280..lease MTU), Time Exceeded type 3 code 0/1 and Parameter Problem type 4 code 0..2, with valid
  ICMP/ICMPv6 checksum and a valid quoted IPv4/IPv6 header from this lease to a non-pool policy-allowed destination. All other
  spoofed/gateway-sourced/malformed ICMP (including echo requests/replies from gateway/pool sources) is still counted
  in `ReturnInvalidDropped`. This live QUIC return path was proven in run `52956904443`.
- **Routing/forwarding**: adds only the enabled IPv4/IPv6 lease-pool prefix route(s) via
  `route -n add -net <pool> -interface utunN`. The full bounded routing tables (`netstat -rn -f inet` / `-inet6`) are
  read at preflight, immediately before route add, and after apply. Preflight rejects ANY non-default route overlapping
  a pool: exact pool route, a more-specific host/split prefix inside the pool, or a covering non-default prefix.
  Apply/verify accepts only the exact pool prefix via the owned utun plus the kernel-created host route for the owned
  gateway address (`/32`, and `/128` via the owned utun or kernel `lo0`), and fails closed on any other overlap. Default
  routes are never changed; an existing default is baselined, an absent default is recorded as `<absent>`, and any
  change after apply fails closed. Rollback reads the full tables, deletes only the exact pool routes attached to the
  journaled utun (never a foreign route), and fails closed if the post-delete read or parse fails.
  `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding` are read, journaled before write, set to `1` and read back
  via `sysctlbyname`; rollback restores only the journaled original after confirming the current value is still ours.
- **PF scrub anchor** (`<name>_scrub`): TCP MSS clamp for each enabled family and direction on the owned utun,
  `max-mss = min(lease MTU, egress MTU) - 40 (IPv4) / - 60 (IPv6)`, constrained to 536..1460 / 1220..1440 and refusing
  IPv6 when egress MTU < 1280. Readback via `pfctl -a <name>_scrub -sr` compares the exact ordered canonical lines
  (`scrub in|out on utunN inet|inet6 proto tcp all max-mss N fragment reassemble`).
- **PF filter anchor** (`PfAnchorName`, default `tsl3gw`): mounted by journaled insertion of `scrub-anchor`,
  `nat-anchor` and `anchor` hooks into the exact system `pf.conf` at section-correct positions and loaded with
  `pfctl -a <name> -f`. Active `include` or `set skip` is rejected because anchor ordering/skip bypass cannot be proven.
  Rules in order: mandatory drops of ICMP redirects/ICMPv6 redirects and Router Advertisements, DHCPv4/DHCPv6 ports from
  the tunnel, every host address (`to self`), all `L3SpecialAddresses` prefixes, the full lease pools and gateways,
  **before** any allow rule. Kernel-generated local ICMP errors are reflected off the owned utun with the TUN gateway
  as outer source (which lies inside the pool prefix) and do not match an if-bound state created on egress, so narrow
  stateless passes for `from <gateway>/32` (or `/128`) `to <pool>` types 3/11/12 (IPv4) and 1/2/3/4 (IPv6) precede the
  pool outbound block. Then the public-only allowlist per family as stateless inbound `no state` passes plus stateful
  `pass out quick on <egress>` rules (`flags S/SA keep state (if-bound)` TCP, `keep state (if-bound)` UDP/ICMP).
  For rules that do not already allow ICMP/ICMPv6, the plan adds one exact inbound `no state` and outbound
  `keep state (if-bound)` pair for `icmp-type 3 code 4` / `icmp6-type 2 code 0` to that destination, so the shared
  server's sender-directed downstream PMTU error can traverse PF/NAT; every other ICMP error stays denied. State
  is created only on the egress outbound rule and pinned with **if-bound**. Readback verifies labels/order, every
  keep-state rule carries `(if-bound)`, and at least one exists. Pool-sourced packets not matching an egress allow
  rule are dropped on every interface. Unsolicited egress-to-pool traffic is dropped at egress inbound without state.
  No blanket outbound quick block is installed on the tunnel because macOS PF re-evaluates stateful translated returns
  at the tunnel outbound hook (proven by counters/tcpdump). Every rule has a `label "tsl3:v1:f:NNN"` manifest.
  No user-space NAT, forwarding, rewriting or relay exists in the backend. Within this backend the only user-space ICMP
  synthesis is the scoped `L3MacOsPmtuFallbackTunDevice` type 3 code 4 response described above; kernel PF generates all
  other ICMP. Separately, the shared `L3QuicServer` synthesizes sender-directed downstream IPv4 Fragmentation Needed /
  IPv6 Packet Too Big errors and injects them through the gateway TUN; the exact-type/code PF passes above only admit
  that signal and do not add general ICMP access.
- **PF NAT anchor** (`<name>_nat`): stateful `nat on <egress> inet from <pool4> to any -> (<egress>)` and, when
  IPv6 is enabled, `net6 from <pool6> to any -> (<egress>)`, read back with `pfctl -a <name>_nat -sn` (rule count and
  normalized signature; pfctl rejects labels on NAT rules). No rdr/binat/full-cone/hairpin rule is installed.
- **PF enable reference**: uses `pfctl -E` and records the returned token in the journal before continuing; rollback
  releases only that token with `pfctl -X`, preserving any other PF enable reference. If `-E` fails without a token the
  flag is cleared; if it was accepted ambiguously without a journaled token, recovery fails closed and requires manual
  cleanup rather than guessing or globally disabling PF.
- **Per-lease PF state cleanup** (`L3MacOsPfStateCleaner`): parses `pfctl -ss` for exact lease/pool addresses,
  runs `pfctl -k <address>` only for residual target addresses, re-reads `pfctl -ss`, and returns false on any timeout,
  residual or command error so `L3QuicServer` keeps the lease QUARANTINED. Startup clears all residual pool states before
  the listener binds; rollback flushes only the three owned anchors, clears pool states and removes only verified-owned
  routes. `ClearLeaseAsync` also clears the fallback adapter's per-lease rate/queue state for the IPv4 address and
  returns false for a lease claiming a disabled family.
- **Journal/recovery**: `L3MacOsGatewayJournal` v1 records requested/actual TUN name, egress, filter/NAT/scrub anchor names, pools,
  families, MTU/TTL/EgressMtu, exact original `pf.conf` bytes + SHA-256, planned applied hash, touched/enable flags, PF
  token and original/applied forwarding sysctls. Tampered, mismatched or foreign journals fail closed. Recovery flushes
  anchors, restores `pf.conf` only when its current hash is our applied or original hash (never over a foreign edit),
  clears states, restores sysctls, removes owned routes, disposes the TUN and releases the token; failures keep the
  journal and set Faulted for retry (best-effort cleanup may already have released some resources while the journal
  remains for an idempotent retry). `AtomicWriteFileAsync` preserves Unix mode only, not owner/group/xattrs/ACL;
  standard root-owned `/etc/pf.conf` is assumed.
- **Preflight**: root/macOS version check, egress existence/UP/RUNNING/MTU/usable addresses, full routing-table overlap
  check, local-address/pool conflict, no existing TUN/anchor/hook, anchor and state reads, readable
  `pf.conf`, and `pfctl -n -f` syntax checks of the modified complete ruleset and all three anchor rule files. No system
  object is changed before preflight succeeds.

### What is proven vs unproven on macOS

- Unit/fake-kernel tests (cross-platform; local L3.Hosts run at this slice 262/262, including six new
  `MacOsPmtuFallbackUnitTests`; the guarded CI unit step runs the whole unprivileged `L3.Hosts` suite without the
  real-kernel gate) cover options (dual-stack/IPv6), dual-stack PF
  plans/order/if-bound state/NAT44/NAT66/scrub MSS, hook injection/ordering and rejection of `include`/`set skip`,
  journal validation with all three anchors, ifconfig/route/netstat parsers, routing-table overlap preflight for
  more-specific/split/covering/foreign routes, preservation of unrelated routes, apply-time route conflict
  verification and rollback keeping foreign routes, owned gateway host-route allowance (IPv4 `/32`, IPv6 `/128` via
  the owned utun or `lo0`), absent/default-route baselines and change detection, fail-closed post-delete route
  readback, scrub readback rejection, PF state parser/cleaner, if-bound readback rejection, and full
  apply/rollback/recovery/quarantine state machines with exact command sequences. Six new `MacOsPmtuFallbackUnitTests`
  cover the RFC 792 builder (MTU, IPv4 header with options + first 8 payload bytes quote, header/ICMP checksums),
  UDP/TCP/ICMPv4 echo interception without inner TUN writes, non-DF/non-oversized/IPv6/malformed/fragment/non-lease
  pass-through, policy/port/local/pool/special/unsupported-protocol/ICMP-type denials without ICMP, per-lease token
  bucket/refill/queue/state bounds, stale/cleanup/expiry behavior, and non-owning dispose. `L3QuicGatewayReturnTests`
  pass for strict gateway type 3 code 4 validation (bad checksum/type/code/MTU/quote source/quote destination and
  gateway spoofs rejected). A native MsQuic `[L3QuicFact]` test
  `Server_tun_return_path_accepts_only_valid_gateway_fragmentation_needed_for_the_owning_lease` covers the server
  return path but was skipped locally because this workstation has no staged native MsQuic binary.
- The guarded `macos-gateway` CI job runs on GitHub-hosted macOS (`macos-latest`, macOS 26 arm64) with passwordless sudo,
  a backup and EXIT-trap restore of `/etc/pf.conf`, unique test pools `100.64.10.0/24` and `fd00:10::/64`, anchors
  `tsl3gate`/`tsl3gate_nat`/`tsl3gate_scrub`, and never modifies the default route. The dual-stack harness opens its
  own second utun as a controlled egress (MTU 1280, `192.0.2.10/32`, `2001:db8:eeee::1/128`) and adds only
  `1.1.1.1/32` and `2606:4700:4700::1111/128` host routes; it sends raw TCP/UDP/ICMP packets and injects upstream
  ICMP/ICMPv6 errors. **Gate run `52879994546` (2026-12-31) on tip `a7c8d5ee`**: unit step 259/259 passed; real
  kernel tests 6/6 passed. The real fallback log recorded `PMTU fallback burst: generated=16 rateLimited=32
  elapsedMs=1 pending=0`; the EXIT trap logged `PF_CONF_RESTORED`, PF `Status: Disabled`, post-cleanup forwarding
  `net.inet.ip.forwarding: 0` / `net.inet6.ip6.forwarding: 0`, and the original `en0` default route restored.
  Earlier run `52838649976` (2026-12-30) on tip `62cc19d0` passed 249 unit tests and 6/6 real tests, with the old
  explicit XNU known-limitation check `Real_macos_gateway_ipv4_frag_needed_xnu_mcopy_limitation` (asserted no leak
  and `delivered=False`, not a requirement-satisfaction gate); that check is replaced by the real fallback
  requirement test below. Earlier milestone run `52834104449` passed 4/5 real tests, failing only the old kernel-only
  Fragmentation Needed assertion.
  - Existing IPv4 gates still pass: `Real_macos_gateway_ipv4_nat_filter_icmp_tcp_and_cleanup`,
    `Real_macos_gateway_translates_kernel_icmp_errors_for_nat44`, and
    `Real_macos_gateway_if_bound_state_not_admitted_on_second_interface` (egress pinning: state created on `en0` is not
    admitted on an independent utun with only a host route; returns resume on `en0`; rollback restores `/etc/pf.conf`,
    both forwarding sysctls, PF state and routes).
  - `Real_macos_gateway_dual_stack_nat66_icmpv6_tcp_udp_mss_and_cleanup` passed in run `52838649976` (also `52834104449`): exclusive utun
    with IPv4+IPv6 gateways, both forwarding sysctls, owned pool routes, PF hook/load/readback including
    `keep state (if-bound)` and scrub rules, NAT66 ICMPv6 echo request/reply, NAT66 UDP request/reply (PF remaps the
    source port; the reply uses the translated wire port), NAT66 TCP and NAT44 TCP with inbound/outbound MSS clamp
    (1220 IPv6 / 1240 IPv4 at egress MTU 1280), translated ICMPv6 Port Unreachable (outer and quoted lease tuple),
    mandatory IPv6 isolation drops under allow-all, per-lease PF state cleanup for both leases, and full rollback.
  - `Real_macos_gateway_kernel_pmtu_and_time_exceeded_dual_stack` in run `52838649976` (and again in run `52879994546`) proved: IPv6 Packet Too Big
    (type 2 code 0 MTU 1280, kernel-generated with quoted original tuple), kernel local IPv4 Time Exceeded at
    hop-limit 1 (`TUN RX len=56 ipv4 100.64.10.1->100.64.10.2 proto=1 ... payload0=11`), and upstream IPv4 Time
    Exceeded (type 11 code 0) and IPv6 Time Exceeded (type 3 code 0) matched and translated by PF state to the lease
    tuple. The old kernel-only IPv4 Fragmentation Needed check failed (it is now covered by the fallback test above).
- **IPv4 Fragmentation Needed — XNU kernel bug and root-authorized scoped fallback:**
  - XNU source `xnu-12377.101.15` `bsd/netinet/ip_input.c:3197-3202` allocates `mcopy` and guards header
    initialization with `m_dup_pkthdr(mcopy, m, M_DONTWAIT) == 0`. But `m_dup_pkthdr`
    (`bsd/kern/uipc_mbuf.c:2029-2046`) returns `m_tag_copy_chain(...)`, and `m_tag_copy_chain`
    (`bsd/kern/uipc_mbuf2.c:975-997`) returns `1` on success and `0` only on failure (see caller
    `uipc_mbuf_mcache.c`: `if (m_dup_pkthdr(...) == 0) goto nospace;`). On normal success `mcopy->m_len` stays 0, so
    `icmp_error()` drops it at `bsd/netinet/ip_icmp.c:228` (`n->m_len < sizeof(struct ip) + ICMP_MINLEN`).
    XNU tags `xnu-8792`, `xnu-12377.101.15` and latest `xnu-12377.121.6` all carry this check, so this remains an
    Apple kernel bug for any kernel-only path; TTL1 works because it passes the original mbuf `m` directly.
  - Gate run `52834104449` recorded the kernel-only failure: oversized IPv4 DF UDP produced no ICMPv4 type 3 code 4 on
    the lease and no egress leak; netstat delta `+1 ip: packet not forwardable`, `+2 ip: datagrams that can't be
    fragmented`, `+1 icmp: calls to icmp_error`, while PF diagnostic rules saw only the TTL1 Time Exceeded packet.
  - **Proven on real macOS 26 arm64 in gate run `52879994546` (2026-12-31) on tip `a7c8d5ee`:**
    `Real_macos_gateway_ipv4_pmtu_fallback_delivers_frag_needed_for_tcp_udp_icmp_and_cleans_up` passed. For oversized
    DF UDP, oversized DF TCP (1400-byte payloads) and oversized DF ICMPv4 echo request from the lease, the adapter
    returned exactly one ICMPv4 type 3 code 4 with next-hop MTU 1280, source = gateway, destination = lease, valid
    outer IPv4 header and ICMP checksums, and quoted bytes exactly equal to the invoking packet's IPv4 header + first
    8 payload bytes; no oversized datagram reached the controlled egress. Compliant traffic continued through
    kernel/PF: 1200-byte UDP payload forwarded with NAT and intact payload, TCP SYN with MSS 1460 observed at egress
    with PF scrub MSS clamp 1240, and small ICMPv4 echo forwarded by the kernel (PF NAT remaps the echo identifier on
    the wire, as it does UDP/TCP ports). An oversized DF UDP packet to the denied pool address produced no ICMP and no
    egress packet. `ClearLeaseAsync` cleared a queued fallback response (it was dropped as stale on the next read). A
    48-packet oversized UDP burst produced `generated=16 rateLimited=32 elapsedMs=1 pending=0` inside the 16-token
    per-lease bucket. Rollback restored `/etc/pf.conf` byte-for-byte (`PF_CONF_RESTORED`), PF disabled baseline, both
    forwarding sysctls `0`, and both default-route baselines; the existing five real tests also passed in the same
    6/6 run.
  - **Unproven/limits of this result:** this is deliberately a narrow C# fallback, not a kernel-only fix; the XNU
    defect remains for kernel-generated IPv4 Fragmentation Needed. Only policy-allowed IPv4 DF oversized TCP, UDP and
    ICMPv4 echo-request packets receive the type 3 code 4 response; all other oversized DF traffic is dropped without
    ICMP or passed according to the rules above. The dedicated real-kernel matrix tests exercise the production backend
    + fallback TUN adapter directly; live delivery over `L3QuicServer`/MsQuic to a client session is covered by the
    separate live slice below.
  - **Live server-gateway + MsQuic client-session slice — PASS on real macOS 26 arm64 in run `52956904443`
    (2026-12-31) at code tip `00e1adc0`:** `.github/workflows/l3-macos-gateway.yml` stages the pinned MsQuic 2.6.5
    `osx-arm64` runtime and the sudo step ran `Real_macos_live_quic_gateway_dual_stack_and_pmtu_fallback` (2 s). The
    test composes the real `L3GatewayHost` + `L3MacOsGatewayBackend` (real utun, owned pool routes, PF anchors
    `tsl3gate`/`tsl3gate_nat`/`tsl3gate_scrub`, NAT44/NAT66, forwarding sysctl readback) with the real `L3QuicServer`
    and real `L3QuicClientSession` over pinned MsQuic (TLS root, TS1Q bearer admission, OFFER/CONFIRM lease,
    loopback UDP endpoint). Client-origin raw packets are injected on a raw client-TUN adapter that owns a separate
    real kernel utun (MTU 1500, distinct from the gateway TUN and harness egress) and observes session writes instead
    of writing replies into the host stack, because single-FIB routing would loop them into the gateway pool route
    (single-FIB blocker below). This is not the routed `L3TunHost` client platform. The test proved, over live QUIC and
    kernel NAT/PF: IPv6 and IPv4 ICMP echo request/reply; IPv4 UDP NAT44 and IPv6 UDP NAT66 request/reply (reply uses
    the PF-rewritten wire source port; echo identifier likewise treated as wire-remapped); IPv4 TCP SYN/SYN-ACK with
    outbound MSS clamp 1240 plus bidirectional data; IPv6 TCP SYN/SYN-ACK with MSS clamp 1220; upstream IPv4
    Destination Unreachable and IPv6 Port Unreachable translated by PF to the lease tuple; a policy-allowed oversized
    IPv4 DF UDP packet answered by the scoped fallback with type 3 code 4 MTU 1280 and exact 28-byte quote delivered
    over the live QUIC return path with no oversized egress leak; kernel-generated IPv6 Packet Too Big MTU 1280
    delivered over QUIC; and kernel-generated IPv4 TTL-1 Time Exceeded delivered over QUIC. Server counters at end of
    traffic: `AcceptedConnections=1`, `PacketsFromClients=12`, `PacketsToTun=12`, `PacketsFromTun=14`,
    `PacketsToClients=12`, `InvalidPacketsDropped=0`, `PolicyDenied=0`, `ReturnInvalidDropped=0`,
    `TunWriteFailures=0` (plus two link-local multicast ND/MLD reports correctly counted as `UnknownLeaseDropped=2`);
    client stats showed `InvalidPacketsDropped=0`, `ReassemblyDropped=0`, `DatagramTooLarge=0`, `QueueDropped=0`,
    `RateLimited=0`, `TunWriteFailed=0` and `TunReadFailed=0`. Closing the client released the lease (`ActiveLeases=0`, `CompletedSessions>=1`) and per-lease PF state
    disappeared from `pfctl -ss`; rollback restored `/etc/pf.conf` byte-for-byte (`PF_CONF_RESTORED`), PF disabled
    baseline, both forwarding sysctls 0, default-route baselines unchanged, owned pool routes absent and target host
    routes removed. The full sudo step passed 7/7 real tests; the unit step passed 273/273 (gated real tests return
    early there). `L3QuicGatewayReturnTests` passed 3/3 locally on Windows (direct validation tests); the new
    native-gated `Server_tun_return_path_accepts_only_valid_gateway_fragmentation_needed_for_the_owning_lease`
    remains separate and is not counted here.
  - **Single-FIB environment blocker for routed `L3TunHost` client + macOS gateway on one host:** Darwin provides one
    IPv4 and one IPv6 forwarding information base per network stack; there is no network namespace. PF `rtable`/
    `rtableid` is only an interface-scoped lookup selector (`xnu-12377.101.15` `bsd/netinet/ip_input.c` sets
    `ipoa_boundif`; `bsd/net/pf.c` `PF_RTABLEID_IS_VALID`), not a VRF/netns. `MacOsL3ClientTunPlatform` assigns the
    offered lease addresses to the client utun and installs capture routes for target prefixes via that utun plus
    bypass routes (`MacOsTunPlatformBackend.PrepareAsync`); `L3MacOsGatewayBackend` requires the pool prefixes routed
    through the gateway utun and forwards allowed targets via its egress. On one FIB the client capture route for a
    target conflicts with the gateway's egress route (the client platform fails closed on the overlap), and the local
    client lease address captures the server gateway's return-to-pool traffic before it reaches the gateway utun. A
    test-only PF route-to/reply-to masking of this conflict was rejected as a workaround. This macOS runner is one VM
    with one FIB and no second macOS host; the Linux A1 host is held exclusively by C1 and is not macOS/usable for
    this topology. The separate `v1 macOS L3 client utun gate` workflow was dispatched on branch tip `5d2ae4dd` (run
    `52956408264`) and passed 276/276 unprivileged tests plus 3/3 privileged `MacOsL3ClientIntegrationTests` markers
    (`production-apply-rollback`, `partial-failure-compensation`, `collision-fail-closed`); it proves the real macOS
    client platform address/capture/bypass/rollback transactions, not a live `L3TunHost` + QUIC + gateway traffic run.
    A full routed client-to-gateway macOS E2E therefore requires two macOS network stacks/hosts and remains unproven
    in this environment; the live slice above is the maximum single-host proof and is not a distributed E2E claim.
- **Other unproven/out-of-scope items:** recovery in the tiny window between `pfctl -E` returning and its token being
  journaled fails closed with manual-cleanup guidance; signed LaunchDaemon packaging remains not included (the unsigned helper is described under “macOS LaunchDaemon helper”). The live
  server-gateway + MsQuic client-session slice above used raw packets on a real client utun adapter, not routed
  `L3TunHost` client sockets; no full routed `L3TunHost` + QUIC + real server gateway traffic run on macOS is claimed.

## macOS LaunchDaemon helper

`L3MacOsLaunchDaemonDefinition` and `L3MacOsLaunchDaemonInstaller` provide an unsigned, C#-only LaunchDaemon
helper for the macOS L3 gateway, exposed through `ServerHost service render|install|status|uninstall`. It renders a
deterministic validated plist and records ownership (label + plist SHA-256) before mutating launchd.
Unmanaged or modified files fail closed without being overwritten, unloaded or deleted; a changed definition for an
owned service requires an explicit `service uninstall`. `render`/`install` run the same strict L3 server document,
certificate, token-store and macOS gateway option checks as `check-config`; `install` requires root, the self-contained
ServerHost executable, canonical absolute paths, `plutil`, `launchctl` and `chown`. Fresh install writes the ownership
record (0600) before the plist (0644), runs `plutil -lint`, `launchctl bootstrap system <plist>` and verifies
`launchctl print system/<label>`. Fresh install and missing-owned-plist repair first require `launchctl print` to report
the label not loaded; an already-loaded label fails closed with `l3.macos_launchd_unmanaged` before any file mutation.
On failure the installer boots out only a job whose bootstrap succeeded in this attempt and removes only its owned pair;
a failed bootstrap never unloads an existing job. An unverifiable rollback retains the ownership record and reports
`l3.macos_launchd_rollback_failed`. `uninstall` boots out
a loaded service, verifies it unloaded, then removes only the owned plist and ownership record; it never deletes
configuration, logs, token store or gateway state. Default label `com.lingran.l3-gateway`; default plist
`/Library/LaunchDaemons/<label>.plist`; ownership record `/Library/Application Support/Lingran/launchd/<label>.json`.

Tests: `Lingran.L3.Hosts.Tests/MacOsLaunchDaemonDefinitionTests.cs`, `MacOsLaunchDaemonInstallerTests.cs` (fake
filesystem/launchctl: validation, deterministic plist, modes/ownership, refusal, repair, rollback failure retention),
`MacOsLaunchDaemonIntegrationTests.cs` (guarded by `LINGRAN_MACOS_L3_SERVICE_GATE=1` on macOS root; real
install/status/modified/refusal/uninstall of a unique `/bin/sleep` label),
`Lingran.ServerHost.Tests/ServerHostMacOsServiceTests.cs` (command errors, config preflight, gated render) and
`Lingran.ServerHost.Tests/ServerHostMacOsLaunchDaemonIntegrationTests.cs` (guarded real launchd ServerHost
lifecycle: root-owned `serve --config`, `launchctl print` running PID, loopback TCP cover LISTEN + UDP L3 sockets,
`serve: listening`/listener/`carrier: QUIC-L3/1` logs, graceful SIGTERM stop and clean uninstall).
Workflow `.github/workflows/l3-macos-service.yml` runs these and verifies no test plist/ownership files remain. The real
ServerHost gate passed in macOS CI run `53011403330` (tip `ab9f1072`). It does not assert a TCP TLS 1.3 cover handshake
(macOS .NET 11 defaults to SecureTransport, TLS 1.2 maximum; the Network.framework TLS 1.3 opt-in has
`dotnet/runtime#138774`, fixed in .NET 12), route client `L3TunHost` traffic through the daemon, or prove a
signed/notarized PKG or full supervisor qualification; see [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md#macos-launchdaemon-service-helper).

## Explicitly not in this slice / still open

- The Windows (`WindowsL3ClientTunPlatform`) and macOS (`MacOsL3ClientTunPlatform`) client route/address
  backends are present in this tree. macOS adds no signing, packaged installer, DNS or OS proxy takeover;
  its separate LaunchDaemon helper is unsigned and, while its real launchd ServerHost lifecycle gate passed (run `53011403330`, tip `ab9f1072`), routed L3 traffic under the daemon and signed packaging remain unproven.
- The Linux client full-path E2E gate (real client `/dev/net/tun` + `L3TunHost`/`L3QuicClientSession` + QUIC +
  kernel gateway + real TCP/UDP/ICMP targets) passed at reviewed tip `0b99e044` on 2026-12-30, including clean
  `StopAsync` rollback (client journal `RolledBack`, 265 entries, `needsRecovery=False`); see the Linux E2E
  section above. Later real Windows gates: the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6
  socket-level E2E (CI `52966391122`, tip `afe19e14`; real Windows `L3TunHost` + Wintun + QUIC -> WSL2 Linux kernel gateway
  -> Linux target; UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors, UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors,
  policy deny and clean rollback; test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules
  verified removed). The Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client
  (CI `52957182717`, tip `10541758`; details below). The historical single-host partial run (`52821799186`) remains UDP4
  forward plus injected return only. The Windows client compact full-tunnel slice passed elevated CI `53023443714` at tip `c1cf6380` against the WSL2 Linux kernel gateway (compact defaults plus explicit protected bypass coverage, route readback, real socket traffic and residue-free rollback; captured-destination blackhole only, not DNS or an OS-wide kill switch). Windows client -> Windows server same-topology, macOS live client TUN + QUIC traffic and macOS full-tunnel routes remain unproven; macOS full-tunnel and IPv6 bypass routes are plan/fake-system coverage only.
- The Windows WinDivert Model R2 gateway backend (`L3WindowsWinDivertGatewayBackend`, selected by ServerHost
  when a valid operator-supplied WinDivert 2.2.2 directory is configured) is implemented and wired, and has
  elevated windows-latest packet-level NAT44/NAT66, translated ICMP error/PTB and kernel-PMTU gates and a real dual-stack
  host-path gate with a WSL2 Linux client (CI `52957182717`); it is not a WFP kernel NAT, and LGPL/release approval is pending.
  The phase-1 WFP/WinNAT backend remains partial and fail-closed. Remaining gaps are listed in
  WINDOWS-GATEWAY-PHASE2-ARCH.md. The macOS gateway backend supports dual-stack NAT44/NAT66/ICMPv6/MSS and delivers
  IPv4 Fragmentation Needed through the root-authorized scoped C# fallback for the XNU bug documented above; its
  live server-gateway + MsQuic client-session raw-packet slice passed (run `52956904443`), while routed `L3TunHost`
  client + gateway on one macOS host is blocked by the single-FIB topology, serving routed L3 client traffic under
  launchd is unproven (the unsigned LaunchDaemon helper started a real root ServerHost with bound TCP/UDP listeners and
  graceful stop in CI run `53011403330`, tip `ab9f1072`), and signed packaging remains open, so this is not v1 completion. The Linux full-path E2E, the Windows packet/host gates and the macOS gateway gates
  are not by themselves cross-platform v1 completion.
- Desktop UI does not expose or wire `l3`; there is no signing/packaged installer or general service
  manager yet; the macOS L3 LaunchDaemon helper is unsigned and not production-qualified.
- No OS-level kill switch (D1 open).
- The real-root Linux netns gate is verified on A1 (Ubuntu aarch64 kernel 7.0.0-1013-oracle, 4 cores, root
  passwordless sudo, iproute2 6.19.0, nftables 1.1.6): `Real_linux_netns_gateway_handles_l3_icmp_nat_policy_mss_conntrack_and_recovery`
  passed (1 passed, 0 failed, ~7 s) on 2026-12-30 against the backend slice. The gate script has not yet been run on
  the Windows workstation itself (no WSL/root there); neither the Linux gate nor the macOS gateway (routed client
  platform E2E blocked by the single-FIB environment limit documented above) is v1 server completion.

## Windows gateway backend

### WinDivert Model R2 (packet-level gates)

`L3WindowsWinDivertGatewayBackend` is the ServerHost-selected Windows backend when an operator-supplied verified
WinDivert 2.2.2 directory is configured (not vendored; LGPL/release approval pending). It uses C# + P/Invoke over
WinDivert/Wintun for dual-stack Wintun, owned pool routes, kernel IPv4/IPv6 forwarding readback, a WFP deny-only
backstop, stateful TCP/UDP NAT44/NAT66 with timers/port exhaustion/per-lease cleanup, translated ICMP errors with
8-byte embedded quotes, and stateful capture of kernel-generated IPv4 Fragmentation Needed / IPv6 PTB. The engine
itself synthesizes no ICMP; on the forward ICMP-error path it also admits the shared `L3QuicServer` synthesized IPv4
type 3 code 4 / IPv6 type 2 code 0 for an allowlisted destination (mandatory special/pool/local denials still win;
other ICMP error types/codes stay denied on TCP/UDP-only rules), then translates the quoted tuple and outer source
to the external mapping. Rollback is serialized, keeps WFP+journal when earlier teardown fails, and an engine fault raises
`Faulted` and stops the QUIC server. Elevated windows-latest run `52770565834` passed 242 unit tests and 4/4 real
packet-level gates; see `WINDOWS-GATEWAY-PHASE2-ARCH.md` for proven vs unproven details and ADR R3.

### Windows host evidence: real WinDivert server gate, Windows WSL2 client gates, and historical single-host partial run

**Windows WinDivert server gateway real dual-stack host-path gate (CI run `52957182717`, tip `10541758`, workflow `.github/workflows/l3-win-windivert-wsl-e2e.yml`).** Elevated `windows-latest` ran the production Windows `L3GatewayHost` + `L3QuicServer` + `L3WindowsWinDivertGatewayBackend` (real WAN and gateway Wintun TUNs, owned pool routes, IPv4/IPv6 forwarding readback, WFP deny-only backstop, WinDivert forward/inbound handles, NAT44/NAT66, WFP/routes/forwarding rollback) against a WSL2 Ubuntu-24.04 production Linux `L3TunHost` + `/dev/net/tun` + Linux client platform (FullTunnel); a raw WAN-Wintun responder answered the target protocol. Real WSL client sockets proved UDP4/TCP4/ICMPv4 echo, translated ICMPv4 port-unreachable, UDP6/TCP6/ICMPv6 echo, translated ICMPv6 port-unreachable, IPv4+IPv6 policy deny, target-log isolation and client `Faulted` blackhole retention; the temporary UDP inbound firewall rule was verified removed. Evidence: `CLIENT_PHASE1_VERIFIED accepted=1 leases=1 from_clients=32 to_tun=24 from_tun=59 to_clients=16 policy_denied=8 return_invalid_dropped=3 peer_events=18 unexpected_wan=0`; `GATEWAY_ROLLBACK_VERIFIED state=RolledBack journal_removed=True wfp_tun_routes_removed=True forwarding_restored=True`; `CLIENT_ROLLBACK_VERIFIED blackhole=True adapter_removed=True capture_routes_removed=True lease_addresses_removed=True`; `FULL_VERIFIED windows_windivert_gateway=True windows_quic_server=True wsl_linux_client=True dual_stack=True tcp4=True udp4=True icmp4_echo=True icmp4_error=True tcp6=True udp6=True icmp6_echo=True icmp6_error=True policy_deny=True nat44=True nat66=True client_rollback=True gateway_rollback=True`. This is a Windows server + WSL2 Linux client topology, not Windows client -> Windows server same topology; the WAN peer is a raw adapter responder, not a second host target stack.

**Windows client WSL2 dual-stack socket-level E2E (CI run `52966391122`, tip `afe19e14`, workflow `.github/workflows/l3-win-client-v6-wsl-e2e.yml`).** Elevated `windows-latest` passed `WindowsL3WslClientEndToEndTests` 1/1, Linux `GatewayRole` 1/1 and 47 focused managed tests (platform + real PowerShell session protocol). Real Windows `L3TunHost` + Wintun + production client TUN platform + MsQuic -> QUIC -> WSL2 Linux kernel gateway (real TUN, nftables NAT44/NAT66/conntrack) -> Linux target. Real Windows sockets proved UDP4/TCP4/ICMPv4 echo, translated ICMPv4 port-unreachable, UDP6/TCP6/ICMPv6 echo, translated ICMPv6 port-unreachable, IPv4+IPv6 policy deny, blackhole retention and clean rollback; `WSL_E2E_PLATFORM_APPLY_VERIFIED elapsed_ms=986 ... timeout_overrides=none warm_worker=True worker_process_starts=1`. The runner has no ordinary non-Wintun IPv6 default, so the test added and verified removal of a scoped test-only IPv6 default-path fixture (WSL vEthernet `fd00:300:fe::1/64`, `::/0` via `fd00:300:fe::2` metric 6000); the production platform still rejects IPv6 bypass beside a Wintun WAN default. Temporary inbound firewall rules scoped to the client TUN alias/lease for ICMPv4 type 3 and ICMPv6 type 1 were verified removed; the default Core Networking ICMPv6 rule was insufficient on the hosted Wintun (the client TUN wrote a valid 118-byte translated ICMPv6 type 1 code 4 packet with verified outer `D1F8` and embedded UDP `EB65` checksums). That run used temporary test-owned rules because the client platform at that tip did not manage firewall state. On branch `v1/agent/l3-windows-next` the production Windows client platform now owns both scoped inbound ICMP allowances (ICMPv4 type 3 / ICMPv6 type 1, bound to the owned tunnel adapter alias and lease address) inside the durable `PlatformTunTransactionManager` journal: apply plans and verifies them, rollback removes them before routes/addresses and verifies absence, partial-apply and rollback failures compensate/recover while retaining the journal when needed, a stale owned-prefix rule or inaccessible firewall state fails closed without mutation, and a replaced rule is refused rather than deleted. The updated E2E test no longer creates temporary ICMP rules; it asserts product-owned rules from both the production snapshot and raw Windows Firewall. The updated elevated WSL2 E2E gate was rerun at tip `1802a6bdb97e1d785f3a026bef8229cdce7c217c`: run `52994456547` (dual-stack, `.github/workflows/l3-win-client-v6-wsl-e2e.yml`) passed `WindowsL3WslClientEndToEndTests` 1/1, Linux `GatewayRole` 1/1 and 58 focused managed tests, emitting product-owned ICMPv4 type 3 / ICMPv6 type 1 `WSL_E2E_CLIENT_FIREWALL_RULE_ADDED ... temporary=False owner=windows_l3_client_platform`, removal markers after rollback, `WSL_E2E_CLIENT_ROLLBACK_VERIFIED ... product_owned_firewall_rules_removed=True`, and `WSL_E2E_FULL_VERIFIED ... ipv6_host_e2e=True ipv6_gateway_wsl=True`, with `WSL_E2E_PLATFORM_APPLY_VERIFIED elapsed_ms=1874 ... timeout_overrides=none`; run `52994456584` (IPv4-only, `.github/workflows/l3-win-e2e-full.yml`) passed the Windows E2E 1/1, Linux `GatewayRole` 1/1 and 58 focused tests with the product-owned ICMPv4 rule, identical removal/rollback markers, and `elapsed_ms=2185`. Local non-elevated verification: 58/58 `WindowsL3ClientTun` tests passed with 0 warnings/0 errors build. WFP, DNS, OS kill switch, full-tunnel routes and installer/service packaging remain unmanaged/unproven. Follow-up slice on branch `v1/agent/l3-windows-fulltunnel` (code `ca387695`, elevated dual-stack run `53005375937`, 68 focused tests + Linux GatewayRole 1/1 + Windows E2E 1/1) hardened firewall Name/Description identity readback, left non-relay protected IPv6 bypass prefixes unrouted without a physical IPv6 default, removed the test-owned IPv6 default-path fixture (`WSL_E2E_IPV6_DEFAULT_PATH_NOT_ADDED`, `ipv6_host_e2e=True`, `ipv6_gateway_wsl=True`), and kept product-owned firewall allow/remove/rollback markers; apply `elapsed_ms=2122`. Local non-elevated: 299/299 L3.Hosts tests, 68/68 focused, full solution build 0 warnings/0 errors. Same-topology Windows client -> Windows server, OS kill switch, DNS takeover, real full-tunnel routes and installer/service remain unproven.

**Windows client compact full-tunnel and split-dualstack E2E (CI run `53023443714`, tip `c1cf63804a76c6110faf46ca8d910399e713ac73`, workflow `.github/workflows/l3-win-client-v6-wsl-e2e.yml`).** Elevated `windows-latest` passed both matrix jobs (`split-dualstack` and `full-tunnel`), each with Windows `WindowsL3WslClientEndToEndTests` 1/1, Linux `GatewayRole` 1/1 and 74 focused managed tests. In full-tunnel mode the production Windows client platform installed exactly one `0.0.0.0/0` and one `::/0` NetMgmt capture route on Wintun with TUN effective metric 5, covered all 14 plan bypass prefixes using 9 owned added non-TUN routes (including on-link bypass routes with no test-owned IPv6 default fixture), left zero more-specific non-TUN routes for allowed/denied targets, and passed real UDP4/TCP4/ICMPv4 and UDP6/TCP6/ICMPv6 echo, NAT44/NAT66 translated errors, policy deny, target-log isolation and full-tunnel rollback (`WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED bypass_owned_routes_removed=9 capture_tun_routes_removed=True no_owned_route_residue=True`). Apply took 4048 ms (split 2801 ms), within the 10 s reservation; baseline Wintun metric 5 with `AutomaticMetric=Enabled` was restored during rollback. Product-owned scoped ICMPv4 type 3 / ICMPv6 type 1 firewall allowances were verified added and removed. After gateway shutdown and client `Faulted`, retained full-tunnel capture routes blocked real TCP probes to the allowed test targets on port 8080 for 1500 ms (`WSL_E2E_CAPTURE_BLACKHOLE_NO_LEAK_VERIFIED ... scope=captured_destinations`), proving no physical fallback for captured destinations only (not DNS or an OS-wide kill switch). The fixture pins one Azure runner platform-reserved `/32` prefix; bypasses use on-link routes where the runner has no physical default. After merging main `3fb1b395`, local non-elevated verification passes 74/74 `WindowsL3ClientTun` tests and 334/334 `L3.Hosts.Tests` with a 0 warnings/0 errors rebuild. Same-topology Windows client -> Windows WinDivert server remains unproven.

**Historical single-host partial run (CI run `52821799186`, reviewed tip `e16aff657`).**

On 2026-12-30, branch `v1/agent/l3-win-e2e` at reviewed tip
`e16aff657a4435019a8895727ac7597e40974983`, elevated `windows-latest` CI run `52821799186`
(`.github/workflows/l3-win-e2e.yml`, Windows 10.0.26100; staged MsQuic 2.6.5 and official WinDivert 2.2.2
verified by hash and Authenticode) passed `WindowsL3EndToEndTests` 2/2 plus the managed `L3.Hosts.Tests`
unit suite. The socket-interface probe forced production UDP/TCP/raw ICMPv4/IPv6 sockets through a real
client Wintun via `IP_UNICAST_IF`/`IPV6_UNICAST_IF`. The IPv4 composition test proved:
- real Windows UDP4 socket -> client Wintun -> `L3QuicClientSession` -> QUIC -> `L3QuicServer` -> server TUN
  -> WAN -> WinDivert gateway NAT44 -> raw peer echo -> engine de-NAT (`E2E_UDP4_FORWARD_NAT44_VERIFIED`);
- policy deny (`E2E_POLICY_DENY_VERIFIED`), per-lease cleanup (`E2E_LEASE_CLEANUP_VERIFIED removed_mappings=1`),
  and client/server rollback including WFP/journal/forwarding (`E2E_CLIENT_ROLLBACK_VERIFIED`,
  `E2E_SERVER_ROLLBACK_VERIFIED`);
- an injected return sub-gate: after removing lease address `100.64.10.2` from the client Wintun local
  table, a lease-sourced UDP4 request was written directly at the gateway TUN; the reply traversed the
  server TUN, `L3QuicServer`, QUIC and the client session and was written to the client TUN
  (`client_packets_to_tun=1`, `client_tun_write_failed=0`).

The test also records the single-host blocker (`E2E_RETURN_BLOCKED_SINGLE_HOST_LEASE_LOCAL`): the lease
address is local on the client Wintun, so Windows local delivery shadows the server TUN and the normal
server-TUN pump never sees the return (`server_packets_to_clients=0`, `client_datagrams_received=0`). The
runner has no user-creatable Windows network namespace/compartment for isolation. Unproven in the same-topology single-host topology: normal
single-host socket-level UDP4 echo receive, TCP4 connect/data/FIN, raw ICMP4 echo, translated ICMP4 errors
on that host path, ICMPv6/NAT66 host path, IPv6 host E2E, full-tunnel routes, OS kill switch, DNS/proxy takeover and
production qualification. The injected return is not a normal socket receive. The WSL2 gates cover UDP/TCP/ICMP echo and
translated errors for the Windows client -> Linux gateway and Windows server gateway + Linux client topologies, but not a Windows client
-> Windows server same-topology run. Stage B packet-level gates above remain separate evidence.

### Phase-1 WFP/WinNAT slice (partial, fail-closed)

L3WindowsGatewayBackend implements IL3GatewayBackend using Wintun (TunDeviceFactory, Create mode, exclusive preflight
name check), Windows kernel forwarding, owned pool routes (next hop 0.0.0.0/::), WinNAT and a WFP provider/sublayer with
deny-only filters, journaled before mutation in a version-1 Windows journal (recovered on startup, rollback verified by
readback). No user-space NAT or synthetic ICMP. Real elevated windows-latest run (Windows Server 2025, image
windows-2025-vs2026, High Mandatory Level, 2026-12-30): https://github.com/Aloento/Lingran/actions/runs/52699088580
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
LINGRAN_L3_WINDOWS_GATEWAY_TEST=1; see the workflow for evidence-marker checks and artifacts.

## Tests

Normal unit tests (cross-platform, no privileges):

```
dotnet test tests/Lingran.L3.Hosts.Tests/Lingran.L3.Hosts.Tests.csproj -c Release
```

The Windows client backend slice recorded **131/131** tests; the macOS client slice CI gate (`52734662828`)
recorded **157/157** unprivileged `L3.Hosts` tests plus **3/3** privileged `MacOsL3ClientIntegrationTests`
(privacy run `52734662893`; merged as `d666f6e5`, now part of main `650bcc98`), and passed again on main `650bcc98` in
run `52740444092` (157/157 unprivileged + 3/3 privileged; same-SHA privacy run `52740443994` succeeded). The 2026-12-30 local Windows x64
Debug snapshot on the merged l3-host tree recorded **95/95** (0 skipped/failed) before the Windows and macOS
client backends merged. The Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 (both role tests in
`L3LinuxEndToEndIntegrationTests`; see above). The macOS gateway real-kernel gate is separately gated on macOS: run
`52956904443` on code tip `00e1adc0` passed unit tests 273/273 and real-kernel tests 7/7, including the live
`L3QuicServer`/MsQuic client-session slice; the separate privileged macOS client-platform gate run `52956408264`
passed 276/276 unprivileged tests plus 3/3 `MacOsL3ClientIntegrationTests`. The Windows and macOS client gates cover
the address/route transaction only, not routed `L3TunHost` + QUIC traffic; the macOS live slice covers the real server
gateway plus MsQuic client session with raw client-TUN packets (not routed client sockets) and is documented above; the Windows client dual-stack E2E is CI `52966391122` (`.github/workflows/l3-win-client-v6-wsl-e2e.yml`), and the Windows
WinDivert server host gate is CI `52957182717` (`.github/workflows/l3-win-windivert-wsl-e2e.yml`); the elevated `WindowsL3EndToEndTests`
gate covers the historical partial single-host run described above, not a complete socket-level end-to-end tunnel in that same-host topology.

Local verification for the downstream PMTU follow-up (2027-01-01, Windows workstation, .NET SDK 11.0.101, staged
MsQuic 2.6.5 OpenSSL): Release build 0 warnings/0 errors; `L3.Tests` 79/79, `L3.Hosts.Tests` 354/354, native
`L3.Quic.Tests` 59/59 with `LINGRAN_MSQUIC_INTEGRATION=1` (0 skipped). New host cases assert the exact nft/PF/WinDivert
PMTU allowances, family scoping, rule ordering, unique nft comment tags and fail-closed WinDivert policy decisions;
no privileged real OS TUN/nft/PF/WinDivert data path was rerun, so conntrack related classification/SNAT of quoted
errors, PF parsing/stateful translation and live WinDivert interception remain unverified on real kernels. See
[QUIC-L3/1 host opt-in](../../docs/en/l3-host.md#downstream-pmtu-signaling) for the full behavior, bounds and limits.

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
Unset `LINGRAN_L3_LINUX_GATEWAY_TEST` makes the test return immediately so regular unit runs need no privileges.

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
