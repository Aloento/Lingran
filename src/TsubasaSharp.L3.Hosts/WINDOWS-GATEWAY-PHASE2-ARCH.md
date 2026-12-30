# Windows L3 gateway phase 2 — architecture decision (WinDivert data plane)

Status: ACCEPTED DIRECTION for implementation on branch `v1/agent/l3-win-gateway-phase2`; every gate marked PENDING below
needs a real elevated-Windows run before it may be reported as proven. Date: 2026-12-30. Supersedes only the Windows
data-plane choice in `WINDOWS-GATEWAY-FEASIBILITY.md` (which remains the phase-1 feasibility record).

## 1. Decision

Use WinDivert 2.2.2 (official signed WFP callout driver + user-mode DLL, P/Invoke only) as the Windows data plane behind
`IL3GatewayBackend`. No WinNAT in this mode, no custom kernel driver, no user-space synthetic ICMP replies. The Wintun
server TUN and Windows IPv4/IPv6 forwarding remain for the client→egress direction. Static WFP filters remain installed
as kernel mandatory-deny and fail-closed backstops. NAT, allowlist, state and ICMP error/PTB translation live in a
bounded C# engine owned by a new backend.

### 1.1 Packet paths (model R: forward capture + inbound-before-local + forward injection)

Outbound (lease → internet):
1. `L3QuicServer` validates client packets (source is the active lease, destination policy/special checks) and writes them
   to the backend TUN; kernel forwarding sends pool-sourced packets toward the egress interface.
2. A WinDivert handle at `WINDIRECT_LAYER_NETWORK_FORWARD` with a filter restricted to forwarded packets whose source is
   inside the enabled lease pool(s) captures them. WinDivert's WFP sublayer weight is fixed at UINT16_MAX (checked in
   windivert.c v2.2.2); our WFP provider/sublayer is installed at a lower weight in WinDivert mode so the WinDivert
   callout is evaluated first for pool-sourced traffic. Static WFP blocks (TUN→TUN/local/pool/special plus a default
   TUN-source block) remain behind it as fail-closed backstops.
3. The engine enforces, in order: enabled family; source inside lease pool (and active-lease validity guaranteed by the
   only writer of the TUN, `L3QuicServer`); mandatory destination denies (special prefixes, pool, gateway, local host
   addresses, multicast/reserved) before any allowlist; `L3PolicyTable` match on destination prefix + protocol + port
   range (ICMP type rules for ICMP; Icmpv6 for ICMPv6); then allocates/reuses stateful NAT mapping and rewrites the
   packet. Denied/unknown packets are dropped (never reinjected).
4. Translated packets are injected back at the forward layer (`WinDivertSend` with the captured forward address, as
   proven in the spike). Translated source is the egress interface address, so they do not match the pool-source
   capture filter and are not recaptured. No return traffic is permitted from the forward layer for untranslated
   packets: kernel WFP keeps a destination-TUN block behind WinDivert and the engine drops unknown traffic.

Return (internet → lease):
5. WinDivert `WINDIRECT_LAYER_NETWORK` **inbound** capture handle(s) with filter `inbound and (destination == one of
   the configured external NAT addresses)` intercept packets addressed to the egress address(es) before local delivery.
6. If the packet matches an established mapping (NAT return, ICMP error referencing a mapped packet, or TCP/UDP state
   allowed by the mapping), the engine de-translates (destination address → lease address, port/id → original,
   ICMP error embedded header translated, checksums recomputed) and injects it at `WINDIRECT_LAYER_NETWORK_FORWARD`
   with the TUN interface as the forwarding target so the kernel routes it out the TUN; `L3QuicServer` reads it,
   validates destination-is-active-lease/source-not-special, and sends it to the client.
7. If no mapping matches, the engine re-injects the original packet unchanged at the NETWORK inbound layer
   (`WinDivertSend` on the inbound handle with its captured inbound address) so the local Windows stack and host
   services receive it exactly as without the gateway. Host services on the egress address (for example the QUIC
   control port, RDP, DNS if configured) are therefore preserved; this row is a CI gate (G4), not an assumption.
8. Loop prevention: each capture handle has a tight filter (forward: source in lease pool; inbound: destination in the
   configured external NAT address set). A packet injected by one path never satisfies either filter (translated
   outbound has external source; injected returns have lease destination; unmatched inbound re-injection is the only
   unmodified reinjection and must be proven not to re-enter the inbound capture handle — guarded by an `impostor`
   check and a self-capture counter that fails the engine closed). Every processing path ends in exactly one of
   drop / single reinjection; no packet is sent twice, and no state is created from a return packet.

### 1.2 Return-path fallback (model P) if gate G4 fails

Model P = routed external NAT prefix, proven for ICMPv6 echo on CI in the feasibility spike (spike run 52703596424).
If host-service preservation or forward-injection ordering fails on the real runner, the gateway must fall back to
model P for deployments that can route a delegated prefix to the server; it must not silently switch. Model R is the
target because it matches ordinary egress-address NAT deployment.

## 2. NAT state, protocols and algorithms

- Per-family external address: the primary usable unicast address of the egress interface (IPv4 and/or IPv6, matching
  enabled families). Mapping scope: endpoint-independent mapping (EIM) per (lease address, protocol, original port
  or ICMP identifier), with deterministic port preservation when the original port is free and a bounded ephemeral
  range otherwise; port allocation never reuses an external port still referenced by any live mapping. ICMP echo
  uses the identifier as the port-like key (16-bit). ICMPv4 query/echo mapping is keyed on identifier; ICMP errors
  are never used to create mappings, only to match existing ones bidirectionally.
- Protocols: TCP, UDP (ports), ICMPv4 echo/error (types 3, 11, 12 with embedded IPv4 header + 8 bytes), ICMPv6
  echo/error (types 1, 2 Packet Too Big, 3, 4 with embedded IPv6 header + 8 bytes). TCP/UDP checksums recomputed over
  pseudo-headers; ICMP/ICMPv6 checksums recomputed. ICMP error translation rewrites outer source/destination as
  appropriate and the embedded original tuple in the opposite direction, then recomputes the ICMP checksum. Inbound
  ICMP errors get outer source set to the external NAT address when the original source is link-local/special (the
  server TUN reader rejects special sources; record this in the translation spec). Unknown embedded tuples are dropped.
- PMTU: IPv4 DF / IPv6 packets too big for the egress MTU cause the kernel to emit Fragmentation Needed / Packet Too
  Big on the TUN (kernel-generated, not synthetic); the engine translates these ICMP errors outbound. Inbound PTB /
  Fragmentation Needed are matched against state, embedded tuple translated, and delivered to the lease; return
  packets larger than TUN MTU are dropped (with counter) rather than silently truncated. TCP MSS option changes are
  not planned in the first cut (PTB/Frag-Needed translation is the mechanism); if black-holing is found, MSS clamp is
  a separate change with its own gate.
- Fragmentation and IPv6 extension headers: parser walks Hop-by-Hop, Routing, Destination Options, Fragment, AH and
  stops at TCP/UDP/ICMPv6; ESP/AH-protected payloads are dropped (cannot be policy-matched without keys). Fragmented
  IPv4/IPv6 datagrams are reassembled in a bounded, overlapping-rejecting reassembly cache before policy/NAT, then the
  translated datagram is emitted whole if it fits the egress/TUN MTU, otherwise IPv4 is fragmented and IPv6 emits a
  Packet Too Big toward the sender. Reassembly limits: 64 concurrent datagrams, 64 KiB, 15 s; any violation drops the
  datagram with counters. This row is PENDING implementation and CI (G10).
- Timers and capacity: TCP transitory 240 s, TCP established 7440 s, UDP 300 s, ICMP 60 s (options-configurable);
  periodic sweep bounded; max flows/lease and total mapped; reject (fail closed, counter) instead of evicting live
  mappings. Every state record carries lease address, family, protocol, original/external ports, and a per-lease
  reverse index for synchronous cleanup.

## 3. Backend lifecycle, WFP coexist, journal, recovery, cleanup

- New backend `L3WindowsWinDivertGatewayBackend : IL3GatewayBackend` (the phase-1 WinNAT backend remains intact on its
  branch; this branch changes the Windows production path). Options extend `L3WindowsGatewayOptions` (or a derived
  record) with WinDivert DLL directory, external NAT addresses, state timers/capacity, and a WFP sublayer weight
  lower than UINT16_MAX for WinDivert mode. Preflight: elevated, WinDivert DLL/SYS present with pinned hashes and
  valid driver signature, no existing TUN/foreign WFP provider/sublayer/WinNAT names, usable egress addresses, no
  conflicting routes/default routes, exclusive state lock, orphan journal recovery. Mutations are journaled before
  write in a new Windows journal version (distinct from the WinNAT v1 journal) recording TUN identity, forwarding
  switches, pool routes, WFP objects (provider/sublayer/filters) and NAT mode/external addresses.
- Apply: open WinDivert capture handles before enabling forwarding/routes (if a handle fails, roll back everything);
  install WFP deny-only plan (mandatory blocks + default TUN deny) at lower sublayer weight; create TUN, address,
  routes, forwarding; readback all kernel state and WFP/WinDivert handle state; start engine worker threads; verify
  engine healthy via heartbeat/loop counters. Rollback: stop engine, close WinDivert handles, remove WFP objects,
  routes, restore forwarding, dispose TUN, delete journal, verify readback. Any engine thread fault sets backend
  Faulted and triggers rollback (TUN/routes/WFP removal), so a dead engine cannot leave kernel forwarding open.
- Orphan recovery: journal + zombie WFP/TUN/routes/forwarding are rolled back from recorded identities before a fresh
  apply. NAT flow state is intentionally ephemeral (lost on process death = all flows dropped, which is fail-closed).
- Lease cleanup: `ClearLeaseAsync` calls `engine.ClearLease(lease)` which synchronously removes every flow whose
  lease matches, frees ports/identifiers, checks per-lease residual count == 0 and returns true; false on engine
  fault/timeout causes `L3QuicServer` to quarantine the lease. Reserved leases return true without state. Startup
  cleanup removes nothing in WinNAT (none exists) and clears engine state.
- Concurrency: one reader thread per capture handle (forward v4/v6, inbound external address(es)), a timed sweep
  thread, a bounded lock-protected state table with O(1) lookups; send handles are separate SEND_ONLY handles or
  synchronized calls per layer; shutdown cancels readers, drains queues with bounded timeout, joins threads and fails
  closed if a reader does not stop.

## 4. Gates — every row requires a real elevated windows-latest run unless noted

| Gate | What it proves | Status |
| --- | --- | --- |
| G1 WFP coexist/order | WinDivert captures pool packets and reinjects through the kernel forward path while static WFP deny filters are installed at lower sublayer weight; closing the WinDivert engine leaves static WFP blocking pool forwarding (fail closed). | PROVEN (run 52711997869, in-process engine Dispose; real crash/process-kill recovery remains G12) |
| G2 Outbound ICMPv4/IPv6 echo NAT44/NAT66 | Lease echo reaches synthetic WAN peer with translated source/identifier and valid checksum; no WinNAT. | PROVEN for ICMP echo, both families (run 52711997869) |
| G3 Return path | Reply to egress address is captured at NETWORK inbound before local delivery, de-NATed, forward-injected and read from the TUN by the server path. | PROVEN for ICMP echo, both families (run 52711997869) |
| G4 Host services preserved | Local UDP/TCP service bound to egress address/port remains reachable while gateway handles are active; unmatched inbound is re-injected and no self-capture loop occurs. | PARTIAL: UDP proven both families with a test-only firewall rule and no self-capture loop; TCP host service and firewall-blocked host ICMP replies not yet proven (run 52711997869) |
| G5 TCP NAT44/NAT66 ports | SYN/data/ACK/close through NAT with port translation, checksum valid, return only for state, unsolicited inbound dropped, timer expiry frees port. | PENDING |
| G6 UDP NAT44/NAT66 | Same for UDP, including port allocation exhaustion/reuse and checksum zero handling. | PENDING |
| G7 ICMPv4 echo/errors | ICMP echo request/reply mapped by identifier; Destination Unreachable/Time Exceeded/Frag Needed embedded tuples translated both ways, checksum valid. | PENDING |
| G8 ICMPv6 errors/PTB/PMTU | Packet Too Big/Time Exceeded/Dest Unreachable embedded tuples translated both ways; oversized client packet produces translated PTB to lease and path works at WAN MTU 1280. | PENDING |
| G9 Mandatory denies | Special/pool/local/metadata/multicast destinations denied before allowlist both in engine and with static WFP blocks; source outside pool dropped. | PARTIAL: allowlist deny proven E2E on-link for both families; special/local/pool ordering and source-outside-pool covered by unit tests only (run 52711997869) |
| G10 Fragments/ext headers | Reassembly/re-fragmentation and Hop-by-Hop/Routing/Destination/Fragment parsing verified; ESP/AH dropped; overlap/depth/size limits enforced. | PENDING — stage A drops fragments and extension headers |
| G11 Lease cleanup | ClearLease removes all mappings/ports for a lease, residual 0 readback; ClearLease false on fault; quarantine path. | PARTIAL: ICMP mapping cleanup, replay blocked and ClearLease false after engine death proven E2E; port/flow tables and server quarantine pending |
| G12 Lifecycle/recovery/journal | Apply/readback/rollback, lock, orphan journal recovery, fault rollback and stuck-network fail-closed. | PARTIAL: E2E apply/readback/rollback with WFP+TUN+route+forwarding restore proven; lock/orphan-journal/fault rollback covered with fake host unit tests, not yet real E2E |
| G13 No synthetic ICMP | Echo request/reply and error packets in tests originate from WAN peer or kernel; engine only translates/maps, never answers echo itself. | PROVEN for stage A echo: test-built WAN echoes, engine only rewrites; error/PTB translation pending |

Unit tests (non-elevated) cover packet parsing, checksums, policy order, port allocation, timers, cleanup, fragment
limits and state transitions. The existing phase-1 WinNAT real gates are superseded on this branch for the production
backend; no success may be claimed for a row until its CI gate is green and attached.


### 4.1 Stage A real-gate evidence (2026-12-30, workflow run 52711997869, commit 788f5f8c)

Branch `v1/agent/l3-win-gateway-phase2`, workflow `.github/workflows/l3-win-windivert-gateway.yml`, elevated
`windows-latest` (Windows Server 2025, OS 10.0.26100, .NET 11.0.1). Unit tests: 125 passed, 0 failed. The gated
`WindowsWinDivertIntegrationTests` created two real Wintun adapters (client TUN owned by
`L3WindowsWinDivertGatewayBackend`, WAN TUN as egress/peer), with 59 WFP deny-only filters at sublayer weight 32768.

- `PHASE2_START_OK state=Running wfpFilters=59 wfpSublayerWeight=32768 tunIndex=20 egressIndex=19`
- `PHASE2_NAT66_ECHO_REQUEST_TRANSLATED src=2606:4700:4700::1 dst=2606:4700:4700::2 id=0x8000 original_id=0x1234 checksum=valid payload_bytes=30`
- `PHASE2_NAT66_ECHO_REPLY_DENATTED src=2606:4700:4700::2 dst=fd00:10::2 id=0x1234 external_id=0x8000 checksum=valid`
- `PHASE2_NAT44_ECHO_REQUEST_TRANSLATED src=1.0.0.1 dst=1.0.0.2 id=0x8001 original_id=0x2345 checksum=valid payload_bytes=30`
- `PHASE2_NAT44_ECHO_REPLY_DENATTED src=1.0.0.2 dst=100.64.10.2 id=0x2345 external_id=0x8001 checksum=valid`
- `PHASE2_ALLOWLIST_DENY_VERIFIED v6=True v4=True dropped_forward=2` (both denied destinations were on-link via the WAN TUN)
- `PHASE2_HOST_UDP_REINJECT_VERIFIED v6=True v4=True capturedInboundDelta=2 reinjectedDelta=2 rejectedDelta=0 stableAfter600ms=True` (Windows Firewall was enabled on all profiles; the test added and removed a temporary UDP 23456-23457 inbound rule as fixture setup)
- `PHASE2_HOST_ICMP_OBSERVED v6Reply=False v4Reply=False reinjected=4 healthy=True` — re-injection was counted, but the kernel echo reply was not observed because the firewall blocked host ICMP; not claimed as proven
- `PHASE2_LEASE_CLEANUP_VERIFIED removed=2 remaining=0 replayedReplyBlocked=True reinjectedDelta=1`
- `PHASE2_ENGINE_DEATH_FAIL_CLOSED_VERIFIED wfp_deny_only_backstop_blocked_v4_and_v6=True` (test disposed the engine handles in-process; WFP blocked both pool packets)
- `PHASE2_ROLLBACK_VERIFIED owned_wfp_tun_routes_removed=true egress_forwarding_restored=true`

**Stage A scope and honest limits.** The engine currently implements ICMPv4/ICMPv6 echo translation only. All other
pool-sourced forwarded traffic (TCP, UDP, ICMP errors, fragments, IPv6 extension headers) is counted and DROPPED
fail-closed; it is not NATed yet. Therefore the user's complete dual-stack server requirement is NOT yet met by this
branch: G5-G8 and G10 remain open, and G4/G9/G11/G12 are only partially proven. WinDivert is dynamically loaded from an
operator-supplied directory whose hashes are pinned and whose driver is verified with WinTrust `WinVerifyTrust`
(WTD_UI_NONE, generic verify v2); `releaseApproved` is still false and no native binary is vendored.

## 5. Third-party supply and license release gate (explicit)

- WinDivert 2.2.2 (2022-09-21), official repository `github.com/basil00/WinDivert`, dual-licensed LGPLv3 / GPLv2.
  We use the LGPLv3 option. Obligations to satisfy before any distribution: dynamic-link only (no static linking or
  source copying), ship LGPLv3/GPLv3 license texts and WinDivert notice, provide corresponding source or a written
  offer, do not restrict reverse engineering/replacement of the library, and state modifications (none planned).
  Kernel driver `WinDivert64.sys` is a separate signed binary installed as a service; it must be distributed with the
  same notices. This document is not legal advice.
- The repository does NOT vendor WinDivert binaries. CI downloads the pinned official release and verifies:
  zip SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`;
  `x64/WinDivert.dll` SHA-256 `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2` (unsigned);
  `x64/WinDivert64.sys` SHA-256 `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` (Authenticode Valid,
  `CN=成都密思听科技有限公司, O=成都密思听科技有限公司, S=四川省, C=CN, SERIALNUMBER=91510107MA7E8Y2876`).
- Machine-readable supply manifest: `src/TsubasaSharp.L3.Hosts/WinDivertNativeSupply.json` records the two used
  native files (count = 2: WinDivert.dll, WinDivert64.sys), hashes, signer, license and `releaseApproved: false`.
  Shipping is blocked until product/legal sets release approval; until then the dependency is CI-only and any
  vendoring requires separate review. If approval is refused, the only remaining route for L4/stateful gates is a
  custom signed kernel WFP callout, which is outside this phase.

## 6. Known integration requirements outside this branch

- `L3QuicServer.PumpTunReadAsync` accepts return packets only when destination is an active lease and source is not
  inside the pool or a special prefix, with length <= lease MTU. Our return injection/rejection rules are aligned
  with that; the l3-host owner must keep this contract if the server changes. No signature change to
  `IL3GatewayBackend` is required by this design.
- Active-lease-source enforcement on outbound relies on `L3QuicServer` being the only writer of the TUN and validating
  source==active lease before write. If a future host writes TUN directly, an explicit active-lease query hook must be
  added to the seam.
