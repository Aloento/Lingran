<!-- privacy-scan: allow-file ip.cgnat,ip.public reason="Synthetic Windows L3 NAT/PMTU documentation IP literals; not deployed hosts" -->
# Windows L3 gateway phase 2 — architecture decision (WinDivert data plane)

Status: ACCEPTED DIRECTION for implementation on branch `v1/agent/l3-win-gateway-phase2`; every gate marked PENDING below
needs a real elevated-Windows run before it may be reported as proven. Date: 2026-12-30. Supersedes only the Windows
data-plane choice in `WINDOWS-GATEWAY-FEASIBILITY.md` (which remains the phase-1 feasibility record).

Revision R2 (2026-12-30): after the elevated probes recorded in section 4.5 disproved NETWORK-layer capture/injection
for forwarded TUN traffic (the earlier section 4.4 idea), the FORWARD-layer Model R capture/NAT architecture is kept.
Kernel-correct PMTU is now obtained by re-injecting oversized original packets unchanged so Windows itself emits the
authentic ICMPv6 PTB / ICMPv4 Fragmentation Needed, with stateful capture/delivery of those kernel errors (section 1.1
step 9, section 4.5, evidence section 4.6). No synthetic ICMP is generated.

Revision R3 (2026-12-30, independent-review fixes):
- B1: files under the privacy gate carry narrow inline privacy-scan allow-file annotations for synthetic test/doc
  IP literals only; no production credential or host value was added.
- B2: rollback stops the WinDivert engine, closes the TUN/verifies adapter absence, removes owned pool routes, restores
  journaled forwarding, removes WinNAT (if any) and deletes WFP deny objects LAST. If any earlier step fails the static
  WFP deny backstop and journal are retained for retry. Lifecycle apply/rollback/dispose are serialized; an engine fault
  raises the backend `Faulted` event, marks the backend faulted even if it occurs before `Running`, schedules rollback,
  and makes `L3GatewayHost` dispose the QUIC-L3/1 server/listener. A reader thread that does not stop within 3 seconds
  keeps native handles/libraries referenced and throws fail-closed (Unit-tested; real fault E2E remains a gate).
- B3: ICMP error quotes require only the RFC 792/4443 minimum 8 embedded L4 bytes for TCP/UDP/ICMP (the general TCP
  parser minimum remains 20); embedded IPv4 header checksums are still verified. Both translation directions allow it.
- B4: input IPv4 header/TCP/UDP checksums are verified BEFORE translation only when the WinDivert address flag says
  the captured checksum is valid; when an offload flag is clear the bytes may be arbitrary at capture and are not
  rejected (NAT rewrite recomputes software checksums). ICMP/ICMPv6 checksums have no offload flag and are always
  verified. UDP length must equal the IPv4 payload length; malformed/truncated inputs are dropped with dedicated
  counters (`DroppedBadChecksumForward`, `DroppedBadChecksumInbound`) and events. Kernel-PMTU capture requires the
  exact configured external outer source, always validates the RFC 792/4443 ICMP checksum over the meaningful content
  and the embedded IPv4 header checksum, and validates the outer IPv4 header checksum when valid. Empirically, on the
  windows-latest runner's Wintun capture, WinDivert 2.2.2 reports IPChecksum=1 and Outbound=1 for Windows' own
  kernel-emitted ICMPv4 Fragmentation Needed (IPv4 total length 576 due Wintun NBL padding) while the captured outer
  IPv4 header checksum field is 0x0000. `TryValidateKernelPmtuIpv4OuterHeader` accepts a valid header directly; a
  zero checksum field is treated as uncomputed and normalized only for a packet whose outer source/type checks, ICMP
  fold and embedded IPv4 header checksum pass, and it is delivered only after the pending kernel-request key matches.
  Any nonzero invalid outer checksum field, and any invalid embedded IPv4 header checksum, is rejected with
  `KERNEL_PMTU_REJECTED` counters/events and never repaired. The only length rewrite is the pre-existing Wintun ICMP
  padding trim to RFC 792 content. Unit test `KernelPmtuIpv4OuterHeader_ZeroUncomputedIsNormalized_NonzeroForgeryIsRejected`;
  real elevated negative probes are in the review-regression Stage B test.
- B5: translated inbound ICMP errors whose outer source is link-local/special or inside a lease pool are emitted with
  the configured external NAT address as outer source (checksum recomputed), so L3QuicServer's destination-lease and
  source-not-special/pool admission accepts them. Unit-tested through the real `L3QuicPacketValidation.TryValidate`.
- Non-blocking: pending kernel-PMTU requests are FIFO per key, expire after 5 s, prune on lookup/sweep, and preserve
  duplicates; kernel-PMTU capture requires exact external source; outbound ICMP errors may quote echo replies; UDP
  padded/truncated lengths are rejected; return packets above TUN MTU are dropped with a counter; the WinDivert engine
  receives the lease MTU as TUN MTU. Active-lease validity remains enforced by L3QuicServer as the only TUN writer and
  ClearLease removes all per-lease engine state.
- Wiring (same branch): `ServerL3Config` parses/writes/validates optional `winDivertDllDirectory`, external IPv4/IPv6,
  timers, port range and WFP weight; Windows egress accepts real adapter aliases (Unicode/spaces). `L3ServerConfiguration`
  selects/maps `L3WindowsGatewayOptions` (requiring an explicit absolute, non-trailing-separator operator supply
  directory before any socket/adapter work), `L3ServerHost` selects `L3WindowsWinDivertGatewayBackend` (or the new
  `L3WindowsGatewayBackendFactory` embedding/test seam), and `check-config` reports the carrier without constructing
  a backend. Missing WinDivert supply fails closed; nothing is vendored or downloaded implicitly.
- As-built limitations are unchanged and not weakened by R3: this is a C#/P/Invoke WinDivert/Wintun data plane, not a
  WFP kernel NAT; WinNAT `New-NetNat` rejects IPv6 on Windows (phase-1 evidence), there is no inbound reassembly or
  general fragment forwarding, and WinDivert release/LGPL approval remains pending. R3's new real elevated gate is the
  Stage B `REVIEW_REGRESSIONS` test; its result is recorded in the run report referenced by the lead.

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
8. Loop prevention: each capture handle has a tight filter (forward: two disjoint groups — egress traffic whose source
   is in the lease pool, and tun-bound ICMPv6 type 2 / ICMPv4 type 3 code 4 destined to pool addresses; inbound:
   destination in the configured external NAT address set). A packet injected by one path never satisfies either
   filter (translated outbound has external source; injected returns have lease destination; unmatched inbound
   re-injection is the only unmodified reinjection and must be proven not to re-enter the inbound capture handle —
   guarded by an `impostor` check and a self-capture counter that fails the engine closed). Every processing path ends
   in exactly one of drop / single reinjection; no packet is sent twice, and no NAT state is created from a return
   packet.
9. Kernel PMTU (as-built R2): an allowed oversized packet (`total length > readback egress MTU`, IPv6 or IPv4 with DF)
   is not NATted or dropped by the engine. The engine records a short-lived pending PMTU entry keyed by lease, source
   family, destination, protocol, original declared IP length and the first 8 bytes of L4, then re-injects the original
   untranslated packet unchanged at the FORWARD layer. Windows evaluates the egress MTU, emits the genuine ICMPv6
   Packet Too Big / ICMPv4 Fragmentation Needed to the lease and does not forward the oversized packet. The engine
   captures that kernel-generated error (forward filter's tun-bound group), verifies the local-host source, type/code,
   checksum and embedded original against the pending key, removes the key and forwards the error once to the TUN.
   Unsolicited or unmatched errors are dropped (and remain blocked by static WFP when the engine is dead). Windows/Wintun
   may expose short ICMPv4 errors padded past the RFC 792 content with a trailing length not covered by the ICMP
   checksum; the engine trims only such padding back to ICMP header + embedded IP header + 8 bytes and normalizes the
   IPv4 total-length/header checksum. It never creates or alters ICMP type/code/MTU/embedded content. Oversized IPv4
   non-DF packets proceed through normal NAT and are fragmented by Windows after translation; inbound fragmented IP is
   not reassembled in user mode and is not claimed as supported.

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
| G1 WFP coexist/order | WinDivert captures pool packets and reinjects through the kernel forward path while static WFP deny filters are installed at lower sublayer weight; closing the WinDivert engine leaves static WFP blocking pool forwarding (fail closed). | PROVEN (runs 52711997869 and 52722658602; in-process engine Dispose; real crash/process-kill recovery remains G12) |
| G2 Outbound ICMPv4/IPv6 echo NAT44/NAT66 | Lease echo reaches synthetic WAN peer with translated source/identifier and valid checksum; no WinNAT. | PROVEN for ICMP echo, both families (runs 52711997869, 52722658602) |
| G3 Return path | Reply to egress address is captured at NETWORK inbound before local delivery, de-NATed, forward-injected and read from the TUN by the server path. | PROVEN for ICMP echo, both families, plus stage-B TCP/UDP/ICMP-error returns (runs 52711997869, 52722658602) |
| G4 Host services preserved | Local UDP/TCP service bound to egress address/port remains reachable while gateway handles are active; unmatched inbound is re-injected and no self-capture loop occurs. | PARTIAL: UDP proven both families with a test-only firewall rule and no self-capture loop; TCP host service and firewall-blocked host ICMP replies not yet proven (runs 52711997869, 52722658602, re-run 52735162551) |
| G5 TCP NAT44/NAT66 ports | SYN/data/ACK/close through NAT with port translation, checksum valid, return only for state, unsolicited inbound dropped, timer expiry frees port. | PROVEN at packet level (run 52722658602): IPv4/IPv6 handshake, data both ways, FIN close, sequence/ack preserved, valid checksums, stable tuple, port exhaustion (2-port range), 1s idle expiry and reuse, ClearLease. LIMITS: synthetic peer packets, single TCP idle timer (no transitory/established FSM), 5-tuple endpoint-dependent mapping (no EIM/port preservation). |
| G6 UDP NAT44/NAT66 | Same for UDP, including port allocation exhaustion/reuse and checksum zero handling. | PROVEN (run 52722658602): IPv4/IPv6 UDP translation and replies, IPv6 Destination Options extension header, port exhaustion, 1s idle expiry (replay not delivered to TUN), port reuse after ClearLease/expiry; IPv4 zero-UDP checksum preservation unit-tested only. |
| G7 ICMPv4 echo/errors | ICMP echo request/reply mapped by identifier; Destination Unreachable/Time Exceeded/Frag Needed embedded tuples translated both ways, checksum valid. | PARTIAL: echo both families (Stage A); outbound type 3 code 3 with embedded header checksum valid; inbound Frag Needed (type 3 code 4, MTU 1280) with embedded header checksum valid (runs 52722658602, 52735162551). Time Exceeded and inbound Destination Unreachable variants not individually run. |
| G8 ICMPv6 errors/PTB/PMTU | Packet Too Big/Time Exceeded/Dest Unreachable embedded tuples translated both ways; oversized client packet produces translated PTB to lease and path works at WAN MTU 1280. | PROVEN for the kernel PMTU path (run 52735162551, commits eb71b46b/10f58261, Model R2): WAN MTU readback 1280 v4/v6. Oversized allowed UDPv6 (embedded len 1448) and UDPv4 DF (embedded len 1428) were re-injected unchanged so Windows emitted authentic ICMPv6 PTB (type 2 code 0, MTU 1280) and ICMPv4 Frag Needed (type 3 code 4, MTU 1280); engine delivered each once to the TUN (kernel_pmtu_requested=2 delivered=2, engine_mtu_dropped_delta=0, no oversized WAN leak). Forged/unsolicited ICMPv6 PTB was rejected (delivered=False rejected_delta=1 healthy=True). Inbound peer PTB/Frag Needed translation with embedded headers proven earlier (run 52722658602) and re-run green. Time Exceeded and inbound Destination Unreachable variants are not individually run. |
| G9 Mandatory denies | Special/pool/local/metadata/multicast destinations denied before allowlist both in engine and with static WFP blocks; source outside pool dropped. | PARTIAL: allowlist deny proven E2E both families (Stage A); stage B proves special destinations 198.18.0.5 / fd00:abcd::5 are denied before a matching broad allowlist rule for IPv4 ICMP, IPv4 TCP and IPv6 ICMPv6 (dropped delta 3, no leak), runs 52722658602 and 52735162551. Local/metadata E2E and source-outside-pool are unit-test/static-WFP only. |
| G10 Fragments/ext headers | Reassembly/re-fragmentation and Hop-by-Hop/Routing/Destination/Fragment parsing verified; ESP/AH dropped; overlap/depth/size limits enforced. | PARTIAL / AS-BUILT DEVIATION: IPv4 options and IPv6 Destination Options translated; IPv4 fragment, IPv6 Fragment header and Routing header dropped fail-closed with counters (droppedFragmentsDelta=2, droppedUnsupportedExtensionsDelta=1, no WAN leak; runs 52722658602, 52735162551). Outbound oversized IPv4 non-DF UDP is NATted then fragmented by the Windows kernel after translation: 2 fragments observed and reassembled to 1428 bytes with valid UDP checksum (run 52735162551). NO inbound reassembly, overlap/limit cache, or general fragment forwarding exists; AH/ESP/IPv6 Fragment/Routing are dropped; Hop-by-Hop is parsed but not E2E-tested. |
| G11 Lease cleanup | ClearLease removes all mappings/ports for a lease, residual 0 readback; ClearLease false on fault; quarantine path. | PARTIAL: flow+ICMP+pending-PMTU cleanup, replay blocked, port reuse after ClearLease, ClearLease false after engine death proven E2E (runs 52711997869, 52722658602, 52735162551); transient flow replay/expiry proven in idle run; server quarantine path outside this worktree scope. |
| G12 Lifecycle/recovery/journal | Apply/readback/rollback, lock, orphan journal recovery, fault rollback and stuck-network fail-closed. | PARTIAL: E2E apply/readback/rollback with WFP+TUN+route+forwarding restore proven in runs 52711997869, 52722658602, 52735162551; lock/orphan-journal/fault rollback covered with fake host unit tests, not yet real E2E. |
| G13 No synthetic ICMP | Echo request/reply and error packets in tests originate from WAN peer or kernel; engine only translates/maps, never answers echo itself. | PROVEN for implemented paths: test-built peer/client echo and error packets only; kernel PTB/Frag Needed now observed as emitted by Windows (run 52735162551). Engine never synthesizes ICMP; for kernel ICMPv4 errors it only trims Windows/Wintun padding to RFC 792 length and normalizes the IPv4 header checksum. |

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

### 4.2 Stage B real-gate evidence (2026-12-30, workflow run 52722658602, commit 066cbeab)

Workflow run 52722658602 succeeded on elevated windows-latest (Windows Server 2025, OS 10.0.26100). Unit tests: 134 passed,
0 failed. Includes Stage A (run serialized in the same xUnit collection) and the two stage-B gated tests. Evidence from the
uploaded `l3-windivert-gateway-evidence.txt`:

- `STAGEB_WAN_READY ... mtuV4=1280 mtuV6=1280` (readback after addresses connected)
- `STAGEB_NAT44_UDP_TRANSLATED ... 1.0.0.1:49152 ... checksum=valid`, `STAGEB_NAT44_UDP_REPLY_DENATTED ... checksum=valid payload=True`
- `STAGEB_NAT66_UDP_TRANSLATED_EXT_HEADER ... 2606:4700:4700::1:49153 ... ext_headers=1 l4Offset=48 checksum=valid`
- `STAGEB_NAT66_UDP_REPLY_DENATTED ... ext_port=49153 checksum=valid payload=True`
- `STAGEB_NAT44_TCP_HANDSHAKE_VERIFIED external_port=49154 segments=7 seq_ack_preserved=True tuple_stable=True checksum=valid`
- `STAGEB_NAT66_TCP_HANDSHAKE_VERIFIED external_port=49155 segments=6 seq_ack_preserved=True tuple_stable=True checksum=valid`
- `STAGEB_OUTBOUND_ICMPV4_ERROR_TRANSLATED type=3 code=3 embedded_dst=1.0.0.1:49152 embedded_checksum=valid`
- `STAGEB_INBOUND_ICMPV4_FRAG_NEEDED_TRANSLATED type=3 code=4 mtu=1280 embedded_src=100.64.10.2:40001 embedded_dst=1.0.0.2:9001 embedded_checksum=valid`
- `STAGEB_INBOUND_ICMPV6_PTB_TRANSLATED type=2 code=0 mtu=1280 embedded_src=fd00:10::2:40001 embedded_dst=2606:4700:4700::2:9001 embedded_ext_headers=1 embedded_checksum=valid`
- `STAGEB_IPV4_OPTIONS_TRANSLATED ihl=6 l4Offset=24 checksum=valid mapped_port_reused=True`
- `STAGEB_FRAGMENT_AND_EXT_FAILCLOSED_VERIFIED ... droppedFragmentsDelta=2 droppedUnsupportedExtensionsDelta=1`
- `STAGEB_KERNEL_PMTU_IPV6_OBSERVED kernel_ptb_emitted=False engine_mtu_dropped_delta=1 wan_mtu=1280 no_oversize_forwarded=True`
- `STAGEB_KERNEL_PMTU_IPV4_OBSERVED kernel_frag_needed_emitted=False mtu=0 engine_mtu_dropped_delta=1 wan_mtu=1280 no_oversize_forwarded=True`
- `STAGEB_KERNEL_PMTU_FAILCLOSED_OBSERVED ipv6_kernel_ptb=False ipv4_kernel_frag_needed=False engine_mtu_drop_guard=True no_oversize_forwarded=True wan_mtu=1280 g8_kernel_pmtu_proven=False`
- `STAGEB_MANDATORY_DENY_BEFORE_ALLOWLIST_VERIFIED v4_icmp=True v4_tcp=True v6_icmp=True dropped_forward_delta=3 active_flows=4 mandatory_events=True`
- `STAGEB_CLEAR_LEASE_FLOW_CLEANUP_VERIFIED removed=4 remaining=0 replayedReplyBlocked=True returned_to_tun_unchanged=True`
- `STAGEB_PORT_REUSE_AFTER_CLEAR_VERIFIED ext_port=49152 active_flows=1 checksum=valid`
- `STAGEB_ROLLBACK_VERIFIED owned_wfp_tun_routes_removed=True egress_forwarding_restored=True`
- idle/expiry test: `STAGEB_IDLE_TEST_PORT_EXHAUSTION_VERIFIED ... port_exhausted=1 no_wan_leak=True`, `STAGEB_IDLE_EXPIRY_VERIFIED udp_idle_seconds=1 expired_mappings_delta=2`, `STAGEB_EXPIRED_REPLY_REINJECTED_NOT_DELIVERED_TO_TUN`, `STAGEB_TCP_IDLE_EXPIRY_VERIFIED`, `STAGEB_PORT_REUSE_AFTER_EXPIRY_VERIFIED`, `STAGEB_IDLE_TEST_ROLLBACK_VERIFIED`

**Kernel PMTU gap (honest).** With WAN MTU readback 1280 on both families, Windows did NOT emit ICMPv6 Packet Too Big
for the 1448-byte client UDPv6 packet or ICMPv4 Fragmentation Needed for the 1428-byte DF UDPv4 packet under Model R.
The engine event log showed `FORWARD_UDP ... lease=fd00:10::2:40050` (captured at NETWORK_FORWARD, NATed, reinjected) before
the egress-MTU guard was added. Windows forward-layer interception/reinjection bypasses or precedes kernel MTU/PMTU
handling in this path. Commit 066cbeab adds a fail-closed guard that drops forwarded packets whose IP total length
exceeds the readback egress MTU (counter `DroppedMtu`, event `MTU_EXCEEDED_PACKET_DROPPED`); the run above confirms
both oversized probes are dropped with no WAN leak. No synthetic ICMP is generated. G8 kernel PMTU therefore remains
UNPROVEN at that time and motivated the NETWORK/forward probe sequence recorded in section 4.4 (later closed for kernel PMTU by R2 in sections 4.5).

### 4.3 As-built deviations from the original design (Model R2)

- Port allocation uses a bounded ephemeral range with no port preservation and 5-tuple endpoint-dependent mappings
  (not EIM); TCP and UDP share the same external port namespace only per (family, protocol).
- One TCP idle timer (default 300 s) and one UDP idle timer (default 60 s) are implemented; there is no TCP state machine
  (no transitory/established split, no per-lease/per-total flow caps beyond port exhaustion).
- No inbound IP reassembly or fragment overlap cache exists. IPv4 fragments, IPv6 Fragment/Routing/AH/ESP headers are
  dropped fail-closed; only plain Hop-by-Hop/Destination Options headers are walked. Outbound IPv4 non-DF packets larger
  than the egress MTU are NATted and then fragmented by the Windows kernel after translation (proven in run
  52735162551: 2 fragments reassembled to 1428 bytes, valid UDP checksum). Outbound IPv4 fragments and IPv6 fragments
  are still dropped by the engine before NAT.
- ICMP query types other than echo are not mapped; ICMP errors are matched only against existing mappings and never
  create state. Return-path ICMP error translation exists for ICMPv4 Destination Unreachable/Frag Needed/Time Exceeded
  and ICMPv6 PTB/Destination Unreachable/Time Exceeded/Parameter Problem classes; only Destination Unreachable outbound
  (v4 type 3 code 3), inbound v4 Frag Needed (type 3 code 4), inbound v6 PTB (type 2 code 0) and kernel-generated
  v4 Frag Needed/v6 PTB were individually exercised on the runner.
- Kernel PMTU (R2): allowed oversized IPv6 and IPv4-DF packets are re-injected unchanged at FORWARD, so the Windows
  kernel emits the authentic PTB/Frag Needed to the lease and drops the oversized packet. The engine captures that
  kernel error on the forward handle only when it is destined to a pool address with the exact type/code, verifies
  checksum, local-host source, embedded header and a short-lived pending key (lease, family, destination, protocol,
  declared length, first 8 L4 bytes; TTL 5 s, max 512 entries), removes the key, and forwards the error once to TUN.
  Unsolicited/unmatched errors are dropped. Windows/Wintun exposes short ICMPv4 errors padded beyond RFC 792 content;
  the engine trims only trailing padding to ICMP header + embedded IP header + 8 bytes and normalizes the IPv4
  total-length/header checksum. It never synthesizes or alters ICMP type/code/MTU/embedded content. The engine's
  earlier fail-closed guard is kept as a counter/diagnostic (`DroppedMtu` increments when an oversized packet fails
  policy, or when re-injecting the oversized original fails).
  It is not incremented for a successfully requested kernel PMTU (run 52735162551: `engine_mtu_dropped_delta=0`).

### 4.4 Rejected NETWORK-layer capture/injection (Model O) and probe evidence

The earlier idea (section 4.4 of the previous revision) was to move outbound capture to WinDivert
`WINDIVERT_LAYER_NETWORK` outbound (`FWPM_LAYER_OUTBOUND_IPPACKET_V4/V6`) and rely on the kernel to emit PTB/Frag
Needed after capture. Four gated probes on elevated windows-latest tested it before any production rewrite:

- Probe v1, run 52725621141 (commit 39597fa0): forwarded lease-sourced UDP at WAN egress was NOT captured by a
  NETWORK outbound filter (`captured_at_outbound=False`, Win32 error 232 on receive timeout) for both IPv6 and IPv4,
  while the WAN TUN saw the packets and the kernel emitted PTB/Frag Needed before any re-injection
  (`ptb_before_reinject=True`, `fragneeded_before_reinject=True`, `wan_before_reinject=True`).
- Probe v2, run 52727800213 (commit 704c1c07): host-originated non-forwarded traffic is visible at NETWORK outbound
  (`captured=True outbound=True`), but forwarded pool-sourced traffic is not; injecting at NETWORK outbound produced
  no PTB/Frag Needed (`ptb_received=False`, `fragneeded_received=False`) and small IPv6 injection did not reach WAN
  (`send_ok=True wan_saw=False`); oversized IPv4 non-DF was fragmented into 2 fragments (len=1276 off=0 MF, len=172
  off=1256 MF=False).
- Probe v3, run 52728887815 (commit 9dc429c9): re-injecting the ORIGINAL oversized lease packet at
`WINDIVERT_LAYER_NETWORK_FORWARD` made Windows emit authentic PTB (`len=1280 icmpv6Type=2 code=0 mtu=1280 dst=`
  `fd00:10::2`) and Frag Needed (`len=576 icmpType=3 code=4 mtu=1280 dst=100.64.10.2`) without a WAN leak
  (`wan_saw=False`); a small untranslated IPv6 forward injection was not forwarded while the corresponding IPv4 case
  was (`FWD_INJECT_SMALL_V6 wan_saw=False`, `FWD_INJECT_SMALL_V4 wan_saw=True`) — no NAT translation, so not a usable
  datapath by itself.
- Probe v4, run 52730381719 (commit 1a68273e): the forward-layer capture filter (ifIdx=TUN, tun-bound PTB/Frag
  Needed) captured those kernel errors (`FWD_CAPTURE_PTB captured=True ifidx=19`, `FWD_CAPTURE_FRAGNEEDED captured=True`,
  `REINJECT_PTB cli_ptb=True`, `REINJECT_FRAGNEEDED cli_fragneeded=True`), and forward injection after NAT worked,
  including kernel IPv4 non-DF fragmentation (`FWD_INJECT_V4_NODF_TRANSLATED wan_fragments=2`) and translated IPv6
  (`FWD_INJECT_SMALL_V6_TRANSLATED frames=1 src=2606:4700:4700::1`).

Conclusion: Model O is rejected because forwarded TUN traffic is not visible to NETWORK outbound capture and NETWORK
outbound injection does not produce kernel PTB/Frag Needed. The FORWARD-layer Model R architecture is kept and
extended as Model R2 (section 1.1 step 9). Probe artifacts are in the ignored local tmp artifacts of the runs above;
the temporary probe test file was removed in commit eb71b46b before the final gates.

### 4.5 Model R2 real-gate evidence (2026-12-30, workflow run 52735162551, commits eb71b46b/10f58261)

Workflow run 52735162551 succeeded on elevated windows-latest (Windows Server 2025, OS 10.0.26100, .NET 11.0.1);
workflow `.github/workflows/l3-win-windivert-gateway.yml`. Local non-elevated unit tests: 136 passed, 0 failed; in
CI the gated real tests (3: Stage A lifecycle, Stage B main, Stage B idle/expiry) passed with evidence:

- `STAGEB_WAN_READY ... mtuV4=1280 mtuV6=1280`; `STAGEB_START_OK state=Running wfpFilters=59 wfpSublayerWeight=32768`
- NAT44/NAT66 UDP and TCP, IPv6 Destination Options header, IPv4 options, ICMPv4 outbound type 3 code 3, inbound
  ICMPv4 Frag Needed and inbound ICMPv6 PTB checksum-valid translation (same markers as run 52722658602)
- `STAGEB_FRAGMENT_AND_EXT_FAILCLOSED_VERIFIED v4_fragment_no_leak=True v6_fragment_no_leak=True v6_routing_header_no_leak=True droppedFragmentsDelta=2 droppedUnsupportedExtensionsDelta=1`
- `STAGEB_KERNEL_PMTU_IPV6_VERIFIED kernel_ptb_emitted=True mtu=1280 src=2606:4700:4700::1 lease=fd00:10::2 embedded_sport=40050 embedded_len=1448 engine_mtu_dropped_delta=0 kernel_pmtu_requested=1 kernel_pmtu_delivered=1 wan_mtu=1280 no_oversize_forwarded=True`
- `STAGEB_KERNEL_PMTU_IPV4_VERIFIED kernel_frag_needed_emitted=True mtu=1280 src=1.0.0.1 lease=100.64.10.2 embedded_sport=40050 embedded_len=1428 engine_mtu_dropped_delta=0 wan_mtu=1280 no_oversize_forwarded=True`
- `STAGEB_KERNEL_PMTU_VERIFIED ipv6_kernel_ptb=True ipv4_kernel_frag_needed=True ipv6_mtu=1280 ipv4_mtu=1280 engine_mtu_dropped_delta=0 kernel_pmtu_requested=2 kernel_pmtu_delivered=2 wan_mtu=1280 no_oversize_forwarded=True g8_kernel_pmtu_proven=True`
- `STAGEB_NONDF_OVERSIZE_FRAGMENTED_VERIFIED fragments=2 lengths=1276+172 offset=1256 src=1.0.0.1:49152 dst=1.0.0.2:9001 reassembled=1428 checksum=valid mtu=1280`
- `STAGEB_UNSOLICITED_PMTU_REJECTED delivered=False rejected_delta=1 healthy=True`
- `STAGEB_MANDATORY_DENY_BEFORE_ALLOWLIST_VERIFIED v4_icmp=True v4_tcp=True v6_icmp=True dropped_forward_delta=3 active_flows=4 mandatory_events=True`
- `STAGEB_CLEAR_LEASE_FLOW_CLEANUP_VERIFIED removed=4 remaining=0 replayedReplyBlocked=True returned_to_tun_unchanged=True`; `STAGEB_PORT_REUSE_AFTER_CLEAR_VERIFIED ext_port=49152 active_flows=1 checksum=valid`
- `STAGEB_ROLLBACK_VERIFIED owned_wfp_tun_routes_removed=True egress_forwarding_restored=True`
- idle test: `STAGEB_IDLE_TEST_PORT_EXHAUSTION_VERIFIED ... port_exhausted=1 no_wan_leak=True`; `STAGEB_IDLE_EXPIRY_VERIFIED udp_idle_seconds=1 expired_mappings_delta=2 active_flows=0`; `STAGEB_EXPIRED_REPLY_REINJECTED_NOT_DELIVERED_TO_TUN reinjected_delta=1 delivered_to_tun=False`; `STAGEB_TCP_IDLE_EXPIRY_VERIFIED`; `STAGEB_PORT_REUSE_AFTER_EXPIRY_VERIFIED`; `STAGEB_IDLE_TEST_CLEAR_LEASE_VERIFIED remaining=0`; `STAGEB_IDLE_TEST_ROLLBACK_VERIFIED owned_objects_removed=True egress_forwarding_restored=True`
- Stage A re-proven in the same run: `PHASE2_START_OK ... wfpFilters=59 wfpSublayerWeight=32768`; `PHASE2_HOST_UDP_REINJECT_VERIFIED v6=True v4=True capturedInboundDelta=2 reinjectedDelta=2 rejectedDelta=0 stableAfter600ms=True`; `PHASE2_LEASE_CLEANUP_VERIFIED removed=2 remaining=0 replayedReplyBlocked=True reinjectedDelta=1` (host TCP service and firewall-blocked host ICMP remain unproven).

**Honest remaining gaps after R2 (not claimed):** real host TCP service and host ICMP replies under firewall (G4
partial); inbound ICMPv4 Time Exceeded/Destination Unreachable and ICMPv6 Time Exceeded/Destination Unreachable/
Parameter Problem variants not individually run (G7/G8 partial); no inbound reassembly/fragment-overlap handling or
general fragment forwarding (G10 partial); real process-kill/crash orphan recovery, lock E2E, quarantine path and
active-lease validation/cleanup under failure not run as real gates (G11/G12 partial); throughput/concurrency/soak,
multiple simultaneous leases, ND/MLD/RA handling and non-TCP/UDP/ICMP-echo protocols are out of the tested set.
Release approval for WinDivert/LGPLv3 supply remains false (section 5); `l3-host` still needs ServerHost/CLI wiring
and an operator-supplied verified data directory; no merge to main/l3-core has been performed.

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
