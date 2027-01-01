# Transport research: three-tier tunnel and shared core for StreamCoreV1, FastTCP and T1

**English** | [简体中文](../zh-CN/transport-research.md) · [Documentation index](index.md)

> [!NOTE]
> Documentation-only design study dated 2027-01-01. It follows the latest architecture decision: fixed fallback **StreamCoreV1 (UDP) → FastTCP (fake-TCP) → T1 (kernel TCP + TLS 1.3)**, one shared tunnel core, and one capacity authority per tier. It adds no code, script, benchmark run, gate claim or A1/host access. Tsubasa was studied only through its public [README](https://github.com/AFK-in-RL/tsubasa/blob/main/README.md), [CHANGELOG](https://github.com/AFK-in-RL/tsubasa/blob/main/CHANGELOG.md) and [v314.72 release notes](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72); no upstream source was read, copied or translated, and no upstream binary is committed.

## Decision and scope

The final data plane is a three-tier fallback with three **independent reliability domains** behind carrier adapters: StreamCoreV1 over UDP owns FEC/HARQ/pacing/CC; FastTCP over TCP-looking wire packets owns its TCP wire protocol, state machine, retransmission, checksum, window scaling, SACK/RACK/TLP and fair CC; T1 over kernel TCP + TLS 1.3 uses kernel TCP and kernel CC. The shared layer sits **above each tier's reliable ordered byte stream** and contains TLS 1.3, TS1Q admission, FlowMux, TcpExit policy, session and flow lifecycle, buffer pools and copy-minimised framing, scheduling and batch-I/O framework, metrics/logs, and the three-tier selector with its backoff and switchback policy. A tier keeps its own transport semantics; a layer that would violate those semantics is not shared.

- The current tree already carries the two-tier StreamCoreV1 → T1 fallback; FastTCP is an experimental standalone engine with no product carrier wiring. FastTCP becomes the middle tier only after passing the same-environment elimination line below; until then a FastTCP-unavailable or ineligible decision skips directly to T1.
- Selection and switchback happen only at **new flow or new session boundaries**. Established flows never migrate, replay or get duplicated across tiers. All tiers unavailable means an explicit fail-closed result; there is no silent direct connection.
- Each tier is the sole authority for its own capacity and reliability. The shared mux and entry layers may apply flow-control credit and bounded queues, but they must not pace at a configured constant rate, override a carrier's CC, or add a second retransmission layer.

## Where the architecture stands today

### Recorded data (context only)

All numbers below are existing records in the cited repository pages or Tsubasa's public notes. None was rerun for this page. Hosts, shapers, versions and accounting differ, so the values are context, not cross-host gate evidence.

| Arm and conditions | Recorded result | Why it matters here |
| :--- | :--- | :--- |
| T1/TLS-TCP vs Xray VLESS/REALITY on A1, 4-core network-namespace loopback, 100 Mbps, 32+8 MiB, 64 KiB chunks, seeds 1–3, 3 reps, exact bytes/SHA-256 | Cells (20 ms/0%, 120 ms/0%, 120 ms/1%, 20 ms/1%): T1 goodput 74.41/74.78/57.11/73.61 Mbps vs Xray 73.79/73.73/62.93/73.32; at 120 ms/1% p95 1249.7 vs 939.8 ms; T1 CPU 53.00/35.28/21.74/51.42 vs Xray 25.12/17.55/14.51/22.25 s/GiB | The T1 baseline that FastTCP must beat or match under the same environment; T1 is not yet a hard-gate pass. See [T1/TLS-TCP](tls-tcp.md). |
| Hysteria2 v2.14.1 full stack, local Windows loopback, A/B/C = 20 ms/0%, 120 ms/0%, 20 ms/1% | Goodput 77.15/75.11/75.26 Mbps; p95 780.6/632.7/611.7 ms; total CPU 50.67/58.00/46.00 s/GiB | UDP reference that the final product must strictly beat in the same environment before a hard-gate claim. The historical comparison is summarized in [Status and limits](status.md); the old dedicated page was removed with retired profiles. |
| FastTCP prototype, Linux TUN lab, 4 flows × 8 × 1 MiB, Cubic | 76.965 Mbps and 0 retransmissions, against a kernel loopback baseline of 5,150.5–5,267.2 Mbps (about 1.5%); 211–220% of one core; the Windows host could not open WinDivert without elevation (Win32 error 5); the loopback shim negotiated TLS 1.2 | Feasibility evidence for user-space TCP termination over a TUN channel, **not** a FastTCP wire carrier, TLS 1.3 capture or speed claim. See [FastTCP experiment](fasttcp-experiment.md). |
| Tsubasa public notes (README and CHANGELOG; not a Lingran measurement) | README UDP tunnel on a 1 Gbps/120 ms line: 895/721/651/587 Mbps at 0/1/5/10% loss each way; CHANGELOG: fake-TCP 482→582 Mbps and 967→1189 Mbps between namespaces; with `-transport auto` on a real line 491/552→657/683 Mbps | Shows what header-only fake-TCP plus a shared packet repair core achieved publicly; it is context for the design boundary, not a directly comparable benchmark. |

### Current boundaries in the repository

#### StreamCoreV1: the UDP tier

- `src/Lingran.StreamCore` is the UDP-optimised reliable byte-stream engine: wire v2 with a 40-byte header and Data/Parity/RepairData/Report/End/KeepAlive packets; GF(256) Cauchy FEC with adaptive/base parity and HARQ `RepairData`; bounded block/report budgets; `RateControlMode { Fate, Brutal, Bbr }` with token-bucket pacing, `SendWaiter`, and optional Linux `sendmmsg`/`recvmmsg` through `EnableLinuxBatchIo=true`. GSO/GRO are not present in this tree's engine; they belong to the separate UDP offload follow-up. See [StreamCore README](../../src/Lingran.StreamCore/README.md).
- `StreamCoreDuplexSession` turns a datagram transport into `StreamCoreStream`; [StreamCoreTlsSecurity](../../src/Lingran.StreamCore.Security/StreamCoreTlsSecurity.cs) places TLS 1.3 and TS1Q above it. The current product creates a StreamCore + TLS session for each TCP flow and has no shared mux. That per-flow shape must not be copied into FastTCP; the T2 tier must reuse the shared session/mux instead of adding another per-flow handshake.
- The UDP tier keeps its FEC/HARQ/report/pacing/CC as its exclusive packet and capacity machinery. Those mechanisms are not a generic layer that may be enabled on FastTCP or T1.

#### FastTCP: the middle fake-TCP tier (not yet wired)

- `Lingran.FastTcp` is a C# user-space TCP-like engine: [FastTcpStack](../../src/Lingran.FastTcp/FastTcpStack.cs) and `FastTcpPacketCodec`/`FastTcpConnection` provide IPv4/IPv6 checksums, passive open, MSS/window-scale/SACK options, bounded out-of-order reassembly, RTO backoff, fast retransmit, and `IFastTcpCongestionControl` with Reno, CUBIC and an explicitly gated `Unbounded` negative control. [FastTcpOptions](../../src/Lingran.FastTcp/FastTcpOptions.cs) holds the bounds.
- Platform capture and injection exist as `IPacketChannel` in [TransparentTcpFrontEnd](../../src/Lingran.FastTcp/Transparent/TransparentTcpFrontEnd.cs), with WinDivert on Windows and the Linux TUN device plus `TcpDestinationPortPacketChannel`; the front end binds the stack to a channel and publishes established `FastTcpClient.Stream` flows. The prototype currently relays captured streams to a loopback HTTP backend. It still lacks an active-open client sender, a peer-to-peer FastTCP carrier, a production TLS/TS1Q/flow-mux integration, and a documented TLS 1.3-only capture run. See [FastTCP experiment](fasttcp-experiment.md).
- In the final architecture FastTCP is the middle **fake-TCP wire carrier**: client active open and server passive accept carry an ordered byte stream between Lingran peers, and the wire codec, TCP state machine, retransmission, checksum, window scaling, SACK/RACK/TLP and fair CC belong exclusively to FastTCP. The TUN/WinDivert channels are how its raw TCP-like IP packets are captured and injected; TUN takeover alone is not completion of T2. FastTCP presents a `Stream` to the shared tunnel core; no StreamCore FEC/HARQ/pacing and no upper constant-rate pump is configured on it.

#### T1: the kernel-TCP TLS 1.3 fallback

- `Lingran.TlsTcp` is the real kernel TCP + TLS 1.3 + in-TLS mux tier; kernel TCP owns reliability and CC. [TlsTcpProtocol](../../src/Lingran.TlsTcp/TlsTcpProtocol.cs) defines a 10-byte big-endian header (type, flags=0, flowId u32, payload length u32) with Open, OpenResult, Data (1–65,536 bytes), WindowUpdate, Fin and Reset; `TlsTcpMuxConnection`/`TlsTcpMuxFlow` implement sequential flow IDs, per-flow credit, half-close and fail-closed checks. Defaults are 64 concurrent flows per connection, 4 MiB flow credit (4 KiB–16 MiB allowed), a 256 MiB server receive-window budget, and 4 sessions/64 flows total; WindowUpdate is sent after roughly a quarter of the credit is consumed. See [T1/TLS-TCP](tls-tcp.md).
- T1 remains the standard TLS/TCP reference and fallback, and its working mux, credit, frame codec and session wiring are the first pieces to extract into the shared tunnel core. FastTCP must not reuse T1's kernel TCP or T1's path for its own reliability; T1 must not reuse FastTCP's TCP stack.

## Tsubasa public record: what is shared and what is not transferable

### What Tsubasa shares between UDP and fake-TCP

- The README describes a UDP tunnel that rebuilds lost packets instead of waiting, ends TCP at yamabiko and restarts it at the server, measures several routes, can look like browser HTTP/3 or go as TCP, and encrypts with post-quantum key exchange.
- The CHANGELOG records that under TCP headers a connection opens segment by segment like two Linux systems and that its packets have the repairs all other packets have. Fake-TCP uses WinDivert on Windows and a capture/BPF path without a driver or firewall rule on macOS. Version 314.72 fixes TCP-header sessions on paths where packets must be short (1321 bytes IPv4, 1341 bytes IPv6) with handshake reassembly and retransmission segments that fit.
- The CHANGELOG explicitly states what fake-TCP does **not** do: nothing is sent again, so a device that stitches the byte stream together still sees holes; repairs come from the session's FEC. This is why the same session repair, pacing and route scorecard can cover UDP and fake-TCP alike.
- The CHANGELOG records: fake-TCP is twice as fast (482→582 Mbps and 967→1189 Mbps between namespaces); with `-transport auto` it is one more path of the session, which traffic enters and leaves without a stop; a real-line example goes from 491/552 to 657/683 Mbps. Version 314.72 also renews connections when a network throttles each long-lived connection and measures a replacement connection by its own loss. Separately, the public changelog records the removal of the tunnel inside one TCP connection (`-tcp-listen` and `streamconn`) because TCP inside TCP stands still at every loss, and points to `-transport auto` instead.

### Auto-switch policy recorded in the public changelog

The public CHANGELOG (the 313.x entry, repeated in the v314.72 release line's linked changelog) describes the `-transport auto` scoring policy as follows:

- It counts what the **application actually receives** on each wire, not the raw loss percentage. When UDP has lost packets and is carrying traffic, the session is made on fake-TCP; it stays only if each of four two-second counts is clearly above what UDP delivered, by more than UDP's own counts differ among themselves, or equal with a clearly shorter round trip. The first count that does not meet that sends it back.
- After four successful counts the session goes back to UDP for two counts, and returns to fake-TCP for good only if UDP again delivers less than fake-TCP's least count. A wire that is no faster gets the session four seconds in ten minutes. UDP that answers nothing is left as soon as a fake-TCP connection gets through.
- Public examples: in 30 Mbps/30 ms namespaces with UDP held to 5 Mbps, a download reached 27 Mbps from its eighth to seventeenth seconds and from its twenty-eighth second onward; with 3% loss on both wires it ran at 23.6–23.8 Mbps with `auto` versus 23.7 with UDP alone; when UDP was dropped mid-download the session moved to fake-TCP six seconds later. On a real 230 ms path that held both wires to one rate, none of eight one-minute downloads ended on fake-TCP.
- Version 314.72's per-connection renewal and the scorecard's per-path accounting are complementary: the scorecard selects the wire class for a session; the per-connection renewal replaces connections that were individually throttled, using the replacement's own loss.

### Reusable ideas and boundaries

| Tsubasa public idea | What Lingran can reuse | What must not be copied or forced |
| :--- | :--- | :--- |
| Application-delivered goodput over repeated windows, hysteresis above the primary wire's own variance, RTT as a tie-break, trial windows and a cooldown for a wire that is not faster | The three-tier selector policy and its scorecard/log events (adapted to fixed priority UDP → FastTCP → T1 and to new-flow/new-session switching only) | No per-packet or same-session migration between tiers; no unlogged switching; not a blind copy of thresholds without Lingran calibration |
| Session repair/pacing shared by UDP and fake-TCP because fake-TCP retransmits nothing | The architectural rule that a packet-repair core and appearance framing can be separated | Lingran FastTCP is a genuine TCP state machine with retransmission and fair CC, not header-only fake-TCP; StreamCore FEC/HARQ/pacing must not be layered on it, and Tsubasa code/protocol/headers are not copied |
| TCP-header appearance opens segment by segment and handles short MTUs with fitting handshake/retransmission segments | T2's own TCP wire codec, MSS/PMTU handling and state machine requirements; platform packet injection through TUN/WinDivert | Tsubasa's exact TCP-header mimicry, timing or obfuscation templates are not copied; FastTCP wire semantics are Lingran's own clean-room design |
| Per-connection replacement when a long-lived connection is throttled, scored by the new connection's own loss | Future selector/connection-lifecycle ideas: replace a session, never migrate its established flows; keep one capacity authority per connection | Not part of the first three-tier implementation; replacing mid-flow without exact resume/replay review is forbidden |
| Batching and syscall consolidation across transports | Shared batch-I/O framework and queues where the data model matches | UDP `sendmmsg`/`recvmmsg`/GSO/GRO stay UDP-only; FastTCP packet bursts and T1 kernel socket writes stay tier-specific |

## Ownership model and invariants

### One layer, one owner

| Concern | Shared tunnel core (above the reliable ordered byte stream) | StreamCoreV1 UDP adapter | FastTCP adapter | T1 adapter |
| :--- | :--- | :--- | :--- | :--- |
| Encryption session, certificate/name validation, ALPN | Yes: one TLS 1.3 session per carrier connection, using the platform or portable TLS backend selected by the shell; no 0-RTT, PSK or tickets | Supplies a reliable byte `Stream`; does not run a second TLS | Supplies a reliable byte `Stream`; does not run TLS or a second TLS stack | Supplies the kernel TCP socket stream; TLS runs once above it, not TLS-in-TLS |
| TS1Q admission and flow policy | Yes: admission once per session, TcpExit allowlist/authorizer/connector per flow, flow limits and budgets | None | None | None |
| FlowMux, credit, half-close, reset | Yes: shared frame codec and state machine (extracted from T1's working mux), one session carries many flows | None | None | None (its kernel TCP does only transport reliability) |
| Framing, buffer pools, copy reduction, scheduling, batch-I/O framework | Shared interfaces, bounded pools, fair writer queue, common counters and batch abstraction | 40-byte wire v2 packets, FEC symbols, UDP batch/syscalls and GSO/GRO hooks (UDP-only) | TCP segment framing/MSS, window scale, raw-IP capture/injection via TUN/WinDivert, FastTCP packet batching (FastTCP-only) | Kernel TCP stream and TLS record writes through the platform TLS backend (T1-only) |
| Reliability and loss recovery | None: the mux has flow-control credit but no retransmission or ACK of carrier packets | FEC parity, HARQ repairs, reports, End/KeepAlive, block/settle logic | TCP sequence/ACK, checksum, RTO, fast retransmit, SACK/RACK/TLP, reassembly | Kernel TCP retransmission/SACK/RTO and kernel buffers |
| Capacity authority, CC and pacing | None: only flow-control backpressure and bounded queues; no rate target, no token bucket, no constant-rate pump | StreamCore Fate/Brutal/BBR, token-bucket pacing, `SendWaiter`, `sendmmsg`/`recvmmsg`, GSO/GRO | FastTCP fair CC (CUBIC/Reno; `Unbounded` negative control only), its own send window/cwnd; within-tier pacing only if its own fair CC implements it | Kernel congestion control (OS setting; explicit socket options only if separately qualified) |
| Tier selection, eligibility, backoff, switchback | Yes: ordered selector, capability/privilege gates, scorecard, trial windows, backoff, explicit fail-closed | Only reports observations through the shared metrics contract | Reports FastTCP health/eligibility and observations; never switches itself | Reports health/observations; always an eligible last tier when the server and trust path are configured |
| Metrics, logs, diagnostics | Shared schema and event names for session/flow/decision/tier comparisons | UDP detail (FEC/HARQ/report/pacing/queue/offload counters) | FastTCP detail (RTO/SACK/RACK/TLP, cwnd, flight, window scale, checksum, fairness) | T1 detail (kernel socket counters, TLS backend) |

### Unique capacity authority invariants

1. **INV-1 (one CC owner):** exactly one tier component decides the sending capacity on any path. The shared tunnel core and FlowMux never pace at a fixed target, never override cwnd/rate, and never expose a configuration knob that sets a constant sending rate for FastTCP or T1.
2. **INV-2 (one reliability owner):** exactly one mechanism recovers loss on each tier: StreamCore FEC/HARQ on UDP, FastTCP retransmission on fake-TCP, kernel TCP on T1. TLS records, FlowMux frames and entry relays do not retransmit.
3. **INV-3 (no StreamCore mechanisms above UDP):** enabling StreamCore FEC/HARQ/pacing or `RateControlMode { Brutal, Bbr, Fate }` on FastTCP or T1 is a configuration error, not an optimization.
4. **INV-4 (no double TLS or double TCP stack):** TLS 1.3 runs once above the carrier byte stream. FastTCP does not run over kernel TCP; T1 does not run over FastTCP; the kernel TCP stack must not answer packets belonging to the FastTCP carrier (TUN/WinDivert scoping and kernel RST/SYN-ACK suppression must be verified).
5. **INV-5 (credit is flow control, not capacity control):** FlowMux credit bounds buffered bytes and prevents a stalled flow from monopolising memory; it does not set the carrier rate and must not be repurposed as a constant-rate pump. Carrier-internal backpressure is awaited; a full carrier queue is never hidden by an unbounded upper buffer.
6. **INV-6 (established flows are pinned):** a flow stays on its carrier until it closes or fails. A selector decision applies to new flows/new sessions only; a carrier failure fails or resets that carrier's flows deterministically, with no replay or migration.
7. **INV-7 (explicit, observable failover):** tier transitions are logged with the reason and measured window data. There is no silent direct connection, no silent downgrade, and no carrier switch by an unlogged timer.
8. **INV-8 (FastTCP is gated):** FastTCP remains disabled as a middle tier until the elimination line in the matrix below is met in the same environment with a frozen commit; until then selection skips it and falls to T1.

### Why FEC, HARQ and pacing must not be layered on FastTCP or T1

- Tsubasa's fake-TCP can share the session's FEC/HARQ because the public changelog says it retransmits nothing: the stream is repaired by the session core, and the TCP headers are appearance. Lingran's FastTCP is deliberately a genuine TCP stack with sequence/ACK, retransmission, SACK/RACK/TLP and fair CC. Putting StreamCore FEC/HARQ/pacing underneath or on top of FastTCP would create two recovery/CC loops for the same bytes: extra parity and repair traffic, retransmission amplification, and a constant-rate pacer bypassing FastTCP's fair CC.
- Putting StreamCore FEC/HARQ/pacing over T1 is the same mistake plus the public Tsubasa lesson that TCP inside TCP stalls at every loss; the CHANGELOG records that the tunnel inside one TCP connection was removed for exactly that reason. T1's TLS 1.3 + FlowMux sits directly over kernel TCP; kernel TCP is the only reliability/CC owner.
- The same rule works in reverse: FastTCP's TCP stack must not be inserted under or over the UDP tier. UDP uses its own FEC/HARQ and pacing; the shared layer above it is only TLS/TS1Q/FlowMux/TcpExit.
- A tier's own CC may use the pacing its own implementation provides (StreamCore token bucket, kernel TCP pacing/autotuning; FastTCP only if its own fair CC later implements pacing); that is internal to the sole authority. What is forbidden is an upper layer (mux, TLS writer, entry relay, selector or a hidden rate option) adding another fixed-rate pump.

## Shared tunnel core above the reliable byte stream

### Layer boundary

```text
Entry (SOCKS5 / HTTP CONNECT / TUN) -> ClientHost policy
  -> shared tunnel core (once per carrier connection):
       TLS 1.3 + TS1Q admission (platform or portable backend)
       FlowMux: Open / OpenResult / Data / WindowUpdate / Fin / Reset
       Flow credit + bounded queues + half-close/reset + shared metrics
       TcpExit authorizer/connector (per flow)
  -> reliable ordered byte stream (the only carrier boundary)
       [UDP tier] StreamCoreV1 engine: wire v2 + FEC/HARQ/report
                   + Fate/Brutal/BBR + pacing + sendmmsg/recvmmsg (+ GSO/GRO when qualified)
       [FastTCP tier] fake-TCP wire codec/state machine/retransmit/SACK/RACK/TLP + fair CC
                      + raw-IP TUN/WinDivert packet injection
       [T1 tier] kernel TCP socket + kernel TCP CC; TLS records via platform/portable TLS
```

The shared core never sees carrier packets. It is handed a `Stream` that is reliable and ordered, with read/write async and cancellation. Each carrier adapter owns its own handshake, connect/accept, loss recovery, capacity control, carrier-specific buffers and telemetry; it returns that `Stream` plus a snapshot. TLS 1.3 (no 0-RTT, PSK or tickets), TS1Q admission and FlowMux run once per tunnel session regardless of which adapter supplied the stream. This is what lets one TLS/TS1Q/mux/TcpExit/policy/metrics implementation serve all three tiers without duplicating the common layer.

### Carrier adapters

- **StreamCoreV1 UDP adapter:** keeps `StreamCoreDuplexSession` and its packet engine as today; wraps the reliable `StreamCoreStream` as the shared core's input `Stream`. The UDP adapter owns all FEC/HARQ/report/pacing/CC and UDP batching/GSO/GRO code; the shared core does not set its rate mode, brute rate or parity.
- **FastTCP adapter:** one FastTCP connection carries one reliable byte stream between Lingran peers (client active open, server passive accept), with raw TCP-like IP packets carried through TUN/WinDivert packet channels. TLS 1.3 + TS1Q + FlowMux run above that byte stream; many user TCP flows are carried as FlowMux flows. FastTCP never sits below StreamCoreV1; its own stack is the only reliability/CC authority on that path.
- **T1 adapter:** a real kernel TCP connection, wrapped by the same TLS 1.3 + TS1Q + FlowMux core. T1 is the standard-presentation reference and final fallback; its existing 10-byte mux and credit logic are the seed for the shared FlowMux.
- **Common ABI, tier-specific engine:** TLS, TS1Q, FlowMux, TcpExit policy, connect/accept orchestration, selector, metrics/log schema, bounded buffer pools and scheduling primitives are shared. Engine internals (StreamCore packet/FEC/pacing, FastTCP wire/state/CC, kernel TCP/TLS record I/O) remain tier-specific and are hidden behind the carrier adapter.

### Shared FlowMux and TcpExit

- Extract T1's working mux rather than design a second one: 10-byte big-endian header with `type u8`, `flags u8` (must be 0), `flowId u32`, `payloadLength u32`; types Open, OpenResult, Data, WindowUpdate, Fin, Reset; Data payload 1–65,536 bytes. Client flow IDs are sequential and never reused; Open carries the TcpExit request (numeric destination allowlist enforced at exit), and a flow must receive OpenResult before Data.
- Defaults stay bounded as in T1: up to 64 concurrent flows per connection (configurable up to 1024), per-flow receive credit 4 MiB (4 KiB–16 MiB), server receive-window budget 256 MiB, 4 sessions and 64 flows total in the reference configuration. These values are initial shared defaults, not claims for every deployment.
- Any protocol violation — unknown type, non-zero flags, invalid length, future/out-of-order flow ID, Data before OpenResult, duplicate Fin, credit overflow, unknown flow ID — closes the connection fail-closed. OpenResult reflects the existing TcpExit status; policy denial never opens a destination.
- The shared core knows nothing about TLS backend or carrier kind except through capabilities and metrics; `TcpExit` policy, allowlist and connector authorization remain exactly one implementation for all tiers.

### Concurrency and backpressure

- One TLS/TS1Q/FlowMux session per carrier connection, many concurrent flows inside it. The session has a fixed flow limit and a total credit budget; each flow has its own bounded send queue, receive ring/queue and credit. Flow state is per-flow; the session write path is fair and bounded.
- A slow flow must not stop others: FlowMux readers never await a slow flow's application write without a bounded per-flow queue; the shared writer coalesces one frame at a time and uses a bounded fair queue with a small per-flow quantum (for example 16 KiB when several flows are ready), so a 64 KiB frame from one flow cannot monopolise the connection writer.
- Backpressure is explicit at both ends: when the sender's credit is exhausted, its `WriteAsync` awaits WindowUpdate; when the carrier's own send buffer/queue is full (StreamCore send ring/pacer, FastTCP send buffer/cwnd, T1 kernel socket), the shared TLS writer awaits the carrier `Stream.WriteAsync`. No layer drops mux frames silently; cancellation only aborts the caller's wait unless the flow is explicitly Reset or the session closes fail-closed.
- Credit is replenished by WindowUpdate only after bytes were consumed by the receiving flow (the reference T1 policy advertises after roughly a quarter of the window is consumed); a flow that stops reading therefore throttles only itself. Receive buffers, pending opens, queued frames and per-session totals are all bounded; a memory budget is enforced across flows, not per flow only.
- Flow limits and credit are flow-control mechanisms only. They do not assign bandwidth shares or sending rates; the carrier's CC decides how fast bytes cross the path, and the upper layers only wait on its backpressure.

### Half-close, reset and failure semantics

- Flow-level half-close is carried by Fin: after the sender finishes writing, FlowMux queues Fin behind all earlier data for that flow; the peer reads to EOF on that direction while the reverse direction remains writable. `CompleteWritingAsync` is idempotent; duplicate Fin or data after Fin is a protocol violation that closes the connection fail-closed.
- Flow-level reset is carried by Reset (or cancel/abort of that flow): both directions of that flow stop, queued data for it is discarded and counted, and other flows on the session continue. A session-level carrier failure or TLS/TS1Q failure fails all flows on that session; already completed flows keep their exact delivered bytes, incomplete flows report an error and are never silently retried on another tier.
- Carrier-level close is not flow half-close: a FastTCP FIN/RST or a T1 socket FIN/RST closes the whole tunnel session (and its TLS/FlowMux). Flow half-close must never tear down the carrier; TLS close_notify is sent only when the whole tunnel session closes. T1's current Fin/Reset semantics are preserved when the mux is moved into the shared core.
- Established flows are pinned to their carrier. When a tier becomes unreachable, new flows/new sessions may choose another eligible tier according to policy; existing flows on the failed tier fail deterministically (or are left to their carrier's bounded timeout, then reset), never duplicated or replayed on a second tier.

### Metrics, logs and telemetry

| Scope | Shared fields (same names in every tier) | Tier-specific fields |
| :--- | :--- | :--- |
| Session | Carrier kind, session state, TLS backend and ALPN, TS1Q result, handshake duration, selected-tier reason, start/stop timestamps, active/total flows, open/completed/rejected/reset flow counts, payload bytes up/down, queue high-water marks, backpressure wait count/duration, protocol errors, close reason | None; any extra session detail is attached under the tier prefix |
| Flow | Flow ID, state, OpenResult status, bytes read/written, receive window/credit, pending send bytes, read/write backpressure waits, half-close/reset outcome, lifetime | Destination family/port class (no secret), per-flow elapsed and entry relay counters |
| Failure and selection | Timestamp, previous/next carrier, trigger, eligibility result, observation window(s), delivered bytes, RTT, reason, backoff/cooldown state, established-flow disposition | None beyond the tier prefix |
| StreamCoreV1 UDP detail | Common flow/session fields only | Wire bytes, Data/Parity/RepairData counts, parity rows, recovered blocks, HARQ repair bytes, report count/lag, RTT, rate mode, estimated rate, pacer waits, queue drops, `sendmmsg`/`recvmmsg`/GSO/GRO/batch counters, `IoMode` |
| FastTCP detail | Common flow/session fields only | Wire state, negotiated MSS/window scale/SACK, RTT/RTO, cwnd/ssthresh/flight, retransmit bytes, fast retransmit/RACK/TLP/timeout counts, duplicate ACK/OOO queue, checksum drops, SYN backlog/cookie drops, queue delay, fairness/Jain observations, active-open/probe stats |
| T1 detail | Common flow/session fields only | Kernel socket send/recv queue state and retransmit counters where available, TLS record/backend info, mux queue/credit state |

Metrics are snapshots with monotonic counters and bounded-cardinality labels; semantic names for common fields are identical across tiers so logs and dashboards can compare them. No payload bytes, credentials, destination hostnames or TLS secrets are logged. Selector comparisons use only the common reachability and application-delivered-byte observations; tier-specific fields are for diagnosis, eligibility and calibration.

### Minimal interfaces

The names are proposals for the shared extraction; they are not new public API in this tree. Existing types shown in parentheses are the current source anchors.

- Carrier boundary (one implementation per tier): `CarrierKind Kind`, `CarrierCapabilities Capabilities`, `ValueTask<ICoreByteStream> OpenAsync(CarrierOpenRequest request, CancellationToken ct)`, and `IAsyncEnumerable<ICoreByteStream> AcceptAsync(CancellationToken ct)`. `ICoreByteStream` exposes `Stream Stream { get; }`, `CarrierSnapshot Snapshot { get; }` and `ValueTask DisposeAsync()`; it supplies only a reliable ordered byte stream plus its own telemetry. `CarrierCapabilities` includes reliability owner, whether capture privilege is required, and whether FEC/pacing exist; the shared core validates that it never configures them on FastTCP/T1.
- Shared tunnel session: `ITunnelSession : IAsyncDisposable` with `CarrierKind Kind`, `ValueTask<IFlowStream> OpenFlowAsync(TcpExitRequest request, CancellationToken ct)`, `IAsyncEnumerable<AcceptedFlow> AcceptFlowsAsync(CancellationToken ct)` (server side, after on-open authorization), and `TunnelSessionSnapshot GetSnapshot()`. `IFlowStream : IAsyncDisposable` exposes `uint FlowId`, `ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct)`, `ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct)`, `ValueTask CompleteWritingAsync(CancellationToken ct)` and `ValueTask ResetAsync(CancellationToken ct)`. This deliberately has no rate, cwnd or pacing members.
- FastTCP-only additions missing from the prototype: `ValueTask<FastTcpClient> ConnectAsync(IPEndPoint local, IPEndPoint remote, CancellationToken ct)` for active open, a server accept path wired to `FastTcpListener.AcceptAsync`/`FastTcpClient.Stream`, a peer-carrier adapter implementing `ICoreByteStreamCarrier`, and the wire-level SACK/RACK/TLP, window-scaling, checksum and fair-CC work listed in the phases. Existing `TlsTcpMuxConnection`/`TlsTcpMuxFlow` and `TlsTcpProtocol` are the mux/codec source to generalise; existing `FastTcpStack`/`FastTcpTransparentTerminator` are the TUN/WinDivert capture anchors.
- Selector: `ValueTask<CarrierDecision> SelectAsync(CarrierSelectContext context, CancellationToken ct)`, `void Report(PathObservation observation)`, `ValueTask OnCarrierFailedAsync(CarrierKind kind, CarrierFailure failure, CancellationToken ct)`. `PathObservation` carries `PathId`, `CarrierKind`, `WindowId`, `DeliveredApplicationBytes`, `Rtt`, `Reachable`, `EstimatedCapacityClass` (optional diagnostic) and `Eligible`. `CarrierDecision` carries the chosen tier, reason, window evidence and whether it applies to new flows only. `CarrierSelectContext` includes configured tier order, FastTCP enablement/gate state, server capability, local capture privilege/availability, and pinned-flow disposition. Selection never returns a different carrier for an established flow.

### Three-tier selector and policy options

| Policy item | Proposed initial value | Rule |
| :--- | :--- | :--- |
| Tier order | StreamCoreV1 UDP → FastTCP → T1 | Fixed priority. FastTCP is eligible only when the gate flag is enabled on both ends, the server advertises it, and local capture privilege/driver is available; otherwise skip to T1. |
| Unreachable primary | Immediate re-evaluation on the failed session; next new connection chooses the next eligible tier | A connection establishment failure or no delivery within the bounded connect timeout triggers fallback for new flows/sessions; backoff applies to retrying the failed tier. No in-flight migration. |
| Scoring window | 2 seconds, application-delivered payload bytes | Count delivered bytes per path/window, not raw loss percentage; compare against the current tier's own median and spread across recent windows. |
| Confirm and trial | 4 consecutive 2-second windows clearly above primary (or equal with clearly shorter RTT); after 4 wins, retest primary for 2 windows; first failing window returns | Adapted from the public Tsubasa policy; hysteresis threshold is calibrated per environment, not copied blindly. During a trial new flows may use the candidate; existing flows stay pinned. |
| Cooldown for a non-winning wire | At most about 4 seconds of trial per 10 minutes per path | Do not repeatedly disturb a stable primary; reset cooldown after a material environment change or a new session only per policy. |
| Backoff | Exponential backoff for failed/half-open tiers (for example 1 s, ×2, 60 s cap) plus explicit probes | Existing fallback shells already use bounded exponential recovery; the shared selector owns the schedule and logs it. No per-packet probing. |
| All tiers unavailable | Explicit fail-closed result | No silent direct path; report the last error and tier state to the user/CLI/UI. |

## Phased delivery

| Phase | Scope (only after its predecessor's exit evidence) | Exit evidence before the next phase |
| :--- | :--- | :--- |
| P0 — design freeze (this page) | Write down the three-tier boundary, invariants, interfaces, selector policy and gates; no code or configuration change | This document reviewed; no source or script edits in the same change |
| P1 — shared tunnel-core extraction | Move T1's TLS 1.3 + TS1Q + FlowMux + credit + half-close + TcpExit wiring into carrier-neutral types; keep T1 wire/behaviour and ALPN compatible; add the common metrics/buffer/scheduling interfaces and a T1 adapter; leave StreamCore UDP engine untouched | T1 product tests stay green; exact-byte session/flow tests; no T1 goodput/CPU regression beyond noise; no second mux/TLS path |
| P2 — FastTCP middle carrier | Build active-open client sender and passive server accept over FastTCP stack; wire TUN (Linux netns first) and WinDivert (Windows, packaged after license/supply review); implement SACK/RACK/TLP, window scaling, checksum/MSS/PMTU robustness and fair CC; expose `ICoreByteStreamCarrier`; put the shared TLS 1.3 + TS1Q + FlowMux above it; keep StreamCore FEC/HARQ/pacing forbidden on this path | Real peer FastTCP carrier E2E on Linux TUN and elevated Windows WinDivert; standard client flows via SOCKS/TcpExit with exact bytes/SHA-256; TLS 1.3-only session; capture privilege denied skips to T1; no kernel RST/SYN-ACK interference; FastTCP tests and fair-CC negative controls pass |
| P3 — three-tier selector and failover | Add ordered selector, eligibility gates, application-delivered scorecard, trial/confirm/retest/cooldown, backoff, switchback and structured logs; integrate with StreamCoreTcpFallbackClientHostComposer/ServerHost listeners (UDP + FastTCP + T1); only new flows/new sessions switch | Controlled UDP-blocked/throttled and equal-rate scenarios pass; established flows remain pinned and fail deterministically; all-unavailable fails closed; FastTCP gate flag stays off by default until P4 |
| P4 — benchmark, gate and packaging | FairBench FastTCP runner arm; same-environment matrix against T1, Hysteria2 and VLESS/REALITY; freeze commits/configs/seeds and archive raw evidence under ignored tmp; complete WinDivert license/NOTICE/SHA/package review; decide whether to enable middle tier | G0–G5 below pass; if FastTCP fails G2/G3 it is disabled or skipped and T1 stays the second tier; no product-default change without the gate record |

### Future optional note (not part of this implementation)

A T2-as-transparent-TCP-edge over the StreamCore UDP tunnel (terminating arbitrary captured client TCP flows locally and multiplexing them as FlowMux flows over StreamCoreV1 UDP) is a possible future optimization for transparent capture. It does not replace the user's FastTCP middle carrier, must not be mixed into the first three-tier implementation, and would need its own boundary review, privilege/security analysis and gate record before any consideration.

## Evaluation matrix and elimination lines

### Matrix

All cells use a frozen commit/runner, same host/network namespace/kernel/CPU, 3 seeds × 3 repetitions with alternating arm order, exact payload bytes and SHA-256, raw logs under ignored `tmp/` (never committed), and CPU accounting that states whether kernel softirq is included. Cells are 100 Mbps both ways, 32+8 MiB, 64 KiB chunks, 1 MiB queue limit unless noted; spot checks at 1 Gbps separate large-BDP behavior and do not replace the gate. No value from an earlier page or another host is a gate result.

| Gate | Controlled cells and arms | Pass criterion | Eliminated if |
| :--- | :--- | :--- | :--- |
| G0 — correctness, security and ownership | All arms: T1 baseline, StreamCoreV1 UDP, FastTCP-with-shared-core; in-process unit/protocol tests plus real-socket Linux TUN, elevated Windows WinDivert, and TLS 1.3 sessions; flow counts, credit exhaustion, half-close, Reset, protocol violations, cancellation, session failure | Every repetition valid with exact bytes/SHA-256; TLS 1.3 only, strict trust roots/serverName, TS1Q once, no 0-RTT/PSK/tickets; configuration rejects StreamCore FEC/HARQ/pacing on FastTCP/T1; one reliability/CC owner observable in counters; fail-closed on protocol violation or all tiers unavailable | Any invalid run, byte mismatch, duplicate/replayed flow data, second CC/reliability path, secret/payload log, or silent direct connection |
| G1 — shared-core extraction and T1 regression | Extract FlowMux/TLS/TS1Q core while T1 keeps its wire and tests; run existing T1 shaped cells (20 ms/0%, 120 ms/0%, 120 ms/1%, 20 ms/1%) plus 64-flow and half-close stress | T1 behavior/wire compatible; all existing T1 protocol/security tests pass; exact bytes; goodput/CPU within run-to-run noise of the recorded T1 baseline (no systematic >2% goodput loss or >5% CPU rise); one TLS/session, no per-flow handshakes | Any T1 security/protocol regression, wire break without migration plan, TLS/TS1Q duplicated per flow, or repeated performance regression |
| G2 — FastTCP middle-tier engineering line | FastTCP arm vs T1 arm on the identical shared core and workload; cells A/B/C/D above plus 120 ms/5% E and 64-flow mix; real FastTCP carrier, not TUN loopback relay; compare goodput, p95, CPU, retransmission counters | At A/B goodput ≥95% of T1 and total CPU ≤1.25× T1; at C or D goodput ≥T1 +10% or p95 ≥20% lower with goodput not lower; all runs valid; FastTCP's retransmits explain only its own wire loss (no StreamCore repairs); fairness/Jain and queue-drop behavior acceptable in competing-flow test | Any invalid run, goodput <95% of T1 at A/B, CPU >1.25× T1, no measurable gain at C/D, second repair layer, Unbounded CC enabled, or fairness failure; then FastTCP stays disabled and the selector skips to T1 |
| G3 — hard speed gate and target claim | Same-environment complete product stack, frozen commits/configs, three arms and unmodified references Hysteria2 (UDP) and VLESS/REALITY (TCP), cells and validity as in G0/G2 | Reproducible strict goodput win over both Hysteria2 and VLESS/REALITY under the same environment (not equality or “close”); record p95, CPU, wire/app and every repetition. Only then may FastTCP be called the target TCP carrier and middle tier enabled | Any tie/loss, missing valid repetitions, asymmetric tuning, or failure to archive raw evidence; keep T1 as the standard fallback and do not claim target status |
| G4 — selector, auto-switch and switchback | Controlled: (a) UDP dropped mid-transfer; (b) UDP throttled/held to ≤1/6 of capacity while FastTCP and T1 get through; (c) both wires equal goodput/RTT; (d) FastTCP runtime failure with T1 available; (e) all tiers unavailable | UDP-blocked: new flows move to FastTCP within 10 s when eligible (otherwise T1); throttled: recover ≥50% of the lost UDP goodput within 10 s at first trial; equal wires: no lasting switch after the four-window confirmation and two-window retest, no flapping; FastTCP failure: T1 established for new flows; all unavailable: explicit fail-closed; established flows never migrate; probe/switch extra wire bytes ≤2% | Flapping, no recovery within thresholds, established-flow migration/replay, silent direct path, missing decision logs, or trial wire overhead >2%; fall back to explicit failover only (no automatic switchback) and keep fixed priority |
| G5 — platform, packaging and privilege | Linux TUN/netns: real FastTCP wire and capture; Windows: elevated WinDivert E2E plus non-admin skip path; port-filter negative controls; WinDivert license/supply/SHA review | Real FastTCP packets captured/injected; kernel TCP does not answer carrier packets; other-port traffic unaffected; privilege denied means skip to T1, not crash; operator-supplied/supplied WinDivert matches reviewed license/NOTICE/SHA; no new kernel driver or other-language helper | Windows capture remains non-functional, kernel RST/SYN-ACK interference, port scope leak, missing privilege fallback, or unapproved binary/license; keep FastTCP opt-in/unwired and skip it in selection |

### Selector scenarios

| Scenario | Primary UDP state | Expected three-tier behavior | Evidence to retain |
| :--- | :--- | :--- | :--- |
| UDP port blocked/blackholed at startup | No delivery before bounded connect timeout | New session tries FastTCP if eligible (otherwise T1); established flows none; explicit logs show eligibility and reason | Per-tier connect latency, TLS/TS1Q result, decision log, user-visible tier |
| UDP becomes throttled mid-download | Delivered-byte windows fall clearly below candidate while FastTCP/T1 gets through | First candidate trial; four winning 2-second windows confirm; after four wins retest UDP for two windows within ten minutes; established flows stay on their tier; new flows follow the confirmed policy | Window series, delivered bytes, RTT, switch/confirm timelines, wire bytes and p95 for each flow cohort |
| Both wires equal | UDP and FastTCP deliver equal bytes within variance; RTT equal or not clearly shorter | No lasting move to FastTCP; return to UDP when the retest is not clearly worse; no flapping; trial budgets respected | Number of trial windows per 10 minutes, switch count, delivered-byte spread |
| FastTCP unavailable or loses privilege | UDP was already failing; FastTCP cannot open | Selector skips FastTCP and uses T1 on new flows; explicit reason logged; no retry loop per flow | Eligibility reason, T1 connection time, error categories |
| All tiers unavailable | No delivery on StreamCoreV1, FastTCP or T1 | Fail closed with explicit error; no direct connection, no silent downgrade | Last error per tier, state transition, user-visible failure |

## Guardrails and prohibited shortcuts

| Forbidden shortcut | Why it is harmful | Required alternative |
| :--- | :--- | :--- |
| Enabling StreamCore FEC/HARQ/pacing or Fate/Brutal/BBR on FastTCP or T1 | Two reliability owners or a hidden constant-rate pump; retransmission amplification and unfairness; contradicts the public Tsubasa lesson that TCP inside TCP stalls at every loss | Keep UDP-only mechanisms inside the StreamCoreV1 adapter; FastTCP uses its own fair CC and retransmission; T1 uses kernel TCP/CC |
| Adding an upper-layer constant-rate pump or pacer through FlowMux/TLS/entry relay, or exposing a per-flow rate knob that bypasses carrier CC | Violates unique capacity authority; can overrun the bottleneck and starve competing flows even if the carrier backs off | The carrier alone sets capacity; upper layer awaits its `Stream.WriteAsync` backpressure and applies only bounded flow-control credit |
| Using `Unbounded` or any non-backing-off CC in FastTCP product code | The prototype records it as a negative control: it fills queues, starves competitors and causes timeouts | CUBIC/Reno fair CC (or a later qualified fair CC); keep `Unbounded` gated for tests only |
| Treating the current TUN/WinDivert transparent-TCP prototype as a finished FastTCP carrier | The prototype relays to loopback HTTP, lacks active open/sender, has no TLS 1.3-only capture proof, and its Linux TUN lab is about 1.5% of kernel loopback with high CPU | Build active-open peer carrier and shared-core integration; pass G0/G2/G5; never present prototype lab numbers as carrier results |
| Migrating or replaying established flows across tiers, or seamless same-session switching between UDP and FastTCP/T1 | Different reliability domains; would duplicate bytes or require resume/0-RTT semantics outside the decision; Tsubasa's seamless auto only applies to its header-only fake-TCP | New flows/new sessions only; pinned flows fail deterministically; full TLS handshake, no 0-RTT/PSK/tickets |
| Copying or translating Tsubasa source, protocol tables, headers or obfuscation templates; committing upstream binaries | PolyForm Noncommercial 1.0.0; clean-room C# requirement; no upstream binary/data in the repository | Read public README/CHANGELOG/release notes only; implement original C#; keep any external black-box tools outside the repo under ignored tmp with verified official SHA-256 |
| Running kernel TCP and FastTCP on the same carrier path, wrapping TLS inside TLS, or letting the kernel answer FastTCP packets | Two TCP stacks or two TLS layers on one path; double retransmission, record overhead, kernel RST/SYN-ACK interference | One TLS 1.3 session above one reliable byte stream; TUN/WinDivert scope and RST suppression verified; T1 uses kernel TCP only; FastTCP uses its user-space stack only |
| Defaulting FastTCP on, deleting T1, or weakening the T1 fallback before G2/G3/G5 pass | FastTCP is not yet a qualifying carrier; T1 is the standard TLS/TCP reference and last fallback; release requires verified three-tier behavior | Keep FastTCP gated/disabled until the gate record passes; selector skips it to T1; preserve T1 and explicit fail-closed behavior |
| Editing validation scripts or adding other-language/C/shell/Python helpers, weakening checks, tuning only Lingran, dropping failed runs, or hiding repair/retransmit bytes | Task and v1 constraints; existing docs/validation scripts run unmodified; asymmetric tuning or unreported bytes is not gate evidence | Documentation-only design; C# product code when implementation starts; existing checkers unmodified; paired same-setting runs and complete counters |

## Open questions

- Project/type names for the extracted shared core, and the exact wire/ALPN versioning needed so T1's current `ts1-tls-tcp/1` behavior remains testable while FastTCP uses the same FlowMux; the extraction should not freeze a second incompatible mux.
- FastTCP active-open/server-probe design and how the TUN/WinDivert channels select and scope packets on both client and server without interfering with the host's TCP stack; the first target is Linux TUN/netns, then elevated Windows WinDivert packaging.
- Which fair CC algorithm(s) FastTCP ships (CUBIC/Reno baseline) and how fairness against kernel TCP is measured; `Unbounded` stays a negative control, and no StreamCore rate mode is exposed on FastTCP.
- Calibration of selector thresholds (variance margin, RTT tie-break, connect timeout, trial/cooldown) on Lingran's own matrix; the Tsubasa values above are a reference policy, not asserted constants.
- Whether a future transparent-TCP-edge-over-StreamCore optimization is worth its privilege/security cost; it is explicitly outside this first three-tier delivery and must not replace the FastTCP carrier.

## Sources

- Tsubasa public documentation only: [README](https://github.com/AFK-in-RL/tsubasa/blob/main/README.md), [CHANGELOG](https://github.com/AFK-in-RL/tsubasa/blob/main/CHANGELOG.md), [v314.72 release notes](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72). PolyForm Noncommercial 1.0.0; no source or binary was copied.
- Repository records: [T1/TLS-TCP](tls-tcp.md), [FastTCP experiment](fasttcp-experiment.md), [Status and limits](status.md), [StreamCore README](../../src/Lingran.StreamCore/README.md), and source anchors [StreamCoreTlsSecurity](../../src/Lingran.StreamCore.Security/StreamCoreTlsSecurity.cs), [TlsTcpProtocol](../../src/Lingran.TlsTcp/TlsTcpProtocol.cs), [FastTcpStack](../../src/Lingran.FastTcp/FastTcpStack.cs), [FastTcpOptions](../../src/Lingran.FastTcp/FastTcpOptions.cs), [TransparentTcpFrontEnd](../../src/Lingran.FastTcp/Transparent/TransparentTcpFrontEnd.cs).
- Architecture decision reference: final three-tier priority and unique-capacity-authority rule (2027-01-01); this page is documentation only and changes no defaults, code, scripts or claims.

---

**English** | [简体中文](../zh-CN/transport-research.md)
