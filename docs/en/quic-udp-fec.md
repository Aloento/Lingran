# QUIC-UDP-FEC/1 profile (`ts1-quic-udp-fec/1`)

**Status: experimental M2, default-off, UDP-only.** The tail/block kernels and wire codec live in `TsubasaSharp.QuicFec`; the MsQuic adapter, ServerHost mapping and CLI flags are wired in this tree. Desktop is not wired. `udpFec.mode=tail`, `block` and `both` are implemented. Tail uses k=1, r=1 repetition for qualifying small datagrams. Block/both use systematic Cauchy Reed-Solomon parity over GF(256) for blocks of 1..k data symbols, emitted once when the block closes. There is **no** HARQ, retransmission, ordering buffer, per-flow report frame or RTT-probing protocol: `UDP_FEC_REPORT` remains reserved and unimplemented, and `reportIntervalMs` is a reserved setting. Loss adaptation uses coarse connection-level MsQuic statistics. This profile is optional tail/burst loss protection for unreliable UDP datagrams, not a bulk-goodput mechanism or a statistical guarantee; no benchmark/A1 claim is made.

## 1. Scope and invariants

- Real QUIC v1 and TLS 1.3 with the existing strict certificate/hostname validation, bearer admission and no 0-RTT. The ALPN token is exactly `ts1-quic-udp-fec/1`. There is no in-band upgrade from `ts1-quic-stream/1`; wire changes require a new suffix.
- The profile is UDP-only. TCP opens are refused by the client before any network operation and by the server with the normal `InvalidRequest` status before the flow slot, authorizer or exit connector is used.
- UDP payloads travel only in RFC 9221 DATAGRAM frames. A per-flow client-initiated bidirectional control stream carries only the unchanged UDP flow OPEN request and two-byte status; it carries no coded payload and no FEC control frames. QUIC protects DATAGRAM integrity but does not order, deduplicate or retransmit it. Recovery is best-effort and receiver-side only; there is no reliable UDP fallback.
- `ts1-quic-stream/1` and `ts1-quic-fec/1` are unchanged. `quicStream.fec.udpFec=true` remains rejected by the TCP QUIC-FEC/1 profile and does not enable this profile.
- All product logic is C# on MsQuic, using the self-owned GF(256)/Cauchy codec and no third-party codec or new native dependency.

## 2. Transport prerequisites, ALPN and fallback

1. Both ends must negotiate RFC 9221 DATAGRAM and `MaxDatagramSendSize - 12 >= 64` (that is, `MaxDatagramSendSize >= 76`). Each end checks this immediately after the TLS handshake, before the admission stream is opened or bearer bytes are sent. Failure is fatal for the connection; the server closes with `0x1003` without admitting, and the client fails closed without opening a flow.
2. The server adds `ts1-quic-udp-fec/1` to listener protocols only when `quicStream.udpFec.enabled=true`. Connection options are selected per offered ALPN before the handshake completes: plain `ts1-quic-stream/1` keeps the listener's configured DATAGRAM policy and the normal `32`-slot receive queue, a `ts1-quic-udp-fec/1` connection opts into RFC 9221 DATAGRAM with receive queue capacity `256` (a `ts1-quic-fec/1` connection uses `1024`). Enabling UDP-FEC therefore does not grant DATAGRAM transport or a larger queue to plain v1 peers.
3. A client with `udpFec.allowPlainFallback=true` retries once with `ts1-quic-stream/1` only when the initial strict-ALPN handshake fails with `no_application_protocol` (`0x178`) before any bearer bytes were sent. Retry disables both FEC profiles for that attempt. Any other failure, and any failure after bearer/admission, never falls back and never replays a flow.

## 3. Admission stream (stream 0) and capability negotiation

All integers are big-endian.

1. The client opens bidirectional stream 0 and writes the unchanged v1 admission request preamble, followed on the same stream by one 6-byte `FecHello`, then FIN.
2. The server reads the admission preamble and **authenticates immediately**, before reading the hello. Invalid bearer: reply one byte `0x01` (Rejected) and close with `0x1001`; the hello is not read.
3. After successful authentication the server reads exactly 6 hello bytes up to FIN. A short record, extra byte before FIN or record that fails `FecCapabilities.TryDecode` is a protocol failure closed with `0x1003`. The hello flags must be exactly `UDP_FEC` (`0x02`); negotiation must yield a record with UDP support and without TCP support.
4. If the authenticated peer has no common UDP capability (including a TCP-FEC hello or invalid flags), the server replies one byte `0x02` (AdmissionCapabilityMismatch) and closes with `0x1003`. Malformed hello bytes are a protocol failure and do not receive a capability reply.
5. Success response: one byte `0x00` (Accepted), the 6-byte negotiated hello, then FIN. The client validates the response byte, decodes and validates the server hello, negotiates again and requires the result to equal the server hello with exactly `UDP_FEC` flags, UDP support and no TCP support.

### FecHello (6 bytes, shared encoding)

| Offset | Field | Type | Rules |
|---:|---|---|---|
| 0 | version | u8 | Must equal `1`. |
| 1 | flags | u8 | Current UDP profile sends and requires exactly bit 1 = `UDP_FEC` (`0x02`); zero, unknown and TCP bits are rejected by this profile. |
| 2 | maxBlockK | u8 | Configured `maxBlockK` (`8..64`, default 64). Tail k=1 is independent of this lower bound. |
| 3 | maxParityR | u8 | Configured `maxParityR` (`0..96`, default 96; `maxBlockK+maxParityR <= 255`). |
| 4..5 | maxSymbolBytes | u16 | Configured `maxSymbolBytes` (`64..1400`, default 1400). |

Negotiation requires equal version 1, an intersecting flag set, field-wise minima and revalidation; a zero intersection fails with `NoCommonCapability`. Both ends apply the negotiated minima to block size, parity count and symbol width. The UDP profile rejects a negotiated record containing TCP support.

## 4. Flow presentation, tags and lifecycle

- After Accepted, a UDP association is opened on a new client-initiated bidirectional stream with the existing v1 UDP OPEN request, followed by the normal two-byte status. Only UDP opens are legal on this profile.
- The flow tag is the low 24 bits of the control stream's QUIC stream ID, `streamId & 0xFFFFFF`. It must not collide with a pending flow, an active flow or a quarantined closed tag. The client rejects a local collision by aborting the new control stream with `0x2001` and reporting `Unavailable`; if the server instead refuses a colliding flow with the UDP `InvalidRequest` status, the client maps that status to `InvalidTarget`. The server rejects collisions without consuming a flow slot or calling the authorizer/connector.
- A closed or failed tag is quarantined for `clamp(2 * T_small, 100, 1000)` ms, where `T_small = clamp(SRTT_ms + 25, 50, 300)` and SRTT is read at tag release/closure. Each connection prunes expired quarantine entries on its 5 ms pump, admits no new flow tag when the quarantine holds `4096` entries, and on the server removes the flow and records its quarantined tag atomically under the tag gate. Ingress datagrams with malformed headers or unknown/closed tags are dropped and counted; they never create flow state. Ingress datagrams are routed by the header's 24-bit tag and decoded defensively.
- The existing UDP allowlist authorizer and UDP exit connector are unchanged. Enabling this profile never enables an exit that the UDP allowlist denies; with no `udpExit` section the authorizer remains deny-all.

## 5. Wire formats (RFC 9221 DATAGRAM payloads)

All integers are big-endian.

### 5.1 Kinds and headers

| Kind | Layout | Total bytes for payload of L bytes | Notes |
|---:|---|---|---|
| `0` PLAIN | `u8 kind=0; u24 flowTag` + raw payload | `4 + L` | Clean, bulk, quota-suppressed, non-qualifying or too-large-coded datagrams. No FEC metadata. |
| `1` DATA | `u8 kind=1; u24 flowTag; u32 blockId; u8 symbolIndex; u8 blockK; u16 blockW; u16 innerLen` + raw payload | `14 + L` | Payload is unpadded and `innerLen=L`. Tail sends `symbolIndex=0, k=1, W=L+2`. Block mode sends DATA immediately with `k=0, W=0`; final `k,W` are learned from REPAIR. |
| `2` REPAIR | `u8 kind=2; u24 flowTag; u32 blockId; u8 parityRow; u8 blockK; u16 blockW` + W-byte symbol | `12 + W` | First two symbol bytes are `u16 innerLen`; remainder is `innerLen` payload bytes followed by zero padding to W. Tail uses `row=0, k=1, W=L+2` and is a raw systematic copy. Block parity uses `k>=2` Cauchy rows over GF(256) and final `k,W`. |

The DATA header is 14 bytes; the REPAIR header is 12 bytes and its W-byte symbol starts with the two-byte inner length. Metadata offsets:

| Field | DATA offset | REPAIR offset |
|---|---:|---:|
| kind | 0 | 0 |
| flowTag (u24) | 1..3 | 1..3 |
| blockId (u32) | 4..7 | 4..7 |
| symbolIndex / parityRow | 8 | 8 |
| blockK | 9 | 9 |
| blockW (u16) | 10..11 | 10..11 |
| innerLen (u16) | 12..13 | 12..13 (first two symbol bytes) |

`blockId` is a per-flow, per-direction counter shared by tail and block-mode encoded datagrams; PLAIN does not consume an id.

### 5.2 Strict decoding rules

- Decoding never throws for malformed input. Unknown kind, truncation, header fields outside protocol limits (`k <= 64`, `W <= 1400`, `W >= 2`, `W != 1`), half-known `k/W` headers, `symbol >= 64`, `symbol >= k` when k is known, `innerLen > W - 2` when W is known, parity row `>= 96` or `>= 255-k`, and any length other than the exact totals above are rejected.
- For DATA, the datagram length must equal `14 + innerLen`; when W is non-zero, `innerLen <= W - 2`. A DATA header may announce `k=0, W=0` before block shape is known. For REPAIR, `k` is 1..64, `W` is 2..1400, and the datagram length must equal `12 + W`; its embedded inner length must be `<= W - 2`. For k=1 REPAIR the sender always sets `innerLen = W - 2`; receivers enforce that equality on the k=1 fast path.
- The receiver applies its negotiated/effective limits: coded datagrams whose k exceeds the effective maximum are counted as `UnsupportedBlockDrops`; malformed fields, inconsistent block shape or invalid symbol indices are counted as `MalformedDrops`/`BlockConflicts`. A mismatching shape never resizes stored state. Both PLAIN and coded flow-receiver paths reject a datagram whose flow tag differs from the receiver's tag and count it separately; normal adapter routing drops unknown tags at ingress.
- There is no CRC: QUIC AEAD protects integrity. No malformed datagram may throw into an MsQuic callback, block other flows or bypass the memory ledger.

## 6. Protection algorithms

### 6.1 Tail repetition (`mode=tail`, or small datagrams in `mode=both`)

1. The adapter rejects oversized payloads: `L > min(UdpOptions.MaxDatagramPayloadBytes, 65507, MaxDatagramSendSize - 4)` is dropped (best effort, never split). This is the existing UDP payload setting, default 65507.
2. Effective tail capacity is `min(smallDatagramBytes, effectiveMaxSymbolBytes - 2, MaxDatagramSendSize - 12 - 2)` (zero if `smallDatagramBytes=0`), where `effectiveMaxSymbolBytes = min(configured maxSymbolBytes, negotiated maxSymbolBytes, 1400, MaxDatagramSendSize - 12)`. A payload is eligible only when `L` fits that capacity, `smallDatagramBytes > 0`, and the sender's upper-bound loss estimate is at least `tailMinLoss` (default `0.005`; with initial estimate 0, no clean-path traffic is duplicated).
3. If not eligible, emit one PLAIN datagram. If eligible but the per-flow token bucket has less than one token, emit PLAIN, increment `TailQuotaSuppressed`, and do not queue or delay it.
4. Otherwise consume one token, allocate the next coded `blockId` and emit two datagrams back to back without waiting: DATA `(tag, blockId, symbolIndex=0, k=1, W=L+2, innerLen=L, payload)`, then REPAIR `(tag, blockId, row=0, k=1, W=L+2, symbol=innerLen+payload, i.e. row 0 is a raw copy)`. Both total `14+L` bytes. For payloads up to 2048 bytes the adapter uses the two-segment `TrySendDatagram` pool path; if the pool is full the wrapper drops a datagram without blocking. Larger payloads use the async PLAIN path only and are never tail-protected.
5. The token bucket starts full at `smallMaxPacketsPerSecond` tokens, refills continuously at that rate (capped at the same value), and one token covers the DATA+REPAIR pair. Time is the process monotonic millisecond clock.

### 6.2 Adaptive block parity (`mode=block`, and non-tail datagrams in `mode=both`)

1. A payload enters block mode only when the sender's loss estimate is at least `tailMinLoss` and `L <= effectiveMaxSymbolBytes - 2`. Otherwise it is emitted as PLAIN. In `both`, payloads at or below effective tail capacity always take the tail path (falling back to PLAIN when quota is exhausted or below threshold). With estimate 0, clean traffic stays PLAIN and no block state is allocated.
2. Eligible payloads are appended immediately as DATA symbols to one open per-flow-direction block. DATA is sent right away with `blockK=0, blockW=0` and `innerLen=L`; it is never held waiting for parity. The block closes synchronously when it reaches the effective `maxBlockK` data symbols, or on `Send`/`Tick` once `blockFlushMs` has elapsed since its first symbol. A close computes `W = max(2+L_i)` over its symbols, zero-pads each stored symbol to W, and emits parity rows with final `k` and `W` in their REPAIR headers.
3. The parity row count is chosen at close by `FecRedundancy.ChooseRepairCount(k, lossEstimate, targetResidual, effectiveMaxParityR, maxOverheadRatio)`: the smallest r whose binomial block/parity failure probability is at most `targetResidual`, capped by the parity limit, by `floor(maxOverheadRatio * k)` (when finite), and by `255-k`. If the estimate is 0 at close, r=0 and no parity is sent. Every REPAIR row is emitted exactly once; there is no HARQ, retransmission, response to receive state, or sender retention after close.
4. For `k>=2`, parity row `row` is the systematic GF(256) Cauchy code `p[row] = sum_i coeff(k,row,i) * d[i]` with `coeff(k,row,i) = inverse(row xor (255 - k + i))`, using parity sequence/row identifiers `0..r-1` and the primary polynomial `0x11D`. For `k=1`, parity row 0 is the raw systematic copy of the padded symbol (matching the tail wire format), not a Cauchy multiply. The codec and field arithmetic are self-owned C# (GF(256) tables with an AVX2 nibble path when available; scalar fallback otherwise).
5. There is no sender-side payload retention, ACK, NACK, report processing or retry. Each coded datagram is independent best-effort DATAGRAM traffic and may be lost.

### 6.3 Loss estimate

- The sender uses the existing `FecLossEstimator` (the class default is 64 observations, while the production UDP-FEC adapters construct each per-flow sender with `lossWindowBlocks: 8`; 95% Wilson upper bound with z=1.96, burst guard armed at >=20% loss per observation and decaying by 0.85, clamped to 0.6). With no observations the estimate is the initial value, 0 in production. A parameter change affects future close decisions; it never rewrites an already closed block.
- Both client and server sample `MsQuicConnectionStatistics.PacketsSent` and `PacketsLost` every 250 ms, take the delta since the previous sample and pass `(deltaLost, deltaSent)` to every active flow sender on that connection. A non-positive sent delta produces no sample; lost is clamped to `0..deltaSent`. The same SRTT sample updates receiver deadlines for future state.
- This is a **connection-wide, coarse** estimate that includes ACK/control packets and does not distinguish UDP flow symbols or individual blocks. It is not the reserved `UDP_FEC_REPORT` frame; there is no per-flow report, per-block feedback, HARQ, or RTT probe. Tail/block mode may under- or over-react, especially on low-rate flows or when loss is concentrated on another flow; this is an accepted M2 limit, not a statistical guarantee.

### 6.4 Receiving, recovery and deadlines

- A PLAIN datagram whose flow tag matches the receiver is delivered immediately as its payload after the four-byte header; a foreign tag is counted and dropped.
- **Tail k=1 fast path (no active block state):** validate `symbolIndex=0, W=innerLen+2` for DATA or `row=0, W=innerLen+2` for REPAIR, extract the payload, then check the per-flow tombstone map keyed by `blockId`. Expired entries are purged first. An unexpired entry suppresses the datagram as a duplicate (covering DATA then REPAIR, REPAIR then DATA, or repeats). If the map is at its 256-entry capacity after purging, the new copy is dropped and counted `CapacityDrops`; no live tombstone is evicted. Otherwise the receiver records `blockId -> now + T_small` and delivers the payload: first from DATA counts `DirectDelivered`, first from REPAIR counts `RecoveredDelivered`. `T_small = clamp(SRTT_ms + 25, 50, 300)`. Delivery waits for nothing.
- **Block path:** every DATA symbol is delivered directly on arrival (best-effort, without waiting for parity or ordering). The receiver also retains a copy in bounded per-block state (keyed by flow tag and `blockId`), charging retained state to its ledger. A block's final `k,W` is learned from the first REPAIR or known-shape DATA; later conflicting shapes are rejected without resizing. Up to `maxBlocksAhead` active blocks are tracked per receiver. Once `k` is known, a retained block is released when all k DATA symbols have arrived, or earlier if decoding recovers them, or at its deadline `T_block = clamp(2 * SRTT_ms + blockFlushMs, 80, 500)` ms; while `k` is unknown, state remains until a REPAIR supplies the shape or the deadline expires. At completion/expiry its memory is released; completion also leaves a bounded tombstone so late duplicate parity/DATA is suppressed while it is live. When active-block capacity or the ledger cannot retain a DATA symbol, the payload is delivered directly without retained state and the block id is recorded in a bounded closed-block ring (`1024` ids per flow); later REPAIR for that id is dropped instead of creating state. After any tombstone expires, DATA for a closed or too-old block is still delivered best-effort directly without retaining state or charging credit, while later REPAIR is dropped. This prevents later parity from decoding and re-delivering a symbol that was already delivered directly.
- When a block has at least one missing DATA symbol and the receiver has at least `missing` distinct parity rows (and enough equations), it runs Cauchy erasure decoding over GF(256). Recovered `innerLen` is validated `<= W-2`; each missing symbol is delivered once as its payload. A symbol already delivered directly is not delivered again. Decode scratch is charged to the same ledger before use and released after. At most two decode attempts are allowed per block; insufficient equations simply wait for more DATA/REPAIR within the deadline. On expiry/tick the state is freed (`BlocksExpired`/`BlocksFailed`); later REPAIR is dropped (`OutOfWindowDrops`), while later DATA is still delivered best-effort directly without retaining state. If both copies of a tail datagram, or too many symbols of a block, are lost, delivery of those payloads is simply failed: UDP semantics remain best-effort. No datagram is retransmitted.
- `k=1` block closes (for example a flushed single-symbol block) use the same k=1 fast path/raw-copy convention. A k=1 REPAIR completing existing state counts `BlocksDecoded` and delivers the payload if DATA was missing.
- Per-flow counters cover PLAIN/direct/recovered delivery, duplicates, malformed, foreign tag, unsupported k, capacity/memory drops, expired/failed blocks, decode failures, conflicts and out-of-window drops. Adapter-level ingress drops count malformed or unknown-tag datagrams. REPAIR for an unknown flow tag never creates flow state.

## 7. Configuration, CLI and effective-value echo

`quicStream.udpFec` is a separate section, disabled by default. When disabled the ALPN is not offered, v1 UDP behavior is unchanged and no FEC state is allocated. All M2 fields are exposed in config and CLI:

| Config key `quicStream.udpFec.*` | Default | Range / semantics | CLI flag |
|---|---:|---|---|
| `enabled` | `false` | Explicit opt-in; no in-band upgrade | `--quic-udp-fec` / `--no-quic-udp-fec` |
| `mode` | `tail` | `tail`, `block`, or `both`; all implemented | `--quic-udp-fec-mode <tail\|block\|both>` |
| `smallDatagramBytes` | `128` | `0..1400`; `0` disables tail repetition; effective capacity also bounded by symbol width and QUIC datagram size | `--quic-udp-fec-small-bytes <0..1400>` |
| `smallMaxPacketsPerSecond` | `200` | `1..10000` per-flow copy-pair token bucket | `--quic-udp-fec-small-pps <1..10000>` |
| `tailMinLoss` | `0.005` | Finite `0..0.2`; upper-bound loss estimate required for tail or block coding | `--quic-udp-fec-tail-min-loss <0..0.2>` |
| `allowPlainFallback` | `false` | Client-only; retry v1 once on ALPN `0x178` before bearer | `--quic-udp-fec-allow-plain-fallback` / `--no-quic-udp-fec-allow-plain-fallback` |
| `maxBlockK` | `64` | `8..64`; effective cap is min(config, negotiated) | `--quic-udp-fec-block-k <8..64>` |
| `maxParityR` | `96` | `0..96`; `maxBlockK+maxParityR <= 255`; effective cap min(config, negotiated) | `--quic-udp-fec-parity-r <0..96>` |
| `maxSymbolBytes` | `1400` | `64..1400`; effective cap also bounded by `MaxDatagramSendSize-12` | `--quic-udp-fec-symbol-bytes <64..1400>` |
| `blockFlushMs` | `5` | `1..20` ms from first DATA symbol; also enters `T_block` | `--quic-udp-fec-block-flush-ms <1..20>` |
| `targetResidual` | `0.002` | Finite `0.0001..0.05`; binomial residual target for r | `--quic-udp-fec-target-residual <0.0001..0.05>` |
| `maxOverheadRatio` | `0.25` | Finite `0..1.25`; caps r at `floor(ratio*k)` | `--quic-udp-fec-max-overhead-ratio <0..1.25>` |
| `reportIntervalMs` | `50` | `20..200`; **reserved** for future `UDP_FEC_REPORT`, not used by M2 | `--quic-udp-fec-report-interval-ms <20..200>` |
| `flowWindowBytes` | `1048576` | `262144..16777216`; per-flow receive ledger cap (blocks, symbols, tombstones, decode scratch) | `--quic-udp-fec-flow-window-bytes <262144..16777216>` |
| `connectionWindowBytes` | `8388608` | `1048576..67108864`; shared per-connection receive ledger, `>= flowWindowBytes` | `--quic-udp-fec-connection-window-bytes <1048576..67108864>` |
| `maxBlocksAhead` | `8` | `1..32`; maximum active block states per flow receiver | `--quic-udp-fec-max-blocks-ahead <1..32>` |

- **Scope note:** `UDP_FEC_REPORT` (wire type 0x06) and per-block/per-flow feedback are reserved for future work and are not implemented. The loss estimate is the coarse connection-level sampler in section 6.3. `reportIntervalMs` is accepted and echoed for forward-compatible configuration but currently has no runtime effect.
- Client: `udpFec.enabled=true` requires explicit `quicStream.enableDatagrams=true`; config validation, CLI validation and runtime validation all reject `false`, and none ORs the flag on the client's behalf. Client config also rejects `http3Exit` profile, and both client and server reject enabling `fec` and `udpFec` together. The server has no `enableDatagrams` config field: ServerHost sets plain-v1 `EnableDatagrams` only when `udpExit` is configured (`EnableDatagrams = udpExit is not null`), while TCP-FEC and UDP-FEC connections enable DATAGRAM only through their own ALPN-selected connection options. Runtime accepts server `udpFec.enabled=true` without listener-wide `EnableDatagrams`; runtime rejects enabling both FEC profiles together. The server validates `MaxConcurrentSessions * udpFec.connectionWindowBytes <= receiveWindowBudgetBytes`; the client validates its UDP-FEC connection window against the default receive-window budget.
- Range errors, unknown fields, wrong JSON types and unknown mode strings are parse/validation errors at `$.quicStream.udpFec.*` (client missing DATAGRAM uses `OutOfRange` at `$.quicStream.enableDatagrams`). CLI failures use `cli.udp_fec_config_invalid` with the same paths; ServerHost uses `host.quic_stream_options_invalid`. CLI flag syntax errors, duplicates and conflicting repeats for the same option exit 2 without opening config.
- `check-config`, `run` and ServerHost print one effective line after the carrier/QUIC-FEC lines, in invariant `R` formatting for doubles: `quic-udp-fec: enabled=false mode=tail smallDatagramBytes=128 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=5 targetResidual=0.002 maxOverheadRatio=0.25 reportIntervalMs=50 flowWindowBytes=1048576 connectionWindowBytes=8388608 maxBlocksAhead=8 allowPlainFallback=false`. CLI overrides are reflected in this line and rejected values are printed with the diagnostic above. Desktop does not expose these flags in this tree.
- Configuration/CLI wiring is in ServerHost and the CLI only. No v1 wire field or default behavior changes; the profile remains default-off.

## 8. Interactions, failure modes, limits and security

- **Head-of-line/ordering:** none are added; UDP is unordered and may drop. Tail delivers the first arriving copy and suppresses later ones. Block mode delivers DATA immediately, retains bounded state to recover missing DATA within the block deadline, and never delays or reorders delivery to wait for parity. Recovery only helps payloads whose missing symbols are reconstructed before the deadline and whose parity rows arrived; lost tail copies or excess symbol loss simply remain lost.
- **Congestion control:** every DATA/REPAIR is a real QUIC DATAGRAM packet traversing MsQuic CC/scheduling. Duplicates and parity consume congestion window and bandwidth and count in `PacketsSent`; the loss estimator also observes connection-wide loss including these coded datagrams. There is no attempt to hide datagrams from CC or replace QUIC recovery. At sustained loss, coding cannot exceed the channel capacity and extra parity may increase load.
- **Flow control/credit:** DATAGRAM is not stream-flow-controlled. Receive memory is bounded before allocation: a per-flow window and one shared per-connection `FecReceiveCredit` ledger reserve approximated metadata for each active block (`1024` bytes plus pointer arrays for `kMax+rMax` slots), each stored data/parity symbol (payload bytes plus `32` bytes overhead), tail tombstones (`32` bytes each, max `256` entries per flow) and decoder scratch. `maxBlocksAhead` bounds active blocks. Closed-block ring metadata (max `1024` ids per flow), quarantine maps (max `4096` tags per connection) and small dictionary/object overhead are structurally bounded but not charged to the byte ledger. When the ledger is exhausted, new coded state is dropped (`MemoryDrops`) or the flow delivers direct DATA without retaining decode state; nothing grows unbounded. The connection ledger is sized `connectionWindowBytes`, and every attached receiver shares it. Send-side pool exhaustion drops best-effort sends. Sender block state is one reusable buffer of `effectiveMaxBlockK * effectiveMaxSymbolBytes` plus a parity scratch and length table, with no retained closed-block buffer.
- **Malformed input:** strict decoding and per-flow state never throw into MsQuic pumps; malformed, conflicting-shape, foreign, unknown-tag and over-quota inputs are dropped/counted and isolated. State creation is checked against the memory ledger. A flow tag collision cannot alias a live flow; closed tags remain quarantined for the bounded, swept window, and a full quarantine refuses new tags. TCP opens are refused before exit authorization/connection.
- **Admission/auth:** unchanged bearer and strict TLS/hostname checks; no 0-RTT. DATAGRAM support is checked before bearer bytes leave the client. ALPN fallback is narrow (only strict 0x178 before bearer) and never replays after admission. Neither `udpFec.allowPlainFallback` nor enabling FEC bypasses the UDP allowlist.
- **Estimator/adaptation:** adaptation is limited to the `tailMinLoss` threshold, tail token bucket, adaptive parity count at block close from connection-level statistics, and receiver RTT-scaled deadlines. There is no peer report frame, per-block ACK/HARQ, RTT probe, or retransmission in M2. 0–40% loss behavior is bounded best-effort coding, not a tuned ceiling or statistical guarantee; quantitative performance results require separate benchmark work and are not claimed here.
- **CPU/memory:** tail path uses stackalloc headers and a small per-flow scratch buffer. Block mode copies each admitted symbol into the bounded per-flow block buffer and computes parity with the GF(256) Cauchy codec; receivers allocate per-stored-symbol arrays bounded by the ledger and use pooled decoder scratch. No benchmark, throughput or GC claim is made here.

## 9. Verification and evidence boundary

This page describes the current branch, not a tagged release. Local Release verification for M2 covers: kernel GF(256)/Cauchy codec, UDP wire strict decode/fuzz, tail and block sender/receiver deterministic tests (loss recovery, reorder/duplicate suppression, adaptive redundancy bounds, expiry/no-retransmit, conflicts, malformed random datagrams, shared/per-flow ledger and concurrent dispose, closed-block late DATA and direct-DATA provenance), Config parse/roundtrip/validation, CLI/ServerHost parser, mapping and effective-value echo, and native loopback tests driving real MsQuic DATAGRAM admission, UDP-only rejection, tail protection under seeded loss, block DATA/REPAIR on the real adapter under negotiated caps, raw-peer transport negative cases, strict ALPN fallback, per-ALPN DATAGRAM isolation on a UDP-FEC listener, malformed-hello handling and bounded quarantined-tag lifecycle. It does not cover peer loss reports, HARQ/retransmission, `UDP_FEC_REPORT`, cross-platform ARM64, real internet loss traces or performance gates. Native tests use the pinned MsQuic 2.6.5 DLL and are gated by `TSUBASHARP_MSQUIC_INTEGRATION=1`; CI and final counts are recorded by the branch review, not promised by this static page.

Local Windows x64 Release snapshot on this M2 review-fix tip (not CI or six-platform qualification): QuicFec kernel **138/138**; Config **332/332**; CLI **125 passed, 10 skipped, 0 failed of 135**; ServerHost **122 passed, 28 skipped, 0 failed of 150**; native QuicStreams **115/115** with `TSUBASHARP_MSQUIC_INTEGRATION=1` and the pinned MsQuic 2.6.5 DLL (including 10 UDP-FEC loopback tests). CLI/ServerHost skips are environment/platform-gated tests (native/HTTP3/L3/ACME/device paths) outside this local run. No A1, benchmark, remote-node, TUN, packet-capture or cross-platform run was performed for this M2 work.
