# QUIC-UDP-FEC/1 profile (`ts1-quic-udp-fec/1`)

**Status: experimental M1 tail MVP, default-off, UDP-only.** The tail kernel and wire codec live in `TsubasaSharp.QuicFec`; the MsQuic adapter, ServerHost mapping and CLI flags are wired in this tree. Desktop is not wired. Only `udpFec.mode=tail` is implemented: qualifying small best-effort UDP datagrams are sent twice (systematic repetition, k=1, r=1) while a connection-level loss estimate is high enough. Block/both modes, multi-symbol FEC, HARQ, retransmission, per-flow reports and RTT/loss-adaptive coding are **not implemented** and block/both are rejected. This profile is optional tail/burst protection; it is not a bulk-goodput mechanism and makes no throughput or benchmark claim.

## 1. Scope and invariants

- Real QUIC v1 and TLS 1.3 with the existing strict certificate/hostname validation, bearer admission and no 0-RTT. The ALPN token is exactly `ts1-quic-udp-fec/1`. There is no in-band upgrade from `ts1-quic-stream/1`; wire changes require a new suffix.
- The profile is UDP-only. TCP opens are refused by the client before any network operation and by the server with the normal `InvalidRequest` status before the flow slot, authorizer or exit connector is used.
- UDP flow payloads travel only in RFC 9221 DATAGRAM frames. A per-flow client-initiated bidirectional control stream carries only the unchanged UDP flow OPEN request and two-byte status; it carries no coded payload and no FEC control frames. Datagrams are integrity-protected by QUIC but remain unordered, unreliable and undeduplicated by QUIC; the profile adds only optional tail repetition and receiver-side duplicate suppression. There is no reliable UDP fallback.
- `ts1-quic-stream/1` and `ts1-quic-fec/1` are unchanged. `quicStream.fec.udpFec=true` remains rejected by the TCP QUIC-FEC/1 profile and does not enable this profile.
- All product logic is C# on MsQuic; the profile uses the existing GF(256) systematic repetition identity (no third-party codec, no new native dependency).

## 2. Transport prerequisites, ALPN and fallback

1. Both ends must negotiate RFC 9221 DATAGRAM and `MaxDatagramSendSize - 12 >= 64` (that is, `MaxDatagramSendSize >= 76`). Each end checks this immediately after the TLS handshake, before the admission stream is opened or bearer bytes are sent. Failure is fatal for the connection; the server closes with `0x1003` without admitting, and the client fails closed without opening a flow. The client also checks this before admission.
2. The server adds `ts1-quic-udp-fec/1` to listener protocols only when `quicStream.udpFec.enabled=true`. Its DATAGRAM receive queue capacity is `256` when the UDP-FEC ALPN is enabled on the listener (the TCP FEC ALPN uses 1024; other paths keep their existing capacities).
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
| 2 | maxBlockK | u8 | Current profile advertises `64`; generic negotiation takes the field-wise minimum. Tail `k=1` is independent of this lower bound. |
| 3 | maxParityR | u8 | Current profile advertises `96`; generic negotiation takes the minimum. |
| 4..5 | maxSymbolBytes | u16 | Current profile advertises `1400`; generic negotiation takes the minimum. |

Negotiation requires equal version 1, an intersecting flag set, field-wise minima and revalidation; a zero intersection fails with `NoCommonCapability`. The UDP profile rejects a negotiated record containing TCP support.

## 4. Flow presentation, tags and lifecycle

- After Accepted, a UDP association is opened on a new client-initiated bidirectional stream with the existing v1 UDP OPEN request, followed by the normal two-byte status. Only UDP opens are legal on this profile.
- The flow tag is the low 24 bits of the control stream's QUIC stream ID, `streamId & 0xFFFFFF`. It must not collide with a pending flow, an active flow or a quarantined closed tag. The client rejects a collision by aborting the new control stream with `0x2001` and reporting `Unavailable`; the server rejects it without consuming a flow slot or calling the authorizer/connector.
- A closed or failed tag is quarantined for `clamp(2 * T_small, 100, 1000)` ms, where `T_small = clamp(SRTT_ms + 25, 50, 300)` and SRTT is read at tag release/closure. Ingress datagrams whose tag is malformed, unknown or closed are dropped and counted; they never create flow state. Ingress datagrams are routed by the header's 24-bit tag and decoded defensively.
- The existing UDP allowlist authorizer and UDP exit connector are unchanged. Enabling this profile never enables an exit that the UDP allowlist denies; with no `udpExit` section the authorizer remains deny-all.

## 5. Wire formats (RFC 9221 DATAGRAM payloads)

All integers are big-endian.

### 5.1 Kinds and headers

| Kind | Layout | Total bytes for payload of L bytes | Notes |
|---:|---|---|---|
| `0` PLAIN | `u8 kind=0; u24 flowTag` + raw payload | `4 + L` | Clean, bulk, quota-suppressed or non-qualifying datagrams. No FEC metadata. |
| `1` DATA | `u8 kind=1; u24 flowTag; u32 blockId; u8 symbolIndex; u8 blockK; u16 blockW; u16 innerLen` + raw payload | `14 + L` | Current profile always sends `symbolIndex=0, blockK=1, blockW=innerLen+2`. |
| `2` REPAIR | `u8 kind=2; u24 flowTag; u32 blockId; u8 parityRow; u8 blockK; u16 blockW` + `u16 innerLen; payload` | `12 + (2 + L) = 14 + L` | Current profile always sends `parityRow=0, blockK=1, blockW=innerLen+2`. REPAIR is a full systematic copy: the symbol is the two-byte inner length followed by the payload; row 0's Cauchy coefficient is 1. |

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

### 5.2 Strict decoding rules

- Decoding never throws for malformed input. Unknown kind, truncation, header fields outside protocol limits (`k <= 64`, `W <= 1400`, `W >= 2`, `W != 1`), `k/W` half-known headers, `symbol >= 64`, `symbol >= k` when k is known, `innerLen > W - 2`, parity row `>= 96` or `>= 255-k`, and any length other than the exact totals above are rejected.
- For DATA, the datagram length must equal `14 + innerLen` and `innerLen <= W - 2` when W is non-zero. For REPAIR, the datagram length must equal `12 + W`; its first two symbol bytes give inner length, which must equal `W - 2`.
- The current sender emits only `k=1`, so the only legal coded DATA is `symbolIndex=0, blockK=1, blockW=innerLen+2`, and the only legal coded REPAIR is `parityRow=0, blockK=1, blockW=innerLen+2` with matching embedded length. The receiver counts coded datagrams with any other k as `UnsupportedBlockDrops`; DATA with non-zero symbol or `W != innerLen+2`, and REPAIR with non-zero row, `W < 2` or mismatched embedded length, are `MalformedDrops`. A well-formed coded datagram with another tag is counted as a `ForeignFlowTagDrops` when passed directly to a flow receiver (normal adapter routing drops unknown tags at ingress).
- There is no CRC: QUIC AEAD protects integrity. No malformed datagram may throw into an MsQuic callback, block other flows or allocate per-block parity state.

## 6. Tail protection algorithm

### 6.1 Sending

For each outgoing UDP payload of length L:

1. The adapter rejects oversized payloads: `L > min(UdpOptions.MaxDatagramPayloadBytes, 65507, MaxDatagramSendSize - 4)` is dropped (best effort, never split). This is the existing UDP payload setting, default 65507.
2. Effective tail capacity is `min(smallDatagramBytes, MaxDatagramSendSize - 14, 1398)` (zero if `smallDatagramBytes=0`). A payload is eligible only when `L <= effective tail capacity`, `smallDatagramBytes > 0`, and the sender's upper-bound loss estimate is at least `tailMinLoss` (default `0.005`; with initial estimate 0, no clean-path traffic is duplicated).
3. If not eligible, emit one PLAIN datagram. If eligible but the per-flow token bucket has less than one token, emit PLAIN, increment `TailQuotaSuppressed`, and do not queue or delay it.
4. Otherwise consume one token, allocate the next per-flow-per-direction `blockId` (starting at 0, incrementing only for protected tail blocks; u32 wrap is not handled specially) and emit two datagrams back to back without waiting: DATA `(tag, blockId, symbolIndex=0, k=1, W=L+2, innerLen=L, payload)`, then REPAIR `(tag, blockId, row=0, k=1, W=L+2, symbol=innerLen+payload)`. Both total `14+L` bytes. The two sends share the MsQuic wrapper's two-segment `TrySendDatagram` path for payloads up to 2048 bytes; if the bounded send pool is full the wrapper drops a datagram without blocking ingestion. Larger payloads use the existing async PLAIN send path only (a large PLAIN is never tail-protected).
5. The token bucket starts full at `smallMaxPacketsPerSecond` tokens, refills continuously at that rate (capped at the same value), and one token covers the DATA+REPAIR pair. Time is the process monotonic millisecond clock. The sender holds no retransmission buffer and has no timer, HARQ or wait-for-repair step.

### 6.2 Loss estimate

- The sender uses the existing `FecLossEstimator` (up to 64 recent observations, 95% Wilson upper bound with z=1.96, burst guard armed at >=20% loss per observation and decaying by 0.85, clamped to 0.6). With no observations the estimate is the initial value, 0 in production.
- Both client and server sample `MsQuicConnectionStatistics.PacketsSent` and `PacketsLost` every 250 ms, take the delta since the previous sample and pass `(deltaLost, deltaSent)` to every active flow direction on that connection. A non-positive sent delta produces no sample; lost is clamped to `0..deltaSent`. The same SRTT sample updates the receiver deduplication window for tombstones created afterwards.
- This is a **connection-wide, coarse** estimate that includes ACK/control packets and does not distinguish UDP flow symbols. It is not a per-block or per-flow report. Tail may under- or over-react, especially on low-rate flows; this is an accepted M1 limit, not a statistical guarantee.

### 6.3 Receiving and duplicate suppression

- A decoded PLAIN datagram is delivered immediately as its payload after the four-byte header. The adapter's flow lookup already selected the flow by tag.
- For a k=1 coded datagram, the receiver validates the DATA/REPAIR rules in section 5.2, extracts the payload, then checks a per-flow tombstone map keyed by `blockId`. Expired entries are purged first. If an unexpired entry exists, the datagram is suppressed and counted as a duplicate; this covers receiving DATA then REPAIR, REPAIR then DATA, or repeated copies. If the map is at its 256-entry capacity after purging, the new copy is dropped and counted (`CapacityDrops`); it does not evict a live tombstone. Otherwise the receiver records `blockId -> now + T_small` and delivers the payload: first from DATA counts `DirectDelivered`, first from REPAIR counts `RecoveredDelivered`.
- `T_small = clamp(SRTT_ms + 25, 50, 300)`, using the platform millisecond clock. It is the duplicate window only; delivery never waits for the window to expire, for REPAIR, for another datagram or for ordering. If both copies are lost, the datagram is simply lost; there is no retransmission or failure signal beyond normal UDP best-effort semantics.
- Per-flow counters cover PLAIN/direct/recovered delivery, duplicates, malformed, foreign tag, unsupported k, capacity and expired tombstones. Adapter-level ingress drops are counted for malformed or unknown-tag datagrams.

## 7. Configuration, CLI and effective-value echo

`quicStream.udpFec` is a separate section, disabled by default. When disabled the ALPN is not offered, v1 UDP behavior is unchanged and no tail state is allocated. All six M1 fields are exposed in config and CLI:

| Config key `quicStream.udpFec.*` | Default | Range / semantics | CLI flag |
|---|---:|---|---|
| `enabled` | `false` | Explicit opt-in; no in-band upgrade | `--quic-udp-fec` / `--no-quic-udp-fec` |
| `mode` | `tail` | `tail`, `block`, `both`; only `tail` is implemented and other modes are rejected by config validation and runtime resolution | `--quic-udp-fec-mode <tail\|block\|both>` |
| `smallDatagramBytes` | `128` | `0..1400`; `0` disables tail repetition; effective capacity also bounded by the QUIC datagram size and by 1398 | `--quic-udp-fec-small-bytes <0..1400>` |
| `smallMaxPacketsPerSecond` | `200` | `1..10000` per-flow copy-pair token bucket | `--quic-udp-fec-small-pps <1..10000>` |
| `tailMinLoss` | `0.005` | Finite `0..0.2`; upper-bound loss estimate must reach it | `--quic-udp-fec-tail-min-loss <0..0.2>` |
| `allowPlainFallback` | `false` | Client-only; retry v1 once on ALPN `0x178` before bearer | `--quic-udp-fec-allow-plain-fallback` / `--no-quic-udp-fec-allow-plain-fallback` |

- **M1 scope note:** the accepted long-term design also discusses block-mode knobs (k/r/symbol size/flush/residual/overhead/report window/buffer limits). None of those are implemented or exposed in this M1 tail profile; do not treat them as configured or silently defaulted features. This document makes no claim that the full design config surface is wired.
- Client: `udpFec.enabled=true` requires explicit `quicStream.enableDatagrams=true`; config validation, CLI validation and runtime validation all reject `false`, and none ORs the flag on the client's behalf. Client config also rejects `http3Exit` profile, and both client and server config reject enabling `fec` and `udpFec` together. The server has no `enableDatagrams` config field: ServerHost enables DATAGRAM on the listener when `udpFec.enabled` (or TCP `fec.enabled` / `udpExit`) is configured. Runtime also rejects enabling both profiles together.
- Range errors, unknown fields, wrong JSON types, unknown mode strings and unsupported block/both modes are parse/validation errors at `$.quicStream.udpFec.*` (block/both use `OptionNotAllowed` at `mode`; client missing DATAGRAM uses `OutOfRange` at `$.quicStream.enableDatagrams`). CLI failures use `cli.udp_fec_config_invalid` with the same paths; ServerHost uses `host.quic_stream_options_invalid`. CLI flag syntax errors/duplicates/conflicts exit 2 without opening config.
- `check-config` and `run` print the effective line after the carrier/QUIC-FEC lines, for example: `quic-udp-fec: enabled=true mode=tail smallDatagramBytes=128 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 allowPlainFallback=false`. CLI overrides are reflected in this line and rejected values are printed with the diagnostic above. ServerHost prints the same line for its effective server settings. Desktop does not expose these flags in this tree.
- Configuration/CLI wiring is in ServerHost and the CLI only. No v1 wire field or default behavior changes.

## 8. Interactions, failure modes, limits and security

- **Head-of-line/ordering:** none are added; UDP is unordered and may drop. A lost tail packet can be recovered only if its single copy arrives in time; receiver never buffers for a later copy.
- **Congestion control:** both copies are real QUIC DATAGRAM packets traversing MsQuic CC/scheduling. Tail duplicates consume congestion window and bandwidth and count in `PacketsSent`; the loss estimator also observes connection-wide loss including those copies. There is no attempt to hide datagrams from CC or replace QUIC recovery. At sustained burst loss, duplication cannot guarantee delivery and may increase load.
- **Flow control/credit:** DATAGRAM is not stream-flow-controlled. Per-flow tombstones are bounded (256) and the per-connection receive queue is bounded (256 for this profile); send-side pool exhaustion drops best-effort sends. No unbounded per-tail-block state exists because the sender keeps only `_nextBlockId`, counters, the small scratch symbol and a fixed-size loss estimator; receiver keeps only tombstones and counters.
- **Malformed input:** strict decoding and per-flow state never throw into MsQuic pumps; malformed/foreign/unknown-tag/capacity drops are counted and isolated. A flow tag collision cannot alias a live flow; closed tags remain quarantined for the bounded window. TCP opens are refused before exit authorization/connection.
- **Admission/auth:** unchanged bearer and strict TLS/hostname checks; no 0-RTT. DATAGRAM support is checked before bearer bytes leave the client. ALPN fallback is narrow (only strict 0x178 before bearer) and never replay after admission. Neither `udpFec.allowPlainFallback` nor enabling FEC bypasses the UDP allowlist.
- **Estimator/adaptation:** current adaptation is only threshold + rate quota driven by 250 ms connection statistics. There is no loss-report frame, per-flow RTT probe, feedback-based repair, or block codec in M1. Tail behavior on 0–40% loss is therefore a bounded duplication policy, not a ceiling/target tuned codec; quantitative claims require future benchmark work and are not made here.
- **CPU/memory:** tail path uses stackalloc headers and a small per-flow scratch buffer, no per-symbol heap allocation; no SIMD/GF arithmetic is exercised by the k=1 repetition path. Larger binary/GC behavior is unmeasured here; no benchmark/A1 result is claimed.

## 9. Verification and evidence boundary

This page describes the current branch, not a tagged release. Local Release verification for this MVP covers the kernel wire codec and tail sender/receiver unit tests, Config parse/roundtrip/validation, CLI/ServerHost option mapping and effective-value echo, and native loopback tests driving real MsQuic DATAGRAM admission, UDP-only rejection, tail protection under seeded loss, raw-peer malformed/transport negative cases and strict ALPN fallback. It does not cover block/both, peer loss reports, HARQ/retransmission, cross-platform ARM64, real internet loss traces or performance gates. Native tests use the pinned MsQuic 2.6.5 DLL and are gated by `TSUBASHARP_MSQUIC_INTEGRATION=1`; CI and final counts are recorded by the branch review, not promised by this static page.

Local Windows x64 Release snapshot on this M1 tip (not CI or six-platform qualification): QuicFec kernel **115/115** (43 new UDP wire/tail tests); Config **331/331**; CLI **125 passed, 10 skipped, 0 failed of 135**; ServerHost **121 passed, 27 skipped, 0 failed of 148**; native QuicStreams **109/109** with `TSUBASHARP_MSQUIC_INTEGRATION=1` and the pinned MsQuic 2.6.5 DLL (including 5 UDP-FEC loopback tests). CLI/ServerHost skips are environment/platform-gated tests (native/HTTP3/L3/ACME/device paths) outside this local run. Repository checks: docs **18 paired pages, links resolve**; tree **102 projects, no removed legacy project references**. No A1, benchmark, remote-node, TUN, packet-capture or cross-platform run was performed for this M1 tail work.
