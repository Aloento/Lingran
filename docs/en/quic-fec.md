# QUIC-FEC/1 profile (`ts1-quic-fec/1`)

**Status: experimental, default-off TCP profile.** The TCP coded datagram reliable layer (CDRL) is implemented in `TsubasaSharp.QuicFec` and wired into `TsubasaSharp.QuicStreams`, ServerHost and the CLI behind explicit configuration (CLI and ServerHost only; not wired into Desktop). UDP CDF is **not implemented**: the profile is TCP-only and UDP associations fail closed. This document records the wire contract implemented in the current tree; it makes no throughput claim and has no sealed A1 benchmark yet.

## 1. Scope and invariants

- Real QUIC v1 and TLS 1.3 with the existing strict certificate/hostname validation, bearer admission and no 0-RTT. The ALPN token is exactly `ts1-quic-fec/1`; there is no in-band upgrade from `ts1-quic-stream/1` and wire changes require a new suffix.
- Each TCP exit flow is still a client-initiated bidirectional QUIC stream opened with the unchanged `TcpExitProtocol` request and two-byte status. After `Success`, that stream carries **only** FEC control frames; application bytes and repair symbols travel in RFC 9221 DATAGRAM frames on the same connection.
- `ts1-quic-stream/1` is unchanged and remains the default. A QUIC-FEC/1 peer never mixes raw stream payloads into its flows.
- DATAGRAM is integrity-protected by QUIC but is not retransmitted, ordered or deduplicated by QUIC. Reliability, ordering, duplicate suppression, credit and FEC are owned by CDRL.
- The receiver never skips missing bytes to fake progress. Unrecoverable TCP data fails the flow; it is never presented as EOF.
- All product logic is C# on MsQuic. UDP mode `2`, `fec.udpFec=true` and UDP associations under this profile are not supported.

## 2. Transport prerequisites, ALPN and fallback

1. Both ends must have datagrams enabled. The server adds `ts1-quic-fec/1` to its listener protocols only when `quicStream.fec.enabled=true`.
2. Immediately after the TLS handshake and before opening the admission stream, each end checks that DATAGRAM was negotiated and that `MaxDatagramSendSize - 20 >= 64`. Failure is fatal for this connection (server closes with `0x1003`): no bearer is sent, no flow is opened and no exit connector/authorizer is called. On a FEC-enabled server the MsQuic received-datagram queue capacity is `1024` for all connections, including plain v1 sessions; plain v1 wire behaviour is otherwise unchanged.
3. A client with `fec.allowPlainFallback=true` retries once with `ts1-quic-stream/1` only when the initial strict-ALPN handshake fails with `no_application_protocol` (`0x178`) before any bearer bytes were sent. Any other failure, and any failure after bearer/admission, never falls back or replays flows.

## 3. Admission stream (stream 0) and capability negotiation

All integers are big-endian unless stated otherwise.

1. The client opens bidirectional stream 0 and writes the unchanged v1 admission request preamble, followed on the same stream by one 6-byte `FecHello`, then FIN.
2. The server reads and validates the admission preamble and **authenticates immediately**, before reading or interpreting the hello. Invalid bearer: reply one byte `0x01` (Rejected) and close with `0x1001`; the hello is not read. Malformed or prematurely ended admission follows the existing admission failure rules.
3. After successful authentication the server reads exactly 6 hello bytes up to FIN; short, long or invalid records are protocol failures closed with `0x1003`. If the authenticated peer has no common TCP FEC capability, the server replies one byte `0x02` (AdmissionCapabilityMismatch) and closes with `0x1003`.
4. Success response: one byte `0x00` (Accepted), the 6-byte negotiated server hello, then FIN. The server hello equals the result of negotiation, not merely the server's proposed limits.
5. The client validates the response byte, decodes and validates the server hello, negotiates again and requires the result to equal the server hello with TCP support; otherwise the session fails as a security/negotiation error.

### FecHello (6 bytes)

| Offset | Field | Type | Rules |
|---:|---|---|---|
| 0 | version | u8 | Must equal `1`. |
| 1 | flags | u8 | bit 0 = `TCP_FEC`, bit 1 = `UDP_FEC`, bit 2 = `FeedbackV2` (SYNC/REPORT_V2 causal-feedback semantics required); other bits reserved and must be 0. Zero flags is invalid for negotiation. |
| 2 | maxBlockK | u8 | 8..64. Negotiated value is the minimum of both peers. |
| 3 | maxParityR | u8 | 0..96. Negotiated value is the minimum of both peers. |
| 4..5 | maxSymbolBytes | u16 | 64..1400. Negotiated value is the minimum of both peers. |

Negotiation requires equal version 1, both peers to offer `FeedbackV2` (bit 2; otherwise `MissingFeedbackV2` and admission fails closed), at least one common flow-type flag with bit 0 for TCP flows (`NoCommonCapability`), field-wise minima and revalidation. Because SYNC/REPORT_V2 are only valid under this capability, a peer that does not offer bit 2 is rejected at admission rather than sending or accepting ambiguous wire frames under the same ALPN.

## 4. Flow presentation

- After Accepted, each later client-initiated bidirectional stream starts with the unchanged flow open: TCP `TcpExitProtocol.EncodeRequest` (9 or 21 bytes), then the server's existing two-byte status response (`[1, status]`). On failure the server sends the normal failure status and does not create a FEC flow.
- Successful TCP flows use `flowId = low 32 bits of the control stream's QUIC stream ID`. The server rejects UDP opens on the FEC profile with `InvalidRequest`/unavailable before any authorizer or exit connector call; the client also refuses to open UDP associations and reports `Unavailable` without calling its authorizer.
- `flowId` is unique per connection. Datagrams for unknown, closed or wrong-direction flows are ignored. A flow's configured symbol size is fixed for the life of the flow to `min(local MaxSymbolBytes, negotiated MaxSymbolBytes, MsQuic MaxDatagramSendSize - 20)`; it must be at least 64 bytes. Every flow-sized block and its REPAIR symbols use that W. The sole exception is a single-short-symbol block: a timer-flushed partial-only block (one short data symbol, no full symbol yet) or a lone final short symbol written when no block was open. That block and its REPAIR symbols use a block-local W equal to its data length (1..flow W); its sole data symbol is full W, and W is always carried in each DATAGRAM header and must match within a block.

## 5. Wire formats

### 5.1 DATAGRAM header (20 bytes, RFC 9221 payload)

| Offset | Field | Type | Meaning |
|---:|---|---|---|
| 0 | version | u8 | `1`; other values drop the datagram. |
| 1 | type | u8 | `1` DATA, `2` REPAIR; other values drop. |
| 2 | mode | u8 | `1` TCP (CDRL), `2` UDP (reserved, not implemented). Other values drop. |
| 3 | blockK | u8 | Final data-symbol count in 0..negotiated maxBlockK. DATA may carry 0 when k is not final yet; REPAIR must carry final k and `k <= blockK` matches learned k. |
| 4..7 | flowId | u32 | Flow control stream ID low 32 bits. |
| 8..11 | blockId | u32 | Per flow, per direction, starts at 0 and increases by one per block. |
| 12..13 | symbolIndex | u16 | DATA: 0..k-1. REPAIR: `k + paritySeq` where `paritySeq` is 0-based and unique per block. |
| 14..15 | symbolBytes | u16 | Logical symbol size W, 1..negotiated maxSymbolBytes. Constant per block. |
| 16..17 | dataLen | u16 | DATA: 1..W actual bytes; REPAIR: 0. |
| 18..19 | reserved | u16 | Must be 0. |

- Total datagram length must equal `20 + (type == DATA ? dataLen : symbolBytes)`.
- DATA symbols are zero-padded to W for coding. In flow-sized blocks only a final symbol of the sending direction may have `dataLen < W`; with known k, a non-final DATA datagram is malformed unless `dataLen == W`. In a single-short-symbol block (k=1), its sole data symbol and REPAIR symbols use the block-local W and `dataLen == W`. Every closed k=1 block therefore carries exactly one W-byte symbol. Sending without any bytes uses the empty-FIN sentinel below and no blocks.
- REPAIR payload is the W-byte parity symbol. Unknown or reserved fields, length mismatches, reserved non-zero, INDEX/W/blockK conflicts, duplicates of parity rows, symbols beyond k, or state for a block after its delivery are dropped/counted or fail the flow; they never escape as exceptions into MsQuic pumps.
- A block's learned k is the DATA header k when non-zero, otherwise BLOCK/REPAIR metadata. Once learned, k may not change; received data/parity bits at indices >= k are a protocol violation. Every block is processed defensively so malformed input cannot address outside its allocated arrays.

### 5.2 Control frames (reliable flow stream after Success)

```text
u16 frameLen   // bytes of payload after this prefix, 2..4096
u8  type
u8  flags      // must be 0
body[frameLen - 2]
```

| type | Name | Body (big-endian) | Rules |
|---:|---|---|---|
| `0x01` | FIN | `u32 lastBlockId; u16 lastSymbolIndex; u16 lastDataLen; u16 reserved` (10 bytes) | Ends this sending direction. `lastDataLen` is 1..W of the last block; `lastSymbolIndex` must be `k-1` for the last block. Reserved must be 0. |
| `0x02` | ABORT | `u32 errorCode` (4 bytes) | Peer flow abort; the receiving adapter feeds the kernel, fails the flow with the code and surfaces IOException, never clean EOF. |
| `0x03` | REPORT | `u64 deliveredBytes; u32 cumBlockId; u16 entryCount; u16 rttMs; entries[entryCount]` | `entryCount <= 64`. Each 16-byte entry: `u32 blockId; u64 dataReceivedMask; u16 parityReceivedCount; u16 reserved(0)`. Reports bytes consumed by the local application (bounded by delivered), cumulative blocks completed (`blockId < cumBlockId`), and per-block received DATA mask / distinct parity count for blocks at or above the cursor with state. |
| `0x04` | UDP_REPORT | `u32 blocksCompleted; u32 blocksFailed; u32 dataRx; u32 parityRx; u16 rttMs; u16 reserved` (20 bytes) | Reserved for CDF; not emitted or accepted by the TCP profile (protocol error on a live TCP flow). |
| `0x05` | BLOCK | `u32 blockId; u8 blockK; u8 parityPlanned; u16 reserved` (8 bytes) | Sent when a TCP block closes; k is 1..negotiated maxBlockK and must agree with any other k source; parityPlanned <= negotiated max parity. |
| `0x06` | SYNC | `u32 sentAtMs` (4 bytes) | Sender causal monotonic timestamp encoded as `causalMs + 1`; `0` is the legacy no-echo sentinel. Emitted on adapter open, periodically while blocks are open or unacked, and after a close when the report interval is due; while deferred repair encoding is in flight, SYNC waits until all pending repair jobs are encoded so its echo proves the BLOCK and repair batch were emitted. Receiver stores the latest value and echoes it in REPORT_V2. |
| `0x07` | REPORT_V2 | `u64 deliveredBytes; u32 cumBlockId; u16 entryCount; u16 rttMs; u16 rawCount; u16 reserved(0); u32 echoSentAtMs; live[entryCount]; raw[rawCount]` | `entryCount <= 64`, `rawCount <= 64`; reserved must be 0. Live entry (16 B): `u32 blockId; u64 decodedDataMask; u16 parityReceivedCount; u8 rawDataReceivedCount; u8 rawParityCount`. Completed raw entry (16 B): `u32 blockId; u64 rawDataMask; u16 rawParityCount; u16 reserved(0)`. A negotiated `FeedbackV2` peer must use REPORT_V2 for feedback and credit; legacy REPORT `0x03` remains in the codec/legacy path but is ignored for credit, sampling, HARQ and direct retransmission once bit 2 is negotiated. |

**Empty-FIN sentinel:** an empty sending direction sends FIN with `lastBlockId=0`, `lastSymbolIndex=0xFFFF` (`EmptyFinSymbolIndex`), `lastDataLen=0`, `reserved=0`. It is accepted only when the receiver has seen no blocks, `nextDeliverBlockId==0` and no FIN yet; otherwise it is a protocol violation. Non-empty FIN with the sentinel index is invalid.

The control reader handles partial and concatenated frames. Unknown types, reserved fields, bad lengths, conflicting duplicate FIN/BLOCK metadata, malformed frames and oversized prefixes fail the flow with `FlowOpenMalformedCode` (or exit I/O failure for transport errors); a failed flow reports `ExitIoErrors` and disposes the exit connection without calling it clean EOF.

## 6. Coding and recovery (TCP CDRL)

### 6.1 Codec

- GF(2^8) with primitive polynomial `0x11D` and generator `2`, implemented in pure C# (`GaloisField256`): 256×256 table plus AVX2 or ARM64 AdvSimd nibble lookup when available, with cached per-coefficient nibble tables (no per-symbol table rebuild) and a scalar fallback elsewhere. The AdvSimd path is guarded by `AdvSimd.Arm64.IsSupported`; local evidence on this x64 host exercises AVX2/scalar only, so ARM64 runtime verification remains a matrix follow-up.
- Systematic Cauchy Reed-Solomon (`CauchyReedSolomon`): data symbols `D_0..D_{k-1}` are sent unchanged; repair row `p` uses coefficients `A[p,i] = inverse((byte)(p XOR (255 - k + i)))` for `0 <= p < r`, `k + r <= 255`, `k <= 64`, `r <= 96`, `W <= 1400`. Parity is `P_p = sum A[p,i] * D_i` over GF(2^8).
- Any k distinct equations (direct DATA or parity rows) decode; missing DATA symbols are reconstructed in place with Gauss-Jordan elimination over the d×d Cauchy submatrix. d=1 uses the direct inverse fast path. Invalid masks (bits outside k), duplicate rows, insufficient equations or invalid shapes fail cleanly without modifying delivered data.
- No third-party code or library is used for the codec.

### 6.2 Sender blocks and repair

- **P6b feedback revision (current runtime):** The adapter samples MsQuic SRTT every 250 ms and updates sender and receiver RTT dynamically; `feedbackRoundTrip = max(20 ms, RTT + ReportIntervalMs + 10 ms)`, direct-retransmit deadline `clamp(4 * RTT, 150 ms, 2000 ms)`, and unsettled deadlines are recomputed when RTT changes. `SYNC` timestamps are causal monotonic values encoded as `causalMs + 1`; `REPORT_V2` echoes the latest. `echoSentAtMs == 0` is rejected as feedback (`EchoLessReportsRejected`): it only releases credit/cumulative state and never samples or repairs. A nonzero echo is fresh only when its signed wrapping age is 0..`max(20 ms, RTT) + 2 * ReportIntervalMs + 40 ms` (small negative ages clamp to 0); stale live lists never trigger HARQ, loss sampling or absence inference, though completed raw entries with a nonzero echo are final counts and are still processed. A live entry also requires the echoed SYNC to be at or after the block's close event and its latest HARQ parity event, so an early snapshot cannot sample partial transmission. Absence inference requires a fresh echo at or after the candidate's close, the candidate unlisted/unacknowledged, and at least one later block in the live entries; then it samples full loss. Completed raw entries from the receiver's bounded settled ring (1024 shadow samples with settle delay `clamp(RTT + ReportIntervalMs + 10 ms, 30 ms, 3000 ms)`, then up to 512 ready samples, max 64 per report, drained across reports including EOF) feed clean, repaired and decoded blocks alike, fixing the old missing-only sampling bias.
- A direction splits its TCP byte stream into blocks of at most kMax data symbols (negotiated minimum of options and peer hello, default 64). DATA symbols are sent immediately as they fill W bytes. A block closes when kMax symbols exist, after `BlockFlushMs` (default 10 ms, range 1..50), or at write completion. Closing determines k, sends BLOCK, and emits r repair rows. A block with at least one full symbol uses the flow's fixed W; if it is the direction's final block and still open, completion appends any pending partial bytes as its last DATA symbol with `dataLen < W` (FIN.LastDataLen confirms the length), yielding k>=2. When the timer expires with no open block and only pending partial bytes, or when completion ends the direction with no open block and only pending partial bytes, those bytes are emitted as a self-contained single-symbol block (k=1) with block-local W equal to the pending length and `dataLen == W`; the FIN.LastDataLen also equals W. Every closed k=1 block thus has a full-W sole symbol that can be delivered or parity-recovered without waiting for FIN or a later block. An entirely empty direction sends the empty-FIN sentinel instead of a block.
- Repair count for each closed block is the smallest `r` in `[0, min(maxParityR, floor(maxOverheadRatio*k), 255-k)]` with `P(Binomial(k+r, p) > r) <= TargetResidual`, where p is the current loss estimate. For k<4 with p>0 it is capped at 1 and relies on HARQ/retransmission. Defaults: `TargetResidual=0.002`, `MaxOverheadRatio=1.25`, so k=64 gives r=10 at p=5% and r=70 at p=40% (with parity loss included in the binomial tail).
- Loss estimator (`FecLossEstimator`): up to 64 recent block observations, upper bound of a 95% Wilson score interval (z=1.96), and a burst guard armed at >=20% per-block loss that decays with elapsed time (`0.85 ** (elapsedMs / 250)`), clamped to 0.6; production initial probability is 0. `Age` clears the Wilson window and `HasSample` after 1000 ms with no observation while burst guard keeps decaying; fresh clean observations then estimate zero. Each block is sampled at most once against its initial transmission (`k + initialParity`), using raw pre-decode counts from a fresh settled live entry or a completed raw entry: loss = `(k + initialParity - rawData - min(rawInitialParity, initialParity)) / (k + initialParity)`. Live entries set missing-mask/HARQ state only under the causal/fresh checks above; raw parity bits are tracked even after decode so early parity cannot inflate loss.
- REPORT_V2 live missing-bit entries act as NACKs, but only fresh echoed feedback is actionable: completion (`blockId < cumBlockId` or a fully decoded mask) releases a block at any time; live loss sampling and HARQ require settled time `now >= closeTime + feedbackRoundTrip` and an echo at or after the block close event and latest HARQ parity event. After a HARQ round, the next round waits until `now >= NextHarqAtMs = roundTime + feedbackRoundTrip`. Each actionable round emits at most 16 extra rows; all initial and HARQ rows for a block share the hard budget `B(k) = min(rMax, floor(maxOverheadRatio * k), 255 - k)`; when `k < 4` and that base is positive, the budget is raised to `min(rMax, max(base, min(8, 255 - k)))` (defaults: `B(64) = 80`, `B(1) = 8`). If no parity budget remains, HARQ stops and deadline-driven direct retransmission of missing DATA is the fallback: initial deadline `max(close + clamp(4 * RTT, 150 ms, 2000 ms), settledAtMs)`, up to six backed-off rounds, never due before settled or while a HARQ feedback gate is pending, and only after settled feedback supplies the missing mask. Send credit remains gated by `sentBytes - REPORT.deliveredBytes <= FlowWindowBytes` and the shared connection credit pool; the adapter rewrites delivered bytes to bytes actually consumed by `ReadAsync` and emits a credit-only REPORT_V2 through `SendCreditReport` when consumption advances.
- Send credit is gated by `sentBytes - REPORT.deliveredBytes <= FlowWindowBytes` and by a connection-wide credit pool. The adapter rewrites REPORT delivered bytes to bytes actually consumed by `ReadAsync`, and emits a credit-only REPORT once consumption advances and no pending block report would otherwise release the peer.

### 6.3 Receiver delivery and reports

- Blocks are tracked only within the receive window: `maxBlocksAhead = min(options.MaxBlocksAhead, FlowWindowBytes / (kMax * maxSymbolBytes) + 2)`. Each receiver's retained block buffers are charged **before** allocation (including DATA arrays, length arrays, lazily grown parity capacity and metadata) to both its per-flow budget `min(FlowWindowBytes, ConnectionWindowBytes)` and a shared per-connection receive ledger of `ConnectionWindowBytes`; the sum across all flows on a connection never exceeds the connection window. Out-of-order block allocations keep enough headroom for the full worst-case allocation of the block at the delivery cursor — `(kMax + rMax) * maxSymbolBytes + kMax * sizeof(ushort) + rMax * sizeof(int)` bytes, covering all DATA slots plus full parity capacity and metadata — so later blocks cannot pin the whole ledger while the leading block waits for recovery. Excess is dropped and counted (`MemoryDrops`), not allocated; releasing or disposing a flow returns its retained bytes to the ledger. Out-of-window and duplicate symbols drop/count.
- A block becomes deliverable when all k DATA symbols are present directly or reconstructed from enough distinct parity rows. For k>=2 the last data symbol is delivered with length `FIN.LastDataLen` only after FIN confirms the block; a final symbol recovered from parity waits for FIN. Every closed k=1 block has exactly one W-byte sole symbol (timer-flushed partial or lone final short block-local W), so once present or parity-recovered it is delivered without waiting for FIN or a later block. Non-final direct symbols must have length W; short non-final symbols are never zero-filled into delivered data. Blocks are delivered strictly in blockId order; a later block is never delivered ahead of a gap. The data callback returns false for temporary backpressure; the receiver then retains the block, stops advancing its delivery cursor and retries from `Tick`, never double-delivering accepted bytes and never releasing the block's ledger charge. EOF is signaled once after the final block and FIN, or once on an empty-FIN for an empty direction.
- Every `ReportIntervalMs` (default 20 ms, range 5..100), on a needed-report path no faster than 5 ms, and once at EOF when the direction had any coded block, the receiver sends REPORT with cumulative delivered bytes/block cursor and up to 64 entries. A REPORT with the updated `cumBlockId` is also emitted when blocks have been delivered to the adapter queue but no candidate blocks remain pending and application consumption has not advanced; this acknowledges delivery to the sender so it stops direct retransmission while the application is backpressured. An empty direction sends no final REPORT. A final report is emitted at most once; duplicate empty FIN is a protocol violation.
- **REPORT_V2 wire/runtime notes:** Runtime reports use `0x07` with up to 64 live entries plus up to 64 completed raw entries; the live `decodedDataMask` (delivery/decode state) is separate from the raw wire DATA mask used for loss counts. RAW parity bits track initial parity received even after a block was already decoded, so parity symbols arriving early do not inflate estimated loss. The report echoes the last SYNC timestamp. Credit-only reports use `SendCreditReport` and still cause the adapter to rewrite `deliveredBytes` to application-consumed bytes. Malformed counts, lengths, or nonzero reserved fields fail validation and the flow never interprets them as loss.
- Report candidate blocks include every block at/above the cursor with any data, parity or learned k. EOF with a non-final missing gap fails instead of delivering zero bytes. Data after EOF or duplicate/conflicting metadata is rejected/fatal.

## 7. Flow control, memory and lifecycle

- Application credit: per-flow per-direction window `FlowWindowBytes` (default 32 MiB, range 1..64 MiB); shared per-connection pool `ConnectionWindowBytes` (default 64 MiB, >= flow window, <=256 MiB). A writer blocks while either credit is exhausted and never writes ahead beyond it; tiny connection-credit fragments smaller than one chunk are returned rather than creating undersized blocks. Server config validation requires `MaxConcurrentSessions * fec.connectionWindowBytes <= ReceiveWindowBudgetBytes`; the client requires its FEC connection window <= the 256 MiB receive budget.
- Before copying a delivered chunk, the adapter reserves its payload plus per-chunk overhead (`ReceivedChunkOverheadBytes = 32`) from the same shared `FecReceiveCredit` connection ledger used by retained blocks, and enforces the per-flow buffer limit `FlowWindowBytes + symbolBytes + 64 KiB`. The reservation is released proportionally as `ReadAsync` consumes payload bytes, with the chunk overhead released when the last byte of that chunk is consumed, or when the flow fails/finishes/disposes and drops unread chunks. If the shared ledger cannot currently grant the reservation, the callback returns false (delivery backpressure rather than allocation or flow failure); the receiver keeps the block charged to the ledger and retries on its 5 ms tick once the application frees credit. A receiver disposal is serialized under the same gate as datagram intake and is idempotent, returning all block and queued-chunk credit.
- Adapter queues are bounded: 2048 buffered outbound datagram buffers in a FIFO, 2048 buffered control items, 256 urgent report items, plus 512 MsQuic datagram permits and 2048 control slots. Overflow fails the flow closed (IOException/FailAsync) rather than growing without bound. Kernel callbacks under `_sendGate`/`_receiveGate` never block or wait on semaphores: they copy/enqueue encoded outputs in order, while separate datagram, control and urgent-report pumps wait for permits/slots and await MsQuic sends outside kernel locks. Urgent reports bypass datagram backlog. Outbound datagrams use pooled buffers returned after MsQuic copies them. Parity repair jobs are snapshotted under the sender lock and GF-encoded/enqueued by the adapter outside `_sendGate`; deferred SYNC is emitted only after all pending repair jobs complete. Partial-block timer flushing runs on its normal `BlockFlushMs` cadence (no streaming deferral). `SendAsync`/completion capture the output sequence under the gates and await started output only at the bounded 256-datagram high-water mark or at completion, never under kernel locks. Control frames remain reliable on the QUIC control stream.
- Kernel sender buffers retain unacknowledged blocks until reports or abort; credit limits bound them per flow and per connection. On the receive side, blocks and queued chunks share the connection ledger, so the sum of every flow's retained block allocations, parity arrays and queued chunk payloads plus per-chunk overhead never exceeds `ConnectionWindowBytes`; each flow's block budget and queued-chunk limit are additional per-flow caps. The adapter reports the exit/failure path as IOException, increments the server's exit I/O error counter, and never converts failures (peer ABORT, malformed control/datagram, RESET, local send error, receive protocol violation) into clean EOF.
- Graceful close: a side that has completed sending, has no unacked blocks, no outstanding datagrams, an empty control queue, receiver EOF and no pending final report completes writes on the control stream, then waits boundedly (default timeout `clamp(8 * SRT, 1500 ms, 3000 ms)`) for the peer's control EOF before finalizing. Timeout or failure aborts the flow. A peer control-stream EOF is accepted once its valid FIN frame has been received, even if datagrams are still being delivered; completion still waits for receiver EOF. Local client abort uses `0x2001`; exit I/O failure uses `0x2002`; malformed flow protocol uses `0x2003`; connection admission/capability failures use existing connection close codes `0x1001`/`0x1003`.

## 8. Configuration and CLI

The profile is **off by default** (`quicStream.fec.enabled=false`; programmatic `QuicFecOptions.Enabled=false`). When disabled, the listener does not offer the new ALPN and client behaviour is unchanged. Enabled clients require `quicStream.enableDatagrams=true` at config load and runtime; enabled servers require `fec.enabled=true` with `enableDatagrams` effectively on. `fec.tcpFec` defaults true and `fec.udpFec` defaults false: `fec.udpFec=true` (or `--quic-fec-udp`) and `fec.tcpFec=false` (or `--no-quic-fec-tcp`) are recognized and rejected at validation (`NotSupportedException`; CLI `cli.quic_fec_config_invalid`, ServerHost `host.quic_stream_options_invalid`) because only the TCP CDRL path is implemented and UDP CDF is unavailable.

Minimal enablement fragments (add them to an existing valid client or server document; all required fields still apply):

Client:

```json
"quicStream": {
  "enableDatagrams": true,
  "fec": { "enabled": true }
}
```

Server (inside the existing `quicStream` object):

```json
"fec": { "enabled": true }
```

The server schema has no `enableDatagrams` field: an FEC-enabled server enables DATAGRAM for its listener itself. `fec.allowPlainFallback` is client-only. Desktop does not wire QUIC-FEC/1.

| Config key (`quicStream.fec.*`) | CLI | Default | Range / notes |
|---|---|---|---|
| `enabled` | `--quic-fec` / `--no-quic-fec` | false | Explicit opt-in; no in-band upgrade. |
| `tcpFec` | `--quic-fec-tcp` / `--no-quic-fec-tcp` | true | Must stay true; false is rejected at validation. |
| `udpFec` | `--quic-fec-udp` / `--no-quic-fec-udp` | false | Must stay false; true is rejected because UDP CDF is not implemented. |
| `maxBlockK` | `--quic-fec-block-k` | 64 | 8..64 |
| `maxParityR` | `--quic-fec-parity-r` | 96 | 0..96 |
| `maxSymbolBytes` | `--quic-fec-symbol-bytes` | 1400 | 64..1400 |
| `blockFlushMs` | `--quic-fec-block-flush-ms` | 10 | 1..50 |
| `targetResidual` | `--quic-fec-target-residual` | 0.002 | 0.0001..0.05 |
| `maxOverheadRatio` | `--quic-fec-max-overhead-ratio` | 1.25 | 0..1.5 |
| `reportIntervalMs` | `--quic-fec-report-interval-ms` | 20 | 5..100 |
| `harqEnabled` | `--quic-fec-harq` / `--no-quic-fec-harq` | true | Feedback parity. |
| `directRetransmitEnabled` | `--quic-fec-direct-retransmit` / `--no-quic-fec-direct-retransmit` | true | Deadline DATA retransmission. |
| `flowWindowBytes` | `--quic-fec-flow-window-bytes` | 33554432 | 1..64 MiB |
| `connectionWindowBytes` | `--quic-fec-connection-window-bytes` | 67108864 | >= flow window, <=256 MiB; server sessions×window must fit receive budget. |
| `maxBlocksAhead` | `--quic-fec-max-blocks-ahead` | 512 | 1..512 |
| `allowPlainFallback` | `--quic-fec-allow-plain-fallback` / `--no-quic-fec-allow-plain-fallback` | false | Only on ALPN `0x178` before bearer. |

`check-config` and `run` print the effective `quic-fec: ...` line after the carrier line, including CLI overrides. Conflicting/double tuning flags or out-of-range values fail the CLI with a usage error; invalid config or unsupported TCP/UDP switches emit `cli.quic_fec_config_invalid` at `$.quicStream.fec`.

## 9. Failure modes and security limits

- Malformed DATAGRAM headers, blockK above the negotiated limit, short non-final DATA, mask bits outside k, conflicting k, duplicate FIN/BLOCK, bad control frame lengths/types, oversized control prefixes and bad REPORT shapes are rejected without out-of-bounds access or pump crashes. Protocol violations fail the affected flow; the flow adapter completes pending and subsequent reads with IOException.
- The sender aborts rather than silently dropping bytes when a block cannot be recovered; an ABORT or stream reset fails the peer flow. Connection-level failures drop all flows without replaying application bytes on another connection.
- FEC/ARQ symbols still travel as QUIC DATAGRAM and count toward QUIC loss detection/congestion response (they are ACK-eliciting). FEC repairs receiver loss but does not hide loss from MsQuic's congestion controller; CUBIC collapse remains the top throughput risk. No Brutal/fixed-rate workaround is part of this profile.
- Symbol payloads and control frames are only accepted inside an authenticated, strict-certificate, ALPN-matched TLS 1.3 connection. Flow IDs and block state are per connection. Memory is bounded by the negotiation, receive windows and queues above; CPU is bounded by k/r/W limits and queue capacities. A malicious peer can still force abort/timeout of its own flows within these bounds; no anti-amplification claim is made beyond QUIC admission and the existing configuration budgets.

## 10. Evidence and open work

- Current verification at reviewed tip `7a688e67` (round 6 PASS, before the merge into main `e4ee22e6`; no sealed A1 benchmark): targeted build 0 warnings/0 errors; `QuicStreams.Tests` 98/98 passed in 3/3 runs; `QuicFec.Tests` 67/67; `QuicFecControlQueueTests` 4/4; `Config.Tests` 314/314; `QuicLook.Tests` 58/58. The review noted a rare load-sensitive failure in a filtered 10-run slow-consumer stress batch as a residual test-stability follow-up. Pure kernel tests cover GF/Cauchy codecs, wire codecs, hello negotiation, redundancy tables, CDRL/HARQ loopback and adversarial receiver cases; real MsQuic FEC loopback tests cover clean echo, empty half-close, slow-consumer backpressure, asymmetric capability minima, 3 MiB multi-window echo, shared connection credit, directional loss recovery, raw wrong-bearer ordering, capability mismatch, UDP fail-closed, peer ABORT/malformed control failure, early DATAGRAM-negotiation refusal and FIN retry after a cancelled completion. Native tests require an app-local MsQuic 2.6.5 runtime. This evidence is pre-merge and is not a full merged-tree local run. After the platform merge, main `fb2a1bd` run `52694720319` passed 9 of 10 jobs, but the macOS native `osx-x64` leg failed 2 of 98 `QuicStreams.Tests` (`Fec_recovers_bulk_echo_under_real_directional_packet_loss` and `Fec_bulk_echo_larger_than_flow_window_waits_for_reports_and_preserves_bytes`). On current main `650bcc98`, CI run `52740443952` passed all eleven jobs; its `osx-x64` leg passed `QuicStreams.Tests` 104/104 (including both previously failing FEC tests), `CLI.Tests` 134/134 and the selected ServerHost native group 4/4 with no skips. No full local merged-tree suite snapshot is claimed; see [Status and limits](status.md). **P6 HARQ successor (2026-12-30, branch `v1/agent/p6-fec-harq`, not a benchmark claim):** after proving unbounded parity on stale 5 ms reports, the sender was changed to settled-feedback, round-gated, hard-budgeted HARQ with deferred direct retries and uncontaminated loss sampling. Local evidence: `QuicFec.Tests` 79/79 (72 existing + 7 new deterministic tests, including a 6000 ms SRTT direct-retry gate regression and a no-retransmission-before-settled-mask regression), native `QuicFecLoopbackTests` 18/18, solution Release build 0 warnings/0 errors. The deterministic virtual-RTT 120 ms / 5% loss / 120-block harness (kernel only, loopback, not host A1) reduced repair symbols from 11,226 (8,640 initial + 2,586 HARQ, max 96/block) to 1,326 (1,283 initial + 43 HARQ, max 26/block), coded DATAGRAM wire/app from 2.497x to 1.189x, and emitted datagrams from 18,906 to 9,006 while delivering the same 10,752,000 bytes exactly. See the P6 HARQ root-cause report for scope and limits.
- P6b candidate evidence (branch `v1/agent/p6b-fec`, pending lead review, no A1 benchmark): Release `QuicFec.Tests` 96/96 passed (deterministic 0/5/10% loss, RTT 60/120/230 ms, 0/5% control-loss feedback simulations, echo-zero rejection, causal pre-close SYNC rejection, completed raw sample drain across EOF >64, shadow queue pruning, Wilson window aging, explicit target-miss, deferred repair encoding outside the sender, and legacy capability rejection); native `QuicStreams.Tests` 106/106 passed with the app-local MsQuic 2.6.5 OpenSSL runtime, including a paused-datagram-pump test proving bounded output queues and independent control/report drain plus both UDP-FEC/TCP-FEC suites; `Config.Tests`, `Cli.Tests` and `ServerHost.Tests` passed (ServerHost 126 passed/29 skipped of 155). These are loopback/unit evidence, not host throughput claims; A1/benchmark evaluation awaits lead review of the exact candidate commit.
- Not yet done / limits: ARM64 AdvSimd runtime/hardware verification (path compiles, x64 host exercises AVX2/scalar only), cross-platform matrix run, M1 loss/throughput proof (including BBR/CUBIC interaction), P6b benchmark/A1 fairness comparison against upstream Tsubasa/VLESS/Hysteria2, and UDP CDF follow-up on branches that contain it. No performance claim should be inferred from loopback tests.
