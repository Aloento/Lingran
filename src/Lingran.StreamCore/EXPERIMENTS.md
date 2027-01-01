# StreamCore single-variable comparison plan (next experiments)

Status: **the A1/upstream run sheet below is still unfilled (not executed)**. Local Windows WeakNetBench
screening on branch `v1/agent/speed-streamcore-r2` (base `origin/main` `d2fe45be`) is recorded in
[RATECONTROL.md](RATECONTROL.md); it is local regression/tuning evidence only, **not** A1, Linux product-stack,
Tsubasa or Hysteria2 comparison evidence. No run-sheet cell may be filled until the corresponding log exists at a
frozen commit. Loopback numbers in [README.md](README.md) are local functional/CPU samples on one host.

## Purpose

Produce gate-eligible, apples-to-apples evidence for StreamCoreV1 (`streamCoreV1` profile, ALPN
`ts1-streamcore/1`) against pinned upstream Tsubasa and Hysteria2 builds under controlled loss and RTT, with
pre-registered metrics: application goodput, CPU-s/GB, wire/app ratio and p95.

## Freeze and controls

- Candidate: one frozen commit SHA of Lingran (recorded before the first cell) built `-c Release`; no source
  edits between cells. References: upstream binaries built from pinned release tags/commit SHAs (record tag, SHA, `sha256sum`, `--version`);
  do not copy or translate upstream protocol source, and do not modify upstream source for a run.
- Same for every protocol: server and client OS/kernel, CPU model and pinning (1 vCPU each, no sibling load),
  NIC offload settings, payload generator (seeded random, SHA-256 verified), certificate key sizes, admission/auth
  path, one TCP exit flow, 1 GiB application bytes per direction, warm-up excluded, idle background host.
- Each protocol runs its intended transport (UDP). Record every non-default knob. Hysteria2/Tsubasa use their
  stock congestion control unless a cell is explicitly labelled otherwise. StreamCore uses default FEC/rate settings
  of `streamCoreV1` unless a cell explicitly compares `ioMode` (Linux batch vs managed).
- No real IPs, tokens, keys or payload captures are committed; logs live outside git and contain example/test
  addresses (RFC 5737 / `.test`) only.

## Network emulation

- Two hosts or network namespaces joined by a Linux forwarding middlebox with `tc netem` (or an equivalent
  pre-registered qdisc); base RTT is split `RTT/2` delay on each direction. Loss is applied on the forward
  (sender to receiver) direction only unless a cell is labelled bidirectional; every cell records the exact qdisc
  commands and a `tc -s qdisc show` dump.
- Before each cell, verify achieved RTT and loss with ICMP and a small UDP probe (not the measured flow).
- Wire bytes come from interface counters (or veth stats) only; no payload packet capture.

## Single-variable matrix

Baseline cell B0: loss 0%, RTT 20 ms, 1 stream, 1 GiB client to server.

| Cell | Variable changed | RTT (ms) | Loss % (forward) | Notes |
|---|---|---:|---:|---|
| B0 | baseline | 20 | 0 | single variable reference |
| A0 | RTT sweep base | 20 | 0 | equals B0 (record once, reuse label) |
| A1 | RTT | 120 | 0 | only RTT differs from B0 |
| A2 | RTT | 200 | 0 | only RTT differs from B0 |
| L0 | loss sweep base | 120 | 0 | equals A1 |
| L5 | loss | 120 | 5 | only loss differs from L0 |
| L10 | loss | 120 | 10 | only loss differs from L0 |
| L20 | loss | 120 | 20 | only loss differs from L0 |
| L40 | loss | 120 | 40 | only loss differs from L0 |
| G60 | gate check | 60 | 5 | pre-registered 1000 Mbps / 60 ms / 5% loss stress cell; only if lead freezes it |

Each cell runs candidate and both references with at least 5 repetitions, alternating protocol order between
repetitions. Report every repetition plus median and p95; only pre-registered warm-up runs may be discarded.
Optional second stage (not part of the single-variable matrix): loss x RTT cross cells only after the axes above are
signed off, because those change two variables at once.

## Metrics per repetition

- **Application goodput (Mbps)**: exact application bytes / wall time from first payload byte to last byte
  delivered and SHA-256 verified. Include full-close time separately, never inside goodput.
- **CPU-s/GB**: process CPU seconds (user + kernel) of client and server processes summed, divided by GiB of
  application bytes transferred; state whether harness CPU is excluded. Keep one accounting method for all protocols
  and record the counter source (`/proc/<pid>/stat`, `GetProcessTimes`, or cgroup `cpu.stat`).
- **wire/app**: L3 wire bytes in both directions from interface counters divided by application bytes; report
  forward and reverse wire bytes separately.
- **p95**: state the definition before the run. Default: p95 of per-64 KiB-chunk delivery latency measured with
  monotonic clocks on one host or PTP/NTP-synchronised hosts, plus p95 connection setup time. Never mix tail
  definitions between protocols or runs.
- **Recovery overhead**: StreamCore parity + HARQ + repair bytes and datagrams sent/received from
  `StreamCoreSessionStats`; for references use their own exported retransmission/packet counters and say which.
- **Correctness**: exact byte count and SHA-256 match, zero corrupt or truncated sessions, clean close, exit code 0,
  no unexpected warnings/errors in logs. Any correctness failure invalidates the repetition and is reported.

## Commands and environment capture

- Local StreamCore loopback (functional/CPU sample only, not gate evidence):
  `dotnet tests/Lingran.StreamCore.Bench/bin/Release/net11.0/Lingran.StreamCore.Bench.dll 384 256 1200 managed`
  with arguments `windowMiB transfersMiB rateMbps ioMode(managed|batch)`; `batch` needs Linux and uses sendmmsg/recvmmsg.
- Shaped-network runs use the same bench binary or the CLI/ServerHost `streamCoreV1` profile for host-path checks;
  the references use their normal upstream CLIs. Record `uname -a`, `nproc`, CPU model, `dotnet --info`, upstream
  versions, qdisc commands/dump, commit SHA and exact command lines with every run.
- This branch must not trigger A1, `workflow_dispatch` or PRs; A1 execution is lead-approved only after the
  candidate commit is frozen.

## Run sheet (fill only after execution)

| Cell | Protocol | RTT ms | Loss % | Goodput Mbps (median / p95) | wire/app | CPU-s/GB | p95 chunk ms | Repetitions | Status |
|---|---|---:|---:|---|---:|---:|---:|---:|---|
| B0 | StreamCoreV1 | 20 | 0 | not run | not run | not run | not run | 0 | not run |
| B0 | Tsubasa (pinned) | 20 | 0 | not run | not run | not run | not run | 0 | not run |
| B0 | Hysteria2 (pinned) | 20 | 0 | not run | not run | not run | not run | 0 | not run |
| A1 | StreamCoreV1 | 120 | 0 | not run | not run | not run | not run | 0 | not run |
| A1 | Tsubasa (pinned) | 120 | 0 | not run | not run | not run | not run | 0 | not run |
| A1 | Hysteria2 (pinned) | 120 | 0 | not run | not run | not run | not run | 0 | not run |
| A2 | StreamCoreV1 | 200 | 0 | not run | not run | not run | not run | 0 | not run |
| A2 | Tsubasa (pinned) | 200 | 0 | not run | not run | not run | not run | 0 | not run |
| A2 | Hysteria2 (pinned) | 200 | 0 | not run | not run | not run | not run | 0 | not run |
| L5 | StreamCoreV1 | 120 | 5 | not run | not run | not run | not run | 0 | not run |
| L5 | Tsubasa (pinned) | 120 | 5 | not run | not run | not run | not run | 0 | not run |
| L5 | Hysteria2 (pinned) | 120 | 5 | not run | not run | not run | not run | 0 | not run |
| L10 | StreamCoreV1 | 120 | 10 | not run | not run | not run | not run | 0 | not run |
| L10 | Tsubasa (pinned) | 120 | 10 | not run | not run | not run | not run | 0 | not run |
| L10 | Hysteria2 (pinned) | 120 | 10 | not run | not run | not run | not run | 0 | not run |
| L20 | StreamCoreV1 | 120 | 20 | not run | not run | not run | not run | 0 | not run |
| L20 | Tsubasa (pinned) | 120 | 20 | not run | not run | not run | not run | 0 | not run |
| L20 | Hysteria2 (pinned) | 120 | 20 | not run | not run | not run | not run | 0 | not run |
| L40 | StreamCoreV1 | 120 | 40 | not run | not run | not run | not run | 0 | not run |
| L40 | Tsubasa (pinned) | 120 | 40 | not run | not run | not run | not run | 0 | not run |
| L40 | Hysteria2 (pinned) | 120 | 40 | not run | not run | not run | not run | 0 | not run |
| G60 | StreamCoreV1 | 60 | 5 | not run | not run | not run | not run | 0 | not run |
| G60 | Tsubasa (pinned) | 60 | 5 | not run | not run | not run | not run | 0 | not run |
| G60 | Hysteria2 (pinned) | 60 | 5 | not run | not run | not run | not run | 0 | not run |

## Local carrier probe (not a comparison cell)

After the shared-listener outbound-queue change on `v1/agent/speed-streamcore-next`, a temporary uncommitted Windows
loopback echo probe (four concurrent raw-wire echo sessions, 6,000 echoes each, 1,012-byte payload, window 32,
warm-up excluded, client+server CPU in one process) measured an alternating four-pair A/B against base `2beaf5b5`:
baseline median 420.0 Mbps app / 93.28 CPU-s/GB / 33.94 MB process allocation per run; branch median 1004.8 Mbps
app / 76.23 CPU-s/GB / 44.29 MB allocation per run. All runs delivered 24,000 echoes with exact receive/send
counters and zero failures. Details and caveats are in [README.md](README.md). This is local loopback evidence for
the carrier queue only; it is not a shaped-network or reference comparison, fills no cell above, and must not be
used as A1, Tsubasa or Hysteria2 evidence. The probe binary was removed after measurement and is not required to
reproduce the unit/shared-socket tests.

No A1, host-path or shaped-network value is claimed until this sheet is filled from archived logs.

## Local weak-network harness and next experiments (non-A1, executed locally)

A clean-room in-process shaper now exists at `tests/Lingran.StreamCore.Bench/WeakNetBench.cs` and drives the real
public `StreamCoreDuplexSession`/`StreamCoreStream` path. It has been executed only on Windows .NET 11.0.1 for local
regression/tuning (see [RATECONTROL.md](RATECONTROL.md)); it is not A1, Tsubasa or Hysteria2 evidence and fills no
cell in the run sheet above.

- Local command: `dotnet tests/Lingran.StreamCore.Bench/bin/Release/net11.0/Lingran.StreamCore.Bench.dll --weaknet
  --mode fate|brutal|bbr --link-mbps 100 --rate-mbps 100 --rtt-ms <ms> --loss-pct <pct> --bytes-mib 32 --warmup-mib 8
  --runs 5 --timeout-seconds 20 --batch-io auto --json tmp/<label>.json`.
- The harness applies deterministic random loss, RTT/2 delay, serialization at the configured link rate, a bounded
  queue (default 1024 KiB) and SHA-256 verification. It exercises managed in-process transport; Linux
  sendmmsg/recvmmsg and the TLS 1.3/TS1Q/SOCKS5/TcpExit product path must be run separately on A1.
- Metrics exported per repetition: exact bytes/SHA, submit-window and steady goodput, p50/p95/max chunk latency,
  process CPU-s/GiB, allocation bytes/GiB, pacing/delivery/partial state, FEC recovered blocks, parity rows, queue
  drops, random loss, plus per-thread CPU (`threadCpuSeconds`) from `GetThreadTimes` keyed by thread description.
  CPU/alloc are process-wide including client, server, shaper and hashing; they are not single-process FairBench
  CPU counters. Submit-window goodput (`goodputMbps`) is the primary FairBench-style metric and includes
  write-ring/prequeue backlog. `steadyGoodputMbps` is the warm-up-read-boundary metric and can exceed link rate at
  high RTT/loss when bytes buffered before the boundary drain inside the window; do not use it alone as capacity.
  `--profile-no-hash` exists only to decompose SHA-256 cost (`sha256Skipped=true`) and must not be used for
  reported results. Round 2 uses the same harness to screen 29 single-variable cells (loss 0/1/5/10/20% at RTT
  20/120/200 ms for Fate; loss sweep at RTT 20 ms and RTT sweep at loss 0 for BBR/Brutal), 32 MiB payload, 8 MiB
  warm-up, plus 3-run anchors and high-RTT/high-loss cross checks; details and tables are in
  [RATECONTROL.md](RATECONTROL.md). All published local cells were valid exact-byte/SHA with zero queue drops
  except the two BBR zero-loss high-RTT cells (documented there as a known BBR/ARQ limitation).

### Next single-variable groups (must be run at a frozen commit)

1. **Loss sweep at fixed RTT 120 ms**: StreamCoreV1 `fate`, `brutal` (rate 100 Mbps), `bbr` (margin 0.04) at
   forward loss 0/5/10/20/40%, RTT 120 ms, link 100 Mbps, 1 GiB app bytes, 5 A1 reps (local round 2 already
   screened 0/1/5/10/20% at RTT 20 ms and selected 120/200 ms high-loss cells with 32 MiB payload; do not reuse
   those numbers here);
   Hysteria2 and pinned Tsubasa in the same order/alternation with stock congestion control. Measure app goodput
   (median/p95), CPU-s/GB (client+server or cgroup), L3 wire/app (both directions from interface counters), p95
   64-KiB-chunk delivery latency, completion/close correctness, FEC/repair overhead. This is the next decisive group
   for high-loss robustness (Fate vs BBR at 20-40%); no values are pre-filled.
2. **RTT sweep at 0% loss**: RTT 20/120/200 ms, same three modes, 1 GiB, 0% loss, 5 reps; measure the same
   metrics. At 200 ms, watch whether BBR's 200-500 ms delivery window and one-round probe remain bounded; expect
   Brutal to hold its configured rate and Fate/BBR to adapt. Also record CPU-s/GB to check the high CPU seen in the
   in-process harness is not a product-stack regression. Local round 2 saw BBR queue drops and slow HARQ tail at
   loss 0/RTT 120-200 ms with adaptive FEC choosing zero parity; treat that as an open BBR/ARQ risk to confirm on
   A1 rather than a completed result.
3. **Product-stack confirmation on A1 Linux**: after freezing this branch, run TLS 1.3/TS1Q/SOCKS5/TcpExit
   streamCoreV1 end-to-end at loss 0 and 5% with both `EnableLinuxBatchIo=true` (expected real Linux batch counters)
   and managed (`--batch-io off` equivalent) using the same payload generator and CLI/ServerHost config, 5 reps,
   plus tc netem qdisc dump and wire counters. This is required before claiming the gate against Hysteria2 (UDP)
   and VLESS/REALITY (TCP); Tsubasa is best-effort comparison only per lead direction.
4. **Local pre-screen before A1**: repeat the 100 Mbps/20 ms loss 0 and 5% cells with 5 runs each for all three
   modes and record steady/submit goodput, CPU-s/GiB, p95, queue drops, FEC parity; keep JSON outside git. No
   upstream results may be filled into this file until corresponding A1 logs exist at the frozen SHA.
5. **High-RTT/high-loss cross cells** (two variables, run after the two axes): RTT 120 and 200 ms at forward loss
   10 and 20% for all three modes, plus loss 40% at RTT 120 ms. Local screening at 32 MiB showed default Fate
   staying valid and non-collapsing after the round 2 fixes (for example loss 10/RTT 120 submit-window 51.26 Mbps,
   loss 20/RTT 200 36.05 Mbps) while BBR dropped queue packets at loss 0/high RTT and at loss 20/RTT 200; do not
   fill A1 cells from these local numbers.

### A1 StreamCoreV1 full-stack runtime API/config checks (prepared, not executed on A1)

Use only a frozen candidate SHA and example/.test/RFC5737 placeholders in committed configs; never put real
addresses, credentials or tokens in git. On the A1 host, before running any cell:

- Record `uname -a`, `nproc`, CPU model, `dotnet --info`, commit SHA, `tc -s qdisc show` (netem RTT/loss),
  interface counters, and sha256 of the built CLI/ServerHost. Confirm Linux `IoMode=batch` from session/bench
  stats when `EnableLinuxBatchIo=true` (the native sendmmsg/recvmmsg path must fall back cleanly if the ABI is absent).
- ServerHost: `Lingran.ServerHost check-config --config <server.json>` (add `--check-secrets` / secret-file root as
  required by the test setup, never echo secrets). Then `serve --config <server.json>` with an optional explicit
  `--streamcore-rate-control fate|brutal|bbr` (and `--streamcore-rate-mbps <n>` only for `brutal`). The server
  document must contain `quicStream.profile = "streamCoreV1"`; the listener must report ALPN `ts1-streamcore/1` and
  one StreamCore+TLS 1.3 session per proxied TCP flow. Projected keys map to
  `ServerHostOptions.StreamCoreRateControlMode` / `ServerHostOptions.StreamCoreBrutalRateMbps` and
  `StreamCoreTlsServerOptions.ProtocolConfig`; omitted flags keep Fate.
- Client: `lingran check-config --config <client.json> --check-secrets --trust-root <pem>` for a `streamCoreV1`
  profile, then `lingran run --config <client.json>` with the same optional `--streamcore-rate-control` /
  `--streamcore-rate-mbps` flags. Check-config must print `carrier: StreamCoreV1`, no QUIC-FEC lines, and never
  echo credentials. Flags are rejected for non-StreamCore profiles and `--streamcore-rate-mbps` is rejected unless
  control is `brutal` (covered by local CLI/ServerHost tests; re-run check-config on A1 before freezing logs).
- Runtime/accounting checks per run: exact app bytes and SHA-256 match; clean close/exit 0; StreamCore session
  stats expose `IoMode` and batch counters if available, `ControlState/Reason`, pacing/delivered rates, FEC recoveries,
  `ExtraRepairRowsSent`, `HarqRepairPacketsSent`, decode failures, request/queue drops; A1 wire bytes come from
  interface counters, CPU from cgroups or client+server process counters, and p95 from monotonic per-64-KiB chunk
  timestamps. JSON schema was not changed by the rate-control flags.
- Matrix: loss 0/5/10/20/40% at RTT 120 ms, RTT 20/120/200 ms at loss 0%, and the high-RTT/high-loss cross cells,
  at least 5 alternating repetitions for StreamCoreV1 vs pinned upstream Hysteria2/Tsubasa builds; record every
  repetition and raw logs outside git. Tsubasa UDP/fakeTCP is best-effort; gate comparison is against Hysteria2
  (UDP) and VLESS/REALITY (TCP) per lead direction, not claimed until A1 logs exist.
