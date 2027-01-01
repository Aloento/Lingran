# StreamCore single-variable comparison plan (next experiments)

Status: **plan only, nothing in this file has been executed**. Branch `v1/agent/speed-streamcore-next` (base
`2beaf5b5`) has no A1, lossy-WAN, upstream Tsubasa or Hysteria2 measurement. The loopback numbers in
[README.md](README.md) are local functional/CPU samples on one development host and are **not** comparison evidence.
No value may be filled in until the corresponding log exists at a frozen commit.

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
