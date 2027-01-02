# FastTCP raw product FairBench runner

`fasttcp-raw.product.linux-arm64.runner.json` is a concrete FairBench proxy runner for the real Lingran product raw stack:

```
FairBench host process
  SOCKS5 client ──host veth frc-h/frc-c (10.99.0.1 <-> 10.99.0.2, unshaped)──> product CLI lingran (lfrawc namespace, 127.0.0.1:{socksPort}, DNAT from 10.99.0.2)
  product CLI ──raw TUN t2tun (10.77.0.1)──> tc netem frvc (RTT/2, rate, limit, forward loss) ──> frvs netem (RTT/2, rate, limit, reverse loss only if --reverse-loss-pct > 0) ──> product ServerHost (lfraws namespace)
  product ServerHost ──TcpExit──> host veth frs-h/frs-s (10.98.0.1 <-> 10.98.0.2, unshaped)──> FairBench TCP target listener on 10.98.0.1:{targetPort}
  product CLI cover HTTPS bootstrap ──cover.example -> 10.88.0.2 via /etc/netns/lfrawc/hosts; frvc SNAT for cover port only to 10.77.0.1 (token IP binding); cover listener 10.88.0.2:{coverPort} in lfraws
```

The same FairBench process therefore drives the same application payload, 64 KiB chunking, 32 MiB payload + 8 MiB warmup, SOCKS5 entry, TCP exit target, SHA-256/byte validation, goodput, chunk-latency and CPU accounting as for the Tsubasa, T1 and Xray `tcp-netem` arms. The runner uses product `product/cli/lingran` and `product/server/Lingran.ServerHost` (StreamCoreV1 + FastTCP raw, TLS backend portable, protocol profile `lossyWan`) with the generated server/client JSON configs written into each run directory.

## Shaping and lifecycle

- The concrete runner requires **FairBench `--transport-shape none`**; its `shaping` block declares `owner=runner, kind=tc-netem, shaped=true`, with kernel softirq/qdisc CPU explicitly excluded and listed as a limitation. Combining it with FairBench's own shaper or tcp-netem is rejected by `RunnerShapingValidation`.
- `setup` and `cleanup` call `{upstreamDir}/Lingran.FastTcp.Experiment raw-fairbench-net` (C# helper, `tests/Lingran.FastTcp.Experiment/RawFairBenchRunner.cs`). It creates two dedicated namespaces `lfrawc`/`lfraws`, TUN `t2tun` in both, raw veth pair `frvc`/`frvs` with addresses 10.88.0.1/30 and 10.88.0.2/30, routes, sysctls, the two host access veth pairs, tc netem, cover SNAT, SOCKS DNAT and `/etc/netns/lfrawc/hosts`. It writes `raw-topology.txt` and an ownership marker in the FairBench run directory.
- Setup fails closed if `lfrawc`, `lfraws`, `frc-h`, `frs-h` or `/etc/netns/lfrawc` already exist; it never deletes or overwrites a pre-existing object. Cleanup only deletes those fixed runner-owned objects after reading its marker, verifies they are gone, then removes the marker. It never touches `/home/ubuntu` or any other namespace.
- The runner expects `/usr/sbin/ip` (iproute2) and root (the window script runs FairBench under `sudo -n`). Missing prerequisites fail at setup before server/client launch.

## Invocation

Assumes the package root `$ROOT` contains `Lingran.FastTcp.Experiment`, `product/cli`, `product/server`, `fairbench/` and `runners/`:

```bash
sudo -n env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt "$ROOT/fairbench/Lingran.FairBench" run \
  --arm proxy --transport-shape none \
  --runner "$ROOT/runners/fasttcp-raw.product.linux-arm64.runner.json" \
  --upstream-dir "$ROOT" \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 20 --loss-pct 1 --mbps 100 --queue-kib 1024 --timeout-seconds 100 \
  --run-dir "$ROOT/tmp/fair/runs/w4-raw-rtt20-loss1-r1" \
  --out "$ROOT/results/w4-raw-rtt20-loss1-r1.json"
```

`SSL_CERT_FILE` in the outer environment is inherited by the client process and lets the product CLI's built-in bootstrap HTTPS handler trust the run-scoped FairBench root CA without modifying the system trust store; the runner also sets `SSL_CERT_FILE={runDir}/fixtures/root.pem` explicitly in the client environment. Product raw TLS uses the CLI `--trust-root {runDir}/fixtures/root.pem` argument.

The two constant `LINGRAN_FB_BOOTSTRAP_KEY` and `LINGRAN_FB_RAW_KEY` values in the runner JSON are public, deterministic lab-only test keys (base64 of 32 ASCII bytes), not credentials. All bearer tokens, PKI keys and bootstrap tokens are generated per run by FairBench or ServerHost in the run directory and stay outside git.

## What the report proves and what differs from FairBench tcp-netem

Same as the tcp-netem arms: FairBench's own SOCKS5 byte sender/reader, 64 KiB chunk cadence, 32 MiB payload, 8 MiB warmup, exact bytes/SHA-256 check, goodput, chunk p95 latency, process CPU accounting delta and validity gate.

Differences that must be stated when comparing:

1. **Entry/exit topology**: competitor arms run an in-process proxy inside FairBench's single tcp-netem namespace; the raw arm runs separate product CLI and ServerHost processes in two dedicated namespaces, reached across two extra unshaped host veth pairs (SOCKS ingress and TcpExit target). The raw carrier is therefore the real product raw packet path, not an in-process shim, but the process/hop layout is not identical.
2. **Shaping scope**: FairBench tcp-netem filters by proxy port on loopback, so only tunnel packets are shaped; the raw runner shapes the raw veth egress (all traffic between lfrawc/lfraws, including the cover HTTPS bootstrap request). Bootstrap happens before measured warmup and per-flow bootstrap is complete before the measured flow, but its packets are still counted by netem.
3. **CPU attribution**: runner CPU totals are FairBench's process deltas for the launched product CLI and ServerHost processes (`/usr/sbin/ip` execs the product binary in place) plus the host benchmark process; tc/netem/veth softirq CPU is excluded, as declared in `runnerShaping.kernelSoftirqCpuExcluded=true`. The competitor arms include their in-process proxy and endpoint CPU in FairBench totals. `upstream.serverExeSha256`/`clientExeSha256` hash `/usr/sbin/ip`, not the product binary; take product binary hashes from `package-info.json`.
4. **Failure signaling**: a successful FairBench result requires valid=true, bytesExact=true and sha256Match=true. Product raw acceptance (bootstrap/runtime/tunnel accepted, StreamCore session count, flowsOpened) is additionally evidenced by server/client logs and by the separate product-raw-matrix gate (4 flows, shared single session, streamcore session snapshots=1 on both sides), which the raw FairBench run (one flow per run) does not replace.
5. **Kernel netem randomness**: loss uses the kernel PRNG and is not seed-controlled; the seed controls only payload bytes.

## Local validation already performed (before A1)

- `Lingran.FairBench.Tests.RawProductRunnerTests` loads the runner JSON with `RunnerSpec.Load`, validates the runner-owned shaping declaration (and rejection when combined with FairBench shaping), checks namespace launcher args, ready logs, env and setup/cleanup commands and the embedded config placeholders.
- `Lingran.Config.Tests.RawProductFairBenchConfigTests` substitutes the run placeholders, parses both embedded configs with `ConfigCodec`, and asserts StreamCoreV1 + portable TLS + raw TUN/lossyWan client config with T1 fallback disabled.
- `Lingran.FastTcp.Experiment product-raw-selftest` passes. Actual Linux TUN/netns execution still requires the first A1 smoke run; treat the runner as prepared-not-yet-run until that smoke passes.

## Fallback protocol: interleaved product-raw-matrix anchors

If the concrete FairBench runner cannot complete its A1 smoke (for example an environment prerequisite fails), fall back to the already verified `product-raw-matrix` anchor in the same exclusive window. Run one-flow 32+8 MiB raw cells with `--bytes-mib 32 --warmup-mib 8 --flows 1 --timeout-seconds 100 --queue-kib 1024 --link-mbps 100 --seed <rep>`, and interleave them by seed with the three FairBench tcp-netem arms in the same window and order rotation. Report the raw anchor as an **independent metric** (direct product raw API, no SOCKS entry, wire-observed server read timing/p95, separate process set), never as a FairBench-identical result. Keep the 4-flow shared-session runs from window 1 as the product acceptance gate. Do not compare runs from different windows; if time runs out, stop at a seed boundary and record partial results.

## 1%/120 ms outlier retest design

- Predeclare 5 seeds (1..5) for the 1% loss / 120 ms RTT cell for all four arms: raw runner, Tsubasa v314.72, T1 from origin/main e1c2beda, Xray v26.12.31. Seeds 1..3 are in the main interleaved matrix; seeds 4..5 are appended if the window guard allows, otherwise scheduled for the next exclusive window.
- Primary statistic is the median of all valid runs (5 when complete). Report every run; never drop an outlier because of its value. A valid slow run stays in the analysis; explain it only with evidence (e.g. CPU/queue/qdisc counters if available).
- Only invalid runs (valid=false, bytes/SHA mismatch, timeout, setup/cleanup failure) may be replaced, using fixed replacement seeds 101..105 for that exact arm/cell; report original and replacement results.
- The window-3 Xray r3 value (42.38 Mbps / p95 1549.5 ms) is retained in the historical report; window 4 compares Xray seeds 1..5 afresh against the same-window raw, Tsubasa and T1-main arms.

## Window9 result summary (2027-01-02, full-v8 / 17dab220)

- 56/56 runs valid/exact/SHA: 4 cells {1,5}% x RTT {20,120} ms x raw/Tsubasa fakeTCP/T1main/Xray x seeds1..3 plus 1%/120 ms seeds4..5.
- Official 3-rep medians (goodput Mbps / p95 ms / total CPU s/GiB):
  - 1%/20: raw 64.63/566.2/286.2; Tsubasa 70.08/1116.7/64.5; T1main 73.60/739.6/74.0; Xray 73.30/706.1/25.1.
  - 5%/20: raw 72.70/493.0/294.8; Tsubasa 67.16/1137.1/59.5; T1main 70.25/758.1/56.0; Xray 71.49/738.4/18.0.
  - 5%/120: raw 51.58/988.5/233.2; Tsubasa 59.05/2038.7/45.1; T1main 49.78/1684.0/28.0; Xray 56.50/1042.0/11.9.
  - 1%/120: raw 46.36/843.3/237.3; Tsubasa 62.01/1828.0/41.8; T1main 49.90/1370.0/32.0; Xray 61.84/1024.2/14.5.
- Raw runs: each diagnostic log shows one shared session ready, one mux-flow open request/opened, server accepted=1 and target-connect ok=1; no caller cancel/failure/retry. This FairBench raw runner runs one measured flow per run and its JSON has streamCore=null, so HARQ/flowWindowStalls counters are not collected here; the separate four-flow product-raw-matrix result (window1-v2) is the shared-session multi-flow gate and uses a different topology/metric source.
- Topology/CPU caveat: raw uses the real product CLI/ServerHost raw TUN path with runner-owned netem and separate processes; competitor arms use FairBench tcp-netem in-process proxies. Raw p95 is lowest in all four cells but goodput only leads in 5%/20 and raw CPU is highest; see docs/zh-CN/fasttcp-raw-fairbench-window9-2027-01-02.md for the full table and caveats.
