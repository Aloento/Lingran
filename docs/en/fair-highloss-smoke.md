# High-loss and Gilbert–Elliott burst smoke (A1, 2027-01-02)

Single-repetition smoke measurements on A1 (Ubuntu 26.04 arm64, 4 vCPU, .NET 11.0.101) for high iid loss and a 5% average-burst Gilbert–Elliott (GE) channel. These are exploratory cliff-finding runs, **not** replacement 1%/5% promotion gates. Every shaped cell used a full product/upstream stack through the FairBench target, not the raw StreamCore engine.

Raw run JSON, logs and stage manifest are retained outside git (ignored tmp report directory; evidence archive 73,008 bytes, SHA-256 `eb562a26d59c29b6f934a240b417afcb169e34cc0ebf9150b6cac019b21c1f8d`). No upstream binaries or generated run JSON are committed.

## Measurement contract

- FairBench commit `1110c3b9cdd9ba4d51b935661c93018f35853817` (branch `v1/agent/fair-highloss`); product arm built from the same worktree at `e5dfbe80` (self-contained `linux-arm64` RuntimeIdentifier publishes of `cli` and `server`), with no product protocol or fallback-policy changes in this task.
- Shaped UDP arms (StreamCoreV1 and Hysteria2): 100 Mbps byte-serialized forward shaper, 1024 KiB queue, RTT/2 each way, iid forward loss 10% or 20% (reverse loss 0%), or GE 5% stationary loss with mean Bad burst 4 packets; all deterministic from seed 1. StreamCoreV1 ran explicitly with `--streamcore-rate-control fate` (Fate, `BrutalRateMbps=null`); Hysteria2 runner declares 100 Mbps up/down. Do not mix Fate rows with Brutal100 rows.
- Shaped TCP/TUN arms (T1 and Tsubasa full stack): Linux isolated netns with tc-netem loopback/dummy shaping, `--transport-shape tcp-netem`, RTT 20/120 ms, forward iid loss 10% or 20%. Kernel netem loss PRNG is not seed-controlled; kernel softirq CPU is excluded from process CPU totals. `wire/app` and `pps` are unavailable for these arms because netem counters are not collected by FairBench.
- Common workload: 24 MiB measured plus 8 MiB warmup (`--bytes-mib 32 --warmup-mib 8`), 64 KiB chunks, seed 1, timeout 90 s, `--steady-state --steady-state-skip-percent 10`. Every valid row is the only repetition (`r1`) at that profile; exact payload byte count and SHA-256 matched. No bidirectional loss rows were run.
- Official goodput = measured bytes divided by the interval from the first measured submit after warmup to final receive completion. Post-warmup goodput = measured bytes divided by the interval from warmup-boundary completion to final completion. Tail goodput drops the first floor(measured chunks × 10%) measured chunks. p50/p95/p99 are per-chunk completion latencies. CPU-s/GiB uses the official window and includes endpoint, shaper and harness processes (for netem rows, endpoints and harness only; kernel softirq excluded).
- External stacks: official Hysteria2 v2.14.1, Xray-core v26.12.31, Tsubasa v314.72 and Yamabiko v314.72 archives matched published checksums/digests. Tsubasa/Yamabiko archives matched `SHA256SUMS-314.72` (signature not independently cryptographically verified); Tsubasa is PolyForm Noncommercial 1.0.0 and used only as a local black-box benchmark. No upstream source was copied.

## What changed in FairBench

### Gilbert–Elliott burst loss

`Shaper` and `RunCommand` accept `--loss-ge-burst-mean <packets>`. It requires an active FairBench UDP shaper (StreamCore arm, or proxy arm with `--transport-shape udp`) and positive forward/reverse loss below 100%; it is rejected for direct, tcp-netem and runner-owned shaping. The two-state chain starts Good, transitions before each packet with Good→Bad probability `(loss/100) / (meanBurst × (1 − loss/100))` and Bad→Good probability `1 / meanBurst`, keeps Good never-loss and Bad always-loss, and preserves stationary loss and mean Bad-burst length. Same seed reproduces identical decisions. Shaper stats expose `lossModel`, GE probabilities, `lossBursts`, `maxLossBurstPackets`, `geBadAtStop` and lifetime counters; report config records `lossModel`, `lossGeBurstMeanPackets`, `lossDefinition` and shaper elapsed time.

### Wire/application and recovery observability

`transportMetrics` is added for UDP-shaper arms. Its scope is the whole shaper lifetime including handshake, warmup and reverse traffic, not just the official measured window. It reports forward/reverse wire bytes and packets in/out, total and measured application bytes, wire-to-application ratios (`wireToAppTotal`, `forwardWireToAppMeasured`, etc.), packet rates, random-loss packets, queue drops and send errors. UDP payload bytes exclude IP/UDP headers. `streamCoreRecovery` appears only for the raw `--arm streamcore` diagnostic and exposes peer FEC/HARQ counters (for example `BlocksRecoveredWithFec`, `HarqRedundantRepairs`, `ExtraRepairRowsSent`, duplicate packets and repair queue drops). Complete product proxy rows do not expose HARQ/parity/retrans counters unless a runner explicitly maps them.

### Automatic fallback boundary smoke

`HighLossFallbackSmokeTests` is a synthetic boundary test, not a lossy-network run. It forces UDP primary and then fake-TCP raw carrier `State`/`StartState` to `Unavailable` and verifies `ClientHostCompositeExit` walks tier 0 → 1 (FastTcpRaw) → 2 (TlsTcp) → `Unavailable` with `ActiveTier=-1`; new opens fail closed, each already-open flow is opened exactly once on its original carrier, and no flow is disposed by a tier switch. The audit found that the product composite switches only on carrier state change and has **no packet-loss or quality-threshold monitor/config**; high-loss StreamCore can remain `Connected` until transport failure. Adding a quality-trigger policy remains product work, outside this measurement-only task.

## A1 smoke matrix

### Build and staging

FairBench was published framework-dependent for `linux-arm64`; product was published self-contained for `linux-arm64` from the same commit. Verified binary SHA-256: FairBench.dll `ee6afbb1d5445f6549006a6036c82f7bef05366bfefc0577193a20d79cb0fabe`; product lingran.dll `6112b394b1b620de7601594b1e5761e51c104c70a00653ca51facb54878c9203` and Lingran.ServerHost.dll `7750feeb19aa84a219d3e7970647ffa591e4e6225285131cae8aa0bbcb006809`; Hysteria2 `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`; Xray `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673`. Runners were the committed Linux arm64 product, Hysteria2, T1, Tsubasa relay/full-stack templates, with stage-only paths/placeholders resolved. A1 was idle before the window, the smoke directory was owned by this task, and it was removed at cleanup with netns empty, loopback back to `noqueue`, no benchmark processes and 68 GB free.

### Unshaped baseline sanity

Each arm ran unshaped with 12 MiB measured plus 4 MiB warmup (`--bytes-mib 16 --warmup-mib 4`), 64 KiB chunks, seed 1, `--arm proxy --transport-shape none`.

| Arm | Unshaped goodput Mbps | p50 / p95 / p99 ms | CPU-s/GiB | Exact bytes and SHA-256 |
| :--- | ---: | :--- | ---: | :--- |
| Direct loopback | 2596.93 | 4.1 / 6.3 / 6.8 | 3.45 | true |
| StreamCoreV1 product (Fate) | 79.55 | 293.6 / 371.1 / 421.7 | 89.98 | true |
| Hysteria2 v2.14.1 (bandwidth 100) | 79.65 | 288.6 / 339.2 / 344.2 | 159.19 | true |
| T1/TLS-TCP product | 1460.48 | 15.5 / 23.9 / 24.9 | 14.30 | true |
| Xray v26.12.31 VLESS/REALITY | 2330.16 | 3.6 / 7.3 / 8.7 | 10.16 | true |

A stage-only Hysteria2 copy pointing the SOCKS port placeholder at `{proxyPort}` was required when no shaper was active (`{shaperClientPort}` is undefined with `--transport-shape none`); this is a template/configuration issue, not a product failure. The failed configuration log is kept with the raw evidence.

### Shaped results

Each row is official / post-warmup / tail Mbps; p50/p95/p99 ms; total CPU-s per GiB; lifetime wire/app ratio and forward input pps. 23 of 24 shaped cells were valid with exact bytes and SHA-256; the single failed cell is Xray VLESS/REALITY at 20 ms / 10% netem (see blocked arms).

| Full-stack arm | Profile | Official Mbps | Post-warmup Mbps | Tail Mbps | p50 / p95 / p99 ms | CPU-s/GiB | wire/app (total) | forward pps |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: |
| StreamCoreV1 product (Fate) | 20 ms / 10% iid | 78.95 | 93.44 | 92.69 | 388.7 / 458.6 / 472.8 | 194.53 | 1.177 | 5386 |
| StreamCoreV1 product (Fate) | 20 ms / 20% iid | 67.86 | 84.95 | 89.29 | 412.3 / 654.3 / 715.7 | 192.95 | 1.342 | 5263 |
| StreamCoreV1 product (Fate) | 120 ms / 10% iid | 69.82 | 83.98 | 88.60 | 557.1 / 701.0 / 761.9 | 175.28 | 1.191 | 4103 |
| StreamCoreV1 product (Fate) | 120 ms / 20% iid | 66.69 | 86.16 | 87.36 | 582.6 / 721.6 / 826.5 | 170.13 | 1.367 | 4544 |
| Hysteria2 v2.14.1 (bandwidth 100) | 20 ms / 10% iid | 86.08 | 98.66 | 100.86 | 340.1 / 410.5 / 424.8 | 202.17 | 1.161 | 7917 |
| Hysteria2 v2.14.1 (bandwidth 100) | 20 ms / 20% iid | 83.42 | 96.44 | 96.31 | 378.4 / 493.1 / 497.7 | 201.28 | 1.322 | 8628 |
| Hysteria2 v2.14.1 (bandwidth 100) | 120 ms / 10% iid | 70.05 | 94.28 | 95.88 | 726.1 / 914.6 / 930.1 | 184.01 | 1.189 | 6672 |
| Hysteria2 v2.14.1 (bandwidth 100) | 120 ms / 20% iid | 56.02 | 76.12 | 72.96 | 956.5 / 1238.5 / 1345.6 | 191.74 | 1.335 | 6283 |
| T1/TLS-TCP product | 20 ms / 10% iid | 61.17 | 77.49 | 75.32 | 734.9 / 830.4 / 1073.0 | 49.50 | n/a (netem) | n/a (netem) |
| T1/TLS-TCP product | 20 ms / 20% iid | 5.63 | 5.89 | 5.43 | 4220.8 / 17993.2 / 20173.5 | 72.12 | n/a (netem) | n/a (netem) |
| T1/TLS-TCP product | 120 ms / 10% iid | 20.93 | 33.94 | 35.79 | 2802.3 / 4280.3 / 4422.7 | 25.99 | n/a (netem) | n/a (netem) |
| T1/TLS-TCP product | 120 ms / 20% iid | 7.94 | 9.35 | 8.91 | 5850.6 / 8655.3 / 9447.5 | 34.85 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 UDP full stack | 20 ms / 10% iid | 66.12 | 89.70 | 90.81 | 958.8 / 1177.9 / 1303.2 | 56.91 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 UDP full stack | 20 ms / 20% iid | 60.59 | 84.01 | 83.22 | 1171.8 / 1411.8 / 1444.9 | 66.51 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 UDP full stack | 120 ms / 10% iid | 56.63 | 129.52 | 117.32 | 1566.9 / 2001.3 / 2195.7 | 40.70 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 UDP full stack | 120 ms / 20% iid | 52.99 | 96.52 | 91.66 | 1660.3 / 2050.7 / 2165.5 | 67.70 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 fakeTCP full stack | 20 ms / 10% iid | 62.22 | 85.18 | 84.35 | 1077.4 / 1273.6 / 1320.9 | 60.60 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 fakeTCP full stack | 20 ms / 20% iid | 60.58 | 82.53 | 82.69 | 1242.8 / 1518.6 / 1575.4 | 66.27 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 fakeTCP full stack | 120 ms / 10% iid | 55.85 | 131.27 | 118.89 | 1689.5 / 2075.7 / 2134.1 | 41.83 | n/a (netem) | n/a (netem) |
| Tsubasa v314.72 fakeTCP full stack | 120 ms / 20% iid | 51.45 | 96.15 | 86.98 | 1570.6 / 1818.3 / 1825.2 | 63.17 | n/a (netem) | n/a (netem) |
| StreamCoreV1 product (Fate) | 20 ms / GE 5% mean burst 4 | 75.91 | 91.67 | 91.43 | 404.6 / 480.2 / 534.1 | 192.94 | 1.113 | 4991 |
| StreamCoreV1 product (Fate) | 120 ms / GE 5% mean burst 4 | 71.11 | 89.16 | 90.22 | 623.7 / 838.8 / 953.5 | 164.73 | 1.127 | 4059 |
| Hysteria2 v2.14.1 (bandwidth 100) | 20 ms / GE 5% mean burst 4 | 86.62 | 96.98 | 98.52 | 339.0 / 406.0 / 420.1 | 201.59 | 1.083 | 7492 |
| Hysteria2 v2.14.1 (bandwidth 100) | 120 ms / GE 5% mean burst 4 | 76.97 | 96.58 | 96.81 | 566.6 / 720.1 / 841.2 | 189.84 | 1.092 | 6711 |

### Findings

- **T1/TLS-TCP is the only clear high-loss cliff.** At 20 ms RTT it drops from 61.17 Mbps at 10% iid loss to 5.63 Mbps at 20% (p95 17,993 ms vs 830 ms), and at 120 ms from 20.93 to 7.94 Mbps. Kernel tc shaping excludes softirq CPU, so this is already favorable CPU accounting for its row. StreamCoreV1 Fate and Hysteria2 retain 60+ Mbps official at 20% iid, and all four non-xray protocols finish exact bytes.
- **StreamCoreV1 Fate trails Hysteria2 on official goodput, but the gap is smaller in tail windows.** At 20 ms/10% iid StreamCoreV1 is 78.95 official vs 86.08 Mbps Hysteria2 (tail 92.69 vs 100.86); at 20 ms/20% 67.86 vs 83.42 official (tail 89.29 vs 96.31); at 120 ms/10% 69.82 vs 70.05 official (tail 88.60 vs 95.88); at 120 ms/20% 66.69 vs 56.02 official (tail 87.36 vs 72.96). StreamCoreV1's official-to-tail gap is the warmup backlog effect already documented in the steady-state audit; Hysteria2's 20/10 tail slightly exceeds 100 Mbps, consistent with shaper burst allowance, so do not read it as line-rate gain. These are single-run smoke observations, not statistically established crossover claims.
- **GE 5% mean burst 4 did not induce a cliff** for the two UDP-shaper arms at 20 or 120 ms: StreamCoreV1 75.91/71.11 Mbps official (tail 91.43/90.22) and Hysteria2 86.62/76.97 official (tail 98.52/96.81), all exact SHA. The shaper lifetime wire/app ratios were 1.113/1.127 for StreamCoreV1 and 1.083/1.092 for Hysteria2.
- **Tsubasa v314.72 full-stack UDP and fakeTCP both executed on A1 root with TUN and netem**, the first successful full-stack runs of those templates. Official goodput at 20 ms/10–20% is 66.12/60.59 Mbps UDP and 62.22/60.58 Mbps fakeTCP; at 120 ms 56.63/52.99 and 55.85/51.45 Mbps. **Caveat:** the 120 ms/10% post-warmup/tail values (129.52/117.32 UDP, 131.27/118.89 fakeTCP) exceed the 100 Mbps shaped link; this is consistent with TUN/stream/TCP exit buffering draining warmup backlog into the auxiliary window. The official-window values do not show that artifact, and no >100 Mbps capability is claimed. Tsubasa row CPU excludes kernel netem softirq CPU.
- **No raw StreamCore engine row is used as a full-stack comparison.** HARQ/FEC/recovery counters are visible only in the new raw-engine diagnostic field; complete product arms do not publish them, so parity/retransmission parity remains unmeasured for product stacks.

### Blocked arms and non-claims

- **Xray VLESS/REALITY** was valid unshaped (2330.16 Mbps) but failed at 20 ms/10% netem with `OperationCanceledException` waiting for the target; the client logged SOCKS accept but the server saw no inbound. The isolated tc-netem namespace has no external route/DNS for REALITY's public destination. This is an environment/topology blocker, not a protocol verdict; use the routed veth+NAT namespace recipe already in the FairBench README before retrying.
- **FastTCP product raw path** is not measured here: raw TUN traffic bypasses loopback port-based tc netem qdiscs, so the T1/Tsubasa netem setup is not valid same-field shaping for it. A veth/isolation topology and the T2 lab runner supplied by t2-fasttcp are required; no FastTCP speed or cliff claim is made.
- **No 15% loss profile, no bidirectional-loss profile and no warmup/bandwidth parameter sweep** were executed; 10% and 20% iid plus GE 5% burst-4 at 20/120 ms are the extent of this smoke. Results are one seed/one repetition, 100 Mbps/1024 KiB queue/64 KiB chunks/32 MiB total (24 MiB measured), and A1 arm64 only.

## Reproduction

Build the benchmark and publish/test it on Linux arm64, then run with committed example runners and verified external binaries staged outside git. Replace placeholders with stage paths and `<netem-address>` with an assigned non-loopback IPv4 of the isolated namespace. The `LINGRAN_FAIR_COMMIT` value is informational and must match the FairBench commit used for the publish.

```bash
# FairBench: build, tests, publish (run in repo root)
dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release
dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release
dotnet test tests/Lingran.TlsTcp.Tests/Lingran.TlsTcp.Tests.csproj -c Release --filter FullyQualifiedName~HighLossFallbackSmokeTests
dotnet publish tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release -r linux-arm64 --self-contained false -o <stage>/fairbench

# StreamCoreV1 product, iid loss (20 ms shown; use 120 ms and 10/20% as needed)
dotnet <stage>/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp \
  --runner runners/streamcore-v1.product.linux-arm64.platform.runner.json --upstream-dir product \
  --streamcore-rate-control fate --rtt-ms 20 --loss-pct 10 --mbps 100 --queue-kib 1024 \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --timeout-seconds 90 \
  --steady-state --steady-state-skip-percent 10 --label smoke-streamcore-20-10-r1 --out runs/smoke-streamcore-20-10-r1.json

# Same arm with GE 5% stationary loss, mean Bad burst 4 packets (20 ms shown)
dotnet <stage>/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp \
  --runner runners/streamcore-v1.product.linux-arm64.platform.runner.json --upstream-dir product \
  --streamcore-rate-control fate --rtt-ms 20 --loss-pct 5 --loss-ge-burst-mean 4 --mbps 100 --queue-kib 1024 \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --timeout-seconds 90 \
  --steady-state --steady-state-skip-percent 10 --label smoke-streamcore-ge5-b4-20-r1 --out runs/smoke-streamcore-ge5-b4-20-r1.json

# Hysteria2 runner uses the same UDP-shaper command shape; replace runner/upstream-dir pair:
# --runner runners/hysteria2.linux-arm64.runner.json --upstream-dir upstream (omit --streamcore-rate-control)

# T1 / Tsubasa full stack: root on Linux, no FairBench UDP shaper, tc-netem in isolated netns
sudo LINGRAN_FAIR_COMMIT=1110c3b9 dotnet <stage>/fairbench/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem --netem-address <netem-address> \
  --runner runners/t1.product.linux-arm64.runner.json --upstream-dir product \
  --rtt-ms 20 --loss-pct 10 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 \
  --chunk-kib 64 --seed 1 --timeout-seconds 90 --steady-state --steady-state-skip-percent 10 \
  --label smoke-t1-20-10-r1 --out runs/smoke-t1-20-10-r1.json
# Tsubasa: --runner runners/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json (or .faketcp)
#          --upstream-dir upstream
```

The unshaped baseline used `--transport-shape none`, `--arm proxy`, 16/4 MiB bytes/warmup and 60 s timeout; Hysteria2's staged unshaped copy replaced `{shaperClientPort}` with `{proxyPort}` in the runner's generated client config. Raw evidence recovery excluded root-owned test fixtures/sockets; only run JSON, logs and manifest were archived, and the A1 working directory was removed at cleanup.

## Limitations and next steps

- Repeat with alternating order, seed = repetition and at least three repetitions on an exclusive host before promoting any row to a gate; report median and spread. This single run cannot quantify variance.
- Add 15% iid and bidirectional loss only in a separately approved window. For Tsubasa TUN buffering, extend warmup and compare steady-state windows at fixed skip or measure drain between windows before trusting post-warmup > line rate values.
- Fix Xray VLESS/REALITY staging with the routed veth+NAT namespace recipe, then measure it under identical netem. Measure FastTCP raw/fake-TCP product path through veth/tc-netem or a runner-owned topology with explicit kernel-softirq exclusion; keep T2 lab separate from full product stacks.
- Product-side next step from the audit: add a measured UDP quality/loss threshold policy that drives new-flow fallback if StreamCoreV1 remains `Connected` while loss exceeds a configured bound; this requires a later product change and cannot be claimed from the synthetic boundary smoke.
- For netem rows, capture tc queue/loss/byte counters and account for kernel softirq CPU separately if wire/app, pps and end-to-end CPU-s/GiB comparison against UDP-shaper arms are required.
