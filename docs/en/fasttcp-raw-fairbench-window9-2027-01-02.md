# FastTCP raw FairBench window-9 results (2027-01-02)

Branch `v1/agent/fasttcp-a1` (full-v8, commit `17dab220`). This page records only real measurements and their accounting; independent accounting scopes are never mixed.

## Measurement conditions
- A1 Ubuntu arm64, 4 vCPU; product raw runner: FairBench -> SOCKS -> product CLI -> TUN/t2tun -> raw veth frvc/frvs tc-netem -> product ServerHost -> TcpExit -> FairBench host target; two self-created namespaces lfrawc/lfraws, runner-owned netem, `--transport-shape none`.
- Comparison arms: Tsubasa v314.72 fakeTCP, T1main dd2f45c8 default TLS-TCP, Xray v26.12.31 VLESS/REALITY, using the FairBench `--transport-shape tcp-netem` single-namespace in-process proxy accounting.
- Same-window seed-outer design: 4 cells {1%,5%} x RTT {20,120}ms x 4 arms x seeds 1..3 (48 runs) + 1%/120ms seeds 4..5 (8 runs) = 56 runs, all valid=true, bytesExact=true, sha256Match=true, received=expected=33,554,432 B.
- Each run: 32 MiB payload + 8 MiB warmup, 64 KiB chunk, 100 Mbps netem rate, queue 1024 KiB (limit 700 packets), timeout 100 s. All `failed/cookie handshake timeout/TaskCanceledException/StreamCoreTlsException` log hits = 0.

## 3-rep medians (seeds 1..3; goodput Mbps / p95 ms / total CPU s/GiB)
| Cell | Arm | goodput | p95 | CPU s/GiB |
|---|---|---:|---:|---:|
| 1%/20ms | raw | 64.63 | 566.2 | 286.2 |
| 1%/20ms | Tsubasa fakeTCP | 70.08 | 1116.7 | 64.5 |
| 1%/20ms | T1main | 73.60 | 739.6 | 74.0 |
| 1%/20ms | Xray | 73.30 | 706.1 | 25.1 |
| 5%/20ms | raw | 72.70 | 493.0 | 294.8 |
| 5%/20ms | Tsubasa fakeTCP | 67.16 | 1137.1 | 59.5 |
| 5%/20ms | T1main | 70.25 | 758.1 | 56.0 |
| 5%/20ms | Xray | 71.49 | 738.4 | 18.0 |
| 5%/120ms | raw | 51.58 | 988.5 | 233.2 |
| 5%/120ms | Tsubasa fakeTCP | 59.05 | 2038.7 | 45.1 |
| 5%/120ms | T1main | 49.78 | 1684.0 | 28.0 |
| 5%/120ms | Xray | 56.50 | 1042.0 | 11.9 |
| 1%/120ms | raw | 46.36 | 843.3 | 237.3 |
| 1%/120ms | Tsubasa fakeTCP | 62.01 | 1828.0 | 41.8 |
| 1%/120ms | T1main | 49.90 | 1370.0 | 32.0 |
| 1%/120ms | Xray | 61.84 | 1024.2 | 14.5 |

1%/120ms after adding seeds 4..5, 5-rep medians: raw 49.35/810.4/239.1; Tsubasa 62.01/1828.0/42.6; T1main 54.11/1370.0/33.0; Xray 62.45/982.2/14.5.

## Raw session and flow statistics
- Per-run logs of the 14 raw runs: `shared-session carrier-connect`=1, `shared-session ready`=1, `mux-flow open-request`=1, `mux-flow opened attempt=0`=1; server `accept-loop session accepted`=1, `tls-admission ok`=1, `mux handoff`=1, `target-connect ok`=1. That is, each run has shared sessions=1, flowsOpened=1; 0 caller-canceled/failed/retry.
- Each FairBench raw runner run here is 1 concurrent flow, not 4 concurrent flows; the 4-flow shared-single-session data comes from the separate window1-v2 `product-raw-matrix` experiment (that round recorded accepted=1/flowsOpened=4/StreamCore both sides sessions=1/flowWindowStalls=0; JSON lives in the experiment report directory and is not committed).
- This runner's result JSON has `streamCore=null`; product-internal HARQ/flowWindowStalls counters were not collected, and the logs do not print them, so this page does not invent those two numbers. If needed later, the product raw runner must first expose/collect internal statistics.

## Accounting differences
1. raw uses independent CLI/ServerHost processes + a real TUN/veth path; the three comparison arms use an in-process proxy + FairBench single-namespace tcp-netem.
2. raw's netem only sees raw veth egress (including cover bootstrap traffic before measurement); comparison arms shape only the proxy port.
3. CPU is FairBench total_cpu_s_per_gib (raw includes CLI+ServerHost+bench, kernel netem softirq excluded; comparison arms include proxy/endpoint/bench/harness). Therefore CPU values cannot be equated directly with protocol-stack efficiency.
4. Failure/hang is judged by FairBench valid/exact/SHA; raw evidence is an external A1 window archive, and real host information/keys/certificates are not committed to the repository.

## Window-9 conclusions
- raw p95 median is lowest in all four cells (493-988 ms vs comparison arms 706-2039 ms), but CPU s/GiB is highest (233-295 vs 18-74).
- raw goodput is higher than the three arms only at 5%/20ms; at 5%/120ms it only beats T1main; at 1%/20ms and 1%/120ms it is below all three arms. The target "strictly beat T1/VLESS at 1-5% and not lose to Tsubasa fakeTCP" is not yet reached; the next task must continue analyzing single-flow degradation and CPU overhead.
