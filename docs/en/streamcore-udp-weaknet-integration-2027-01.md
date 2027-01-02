# StreamCore UDP weak-network convergence and shared-core integration record (2027-01)

> Work branch: `v1/agent/udp-t2-shared-a736` (merges `a7369045` onto the latest `t2-integrated` commit `9545ec2f`).
> Scope: StreamCore source, tests, experiment tooling and this document only; defaults stay **50 Mbps / Fate** and fair comparisons use only Fate/BBR — Brutal results are never reported as StreamCore fair-mode results.

## 1. Summary of conclusions

- **Defaults unchanged**: `RateControlMode=Fate`, `InitialRateMbps=50`, `FlowWindowRttFactor=3.0`; no unverified experimental switch is enabled.
- **a7369045 remains the UDP baseline candidate validated by A1 fairness**: a bounded cold boost (≤150 ms RTT, loss-compensated Startup saturation test, post-boost RTT/delivery guards) brings E/F to trade wins against the official Hysteria2 goodput; E/C previously achieved good/post/tail advantages, while E20 varies strongly between windows, so no claim of being strictly faster than Hysteria2 across the whole grid is made.
- **v8 8f4a5ae6 is superseded by cond2 6a945112**: both share parent `edffa355` (repair-advanced watermark and full-RTT retry); cond2 keeps the old watermark/short retry only on the confirmed low-RTT high-loss path and uses edffa355 elsewhere. In the same A1 window both arms are within noise on E20 (v8 45.13 / cond2 44.49 / a736 42.36 / HY fixed100 48.93 Mbps); all lose to HY, so cond2 cannot be declared better than v8 or a736.
- **hybrid afdca620 / v9 856638c0 is rejected**: no stable gain in product-like local runs or A1; it was replaced in `t2-integrated@9545ec2f` by the `915104b9` revert plus the `9545ec2f` cond2 change.
- **Bounded warmup-backlog experiments stopped for loss**: tightening the startup flow window did not reduce `warmDrain` and clearly regressed D/F; production code was restored and only the C# bench timing metrics were kept for further triage.
- Shared-core integration branch local tests pass: StreamCore 159, Carrier 60, Blackbox 32, Security 90 — **341/341**; local WeakNetBench smoke is all valid/exact/SHA.

## 2. Fair-comparison rules and known traps

- The FairBench official goodput window starts when chunk `warmupChunks` is submitted and ends at receive completion; warmup backlog drains inside that window, so `warmDrain` directly lowers official goodput even when steady/post are near the physical limit.
- `tests/Lingran.FairBench/examples/hysteria2.linux-arm64.runner.json` sets `bandwidth up/down=100mbps`, which is a fixed-bandwidth/Brutal-shaped arm and may only be labelled **HY fixed100 (Brutal-form diagnostic)**; `hysteria-linux-bbr.runner.json` without bandwidth settings is the fair BBR diagnostic arm. Earlier `wire2`/`r6fix` StreamCore results with explicit `--streamcore-rate-control brutal` are not Fate fairness evidence and must not be cited as such.
- Product defaults are `SymbolBytes=1412 / MaxSendBuffer=128KiB / FlowWindow=32MiB / FlowWindowRttFactor=3`; the old WeakNetBench defaults were 1400/8MiB/64MiB. Local comparable startup experiments must use product-approximate flags (see §5).

## 3. Candidates and A1 evidence

### 3.1 Candidate relationships

| Candidate | commit | Key behaviour | Conclusion |
|---|---|---|---|
| a736 | `a7369045` | Bounded one-shot cold boost (≤150ms RTT, HighLoss≤0.08, loss-compensated Startup reference, post-boost RTT/delivery guards); Drain halves only once without an estimate; default 50/Fate | Kept as UDP baseline candidate |
| v8 | `8f4a5ae6` | a736 + edffa355: repair advances the send watermark; high-RTT HARQ waits a full RTT plus report margin before retrying | Superseded by cond2; not a final candidate |
| cond2 | `6a945112` | parent edffa355; only `Fate.HasRtt && MinRttUs<80ms && EWMA≥AdaptiveMidLossBelow` keeps the old watermark/0.75×SRTT retry, everything else uses edffa355 | Latest fairness-timeout candidate; replaces the t2 hybrid |
| v9 hybrid | `856638c0`/`afdca620` | High RTT uses SRTT+report+5ms, low RTT uses 0.75×SRTT | **reject** (fair-cc product repair retest E20h good 45.74, seed7/9 39.88/38.07, red15; no stable A1 gain in the same window) |

### 3.2 Key a736 A1 results (v7, 3-rep means, Mbps)

| Scenario | SC Fate good/post/tail | HY fixed100 good/post/tail | p95 SC/HY ms | CPU SC/HY s/GiB |
|---|---|---|---|---|
| E 120ms/5% | 75.81 / 95.54 / 97.86 | 72.93 / 93.98 / 93.40 | 649.4 / 723.9 | 159.8 / 183.4 |
| F 20ms/5% | 81.36 / 96.62 / 96.87 | 85.79 / 97.03 / 96.89 | 452.8 / 381.5 | 186.3 / 201.1 |
| E20 120ms/20% | 65.30 (no steady) | No HY in the same window; historical HY ref≈56 cannot be compared across windows | 794.3 | 158.0 |

- E: good/post/tail all higher than HY fixed100, p95 lower by 10.3%, CPU lower by 12.9%; F: post/tail essentially equal (99.58%/99.98%), the 4.43 Mbps goodput gap sits entirely in the warmup-backlog window, and p95/CPU still trail.
- E20 looked good in v7 (65.30) but fell to ~42–47 Mbps in later windows (diag/cond2) while HY also dropped from 56 to 48.93, showing strong A1 window drift; a single 65.30 window is not a stable gain.
- B/C/D show no regression across rounds around a736; low-capacity LL50/LL20 do not trigger the cold boost and p95 does not regress — this justifies keeping the bounded gate.

### 3.3 Three-arm/diagnostic same-window A1 results (cond2 window, 2027-01-02 04:41–04:44 Z)

| arm | E20 good reps 1/2/3 (mean) | p95 ms | totalCpu/GiB | endpointCpu/GiB | wire/app |
|---|---|---|---|---|---|
| a736 | 39.18 / 41.34 / 46.55 (42.36) | 915.0 | 220.2 | 113.8 | 1.3313 |
| v8 | 44.86 / 45.48 / 45.04 (45.13) | 873.7 | 224.6 | 116.9 | 1.3588 |
| cond2 | 41.13 / 47.18 / 45.17 (44.49) | 917.4 | 219.1 | 114.0 | 1.3565 |
| HY fixed100 (Brutal-form) | 45.48 / 48.92 / 52.39 (48.93) | 1147.3 | 114.7 | 51.2 | 1.2786 |

- 12/12 E20 runs are valid/exact/SHA with 0 code6/failure (remaining single-rep A–E runs were incomplete due to window cutoff and are not used for strong conclusions).
- Compared with a736, cond2 good is +5.0% (2 wins, 1 loss per rep), but vs v8 good is -1.4%, p95 +43.7ms, CPU -5.5%; cond2≈v8 within the same tier, both below HY in the same window (cond2=90.9% of HY, p95 lower by 20%, CPU 1.91×, wire +6.1%).
- Diagnostic session corpus (first rep with `LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1`; reps 2/3 used defaults and logged 0 lines): a736 high-loss sender HARQ 153, extraRows 341, ReportLimited 0; v8 HARQ 461 (3.0×), extra 258, ReportLimited 945252, RepairQueueHigh 23232 (2×), CPU +4%; v9 hybrid HARQ 501 (3.3×), ReportLimited 964128. RepairQueueDropped/Redundant/DecodeFailures are all 0. The edffa355/cond2 family increases HARQ and report-limited overhead; recovery semantics hold but are not free.

## 4. Integration checklist with the latest t2-integrated shared core

Latest `origin/v1/agent/t2-integrated` = `9545ec2f` (includes `915104b9` reverting hybrid and `9545ec2f` cond2; the shared core only lacked coldboost+drain and our diagnostic tools relative to a736).

| Item | Treatment | Reason |
|---|---|---|
| a736 bounded coldboost + drain-once | **Kept and merged** | A1 v5–v7 show E/F/E20 gains and high-RTT/low-capacity cases are protected by gates; t2 lacked this |
| edffa355 repair watermark/full-RTT retry | **Kept (already in t2)** | Prevents premature HARQ in-flight clearing and duplicate repairs; basis for C/E/F/E20h gains |
| cond2 low-RTT high-loss exception | **Kept (already in t2)** | Replaces v8/hybrid; reduces low-RTT high-loss regression; same tier as v8 in the same A1 window, no standalone win claimed |
| hybrid afdca620/895 | **Reverted, no longer used** | No local/A1 gain; regression evidence at low RTT/high loss and under product repair |
| `AdaptivePartialBlockParityScaling` | **Kept opt-in, default false** | Our 54-run local test saw E fall from 82.49 to 62.20 Mbps, F slightly up but no general gain; must not default on |
| `AdaptiveParitySuppressCongestionExpansion` (fcc8e242) | **Kept opt-in, default false** | Shared core already has tests; this branch did not validate a default-on gain, stays off |
| BBR DIAG / REPAIRDIAG | Kept as opt-in environment variables | Silent and behaviour-neutral by default; debugging only |
| Session stats export `LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1` | **Merged, default OFF** | Only after CloseCoreAsync stops receive/send it writes one `STREAMCORE_SESSION_STATS {json}` line to stderr; absent/unset means no output and no serialization |
| WeakNetBench startup timing metrics | **Merged (test tool only)** | Emits firstReadMs/firstMeasuredSubmitMs/finalCompletionMs/warmupDrainInsideOfficialWindowSeconds for validating the warmup hypothesis |
| earlystart opt-in branch | Not merged as default | Only ~55ms earlier and failed local A/D/LL50 p95 thresholds |
| rate-hint opt-in | Not merged into this candidate, default OFF | Local warm lookup all Hit but .75×hint fell below Initial50 and never applied; no gain |
| client relay 4KiB / small-window experiment | Reverted, not kept | Severe regression on A and no consistent gain |

Integration branch composition (all `[skip ci]`):

- `1c163a4f` merge a7369045 into t2-integrated@9545ec2f (only Fate coldboost/drain, bench option, RateControl tests; no conflicts).
- `c897f1c6` bench startup timing metrics (test tool).
- `d9486d33` opt-in session stats export (with unit test).
- This document's commit is the branch HEAD.

Local tests (Windows, Release): StreamCore 159/159, Carrier 60/60, Blackbox 32/32, Security 90/90, all 0 failed/0 skipped. Integration branch WeakNetBench smoke (seed7, valid/exact/SHA all true):

| Scenario | good | steady | p95 ms | warmDrain ms | firstRead/Submit/Final ms | cpuSecondsPerGiB (bench JSON) |
|---|---|---|---|---|---|---|
| A 20ms/0% | 95.48 | 98.28 | 91.6 | 59.9 | 66.0 / 787.1 / 2895.6 | 22.00 |
| D 20ms/1% | 92.49 | 97.58 | 130.4 | 113.7 | 68.2 / 813.2 / 2990.0 | 21.33 |
| F 20ms/5% | 93.16 | 98.42 | 138.9 | 115.5 | 103.0 / 794.6 / 2955.8 | 30.67 |
| LL50 120ms/0%/50M | 46.82 | 48.72 | 214.9 | 167.8 | 123.3 / 1400.2 / 5700.0 | 23.33 |
| LL20 120ms/0%/20M | 18.55 | 19.60 | 603.5 | 583.1 | 136.2 / 3211.2 / 14063.5 | 18.00 |
| E20 120ms/20% | 52.01 | 70.55 (local metric, single-rep smoke only) | 416.7 | 508.6 | 279.9 / 843.7 / 2779.2 | 24.00 |

## 5. Warmup-backlog hypothesis and stop-loss record (local, test tools only kept)

Local product-approximate WeakNetBench flags: `--mode fate --rate-mbps 50 --max-send-kib 128 --link-mbps 100 --flow-window-factor 3.0 --tail-flush-ms 10 --initial-loss 0.02 --failure-target 0.30 --loss-ewma-alpha 0.20 --chunk-kib 64 --queue-kib 1024 --timeline-ms 10`, A/D/F 32+8MiB, E20 16+4MiB, LL50/LL20 32+8MiB, seeds 7–9. There is still a gap to the full product path (no TLS/TCP/SOCKS/shaper dual process; product A1 warmDrain 0.35–0.43s, local 0.06–0.10s).

Baseline (a736, 3-rep means):

| Scenario | good | steady | p95 ms | warmDrain ms | firstRead ms | firstSubmit ms | T_final ms | boost/cruise ms |
|---|---|---|---|---|---|---|---|---|
| A | 94.59 | 97.39 | 84.7 | 61.2 | 60.5 | 787.6 | 2916.0 | 255 / 362 |
| D | 92.97 | 95.89 | 147.5 | 65.9 | 60.9 | 812.8 | 2978.9 | 245 / 350 |
| F | 91.91 | 96.28 | 159.8 | 99.2 | 84.0 | 851.2 | 3042.0 | 247 / 351 |
| LL50 | 46.86 | 48.94 | 211.3 | 182.4 | 116.9 | 1392.8 | 5688.9 | no / 1631 |
| LL20 | 18.62 | 19.58 | 557.1 | 530.1 | 139.0 | 3050.8 | 13862.3 | no / 352 |
| E20 | 50.35 | 55.28 (local) | 526.4 | 183.9 | 659.5 | 1228.5 | 3246.3 | no / 951 |

Experiment 1 (tighten the flow-window factor, single-variable diagnostic `--flow-window-factor 2.0`): A good 94.33/steady 97.23/warmDrain 63.6ms; D 88.26/91.33/77.5ms; F 82.76/85.94/90.9ms. F/D regress significantly and warmDrain does not improve → permanently lowering to 2.0 is rejected (consistent with earlier factor 1/1.5 collapses).

Experiment 2 (bounded startup flow window: `StartupBoundedFlowWindow=true, factor=1.5, duration=1000ms`, Fate low-RTT healthy gate only; experimental switch and code were fully restored before the experiment branch was committed): A good 94.52/steady 97.78/warmDrain 70.9ms; D good 69.99/steady 71.87/warmDrain 88.2ms (seed7 34.11 Mbps, firstSubmit 1793.5ms, T_final 7694.9ms); F good 79.64/steady 83.52/warmDrain 112.4ms. All valid/exact/SHA, but warmDrain rose instead and D/F regressed heavily → stopped immediately, no product code kept.

**Judgement**: local `warmDrain` is only about 60–115 ms; merely tightening the send flow window cannot remove end-of-warmup in-flight bytes and instead worsens flow-control/retransmission coupling. Product 0.35s warmup backlog mainly also contains full-stack buffering/scheduling, so timing instrumentation in a product-like environment must come first to choose an intervention; this hypothesis alone must not change defaults. Next steps stop blind sweeps of unbounded window/budget parameters.

## 6. Evidence and next A1 checklist (awaiting lead window authorization)

- Main evidence directories: `C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-udp-perf-a1-20270101*`, `...20270102-v4`…`v9`, `...20270102-cond2/udp-a1-cond2-results.tar.gz` (sha256 `4fe32641…`), `...diag` (sha256 `45340ebd…`); local experiments `C:/Codes/Lingran/tmp/v1.0.0-run/udp-perf/startup-sweep/warmup-exp/`.
- No A1 window is taken here; if a short window is granted next, the minimal matrix is: integration branch `v1/agent/udp-t2-shared-a736` vs a736 vs cond2 vs HY fixed100 (labelled Brutal-form), same-window E20 3 reps each (12 runs) to verify merged coldboost+cond2 does not regress; remaining time runs integration vs HY 3 reps each on A/D/F (18 runs) checking good/post/tail/p95/CPU and warmup timings, then decides whether the integration branch becomes the sole UDP candidate.
- Any result still requires same-window runs, valid/exact/SHA and 0 code6/failure; HY fixed100 and HY-BBR no-bandwidth are reported separately.
