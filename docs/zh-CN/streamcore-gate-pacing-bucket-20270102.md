# StreamCoreV1 pacing token-bucket quantum cap 本地对照（2027-01-02）

**结论：NO-GO（否决并移除候选）**。在 Windows 100 Mbps/20 ms、32+8 MiB、64 KiB chunk、Fate 默认、probe-off 的 D(1% loss)/F(5% loss) 各 3 seed 严格对照中，按 pacing quantum 限幅令牌桶导致吞吐塌缩、p95/drain 严重回退，无法通过门限；未申请 A1，未改默认，产品代码/配置/env/单测已回退，仅保留假设与本报告。

## 1. 单变量与复现

- 基线：默认 `BurstPackets=128`，token 桶容量 `128 × PacketWireBytes`（≈184 KB，100 Mbps 下约 14.7 ms 突发），`LINGRAN_STREAMCORE_DIAG_PACING_CAP_QUANTUM` 未设置。
- 候选：同一发布二进制，设置 `LINGRAN_STREAMCORE_DIAG_PACING_CAP_QUANTUM=1`，令牌桶容量仅为当前速率一个 4 ms quantum（至少 1 wire packet；100 Mbps 下约 50 KB/≈35 包）。其余参数、`FlowWindowRttFactor=3.0`、report interval=5 ms、FEC/HARQ、Entry/socket、`PGO=false` 全部不变。
- 环境：本机 Windows；临时从历史提交恢复构建 FairBench（仅运行器，FairBench 结果目录/评分未改），CLI/ServerHost 为当前候选提交发布 `win-x64`；SOCKS5→Entry→TLS1.3→StreamCoreUDP→ServerHost→TCP target，无 TUN。
- 每 run：`rtt-ms 20`、`mbps 100`、`queue-kib 1024`、`bytes-mib 32`、`warmup-mib 8`、`chunk-kib 64`、`steady-state --steady-state-skip-percent 10`、`--streamcore-rate-control fate`、timeout 180 s。seed=1..3 交替顺序（rep1 base→cap、rep2 cap→base、rep3 base→cap）。所有探针环境变量（TIMELINE/INGRESS/VERBOSE/UPLOAD_BATCH/SKIP_PROBE）均未设置。
- 原始证据归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-pacing-bucket-20270102/`（`matrix/` 12 JSON、`runs/` 12 组 state.bin/日志/runner 配置、`logs/` run-order 与 stdout/stderr、`pacing-rows.csv`、`summarize_pacing.py`、`windows.runner.json`）。
- 单测（候选期）：`dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --filter FullyQualifiedName~RateControlTests` → 53/53 通过（包含新增空桶容量/默认保持回归）；候选回退后该测试文件恢复为 52 项。

## 2. 本地 probe-off 结果（12/12 formal）

所有 run `valid=true`、`bytesExact=true`、`sha256Match=true`、`queueDropPackets=0`、client endpoints=2；`official`/`post`/`tail` 为 Mbps，`p95`、`subOff`、`drain` 为 ms，`CPU` 为 FairBench s/GiB（total / endpoint / harness），`wire` 为 `wireToAppTotal`。`subOff=submit[warmupChunks]−comp[0]`，`drain=warmupDone−submit[warmupChunks]`，取自运行 `state.bin`（Windows QPC 10 MHz）。

| cell | arm | seed | valid/exact/SHA | official | post | tail | p95 | subOff | drain | CPU total/ep/h | wire | qDrop |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| D | base | 1 | true | 70.893 | 94.652 | 95.729 | 867.8 | 185.7 | 712.9 | 42.67/29.33/6.67 | 1.0438 | 0 |
| D | base | 2 | true | 83.354 | 98.385 | 98.110 | 868.0 | 384.1 | 369.0 | 44.67/28.67/8.67 | 1.0445 | 0 |
| D | base | 3 | true | 83.000 | 97.457 | 99.538 | 855.4 | 358.6 | 359.8 | 39.33/27.33/5.33 | 1.0464 | 0 |
| D | cap | 1 | true | 21.834 | 25.319 | 25.111 | 3098.1 | 1242.5 | 1269.2 | 55.33/38.67/6.67 | 1.0644 | 0 |
| D | cap | 2 | true | 15.548 | 18.325 | 17.990 | 4699.2 | 611.9 | 1962.4 | 63.33/48.00/4.00 | 1.0685 | 0 |
| D | cap | 3 | true | 20.314 | 25.197 | 25.145 | 3216.0 | 649.5 | 1920.8 | 38.00/26.67/6.67 | 1.0641 | 0 |
| F | base | 1 | true | 75.862 | 94.934 | 96.413 | 874.6 | 158.5 | 533.1 | 62.00/46.67/8.00 | 1.0945 | 0 |
| F | base | 2 | true | 74.337 | 93.778 | 93.330 | 883.9 | 183.5 | 561.5 | 33.33/20.67/6.00 | 1.0977 | 0 |
| F | base | 3 | true | 75.570 | 95.971 | 100.285 | 889.6 | 197.0 | 566.3 | 36.67/25.33/6.67 | 1.0960 | 0 |
| F | cap | 1 | true | 13.052 | 15.541 | 15.162 | 5432.1 | 779.1 | 2470.4 | 90.67/64.67/8.00 | 1.1524 | 0 |
| F | cap | 2 | true | 15.885 | 18.877 | 18.326 | 4560.1 | 601.1 | 2008.8 | 55.33/38.67/4.67 | 1.1429 | 0 |
| F | cap | 3 | true | 5.652 | 5.891 | 5.448 | 19379.8 | 1614.3 | 1445.8 | 182.00/160.00/6.67 | 1.1533 | 0 |

中位数（n=3）：

| cell | arm | official | post | tail | p95 | subOff | drain | CPU total/ep/h | wire |
|---|---|---|---|---|---|---|---|---|---|
| D | base | 83.000 | 97.457 | 98.110 | 867.8 | 358.6 | 369.0 | 42.67/28.67/6.67 | 1.0445 |
| D | cap | 20.314 | 25.197 | 25.111 | 3216.0 | 649.5 | 1920.8 | 55.33/38.67/6.67 | 1.0644 |
| F | base | 75.570 | 94.934 | 96.413 | 883.9 | 183.5 | 561.5 | 36.67/25.33/6.67 | 1.0960 |
| F | cap | 13.052 | 15.541 | 15.162 | 5432.1 | 779.1 | 2008.8 | 90.67/64.67/6.67 | 1.1524 |

## 3. 判定与机制发现

- **未过收敛门，NO-GO**：D/F 两格 official 均跌至基线约 24%/17%，post/tail 同步崩塌，p95 由 ~0.87 s 恶化到 3.2/5.4 s，drain 恶化到 1.92/2.01 s，CPU（尤其 F）与 wire 开销上升。虽然 `queueDropPackets=0`，但吞吐/尾部/分配/CPU 全部失败；幅度远超 Windows 共享机噪声（F 三 seed 全部 5.6–15.9 vs 基线三 seed 74–76）。
- **机制解释**：默认 128 包桶（≈14.7 ms@100Mbps）并非无害积压，而是让每次唤醒可以发送多个 4 ms quantum，覆盖了 Windows 发送等待的 timer 粒度。把桶容量压到 1 个 quantum 后，`SendLoop` 每轮只够发约 17–35 包就必须按 `GetPacingWaitMs` 重新等待；`_sendSignal.WaitMicroseconds`（`DuplexSession.cs:828-845`）在 Windows 上的等待粒度约 15 ms（与之前 report timer ~15 ms 观测一致），于是每个 ~15 ms 唤醒仅发一个 4 ms quantum，吞吐上界约 50 KB/15 ms ≈ 25 Mbps，与实测 D 20.3 / F 13.1 Mbps 同量级。该推断未额外加探针确认（按收敛门立即停止，不再扫参或延长诊断）。
- **限制**：以上仅为 Windows 本地诊断；Linux timer 精度不同，但候选在本地门已明确失败，因此不申请 A1、不在 Linux 上验证。不能把该结果外推为“所有小桶都必败”，但本单候选与假设（p95/drain 改善）方向相反。
- **处置**：已回退 `ProtocolConfig.CapPacingTokensToQuantum`、CLI/ServerHost env 接线、`StreamSender` 容量分支与单测/TestSupport 改动；默认行为、FairBench 评分/WAN 语义未改；无 A1 申请、无 workflow/PR。下一步若继续发送端方向，应只考虑**同时改变等待机制或 burst/quantum 协同**的新机制并重新写假设，不能把本旋钮换 quantum 值继续扫。