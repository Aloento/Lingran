# StreamCore UDP 弱网性能收敛与共享核心整合记录（2027-01）

> 工作分支：`v1/agent/udp-t2-shared-a736`（基于 `t2-integrated` 最新提交 `9545ec2f` 合并 `a7369045`）。
> 范围：仅 StreamCore 源码、测试、实验工具与本文档；默认保持 **50 Mbps / Fate**，公平对照只用 Fate/BBR，不把 Brutal 作为 StreamCore 公平档结果。

## 1. 结论摘要

- **默认未翻**：`RateControlMode=Fate`、`InitialRateMbps=50`、`FlowWindowRttFactor=3.0`，不启用未经验证的实验开关。
- **a7369045 仍是通过 A1 公平验证的 UDP 基线候选**：有界冷启动提升（≤150 ms RTT、低/中随机丢包补偿后的 Startup 饱和判定）把 E/F 拉到与 Hysteria2 官方 goodput 互有胜负；E/C 曾取得 good/post/tail 优势，E20 同窗波动大，不能声称全网格严格快于 Hysteria2。
- **v8 8f4a5ae6 被 cond2 6a945112 取代**：两者共享 parent `edffa355` 的修复水位和全 RTT 重试；cond2 仅对确认的低 RTT 高丢包路径保留旧水位/短重试，其余路径保持 edffa355。A1 同窗 E20 两臂在噪声范围内（v8 45.13 / cond2 44.49 / a736 42.36 / HY fixed100 48.93 Mbps），都未胜 HY，不能判定 cond2 胜 v8 或 a736。
- **hybrid afdca620 / v9 856638c0 已 reject**：product-like 本地与 A1 均无稳定收益，已由 `t2-integrated@9545ec2f` 的 `915104b9` 回退 + `9545ec2f` cond2 替换。
- **warmup backlog 有界实验止损**：收紧启动流窗口没有减少 `warmDrain`，反而令 D/F 明显回退；产物代码已还原，仅保留 C# bench 计时指标用于后续定位。
- 共享核心整合分支本地测试通过：StreamCore 159、Carrier 60、Blackbox 32、Security 90，共 **341/341**；本地 WeakNetBench smoke 全 valid/exact/SHA。

## 2. 公平口径与已知陷阱

- FairBench 官方 goodput 的窗口从第 `warmupChunks` 个 chunk 提交时刻到接收完成时刻；warmup 期间积压在窗口内排空，因此 `warmDrain` 会直接压低官方 goodput，即使 steady/post 已接近物理上限。
- `tests/Lingran.FairBench/examples/hysteria2.linux-arm64.runner.json` 声明 `bandwidth up/down=100mbps`，这属于固定带宽/Brutal 形态，只能标注为 **HY fixed100（Brutal-form 诊断）**；无 bandwidth 配置的 `hysteria-linux-bbr.runner.json` 才是公平 BBR 诊断臂。早期 `wire2`/`r6fix` 中显式 `--streamcore-rate-control brutal` 的 StreamCore 结果不是 Fate 公平证据，禁止引用为公平档结果。
- Product 默认 `SymbolBytes=1412 / MaxSendBuffer=128KiB / FlowWindow=32MiB / FlowWindowRttFactor=3`；WeakNetBench 旧默认是 1400/8MiB/64MiB。做本地可比的 startup 实验时必须使用产品近似标志（见 §5）。

## 3. 候选与 A1 证据

### 3.1 候选关系

| 候选 | commit | 关键行为 | 结论 |
|---|---|---|---|
| a736 | `a7369045` | 有界一次 coldboost（≤150ms RTT、HighLoss≤0.08、loss-compensated Startup reference、post-boost RTT/送达守卫）；Drain 无估计时只打折一次；默认50/Fate | 保留为 UDP 基线候选 |
| v8 | `8f4a5ae6` | a736 + edffa355：修复发送水位不被 repair 推进；高 RTT 等完整 RTT+报告余量再重试 HARQ | 由 cond2 取代；不作为最终候选 |
| cond2 | `6a945112` | parent edffa355；仅 `Fate.HasRtt && MinRttUs<80ms && EWMA≥AdaptiveMidLossBelow` 保留旧水位/0.75×SRTT 重试，其余走 edffa355 | 公平超时最新候选；替换 t2 hybrid |
| v9 hybrid | `856638c0`/`afdca620` | 高 RTT 用 SRTT+report+5ms，低 RTT 用0.75×SRTT | **reject**（fair-cc 复测 product repair 下 E20h good 45.74、seed7/9 39.88/38.07，red15；A1同窗无稳定增益） |

### 3.2 a736 A1 关键结果（v7，3-rep 均值，Mbps）

| 场景 | SC Fate good/post/tail | HY fixed100 good/post/tail | p95 SC/HY ms | CPU SC/HY s/GiB |
|---|---|---|---|---|
| E 120ms/5% | 75.81 / 95.54 / 97.86 | 72.93 / 93.98 / 93.40 | 649.4 / 723.9 | 159.8 / 183.4 |
| F 20ms/5% | 81.36 / 96.62 / 96.87 | 85.79 / 97.03 / 96.89 | 452.8 / 381.5 | 186.3 / 201.1 |
| E20 120ms/20% | 65.30（no steady） | 同窗未配 HY；历史 HY ref≈56 不可跨窗作结论 | 794.3 | 158.0 |

- E：good/post/tail 均高于 HY fixed100，p95 低 10.3%，CPU 低 12.9%；F：post/tail 基本持平（99.58%/99.98%），goodput 差 4.43 Mbps 全部落在 warmup 积压窗口，p95 与 CPU 仍有差距。
- E20 在 v7 表现好（65.30）但后续同窗（diag/cond2）均回落至 ~42–47 Mbps，且 HY 同步从 56 跌至 48.93，说明 A1 窗口/环境漂移显著；不能把单窗 65.30 当作稳定收益。
- B/C/D 在 a736 前后轮次无回归，低容量 LL50/LL20 不触发 coldboost 且 p95 不退化；这是保留有界 gate 的理由。

### 3.3 三臂/诊断 A1 同窗结果（cond2 窗口，2027-01-02 04:41–04:44 Z）

| arm | E20 good reps 1/2/3（均值） | p95 ms | totalCpu/GiB | endpointCpu/GiB | wire/app |
|---|---|---|---|---|---|
| a736 | 39.18 / 41.34 / 46.55（42.36） | 915.0 | 220.2 | 113.8 | 1.3313 |
| v8 | 44.86 / 45.48 / 45.04（45.13） | 873.7 | 224.6 | 116.9 | 1.3588 |
| cond2 | 41.13 / 47.18 / 45.17（44.49） | 917.4 | 219.1 | 114.0 | 1.3565 |
| HY fixed100（Brutal-form） | 45.48 / 48.92 / 52.39（48.93） | 1147.3 | 114.7 | 51.2 | 1.2786 |

- 12/12 E20 全 valid/exact/SHA，0 code6/failure（另余时 A–E 方向单 rep 因窗口截止不完整，不作强结论）。
- cond2 相对 a736 good +5.0%（逐 rep 2 胜 1 负），但相对 v8 good -1.4%、p95 +43.7ms、CPU -5.5%；cond2≈v8 同档，均低于 HY 同窗（cond2=HY 90.9%，p95 低20%，CPU1.91×，wire+6.1%）。
- 诊断会话语料（首 rep 仅开 `LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1`；rep2/3 默认关闭且日志 0 行）：a736 高损发送端 HARQ 153、extraRows 341、ReportLimited 0；v8 HARQ 461（3.0×）、extra 258、ReportLimited 945252、RepairQueueHigh 23232（2×）、CPU +4%；v9 hybrid HARQ 501（3.3×）、ReportLimited 964128。RepairQueueDropped/Redundant/DecodeFailures 均为 0。说明 edffa355/cond2 系列增加 HARQ 与报告限流开销，恢复语义保持但不免费。

## 4. 与 t2-integrated 最新共享核心整合清单

最新 `origin/v1/agent/t2-integrated` = `9545ec2f`（含 `915104b9` revert hybrid、`9545ec2f` cond2；Shared core 相对 a736 仅缺 coldboost+drain 与我们的诊断工具）。

| 项目 | 处理 | 理由 |
|---|---|---|
| a736 有界 coldboost + drain-once | **保留并合入** | A1 v5–v7 证明 E/F/E20 收益且高 RTT/低容量受 gate 保护；t2 此前未含这部分 |
| edffa355 修复水位/全 RTT 重试 | **保留（t2 已有）** | 防止 HARQ 提前清 in-flight 造成重复修复；C/E/F/E20h 收益依据 |
| cond2 低 RTT 高损例外 | **保留（t2 已有）** | 替换 v8/hybrid；降低低 RTT 高损回归；A1 同窗与 v8 同档，不单独宣称胜出 |
| hybrid afdca620/895 | **已回退，不再使用** | 本地/A1 无收益，低 RTT/high-loss 与 product repair 下有回归证据 |
| `AdaptivePartialBlockParityScaling` | **保留 opt-in，默认 false** | 我们 54-run 本地测试 E 从 82.49 跌到 62.20 Mbps，F 略升但无普适收益；不得默认开启 |
| `AdaptiveParitySuppressCongestionExpansion` (fcc8e242) | **保留 opt-in，默认 false** | 共享核心已有测试；本分支未验证默认开启收益，保持关闭 |
| BBR DIAG / REPAIRDIAG | 保留 opt-in 环境变量 | 默认无输出、无行为变化；仅调试用 |
| 会话统计导出 `LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1` | **合入，默认 OFF** | 仅在 CloseCoreAsync 收到/发送停止后向 stderr 写一行 `STREAMCORE_SESSION_STATS {json}`；不可用/未设置时不输出、不序列化 |
| WeakNetBench startup 计时指标 | **合入（仅测试工具）** | 输出 firstReadMs/firstMeasuredSubmitMs/finalCompletionMs/warmupDrainInsideOfficialWindowSeconds，便于验证 warmup 假设 |
| earlystart opt-in branch | 不合入默认 | 仅提前 ~55ms 且本地 A/D/LL50 p95 门槛失败 |
| rate-hint opt-in | 不合入本候选，默认 OFF | 本地 warm lookup 全 Hit 但 .75×hint 低于 Initial50 未生效，无收益 |
| 客户端 relay 4KiB / 小窗实验 | 回退，不保留 | A 严重回退且无一致收益 |

整合分支构成（均 `[skip ci]`）：

- `1c163a4f` merge a7369045 到 t2-integrated@9545ec2f（只合并 Fate coldboost/drain、bench 选项、RateControl 测试，无冲突）。
- `c897f1c6` bench startup 计时指标（测试工具）。
- `d9486d33` opt-in session stats 导出（含单测）。
- 本文档提交见分支 HEAD。

本地测试（Windows，Release）：StreamCore 159/159、Carrier 60/60、Blackbox 32/32、Security 90/90，全部 0 failed/0 skipped。整合分支 WeakNetBench smoke（seed7，valid/exact/SHA 全 true）：

| 场景 | good | steady | p95 ms | warmDrain ms | firstRead/Submit/Final ms | cpuSecondsPerGiB（bench JSON） |
|---|---|---|---|---|---|---|
| A 20ms/0% | 95.48 | 98.28 | 91.6 | 59.9 | 66.0 / 787.1 / 2895.6 | 22.00 |
| D 20ms/1% | 92.49 | 97.58 | 130.4 | 113.7 | 68.2 / 813.2 / 2990.0 | 21.33 |
| F 20ms/5% | 93.16 | 98.42 | 138.9 | 115.5 | 103.0 / 794.6 / 2955.8 | 30.67 |
| LL50 120ms/0%/50M | 46.82 | 48.72 | 214.9 | 167.8 | 123.3 / 1400.2 / 5700.0 | 23.33 |
| LL20 120ms/0%/20M | 18.55 | 19.60 | 603.5 | 583.1 | 136.2 / 3211.2 / 14063.5 | 18.00 |
| E20 120ms/20% | 52.01 | 70.55（本地口径，仅单rep smoke） | 416.7 | 508.6 | 279.9 / 843.7 / 2779.2 | 24.00 |

## 5. warmup backlog 假设与止损记录（本地，仅测试工具保留）

本地产品近似 WeakNetBench 参数：`--mode fate --rate-mbps 50 --max-send-kib 128 --link-mbps 100 --flow-window-factor 3.0 --tail-flush-ms 10 --initial-loss 0.02 --failure-target 0.30 --loss-ewma-alpha 0.20 --chunk-kib 64 --queue-kib 1024 --timeline-ms 10`，A/D/F 32+8MiB，E20 16+4MiB，LL50/LL20 32+8MiB，seed7–9。与产品完整路径仍有差距（无 TLS/TCP/SOCKS/shaper 双进程；产品 A1 warmDrain 0.35–0.43s，本地 0.06–0.10s）。

基准（a736，3-rep 均值）：

| 场景 | good | steady | p95 ms | warmDrain ms | firstRead ms | firstSubmit ms | T_final ms | boost/cruise ms |
|---|---|---|---|---|---|---|---|---|
| A | 94.59 | 97.39 | 84.7 | 61.2 | 60.5 | 787.6 | 2916.0 | 255 / 362 |
| D | 92.97 | 95.89 | 147.5 | 65.9 | 60.9 | 812.8 | 2978.9 | 245 / 350 |
| F | 91.91 | 96.28 | 159.8 | 99.2 | 84.0 | 851.2 | 3042.0 | 247 / 351 |
| LL50 | 46.86 | 48.94 | 211.3 | 182.4 | 116.9 | 1392.8 | 5688.9 | 无 / 1631 |
| LL20 | 18.62 | 19.58 | 557.1 | 530.1 | 139.0 | 3050.8 | 13862.3 | 无 / 352 |
| E20 | 50.35 | 55.28（本地） | 526.4 | 183.9 | 659.5 | 1228.5 | 3246.3 | 无 / 951 |

实验 1（收紧流窗口因子，先单变量诊断 `--flow-window-factor 2.0`）：A good 94.33/steady97.23/warmDrain63.6ms；D 88.26/91.33/77.5ms；F 82.76/85.94/90.9ms。F/D 显著回退、warmDrain 未改善 → 否决永久降到 2.0（与此前 factor 1/1.5 崩溃一致）。

实验 2（有界启动流窗口：`StartupBoundedFlowWindow=true, factor=1.5, duration=1000ms`，仅 Fate 低 RTT 健康 gate；实验开关与代码在实验分支提交前已全部还原）：A good94.52/steady97.78/warmDrain70.9ms；D good69.99/steady71.87/warmDrain88.2ms（seed7 34.11 Mbps，firstSubmit 1793.5ms，T_final 7694.9ms）；F good79.64/steady83.52/warmDrain112.4ms。全部 valid/exact/SHA，但 warmDrain 反而上升、D/F 严重回退 → 立即止损，产品代码不保留。

**判断**：本地 `warmDrain` 仅约 60–115 ms，纯收紧发送流窗口减少不了 warmup 末尾在途字节，反而让流控/重传耦合恶化；产品 0.35s 的 warmup 积压主要还包含完整协议栈缓冲/调度，需先在 product-like 环境加计时埋点再选手术点，不能只凭这个假设改默认。下一步不再做无界窗口/预算参数盲扫。

## 6. 证据与下一步 A1 清单（等待 lead 授权窗口）

- 主要证据目录：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-udp-perf-a1-20270101*`、`...20270102-v4`…`v9`、`...20270102-cond2/udp-a1-cond2-results.tar.gz`（sha256 `4fe32641…`）、`...diag`（sha256 `45340ebd…`）；本地实验 `C:/Codes/Lingran/tmp/v1.0.0-run/udp-perf/startup-sweep/warmup-exp/`。
- 不占用 A1；下一次若获短窗，建议最小矩阵：整合分支 `v1/agent/udp-t2-shared-a736` vs a736 vs cond2 vs HY fixed100（标注 Brutal-form）同窗 E20 各 3 rep（12 runs），验证合并 coldboost+cond2 无回退；余时 A/D/F 整合与 HY 同窗各 3 rep（18 runs）检查 good/post/tail/p95/CPU 与 warmup 计时，再决定是否把整合分支作为唯一 UDP 候选。
- 任何结果仍以同窗、valid/exact/SHA、0 code6/failure 为准；HY fixed100 与 HY-BBR no-bandwidth 两套口径分开报告。
