# streamcore-gate-df A1 短窗结果（2027-01-02，20ms D/F，cab62+启动采样修复）

> lead GO 后执行；候选包 `streamcore-gate-df-cab62fix-3fd95bc2-linux-arm64.tar.gz`（SHA-256 `71a114f7d129e687d577f5c9fac56bb4b40a5e61fd15fb5a5b89b477a6b2f167`，222360667 bytes，A1 校验 SHA 匹配、MANIFEST 1700/1700 OK）。T0=2027-01-02 15:47:40Z；driver 在 15:49:45Z 完成（T0+125s），15:53:24Z 完成清理终验 **CLEANUP_OK**，早于 T0+480s=15:55:40Z 硬截止；watchdog 未触发。
> **25/25 个 JSON（1 smoke + 24 formal）全部 `valid=true`、`bytesExact=true`、`sha256Match=true`。但 hard gate 未过：fix 相对 HY fair-BBR official 仍落后，p95 与 warmup drain 仍更差；不宣称达标。**

## 1. 运行与清理证据

- 分支/提交：`v1/agent/streamcore-gate`；修复 `3fd95bc2950e48f8728bc078b834b8aec06f1ee1`；文档 HEAD 记录时 `ac1e148a0f3bc2238121a8bdc9a8f822c19b0a8d`。
- 包来源：在 cab62 `dd...` 源码上仅叠上述提交的两文件补丁（`FateRateController.cs`/`StreamSender.cs`）；包内同时含未修复 cab62 基线与 FairBench。A1 上关键 SHA：fix `Lingran.StreamCore.dll` `9bb4ce8573e10034d8075f8af82c2fcb691e5fc6690e946b3971a89e74f68a04`；cab62 `7985abd39a1a0b5d95b63a3c61640f11a43611dcefa1a6caddb05154a66b6fa8`；FairBench `Lingran.FairBench.dll` `4f4368312d103381dc6316e6193fe91805f392bae5e143f3f9e00f18fced4cdb`；platform runner `9a2c07a9...`；HY fair-BBR multi runner `f631af31...`；HY fair-BBR single runner `244a26b3...`；HY pinned binary `01dc94b6...ac18` 校验 OK。
- 参数：`--arm proxy --transport-shape udp --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --rtt-ms 20 --loss-pct 1|5 --seed rep(1/2/3) --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`。fix/cab62 传 `--streamcore-rate-control fate`；HY 不传。仅前向丢包。每 cell×arm 依次按 rep 轮换臂顺序；cell 顺序 rep1 D→F、rep2 F→D、rep3 D→F。
- Smoke：fix，4/1MiB、0% loss、20ms、seed1、timeout60；valid=True/exact=True/SHA=True，official 63.727 Mbps，p95 383.9ms，实际 endpoints=2，qDrop=0。
- 运行日志：driver T0=15:47:40Z，SMOKE_OK 15:47:43Z；formal 15:47:43–15:49:45Z；25 个 run START、25 个 END（rc 全 0），0 SKIP_CUTOFF、0 FAIL_STOP。`run-order.log` 中另有 1 行 `DRIVER_START`，不要把它误计为 run。25 个 matrix JSON、25 个 stdout 日志与 run 目录齐全；原始 JSON、stdout、pre-state/staged SHA 均在结果归档中。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-df-local-20270102/streamcore-gate-df-a1-20270102-3fd95bc2-results.tar.gz`，208080 bytes，SHA-256 `13bdf674f336ded4a9f2d822f985230203ced029190fe1ce7915f0f942befb10`；解包 `a1-extracted/out/`（matrix 25 JSON、runs 日志、pre-state、package/manifest/staged SHA、run-order）。行数据 `a1-gatedf-rows.csv`；清理日志 `A1-cleanup-final.txt`。
- 清理终验（15:53:24Z）：root_gone=yes、res_gone=yes、mark_gone=yes、ip_forward=1、netns 空、无 lfair 链接/NAT 规则/自有进程，`CLEANUP_OK`。本次仅用 UDP shaper，无自建 netns/NAT/DNS；watchdog 未触发；自建 root 与结果 tar 均删除；共享 pinned cache 未改动。

## 2. 分组中位数（n=3，全 valid/exact/SHA；official/post/tail Mbps，drain/p95 ms，CPU s/GiB）

| cell | arm | official 个体 | official 中位 | post | tail | drain ms | p95 ms | CPU total | CPU endpoint | wire/app (total) | qDrop | endpoints |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| D 20ms/1% | fix | 83.718 / 82.779 / 82.606 | **82.779** | 97.605 | 98.649 | 374.5 | 444.1 | 189.97 | 96.00 | 1.0458 | 0 | 2 |
| D 20ms/1% | cab62 | 82.258 / 82.028 / 82.858 | **82.258** | 96.970 | 97.172 | 361.6 | 448.1 | 188.44 | 95.15 | 1.0457 | 0 | 2 |
| D 20ms/1% | hy_multi | 86.788 / 86.331 / 86.433 | **86.433** | 97.652 | 98.113 | 267.6 | 384.0 | 205.74 | 110.08 | 1.0431 | 0 | 1 |
| D 20ms/1% | hy_single | 83.240 / 86.380 / 86.432 | **86.380** | 97.671 | 98.131 | 279.4 | 394.0 | 203.59 | 109.23 | 1.0435 | 0 | 1 |
| F 20ms/5% | fix | 81.720 / 81.389 / 81.303 | **81.389** | 96.573 | 96.611 | 378.9 | 453.2 | 192.37 | 98.56 | 1.0967 | 0 | 2 |
| F 20ms/5% | cab62 | 80.786 / 81.526 / 81.130 | **81.130** | 95.870 | 95.556 | 386.3 | 453.0 | 193.48 | 99.41 | 1.0967 | 0 | 2 |
| F 20ms/5% | hy_multi | 83.621 / 83.137 / 83.052 | **83.137** | 94.428 | 94.025 | 278.6 | 391.4 | 211.70 | 112.21 | 1.0911 | 0 | 1 |
| F 20ms/5% | hy_single | 82.913 / 83.369 / 83.481 | **83.369** | 94.163 | 94.160 | 277.1 | 388.4 | 209.64 | 110.93 | 1.0916 | 0 | 1 |

注：HY multi/single runner 的 `multiEndpoint` 标志只放宽 shaper 接受额外端点；HY 实际始终 1 个 UDP endpoint（`clientEndpoints.length=1`），StreamCore fix/cab62 实际 2 个 endpoints。所有组 `QueueDropPackets=0`。wire/app 是 shaper 生命周期 total（含握手/warmup/recovery），不是仅 measured window；forward 值为 D fix/cab62 1.0417、HY multi1.0321；F fix/cab62 1.0921、HY multi1.0753。CPU 为进程级（含 shaper/endpoint/harness，官方实测窗口口径），HY 也同口径，不能与内核 tc-netem 结果混比。

## 3. 补丁效果、相对 HY 与过线判断

- **fix vs cab62（同窗同机）**：D official +0.521 Mbps（+0.63%）、post +0.635、tail +1.477、p95 −4.0ms，但 drain **+12.9ms**（374.5 vs 361.6）且 CPU +1.53 s/GiB；F official +0.259 Mbps（+0.32%）、post +0.703、tail +1.055、drain **−7.4ms**、p95 +0.2ms、CPU −1.11 s/GiB、wire 持平。补丁在 F 有小的稳定正向，在 D 只改善 official/post/tail 而未改善启动 drain；本地 6-seed 的 D drain −99ms 与 F post/tail/p95 改善只有部分在 A1 复现。
- **fix vs HY fair-BBR（同窗）**：D official 82.779/86.433 = **0.9577×**（相对 hy_single 0.9583×）；F 81.389/83.137 = **0.9790×**（相对 hy_single 0.9763×）。D p95 444.1 vs 384.0ms、drain 374.5 vs 267.6ms；F p95 453.2 vs 391.4ms、drain 378.9 vs 278.6ms，均更差。fix 的 post/tail 在 F 高于 HY（post +2.15、tail +2.59 Mbps），在 D 基本持平（post −0.047、tail +0.536）；CPU total 189.97/192.37 低于 HY 205.74/211.70；wire total D/F 略高于 HY。
- **硬门结论**：**未过线**。20ms/1% 与 20ms/5% 的 official 中位数均未超过 HY fair-BBR（multi 或 single 拓扑），且 p95 与 drain 更差；不能宣称 1%/5% hard gate 关闭，也不把本地 6-seed 或 W1 旧窗数字与本窗混报。
- **拓扑限制**：HY fair-BBR 同一二进制在 multi/single runner 下实际 endpoints 都为 1，D/F official 中位数对 runner 标志不敏感（86.433/86.380；83.137/83.369）；StreamCore 为 2 endpoints。该差异是当前公平比较的已知结构限制，需在后续报告中保留说明。

## 4. 限制与下一组单变量

- 本窗只测 20ms D(1%)/F(5%) 的 cab62fix/cab62/HY multi/HY single；未测 120ms、10/15/20%、GE、T1/Tsubasa/Xray，不能外推高丢包或内核路径。
- fix 对 F 有小幅正向、对 D drain 未改善，说明 early application-limited 采样只是 D/F 差距的一部分。下一步应先做**可观测的单变量诊断**：记录首个数据包/首个报告/冷启动 boost/进入 Cruise 的实际时间，以及 warmup 首 ~300ms 的 pacing、queue、delivery；再分别单变量测试冷启动触发/确认时序与初始发送窗口，不接受多变量同时改动。任何进一步代码都需先在本地 WeakNet/配对 FairBench 验证，再申请独立 A1 窗口。
- 本窗不改变默认：Fate 仍是默认控制器；cab62fix 只是候选包，未合并 main、未推送 PR/未触发 workflow。
