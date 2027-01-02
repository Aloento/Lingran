# StreamCoreV1 后续本地小矩阵：Fate vs fair-BBR 与单/双端点诊断（2027-01-02）

> 状态：**本地 probe-off 完成，无稳定候选，不申请 A1，不再继续扫参。** 当前分支 `v1/agent/streamcore-gate` 产品源码仍为 `41c9d773`/其前 merge `ad447f32`（即 `PGO=false` 保留），本文件只记录后续诊断。端点拓扑诊断用的临时 `LINGRAN_STREAMCORE_DIAG_SKIP_PROBE` 开关已回退、从未提交，不留在产品中。

## 1. 口径

- Windows 同机、同一构建（`dotnet publish` CLI/ServerHost win-x64，runtimeconfig `System.Runtime.TieredPGO=false`），临时从 `f55ce0c5` 恢复构建的 FairBench（主线 v1.0.0 已删除该测试目录，仅用于本轮测量，源码未提交）；runner 已同步主线 `quicStream.profile=streamCore` 与新版 ready 日志 `carrier: StreamCore`。
- 每 cell/arm 3 seeds（seed=1..3），D=100 Mbps/20 ms/loss 1%，F=100 Mbps/20 ms/loss 5%；32 MiB measured + 8 MiB warmup、64 KiB chunk、1024 KiB shaper queue、`--steady-state --steady-state-skip-percent 10`；StreamCore 臂统一 `--streamcore-rate-control fate`（仅 BBR 对比矩阵第二臂改为 `bbr`），探针环境变量未设置，`queueDropPackets=0`。
- CPU 为 FairBench 官方 measured window 的总进程 CPU（端点+shaper+bench harness）及分项，单位 s/GiB；`subOff=submit128−comp0`、`drain=warmupDone−submit128` 由 `state.bin` 以 QPC 10 MHz 计算（与 JSON `windowSeconds` 校验相符）。所有 run `valid=true / bytesExact=true / sha256Match=true`。

## 2. 实验一：当前代码 Fate vs fair-BBR（D/F 各 3-rep）

两臂使用相同产品与 runner，仅 `--streamcore-rate-control` 不同；shaper `clientEndpointCount` 均为 2。

| 格/模式 | n | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB | CPU endpoint s/GiB | CPU harness s/GiB | wire/app | qDrop |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D Fate | 3 | 76.342 | 97.188 | 97.939 | 871.3 | 203.0 | 574.3 | 48.00 | 33.33 | 7.33 | 1.0449 | 0 |
| D BBR | 3 | 58.957 | 76.157 | 76.229 | 1080.7 | 320.9 | 717.8 | 31.33 | 22.00 | 4.00 | 1.0464 | 0 |
| F Fate | 3 | 75.486 | 96.709 | 96.921 | 886.4 | 213.3 | 585.3 | 40.67 | 28.67 | 5.33 | 1.0955 | 0 |
| F BBR | 3 | 69.702 | 94.006 | 93.697 | 912.0 | 330.7 | 683.4 | 34.67 | 22.00 | 3.33 | 1.0971 | 0 |

逐 run（official/post/tail Mbps；p95/drain ms；CPU total s/GiB）：

| run | official | post | tail | p95 | drain | CPU total |
|---|---:|---:|---:|---:|---:|---:|
| D_Fate_s1 | 76.801 | 96.553 | 97.128 | 868.9 | 536.2 | 52.00 |
| D_Fate_s2 | 76.342 | 97.595 | 97.939 | 871.3 | 574.3 | 48.00 |
| D_Fate_s3 | 76.027 | 97.188 | 101.387 | 879.2 | 576.6 | 39.33 |
| D_BBR_s1 | 71.683 | 94.595 | 94.315 | 893.3 | 680.3 | 31.33 |
| D_BBR_s2 | 58.707 | 76.157 | 76.229 | 1096.1 | 785.7 | 21.33 |
| D_BBR_s3 | 58.957 | 74.649 | 75.781 | 1080.7 | 717.8 | 45.33 |
| F_Fate_s1 | 80.200 | 93.815 | 95.229 | 885.3 | 364.3 | 34.00 |
| F_Fate_s2 | 74.902 | 97.998 | 96.921 | 886.4 | 633.5 | 42.67 |
| F_Fate_s3 | 75.486 | 96.709 | 97.521 | 888.0 | 585.3 | 40.67 |
| F_BBR_s1 | 69.702 | 94.006 | 93.697 | 904.5 | 746.8 | 34.67 |
| F_BBR_s2 | 69.253 | 90.538 | 91.868 | 926.3 | 683.4 | 23.33 |
| F_BBR_s3 | 80.136 | 95.081 | 94.028 | 912.0 | 394.9 | 44.67 |

结论：当前代码同条件同 CPU 口径下 **Fate 明显优于 fair-BBR**：D official 中位 +17.385 Mbps（76.342 vs 58.957）、F +5.784 Mbps（75.486 vs 69.702）；D/F p95 与 drain 均更低。BBR 个别 run CPU 低，但伴随吞吐/尾部/长尾严重回退，不能作为默认替换或 hard-gate 候选；保持 Fate 默认。

## 3. 实验二：两端（当前）vs 单端点诊断（D/F 各 3-rep）

机制观察：当前 `StreamCoreExitSession.ProbeAsync` 在 carrier ready 前新建一个 connected UDP socket + StreamCore/TLS 会话做 readiness probe；首个业务 TCP flow 的 `OpenTcpExitAsync` 再新建第二个 UDP socket + 会话。`shaperStats.config.clientEndpointCount` 实测 StreamCore=2，HY v2.14.1=1（A1 PGO 同窗结果同样如此）。shaper 的带宽串行化、队列上限、delay 与 loss 是全局共享，映射仅按客户端 UDP endpoint 区分。

为隔离“端点数/额外 probe 端点”影响，临时在 `ProbeAsync` 开头加本地诊断 env `LINGRAN_STREAMCORE_DIAG_SKIP_PROBE=1` 时直接返回 connected（不创建 probe socket/会话），然后对比：`two`=当前行为、`single`=仅数据 socket（shaper 端点数 2→1，JSON 实测 `shaperStats.config.clientEndpointCount`）。该诊断不含 probe timeline 输出；probe 发生在 FairBench ready 之前，官方 measured window 与 generator submit 口径不变；但它同时省掉了 probe 握手，因此**仅用于判断端点/拓扑是否可能是主因，不是可直接上 A1 的产品候选**。诊断补丁已用 `git checkout -- src/Lingran.StreamCore.Client/StreamCoreExitSession.cs` 回退，工作树无该代码；两臂使用同一临时发布的二进制，只有 runner 中该 env 不同。

| 格/端点数 | n | shaper endpoints | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB | CPU endpoint s/GiB | CPU harness s/GiB | wire/app | qDrop |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D two（当前） | 3 | 2 | 76.972 | 97.097 | 97.012 | 887.6 | 205.2 | 540.9 | 53.33 | 39.33 | 6.67 | 1.0448 | 0 |
| D single（诊断） | 3 | 1 | 77.088 | 95.874 | 95.958 | 876.0 | 200.2 | 567.5 | 55.33 | 42.67 | 6.67 | 1.0438 | 0 |
| F two（当前） | 3 | 2 | 76.711 | 95.930 | 96.193 | 890.1 | 175.0 | 549.3 | 39.33 | 30.00 | 5.33 | 1.0966 | 0 |
| F single（诊断） | 3 | 1 | 74.654 | 94.851 | 95.968 | 915.1 | 192.4 | 574.3 | 50.67 | 43.33 | 4.67 | 1.0946 | 0 |

逐 run（official/post/tail Mbps；p95/drain ms；CPU total s/GiB；endpoints）：

| run | endpoints | official | post | tail | p95 | drain | CPU total |
|---|---:|---:|---:|---:|---:|---:|---:|
| D_two_s1 | 2 | 77.297 | 97.097 | 97.012 | 865.1 | 531.1 | 30.67 |
| D_two_s2 | 2 | 76.972 | 97.936 | 97.096 | 887.6 | 559.9 | 53.33 |
| D_two_s3 | 2 | 76.664 | 96.552 | 95.602 | 892.0 | 540.9 | 58.00 |
| D_single_s1 | 1 | 75.477 | 95.874 | 95.397 | 874.8 | 567.5 | 73.33 |
| D_single_s2 | 1 | 77.088 | 99.214 | 99.841 | 876.6 | 582.4 | 55.33 |
| D_single_s3 | 1 | 80.155 | 94.388 | 95.958 | 876.0 | 378.7 | 43.33 |
| F_two_s1 | 2 | 75.403 | 94.933 | 95.733 | 884.6 | 549.3 | 44.00 |
| F_two_s2 | 2 | 76.711 | 97.462 | 96.299 | 906.4 | 558.8 | 37.33 |
| F_two_s3 | 2 | 80.429 | 95.930 | 96.193 | 890.1 | 404.5 | 39.33 |
| F_single_s1 | 1 | 74.654 | 94.851 | 95.968 | 915.1 | 574.3 | 50.67 |
| F_single_s2 | 1 | 76.189 | 96.916 | 97.076 | 879.3 | 565.1 | 56.00 |
| F_single_s3 | 1 | 72.587 | 92.269 | 93.761 | 925.7 | 591.6 | 45.33 |

结论：**未发现稳定收益，拒绝“两端拓扑是主因”**。单端点 D official 仅 +0.116 Mbps（噪声内）、p95 −11.6 ms，但 post −1.22/tail −1.05 Mbps、drain +26.6 ms、CPU total +3.8%；F official −2.057 Mbps（−2.7%）、p95 +25.0 ms、drain +25.0 ms、CPU total +28.9%，同样无稳定改善。单端点仅略降 wire（约 0.1%），不足抵消吞吐/尾部/CPU 回退；且该诊断还包含跳过 probe 握手的效应（probe 在 measured window 前），仍无 official 稳定增益，因此不能作为 A1 候选。

## 4. 收敛判定与下一步

- 本轮两个本地小矩阵共 24 formal（Fate vs BBR 12 + 拓扑诊断 12），全部 valid/exact/SHA、qDrop=0；**没有任何一个方向在 D/F 两格稳定改善 official/tail/drain/CPU 的组合**。按 lead 收敛门：**不申请 A1，不继续扫参**；A1 留给 FastTCP 窗口18，随后由 lead 决定新方向。
- 与 PGO A1 证据合并看：`PGO=false` 使 StreamCore CPU 已低于 HY（A1 D/F total 159.4/161.65 vs 178.15/186.10 s/GiB），但 D/F official 仍为 HY 的 0.970/0.955×、p95 与 drain 仍落后；下一步必须针对 **official/drain/p95 的真实发送端机制**，不是 CPU、Entry 缓冲或拓扑端点。未验证的发送端候选假设（尚未实现、没有本地效果证据）：（a）报告/反馈节奏 `ReportIntervalMs=5` + `LoopDrivenReports=true` 的生成/排队时机与首几个 report 的反馈延迟；（b）发送端 flow window（自动 floor 256 KiB、`FlowWindowRttFactor=3.0`、上限 32 MiB）对本地背压与首窗口 drain 的耦合；（c）初始 FEC/HARQ 恢复预算与首轮 probe/startup 的交互（既有参数已多轮调优，需新机制假设再做单变量）。在出现清晰的单变量机制假设前不再开新本地扫参轮次。
- 限制：Windows 共享主机噪声明显（BBR/topo 单 run 存在离散），本报告仅 3 seeds 中位数，不能外推 A1；A1 仅有一次 PGO=false 短窗，未含旧 runtimeconfig 同窗对照。

## 5. 归档与复现

- 共享归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-pgo-20270102/followup-local/`，含 `bbr-matrix/`、`topo-matrix/`（24 JSON）、`bbr-runs/`、`topo-runs/`（state.bin/logs）、`bbr-logs/`、`topo-logs/`、`bbr-rows.csv`、`topo-rows.csv`、`windows.runner.json`、`windows-oneprobe-skip.runner.json`（诊断 runner，仅存档）、`summarize_trials.py`；前序 A1/本地 PGO 证据在同级 `../`。
- 复现实验一月 Matrix：`dotnet tmp/pgo-local/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp --runner tmp/pgo-local/windows.runner.json --upstream-dir tmp/pgo-local/new --streamcore-rate-control <fate|bbr> --rtt-ms 20 --loss-pct <1|5> --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed <1..3> --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 --label <label> --out <json> --run-dir <dir>`；端点诊断需在临时 `ProbeAsync` 支持该 env 的构建下用 `windows-oneprobe-skip.runner.json`（产品默认不含该开关）。
- 端点计数核对：读取每 run JSON 的 `shaperStats.config.clientEndpointCount`；解析 state.bin 的 `WarmupChunks`/`Submit`/`Completion`/`windowStartTicks`（见 `summarize_trials.py`）。