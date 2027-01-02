# StreamCoreV1 TieredPGO=false 运行时验证与 A1 短窗结果（2027-01-02）

> 状态：**PGO=false 保留（主线 fb11e284 已合入，合法产品运行时优化）；StreamCore D/F hard gate 仍未通过。** 本分支 `v1/agent/streamcore-gate` 已 merge `origin/main` fb11e284（merge commit `ad447f32`）。A1 已完成同窗 `PGO=false StreamCore vs HY fair-BBR` 各 3-rep，13/13（1 smoke + 12 formal）`valid=true / bytesExact=true / sha256Match=true`、qDrop=0；**CLEANUP_OK**。

## 1. 合并与运行时配置

- 合并基线：`origin/main` `fb11e284670b0f4ce24c10b3341720f1d121ea34`（`perf(fasttcp): disable tiered PGO in product CLI and ServerHost runtimeconfig [skip ci]`）。本次 merge `ad447f32` 保留分支已有 NO-GO 报告；冲突仅来自主线 v1.0.0 清理已删除的 `tests/Lingran.FairBench` 3 个文件，按主线删除处理，未重新引入 FairBench 源码。
- 主线已在 `src/Lingran.Cli/Lingran.Cli.csproj` 和 `src/Lingran.ServerHost/Lingran.ServerHost.csproj` 声明：`<RuntimeHostConfigurationOption Include="System.Runtime.TieredPGO" Value="false" />`。
- 自包含 linux-arm64 发布（`PublishReadyToRun=false`、`PublishSingleFile=false`）后实际产物 `product/cli/lingran.runtimeconfig.json` 与 `product/server/Lingran.ServerHost.runtimeconfig.json` 均含 `"System.Runtime.TieredPGO": false`；osx/win 发布产物同样验证。Windows 本地旧配置臂由同一发布目录复制，仅在两份 runtimeconfig 中删除该键（默认开启 TieredPGO），其余二进制逐字节相同。
- 包：`streamcore-pgo-ad447f32-linux-arm64.tar.gz`，**108331709 B**，SHA-256 `bbd4b26308a21ebc0f3ca25452a381605d46c964a0de832dc2e0fc0ec86bc1d5`；MANIFEST **820/820 OK**。复用包内旧 linux-arm64 self-contained `fairbench/`（不参与 StreamCore 默认变更）；新 `product/{cli,server}` 为本提交构建；runner 适配主线配置 schema（`quicStream.profile=streamCore`、carrier 日志 `StreamCore`）。`Lingran.StreamCore.dll` SHA `edd9ed06c569ae5c3de4d5f295f669cfd53c5d98d01e5131c8781e5f2926599e`；platform runner SHA `c7478165554e37ec1e4867b9d504ef1d28a7eac8982c828b36ffe28932497405`；HY runner SHA `f631af31ef8f08a11de7d121d9e4938a854e81707463a5947ba85bf562f781a4`。
- 探针全程关闭（未设置 `LINGRAN_STREAMCORE_DIAG_TIMELINE` / `DIAG_INGRESS` / `DIAG_TIMELINE_VERBOSE`；驱动的入口缓冲/批处理旋钮均未设置）。StreamCore 臂 `--streamcore-rate-control fate`，HY 为 pinned v2.14.1 `hysteria-linux-arm64`（SHA `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`）+ `hysteria2-v2.14.1-bbr.linux-arm64.runner.json`（无 `bandwidth:` 固定块，fair-BBR）；未使用 Brutal/固定速率作为 gate 证据。

## 2. Windows 本地 probe-off 配对（同窗，旧 runtimeconfig vs PGO=false）

方法：同一 100 Mbps/20 ms UDP shaper、32 MiB measured + 8 MiB warmup、64 KiB chunk、1024 KiB queue、seed 1..3、D=loss 1%、F=loss 5%；交替顺序 old→new、new→old、old→new；`--streamcore-rate-control fate --steady-state --steady-state-skip-percent 10`。全部 12 formal `valid=true / bytesExact=true / sha256Match=true`，qDrop=0。`subOff=submit128−comp0`、`drain=warmupDone−submit128`，由每 run `state.bin` 用 QPC 10 MHz 计算（与 JSON `warmupDrainInsideOfficialWindowSeconds` 一致）。CPU 为窗口内总进程 CPU（端点+shaper+bench harness）；不是单端点成本。

| 格/臂 | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB | CPU endpoint s/GiB | wire/app | qDrop |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D old (PGO 默认) | 77.220 | 97.021 | 98.638 | 863.5 | 207.9 | 533.3 | 65.33 | 54.67 | 1.0457 | 0 |
| D new (PGO=false) | 79.461 | 96.954 | 97.272 | 878.7 | 314.3 | 457.1 | 35.33 | 23.33 | 1.0458 | 0 |
| F old (PGO 默认) | 76.123 | 96.990 | 97.319 | 893.1 | 191.6 | 533.1 | 78.67 | 64.00 | 1.0966 | 0 |
| F new (PGO=false) | 75.746 | 96.073 | 95.771 | 884.2 | 197.8 | 562.4 | 39.33 | 28.00 | 1.0964 | 0 |

逐 run（official/post/tail Mbps；p95/subOff/drain ms；CPU total s/GiB）：

| run | official | post | tail | p95 | subOff | drain | CPU total |
|---|---:|---:|---:|---:|---:|---:|---:|
| D_new_s1 | 82.784 | 96.529 | 97.178 | 878.8 | 407.6 | 346.3 | 44.00 |
| D_new_s2 | 79.461 | 96.954 | 97.272 | 878.7 | 314.3 | 457.1 | 32.00 |
| D_new_s3 | 77.620 | 97.157 | 99.537 | 860.0 | 206.6 | 521.6 | 35.33 |
| D_old_s1 | 77.314 | 97.021 | 96.777 | 861.1 | 207.9 | 528.9 | 64.67 |
| D_old_s2 | 77.220 | 98.643 | 98.638 | 863.5 | 209.3 | 566.2 | 65.33 |
| D_old_s3 | 76.897 | 96.568 | 98.641 | 877.6 | 192.8 | 533.3 | 77.33 |
| F_new_s1 | 76.215 | 97.384 | 97.004 | 884.2 | 149.3 | 574.2 | 40.67 |
| F_new_s2 | 75.746 | 96.073 | 95.771 | 886.1 | 197.8 | 562.4 | 38.00 |
| F_new_s3 | 75.570 | 94.299 | 95.184 | 881.3 | 410.0 | 529.1 | 39.33 |
| F_old_s1 | 77.171 | 96.990 | 98.089 | 888.6 | 178.0 | 533.1 | 78.67 |
| F_old_s2 | 76.123 | 93.585 | 93.304 | 905.9 | 274.6 | 493.5 | 86.00 |
| F_old_s3 | 75.716 | 97.094 | 97.319 | 893.1 | 191.6 | 585.4 | 47.33 |

本地结论：CPU total 稳定下降约 46%（D）与 50%（F），endpoint CPU 下降约 57%；D official +2.24 Mbps（+2.9%）、drain −76.2 ms（−14.3%）、subOff 增大；F official −0.38 Mbps（−0.5%，在噪声内）、drain +29.3 ms、post/tail 略低、p95 −8.9 ms。`PGO=false` 是合法运行时配置优化，不改变 warmup/submit 时机或评分，但本地 Windows 数据本身不足以判 hard gate。

注：首次本地批跑因脚本把旧配置臂的 `--upstream-dir` 误写成 `tmp/pgo-local/old`（实际 `oldcfg`），旧配置 6 个 run 在启动 server 前失败，全部 `valid=false`，保留为 `local-attempt1-*`，不计入结果；修正路径后完整重跑 12 个。

## 3. A1 短窗（PGO=false vs HY fair-BBR，同窗 3-rep）

时间线（UTC）：只读 preflight `19:21:36Z` → 上传核对包 SHA `19:22:39Z` → 解包/MANIFEST 820/820/HY SHA 成功、setup done `19:23:23Z` → smoke + 12 formal 全部完成 `19:24:28Z`（driver rc=0，无 cutoff）→ 结果 tar 拉回并 sha 校验 → 自有 root `/tmp/streamcore-pgo-20270102-1922` 删除、`19:25:52Z` 首次清理核验 → `19:26:49Z` 补充核验 `root_exists=no, own_procs=0, ip_forward=1, netns=0`。从 preflight 起约 5m13s，≤8 分钟短窗。

调度：smoke（D loss0、4+1 MiB、seed1、StreamCore PGO=false）完成后，rep1/3 `sc→hy`、rep2 `hy→sc`，每 rep D 再 F；公共参数 `--arm proxy --transport-shape udp --rtt-ms 20 --loss-pct 1|5 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed rep --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；StreamCore 追加 `--streamcore-rate-control fate`。A1 `state.bin` QPC 频率 1e9（与 JSON `windowSeconds` 校验相符），`subOff=submit128−comp0`、`drain=warmupDone−submit128`。

| 格/臂 | n | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB | CPU endpoint s/GiB | CPU harness s/GiB | wire/app | qDrop |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D PGO=false (`sc`) | 3 | 83.000 | 97.178 | 96.937 | 443.4 | 368.7 | 371.1 | 159.40 | 63.57 | 8.78 | 1.0454 | 0 |
| D HY fair-BBR (`hy`) | 3 | 85.553 | 97.574 | 98.058 | 409.0 | 411.1 | 316.8 | 178.15 | 87.04 | 12.40 | 1.0420 | 0 |
| F PGO=false (`sc`) | 3 | 80.871 | 97.068 | 96.757 | 451.8 | 367.3 | 415.4 | 161.65 | 66.56 | 6.70 | 1.0964 | 0 |
| F HY fair-BBR (`hy`) | 3 | 84.661 | 95.726 | 96.050 | 392.2 | 459.4 | 280.8 | 186.10 | 93.01 | 12.02 | 1.0904 | 0 |

逐 run（official/post/tail Mbps；p95/drain/subOff ms；CPU total s/GiB）：

| run | official | post | tail | p95 | drain | subOff | CPU total |
|---|---:|---:|---:|---:|---:|---:|---:|
| D_sc_r1 | 83.071 | 97.178 | 96.937 | 443.4 | 351.8 | 368.7 | 160.89 |
| D_sc_r2 | 83.000 | 97.991 | 98.279 | 437.9 | 371.1 | 372.1 | 155.13 |
| D_sc_r3 | 80.755 | 96.389 | 95.800 | 456.9 | 404.3 | 329.6 | 159.40 |
| D_hy_r1 | 86.740 | 97.476 | 97.975 | 402.6 | 255.7 | 458.2 | 192.18 |
| D_hy_r2 | 85.553 | 98.865 | 98.860 | 409.0 | 316.8 | 411.1 | 178.15 |
| D_hy_r3 | 81.638 | 97.574 | 98.058 | 437.1 | 402.7 | 359.1 | 120.34 |
| F_sc_r1 | 80.509 | 96.776 | 96.156 | 450.2 | 420.3 | 367.3 | 162.35 |
| F_sc_r2 | 81.831 | 97.381 | 96.757 | 451.8 | 392.9 | 367.3 | 161.65 |
| F_sc_r3 | 80.871 | 97.068 | 98.409 | 456.1 | 415.4 | 375.0 | 151.34 |
| F_hy_r1 | 84.661 | 95.726 | 96.470 | 384.8 | 274.9 | 459.4 | 186.10 |
| F_hy_r2 | 84.800 | 96.756 | 95.968 | 392.2 | 293.4 | 446.3 | 193.01 |
| F_hy_r3 | 84.353 | 95.599 | 96.050 | 392.3 | 280.8 | 462.1 | 184.88 |

smoke `pgo_smoke_sc0`：valid/exact/SHA，official 63.874 Mbps、p95 383.0 ms；12 formal 全部 valid/exact/SHA、queueDrop=0、wire 统计来自 shaper 全程（含握手/预热/反向与重传，`wireToAppTotal` 不是仅 measured window）。

## 4. 判定、发现与限制

- **hard gate 仍未过线**：D `sc` official 83.000 vs HY 85.553（−2.553 Mbps，0.970×），p95 443.4 vs 409.0 ms，drain 371.1 vs 316.8 ms；F official 80.871 vs 84.661（−3.790 Mbps，0.955×），p95 451.8 vs 392.2 ms，drain 415.4 vs 280.8 ms。
- **PGO=false 的收益是真实且方向的**：同窗 A1 中 StreamCore `CPU total` 已低于 HY（D 159.40 vs 178.15，约 −10.5%；F 161.65 vs 186.10，约 −13.1%），端点 CPU 明显更低（D 63.57 vs 87.04；F 66.56 vs 93.01 s/GiB）；Windows 本地交替配对更直接证明该运行时开关使 CPU total 约 −46~50%、D startup/drain 改善。F 的 post/tail 在 A1 略高于 HY（97.07 vs 95.73、96.76 vs 96.05），但 official/p95/drain 仍落后。
- **限制**：A1 本次没有旧 runtimeconfig（PGO 默认）同窗对照，A1 的旧/新差异不能与本地配对数值直接等量；不同 A1 窗口的主机状态/其他 agent 活动不可控。WarmupDrain 仍主要由 generator 预提交与本地管道背压决定；PGO 降低 CPU 并不减少这部分队列等待，故无法单独补齐 drain/p95。
- **如实记录并发环境**：A1 pre-state 有两个既存的 `perf-tun-20270102` ServerHost 进程（非本任务，未触碰）；本任务脚本不创建 netns/NAT/DNS，`19:25:52Z` 清理快照曾见外来 `netns=2`，`19:26:49Z` 已归零；最终自有进程=0、root 不存在、ip_forward=1、netns=0。**CLEANUP_OK**；未动其他 agent 目录/进程。
- 探针/入口实验仍是合法诊断工具，但 probe-on 有扰动，后续所有 A/B 均须 probe-off；不再扫 Entry accepted socket/read-batch 参数（此前多轮 NO-GO）。

## 5. 证据归档与复现命令

- 共享归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-pgo-20270102/`。
  - 包 `streamcore-pgo-ad447f32-linux-arm64.tar.gz`（SHA-256 `bbd4b26308a21ebc0f3ca25452a381605d46c964a0de832dc2e0fc0ec86bc1d5`）、`MANIFEST.sha256`、runner 与 runtimeconfig 快照；
  - A1 结果 `pgo-a1-results.tar.gz`（SHA-256 `208c06f2ae862a07db8518bbecba4fafabfd96af90fd8d588feefcd6dd6d150a`）、解包 `a1-out/{matrix,runs,logs}`、`a1-rows.csv`、本地 `local-rows.csv`、`local-matrix/`、`local-logs/`、`run-PGO.sh`、`remote-run.sh`、`A1-cleanup.txt`、`A1-cleanup-supplement.txt`；
  - 失败首轮原始文件保留在 `local-attempt1-*`（6 个启动前路径错误 invalid，不计入）。
- Windows 本地复现（worktree 根；本轮临时 FairBench 为从 f55ce0c5 恢复构建，主线 v1.0.0 已删除 tests/Lingran.FairBench，仅临时使用，不提交）：`dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained false -p:PublishReadyToRun=false -p:PublishSingleFile=false -o tmp/pgo-local/new/cli`；ServerHost 同理；将 `new` 复制为 `oldcfg` 并从两份 runtimeconfig 移除 `System.Runtime.TieredPGO`；`dotnet Lingran.FairBench.dll run --arm proxy --transport-shape udp --runner tmp/pgo-local/windows.runner.json --upstream-dir tmp/pgo-local/<new|oldcfg> --streamcore-rate-control fate --rtt-ms 20 --loss-pct <1|5> --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed <1..3> --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 --label <label> --out <json> --run-dir <dir>`。
- A1 复现：`bash remote-run.sh <own-root> <T0>` 解包/校验 `MANIFEST.sha256`/HY SHA 后调用 `run-PGO.sh`（探针 env 全部 unset，D/F 交替 3-rep，`--streamcore-rate-control fate` 仅用于 StreamCore，HY 使用 pinned fair-BBR runner；`state.bin` 由 `summarize_a1.py` 解析）。

## 6. 下一步单变量实验（不伪造结果）

1. **先隔离 PGO 因果**（若 lead 需要 A1 证据）：A1 同窗旧 runtimeconfig vs PGO=false × D/F × 3-rep，共12 formal；唯一变量为 CLI/ServerHost 的 `System.Runtime.TieredPGO` 配置键，其余二进制/runner/FairBench/CPU 口径固定。本地已有配对证据，A1同窗可确认主机差异下的 effect size；仍需 lead GO，不擅占 A1。
2. **硬门主线**：StreamCore official/p95/drain 的剩余缺口不是 CPU；在 `f55ce0c5` 产品源码（无入口缓冲/读批死开关）上，下一步应单变量研究 StreamCore 发送端 flow/pacing/fair-CC 反馈与首个 report/反馈闭环时序，而不是继续扫 socket/读批参数。每轮只改一个机制、本地 probe-off D/F 3-rep 先筛，未稳定改善即停；任何候选仅 C# 产品源码 + 单测，不改 FairBench 评分/warmup/submit/WAN/FEC 合同。
3. **上游对比下一组矩阵**（待新候选后，由 lead 统一 A1 窗口；禁止 Brutal 作 gate）：固定 100 Mbps/20 ms 与 32+8 MiB 之外，单变量扩展 `loss ∈ {0,5,10,20,40}%` × `RTT ∈ {20,120,200} ms`，每格 3 seeds、同窗交错；臂为 StreamCore（当前 Fate 默认）、HY fair-BBR、Tsubasa UDP 与 fakeTCP（后者若可获取并固定版本/哈希）；记录 official/post/tail、`CPU-s/GiB`（total/endpoint/harness 分列）、`wire/app`（shaper wireBytesInTotal/applicationTotalBytes 与 measured 标记）、p95/p99、drain/subOff（state.bin QPC 口径）、qDrop、valid/exact/SHA；不要将 40% loss 的失败/超时从分母剔除，编造或外推不存在的 A1 结果。