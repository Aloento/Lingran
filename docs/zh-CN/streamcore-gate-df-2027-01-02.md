# streamcore-gate-df：D/F 20ms 启动排空与 Fate application-limited 修复（本地验证，待 A1）

> 2027-01-02。当前分支 `v1/agent/streamcore-gate`，修复提交 `3fd95bc2950e48f8728bc078b834b8aec06f1ee1`。本文记录本地阶段；随后已获 lead GO 执行同窗 A1 短窗（20ms D/F × fix/cab62/hy_multi/hy_single ×3），结果、原始数字与 CLEANUP_OK 见 `docs/zh-CN/streamcore-gate-df-a1-2027-01-02.md`：**25/25 valid/exact/SHA，但 fix 相对 HY official 仍落后，硬门未过线。**

## 1. 结论摘要

- W1 A1 中 20ms/1% iid（D）和 20ms/5% iid（F）的 candidate42/HY official 仅 95.72%/95.83%；差距不在 steady-state post（约 97–98 Mbps），而在 warmup 起点：StreamCore 前 ~200 ms pacing 低、warmup 完成时刻和 official 起点更晚，导致约 90 ms 量级的 drain 差距。
- 根因聚焦在 Fate 的 application-limited 粘滞状态：握手/启动阶段队列暂时为空会被标记为 application-limited；随后发送带数据的 paced batch 虽调用 `OnApplicationLimited(false)`，旧实现直接忽略 false，两个 round（100 ms）内继续清空交付历史并抑制样本。首次低 RTT 冷启动 boost 因此推迟（WeakNet 从预期早期推迟到 ~239 ms，产品 trace 中可见 ~850 ms 才 boost 或直接 drain-saturation）。
- 已落地最小修复：仅在 Fate 中兼容 false（清除 `_lastApplicationLimitedUs`）；`StreamSender` 仅对真正 application-limited 或**发送了数据且非限速空档**的 batch 调用提示，零包 pacing wait 保持中立。BBR 的 false 语义未变，尾部冻结仍由 app-limited true 保留。
- 本地 6 个配对 seed 的产品 A/B（Windows，噪声大）：D drain 中位数 552.6→453.8 ms（−98.8 ms），official 77.09→78.67 Mbps，post 94.95→96.49；F post 93.82→96.31，tail 94.82→96.80，p95 902.8→884.9 ms，但 drain 579.96 vs 541.87 ms（受一个慢 seed 影响）且 official 仅 74.91→75.16。方向正面但不足以代替 A1，尤其 F 的 drain 未改善。
- 证据臂决定：**下一步采用 cab62 作为无修复基线**（candidate42 的 32 KiB accept-buffer 默认在 W2a 四项、W3a 四项均未优于 cab62：W2a L15/L20 official 74.937/72.862 vs 78.757/76.650、GE5b4 77.675 vs 78.155；W3a 四项也都略低）。修复包因此构建在 cab62 源码之上，隔离单一变量。

## 2. 代码与测试

改动（commit `3fd95bc2`）：

- `src/Lingran.StreamCore/FateRateController.cs:162`：`OnApplicationLimited(false)` 现在 `_lastApplicationLimitedUs = -1; return;`；`OnApplicationLimited(true)` 的原清历史/冻结逻辑不变。
- `src/Lingran.StreamCore/StreamSender.cs:389`：计算 `applicationLimited = added < maxPackets && _tokensBytes >= _cfg.PacketWireBytes`；true 才调用 `OnApplicationLimited(nowUs, true)`；非 limited 且 `added > 0` 才调用 false；`added == 0` 的 pacing wait 不改变上次提示。
- `tests/Lingran.StreamCore.Tests/RateControlTests.cs:631`：`Fate_NonLimitedBatchClearsStaleApplicationLimitedGraceImmediately`，验证 idle 后一个非限速 batch 清掉旧 grace，使冷启动 boost 立即发生。
- `tests/Lingran.StreamCore.Tests/RateControlTests.cs:959`：`Sender_FirstNonLimitedBulkBatchClearsApplicationLimitedHint`，从真实 `StreamSender`/空队列开始，验证首个 bulk batch 清除提示且后续 delivery 样本被 Fate 接受。

实测命令：

```powershell
& 'C:/Users/Aloento/.dotnet/dotnet.exe' test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --filter 'FullyQualifiedName~RateControlTests' --logger 'console;verbosity=minimal'
# 通过 53 / 失败 0 / 跳过 0（新增 2 个回归后；原 51 个全部通过）
& 'C:/Users/Aloento/.dotnet/dotnet.exe' test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --no-build --logger 'console;verbosity=minimal'
# 通过 182 / 失败 0 / 跳过 0，19 s
```

## 3. WeakNet 诊断与参数排查（仅诊断，不是门槛证据）

`tests/Lingran.StreamCore.Bench/WeakNetBench.cs` 的进程内 shaper，seed=1，100 Mbps / 20 ms / 32+8 MiB、64 KiB chunk、1 MiB queue、product-like Fate 参数（rate50、max-send128KiB、flow factor3、initial-loss.02、failure-target.30、EWMA .20、extra rows8、max-extra rows8、repair budgets 32KiB/report + 32MiB/s、redundancy1/minloss.03）。WeakNet 当前使用 K=64/SymbolBytes=1400（非产品 K=64/Symbol1412），结果只用于相对诊断。

| 变体 | loss1 official/post/tail Mbps | drain ms | p95 ms | loss5 official/post/tail | drain ms | p95 ms |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| base（修复前） | 94.61 / 97.57 / 101.24 | 64.6 | 144.2 | — | — | — |
| fix（修复后） | 93.99 / 97.53 / 99.24 | 77.7 | 175.7 | 91.29 / 95.74 / 97.22 | 102.6 | 132.2 |
| initial-loss 0.001 | 93.14 / 97.55 / 97.06 | 97.7 | 141.6 | 90.91 / 94.03 / 95.09 | 73.3 | 130.9 |
| extra-repair-rows 0 | 93.33 / 96.53 / 98.01 | 71.4 | 143.4 | 90.89 / 96.99 / 97.42 | 139.4 | 174.1 |
| fixed parity rows 1 | 93.81 / 98.36 / 97.49 | 99.2 | 174.0 | 91.14 / 96.37 / 96.63 | 119.8 | 138.1 |

修复后 WeakNet D 的 cold boost 由约 238.7 ms 提前到 147.8 ms、Cruise 到 351.1 ms；F boost 约 151.6 ms。单次 WeakNet 噪声大，D official 甚至略降；`initial-loss 0.001`/`extra-repair-rows 0`/`fixed1` 均有 post 或 tail 回退，不纳入默认。`--rate-mbps 100` 会让 Startup 在 100 后爬向 150 Mbps（无冷启动保护），同样拒绝。原始 JSON 在共享报告目录 `weaknet/`。

## 4. 本地产品 FairBench 配对 A/B（6 seeds，D/F）

Windows 同机交替运行 `base` 与 `fix`；两者均由本分支构建，`base`=修复前 `fab59d4a` 源码（默认 128 KiB accepted receive buffer，无 32 KiB 默认）、`fix`=当前提交。命令参数：`--arm proxy --transport-shape udp --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1..6 --rtt-ms 20 --loss-pct 1|5 --timeout-seconds 120 --steady-state --steady-state-skip-percent 10 --streamcore-rate-control fate`；同一 Windows runner，base/fix 分别用各自 `--upstream-dir`。host 为共享 Windows 环境，存在慢速运行与噪声；下表仅作本地方向性证据。

| cell | arm | official 中位数 (6 seeds) | post | tail | drain ms | p95 ms | CPU total s/GiB | CPU endpoint s/GiB | wire/app (total) | qDrop |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| D 20ms/1% | base | 77.088 | 94.946 | 96.110 | 552.62 | 876.07 | 71.00 | 59.00 | 1.0458 | 0 |
| D 20ms/1% | fix | 78.669 | 96.485 | 96.690 | 453.84 | 868.66 | 65.33 | 53.00 | 1.0449 | 0 |
| F 20ms/5% | base | 74.906 | 93.817 | 94.817 | 541.87 | 902.76 | 59.67 | 47.33 | 1.0961 | 0 |
| F 20ms/5% | fix | 75.159 | 96.311 | 96.796 | 579.96 | 884.93 | 65.00 | 51.67 | 1.0960 | 0 |

全部 24 行为 `valid=true`、精确字节/SHA-256 匹配、qDrop=0。official 个体值（Mbps）：

- D base：79.791, 77.580, 50.611, 81.612, 76.597, 75.129；fix：77.030, 77.357, 82.380, 81.808, 79.981, 75.651。
- D drain（ms）base：351.89, 555.30, 1203.17, 353.81, 553.32, 551.93；fix：534.36, 516.47, 358.20, 373.86, 391.21, 560.08。
- F base：73.337, 75.146, 74.666, 80.115, 66.264, 78.982；fix：74.854, 76.312, 82.453, 74.867, **49.880**, 75.451。
- F fix seed5 是明显慢运行：official 49.88 / drain 1317.96 ms / p95 1415.74 ms / post 74.06，保留未剔除；它同时拉高 F fix 的 drain 中位数并略拉低 official。即使剔除它，F official 仅约 +0.3 Mbps、drain 约 +72 ms，说明 F 的启动排空尚未由本补丁解决。
- 原始 24 JSON 与 CSV：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-df-local-20270102/local-paired/`、`local-paired-rows.csv`。

## 5. W2/W3 文档索引（均已提交于本分支）

- W2a（20ms UDP shaper 高丢包，10/15/20% iid + GE5b4，36/36 valid）：`docs/zh-CN/streamcore-gate-w2a-2027-01-02.md`。结论：iid15/20% StreamCore 两臂优于 HY fair-BBR，但 GE5b4 HY 明显领先（HY 85.142 vs candidate42 77.675/cab62 78.155）；candidate42 四项均未优于 cab62。
- W2b（20ms 隔离内核 tcp-netem，T1/Tsubasa UDP/fakeTCP，27/27 valid）：`docs/zh-CN/streamcore-gate-w2b-2027-01-02.md`。T1 L10 接近 Tsubasa，L15/L20 崩塌；CPU 只计用户态，内核 softirq 未计。
- W2c（20ms routed tcp-netem，官方 Xray v26.12.31，10/10 valid，含 1 smoke）：`docs/zh-CN/streamcore-gate-w2c-2027-01-02.md`。Xray L20 中位 5.703 Mbps、p95 13.46s；同窗内核 T1/Tsubasa 对照被 cutoff 跳过。
- W3a（120ms UDP shaper 高丢包，37/37 valid）：`docs/zh-CN/streamcore-gate-w3a-2027-01-02.md`。iid10/15/20% StreamCore 两臂 official/p95/CPU/wire 领先本窗 HY；GE5b4 cab62 略高于 HY（72.663 vs 72.010），HY qDrop=879；candidate42 四项均略低于 cab62。
- W3b（120ms 隔离内核 tcp-netem，T1/Tsubasa，28/28 valid）：`docs/zh-CN/streamcore-gate-w3b-2027-01-02.md`。T1 在 10/15/20% 均落后 Tsubasa；CPU 口径限制同上。
- W3c（120ms routed Xray，9 个完成 JSON valid + 1 formal 被 watchdog 终止，L20 n=2）：`docs/zh-CN/streamcore-gate-w3c-2027-01-02.md`。
- 汇总与运行记录：`docs/zh-CN/streamcore-gate-fair-2027-01-02.md` §10–§16、`docs/zh-CN/streamcore-gate-highloss-runbook-2027-01-02.md`；共享原始归档目录 `C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/`。

## 6. 已执行的 A1 短窗候选包与运行方案（结果见 A1 文档）

> 本节是 GO 前准备的候选包与方案；随后按 lead GO 在 A1 以 T0=15:47:40Z 实际执行并完成清理，实测结果见 `docs/zh-CN/streamcore-gate-df-a1-2027-01-02.md`。

- 包：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-df-local-20270102/streamcore-gate-df-cab62fix-3fd95bc2-linux-arm64.tar.gz`
- 大小 **222360667 bytes**，SHA-256 **71a114f7d129e687d577f5c9fac56bb4b40a5e61fd15fb5a5b89b477a6b2f167**；`MANIFEST.sha256` **1700** 条（不含 manifest 自身，本地逐文件 SHA 复核 0 mismatch）。
- 包内容：`cab62fix/product/{cli,server}`（cab62 源码 + 上述 2 文件补丁；固定提交 `3fd95bc2`）、`cab62/product/{cli,server}`（从 W2/W3 r2 包原样提取的未修复基线）、`fairbench/`、`runners/`（platform、HY fair-BBR multi、HY fair-BBR single）。**不含 HY/Xray/Tsubasa 二进制**。
- 关键 SHA-256：fix `Lingran.StreamCore.dll` `9bb4ce8573e10034d8075f8af82c2fcb691e5fc6690e946b3971a89e74f68a04`；cab62 基线 `Lingran.StreamCore.dll` `7985abd39a1a0b5d95b63a3c61640f11a43611dcefa1a6caddb05154a66b6fa8`；fix `lingran.dll` `6a5a0dd3c2185f1191066f04385dfe1a71849f283aafcaab7b1e06c18ee08aa4`、`Lingran.ServerHost.dll` `ff566c3c1be6c4b953085345db7bff38bed31fd8c9ccaec14bddb39147496a7d`；cab62 `lingran.dll` `24f1029d...`、`Lingran.ServerHost.dll` `362c1f34d796da35fe02182026a9fb5940a9ef15442d55f6eec5f78a0c39035f`；FairBench `Lingran.FairBench.dll` `4f4368312d103381dc6316e6193fe91805f392bae5e143f3f9e00f18fced4cdb`、`Lingran.StreamCore.dll` `c84908b652debc420ee53d9f409098e457596418f756c5564c4378480b37fd62`。
- runner SHA-256：platform `9a2c07a9f9a7c007ae5b203d91527596aae36ab949b796cf9f4a0763cc970f70`；HY fair-BBR multi `f631af31ef8f08a11de7d121d9e4938a854e81707463a5947ba85bf562f781a4`；HY fair-BBR single `244a26b3f15dce30e0b8dacfd43ccd455f6966a07e22ab16787e37d99cf802e0`。
- HY 仍需从 A1 pinned cache 复制并核验 SHA-256 `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`；FairBench 以当前提交重新发布（framework-dependent linux-arm64），所有臂共用同一包内 FairBench。

建议的 GO 后最小同窗（24 formal + 1 smoke，预计含上传/校验/清理 6–8 分钟）：

| cell | RTT | loss iid | arms（每 cell 3 reps，seed=rep） | runs |
| --- | ---: | ---: | --- | ---: |
| D | 20 ms | 1% | fix / cab62 / hy_multi / hy_single | 12 |
| F | 20 ms | 5% | fix / cab62 / hy_multi / hy_single | 12 |

轮换顺序按 rep 轮换（rep1 `fix→cab62→hy_multi→hy_single`；rep2 `cab62→hy_multi→hy_single→fix`；rep3 `hy_multi→hy_single→fix→cab62`）。公共参数：`--arm proxy --transport-shape udp --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 --rtt-ms 20 --loss-pct 1|5`；fix/cab62 加 `--streamcore-rate-control fate`，HY 不加；HY multi/single runner 仅拓扑标志不同，均实际 1 endpoint，StreamCore 为 2 endpoints，必须在 JSON 中核对并原样报告。命令模板：

```bash
$DOT $ROOT/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp \
  --runner $ROOT/runners/<arm-runner>.json --upstream-dir $ROOT/<product-or-upstream> \
  --streamcore-rate-control fate --rtt-ms 20 --loss-pct <1|5> --mbps 100 --queue-kib 1024 \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed <rep> --timeout-seconds 180 \
  --steady-state --steady-state-skip-percent 10 --label df_<cell>_<arm>_r<rep> \
  --out $ROOT/out/matrix/df_<cell>_<arm>_r<rep>.json \
  --run-dir $ROOT/out/runs/df_<cell>_<arm>_r<rep>
```

（HY 行去掉 `--streamcore-rate-control fate`；smoke 为 fix 4/1 MiB、0%、20ms、seed1、timeout60；固定 hard cutoff 建议 GO+480s，watchdog 在运行前武装；所有运行在自有 root，结束后清理自有 root/结果 tar/进程并回报 `CLEANUP_OK`。）

判定口径：先看 fix vs hy_multi 的 D/F 各 3-rep official 中位数与离散度、p95、drain、post/tail、wire/app、CPU，且全部 `valid=true`/exact/SHA；fix vs cab62 隔离补丁效果，hy_single 只做拓扑敏感性。**本文件不包含新 A1 结果，也没有任何 A1 胜负声明。**

## 7. 已知限制与下一步

- A1 短窗已在 lead GO 后执行并 `CLEANUP_OK`；仍不得把本地 Windows 数值或 W1 的 HY 数字当作本轮同窗硬门证据，实际 A1 结果见 A1 文档（未过线）。
- 本地 host 噪声包括一个 F fix 慢 seed；D 的本地改善方向明确但幅度不要外推到 A1。
- 修复只处理 early app-limited 粘滞；若 A1 仍见 F drain 落后，下一步单变量应优先查首轮 report/冷启动 boost 确认时序、warmup 起始 queue 深度、encoded parity/HARQ 初始化，而不是继续调大固定初始速率。
- 包内 `cab62fix` 通过 cab62 `git archive` + 提交 `3fd95bc2` 的两文件补丁构建；未把任何上游二进制提交进仓库；A1 上传前应核对包 SHA-256 与 MANIFEST，超时/失败保留原样并回报，不自动重试。
