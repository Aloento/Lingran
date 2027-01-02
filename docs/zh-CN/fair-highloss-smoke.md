# 高丢包与 Gilbert–Elliott 突发丢包冒烟（A1，2027-01-02）

在 A1（Ubuntu 26.04 arm64、4 vCPU、.NET 11.0.101）上针对高 iid 丢包和 5% 平均突发 Gilbert–Elliott（GE）信道进行的单次冒烟测量。这些是探索性、寻找性能悬崖的实验，**不是**替代 1%/5% 晋级门槛的正式数据。所有整形单元都经由 FairBench 目标运行完整产品栈或上游栈，而不是裸 StreamCore 引擎。

原始运行 JSON、日志和暂存清单保留在 git 之外（被忽略的 tmp 报告目录；证据归档 73,008 字节，SHA-256 `eb562a26d59c29b6f934a240b417afcb169e34cc0ebf9150b6cac019b21c1f8d`）。仓库不提交任何上游二进制或生成的运行 JSON。

## 测量口径

- FairBench 提交 `1110c3b9cdd9ba4d51b935661c93018f35853817`（分支 `v1/agent/fair-highloss`）；产品栈由同一 worktree 的 `e5dfbe80` 构建（`cli` 与 `server` 的自包含 `linux-arm64` RuntimeIdentifier 发布），本次任务未修改产品协议或回退策略。
- UDP 整形协议栈（StreamCoreV1 和 Hysteria2）：前向 100 Mbps 字节串行整形、1024 KiB 队列、单向 RTT/2、前向 iid 丢包 10% 或 20%（反向 0%），或 GE 稳态丢包 5%、Bad 突发均值 4 包；全部由种子 1 确定。StreamCoreV1 显式使用 `--streamcore-rate-control fate`（Fate，`BrutalRateMbps=null`）；Hysteria2 runner 声明上下行各 100 Mbps。禁止把 Fate 行与 Brutal100 行混用。
- TCP/TUN 整形协议栈（T1 与 Tsubasa 完整栈）：Linux 隔离 netns 中通过 tc-netem 对回环/哑接口整形，`--transport-shape tcp-netem`，RTT 20/120 ms，前向 iid 丢包 10% 或 20%。内核 netem 丢包 PRNG 不受种子控制；内核 softirq CPU 不计入进程 CPU 总和。这些单元没有 `wire/app` 与 `pps`，因为 FairBench 未采集 netem 计数器。
- 共同负载：24 MiB 计量数据加 8 MiB 预热（`--bytes-mib 32 --warmup-mib 8`）、64 KiB 分块、种子 1、超时 90 s、`--steady-state --steady-state-skip-percent 10`。每个有效行都是该场景的唯一一次重复（`r1`）；精确负载字节数与 SHA-256 均匹配。未运行双向丢包场景。
- 官方 goodput = 计量字节数除以预热后首个计量写入提交至最终接收完成之间的时间。预热后 goodput = 计量字节数除以预热边界完成至最终完成之间的时间。尾部 goodput 丢弃前 floor(计量分块数 × 10%) 个计量分块。p50/p95/p99 是每分块完成时延。CPU-s/GiB 仅用官方窗口，包含端、整形器与测试框架进程（netem 行仅包含端与框架；不含内核 softirq）。
- 外部协议栈：官方 Hysteria2 v2.14.1、Xray-core v26.12.31、Tsubasa v314.72 与 Yamabiko v314.72 归档均匹配发布的校验和/摘要。Tsubasa/Yamabiko 归档匹配 `SHA256SUMS-314.72`（签名未独立做密码学验证）；Tsubasa 采用 PolyForm Noncommercial 1.0.0，仅作本地黑盒基准。未复制任何上游源码。

## FairBench 的改动

### Gilbert–Elliott 突发丢包

`Shaper` 与 `RunCommand` 新增 `--loss-ge-burst-mean <packets>`。它要求启用 FairBench UDP 整形（StreamCore 分支，或使用 `--transport-shape udp` 的 proxy 分支），且正向/反向丢包均为正且小于 100%；direct、tcp-netem 和 runner 自有整形会明确拒绝。两状态链从 Good 开始，每个包前先转移：Good→Bad 概率为 `(loss/100) / (meanBurst × (1 − loss/100))`，Bad→Good 概率为 `1 / meanBurst`；Good 永不丢包、Bad 必丢包，并保持稳态丢包率与 Bad 平均突发长度。相同种子复现相同决策。整形统计暴露 `lossModel`、GE 概率、`lossBursts`、`maxLossBurstPackets`、`geBadAtStop` 与全生命周期计数器；报告配置记录 `lossModel`、`lossGeBurstMeanPackets`、`lossDefinition` 与整形持续时间。

### 线路/应用与恢复可观测性

UDP 整形分支新增 `transportMetrics`。其范围是整个整形器生命周期，包括握手、预热与反向流量，而不只是官方计量窗口。字段包括正反向线路字节与进/出包数、应用总字节与计量字节、线路/应用比（`wireToAppTotal`、`forwardWireToAppMeasured` 等）、包速率、随机丢包、队列丢弃与发送错误。UDP 负载字节不含 IP/UDP 头。`streamCoreRecovery` 只在裸 `--arm streamcore` 诊断中出现，暴露对端 FEC/HARQ 计数（例如 `BlocksRecoveredWithFec`、`HarqRedundantRepairs`、`ExtraRepairRowsSent`、重复包与修复队列丢弃）。完整产品代理栈除非 runner 显式映射，否则不暴露 HARQ/校验行/重传计数。

### 自动回退边界冒烟

`HighLossFallbackSmokeTests` 是合成边界测试，不是带丢包网络实测。它先将 UDP 主载体、再将 fake-TCP 裸载体 `State`/`StartState` 置为 `Unavailable`，验证 `ClientHostCompositeExit` 沿梯队 0 → 1（FastTcpRaw）→ 2（TlsTcp）→ `Unavailable`（`ActiveTier=-1`）下行；新流打开会被 fail-closed 拒绝，每个已打开流只在其原载体上打开一次，梯队切换不释放任何流。审计发现产品组合载体仅在载体状态变化时切换，**没有丢包或质量阈值监控/配置**；高丢包下 StreamCore 可能保持 `Connected` 直到传输层故障。增加质量触发策略仍属后续产品工作，不在本次纯测量任务范围内。

## A1 冒烟矩阵

### 构建与暂存

FairBench 以框架依赖方式发布 `linux-arm64`；产品栈从同一提交自包含发布 `linux-arm64`。已核验二进制 SHA-256：FairBench.dll `ee6afbb1d5445f6549006a6036c82f7bef05366bfefc0577193a20d79cb0fabe`；产品 lingran.dll `6112b394b1b620de7601594b1e5761e51c104c70a00653ca51facb54878c9203` 与 Lingran.ServerHost.dll `7750feeb19aa84a219d3e7970647ffa591e4e6225285131cae8aa0bbcb006809`；Hysteria2 `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`；Xray `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673`。runner 来自已提交的 Linux arm64 产品栈、Hysteria2、T1、Tsubasa 中继/完整栈模板，仅解析暂存路径与占位符。A1 在窗口开始前空闲，冒烟目录归本任务所有，清理时已删除；netns 为空、回环恢复 `noqueue`、无基准进程、剩余 68 GB。

### 无限速基线检查

各协议栈均以无限速方式运行：12 MiB 计量加 4 MiB 预热（`--bytes-mib 16 --warmup-mib 4`）、64 KiB 分块、种子 1、`--arm proxy --transport-shape none`。

| 协议栈 | 无限速 goodput Mbps | p50 / p95 / p99 ms | CPU-s/GiB | 精确字节与 SHA-256 |
| :--- | ---: | :--- | ---: | :--- |
| 回环直连 | 2596.93 | 4.1 / 6.3 / 6.8 | 3.45 | 通过 |
| StreamCoreV1 产品栈（Fate） | 79.55 | 293.6 / 371.1 / 421.7 | 89.98 | 通过 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 79.65 | 288.6 / 339.2 / 344.2 | 159.19 | 通过 |
| T1/TLS-TCP 产品栈 | 1460.48 | 15.5 / 23.9 / 24.9 | 14.30 | 通过 |
| Xray v26.12.31 VLESS/REALITY | 2330.16 | 3.6 / 7.3 / 8.7 | 10.16 | 通过 |

无限速时 Hysteria2 需要一个仅在暂存使用的副本，把 SOCKS 端口占位符改为 `{proxyPort}`，因为未启用整形时 `{shaperClientPort}` 无定义；这是模板/配置问题，不是产品故障。失败配置日志保留在原始证据中。

### 整形结果

每行依次为官方 / 预热后 / 尾部 Mbps；p50/p95/p99 ms；总 CPU-s/GiB；全生命周期线路/应用比与前向输入 pps。24 个整形单元中有 23 个有效并匹配精确字节与 SHA-256；唯一失败是 Xray VLESS/REALITY 在 20 ms / 10% netem（见受阻分支）。

| 完整协议栈 | 场景 | 官方窗口 Mbps | 预热后 Mbps | 尾部 Mbps | p50 / p95 / p99 ms | CPU-s/GiB | 线路/应用（全生命周期） | 前向输入 pps |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: |
| StreamCoreV1 产品栈（Fate） | 20 ms / 10% iid | 78.95 | 93.44 | 92.69 | 388.7 / 458.6 / 472.8 | 194.53 | 1.177 | 5386 |
| StreamCoreV1 产品栈（Fate） | 20 ms / 20% iid | 67.86 | 84.95 | 89.29 | 412.3 / 654.3 / 715.7 | 192.95 | 1.342 | 5263 |
| StreamCoreV1 产品栈（Fate） | 120 ms / 10% iid | 69.82 | 83.98 | 88.60 | 557.1 / 701.0 / 761.9 | 175.28 | 1.191 | 4103 |
| StreamCoreV1 产品栈（Fate） | 120 ms / 20% iid | 66.69 | 86.16 | 87.36 | 582.6 / 721.6 / 826.5 | 170.13 | 1.367 | 4544 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 20 ms / 10% iid | 86.08 | 98.66 | 100.86 | 340.1 / 410.5 / 424.8 | 202.17 | 1.161 | 7917 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 20 ms / 20% iid | 83.42 | 96.44 | 96.31 | 378.4 / 493.1 / 497.7 | 201.28 | 1.322 | 8628 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 120 ms / 10% iid | 70.05 | 94.28 | 95.88 | 726.1 / 914.6 / 930.1 | 184.01 | 1.189 | 6672 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 120 ms / 20% iid | 56.02 | 76.12 | 72.96 | 956.5 / 1238.5 / 1345.6 | 191.74 | 1.335 | 6283 |
| T1/TLS-TCP 产品栈 | 20 ms / 10% iid | 61.17 | 77.49 | 75.32 | 734.9 / 830.4 / 1073.0 | 49.50 | n/a（netem） | n/a（netem） |
| T1/TLS-TCP 产品栈 | 20 ms / 20% iid | 5.63 | 5.89 | 5.43 | 4220.8 / 17993.2 / 20173.5 | 72.12 | n/a（netem） | n/a（netem） |
| T1/TLS-TCP 产品栈 | 120 ms / 10% iid | 20.93 | 33.94 | 35.79 | 2802.3 / 4280.3 / 4422.7 | 25.99 | n/a（netem） | n/a（netem） |
| T1/TLS-TCP 产品栈 | 120 ms / 20% iid | 7.94 | 9.35 | 8.91 | 5850.6 / 8655.3 / 9447.5 | 34.85 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 UDP 完整栈 | 20 ms / 10% iid | 66.12 | 89.70 | 90.81 | 958.8 / 1177.9 / 1303.2 | 56.91 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 UDP 完整栈 | 20 ms / 20% iid | 60.59 | 84.01 | 83.22 | 1171.8 / 1411.8 / 1444.9 | 66.51 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 UDP 完整栈 | 120 ms / 10% iid | 56.63 | 129.52 | 117.32 | 1566.9 / 2001.3 / 2195.7 | 40.70 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 UDP 完整栈 | 120 ms / 20% iid | 52.99 | 96.52 | 91.66 | 1660.3 / 2050.7 / 2165.5 | 67.70 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 fakeTCP 完整栈 | 20 ms / 10% iid | 62.22 | 85.18 | 84.35 | 1077.4 / 1273.6 / 1320.9 | 60.60 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 fakeTCP 完整栈 | 20 ms / 20% iid | 60.58 | 82.53 | 82.69 | 1242.8 / 1518.6 / 1575.4 | 66.27 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 fakeTCP 完整栈 | 120 ms / 10% iid | 55.85 | 131.27 | 118.89 | 1689.5 / 2075.7 / 2134.1 | 41.83 | n/a（netem） | n/a（netem） |
| Tsubasa v314.72 fakeTCP 完整栈 | 120 ms / 20% iid | 51.45 | 96.15 | 86.98 | 1570.6 / 1818.3 / 1825.2 | 63.17 | n/a（netem） | n/a（netem） |
| StreamCoreV1 产品栈（Fate） | 20 ms / GE 5% 均值、突发 4 | 75.91 | 91.67 | 91.43 | 404.6 / 480.2 / 534.1 | 192.94 | 1.113 | 4991 |
| StreamCoreV1 产品栈（Fate） | 120 ms / GE 5% 均值、突发 4 | 71.11 | 89.16 | 90.22 | 623.7 / 838.8 / 953.5 | 164.73 | 1.127 | 4059 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 20 ms / GE 5% 均值、突发 4 | 86.62 | 96.98 | 98.52 | 339.0 / 406.0 / 420.1 | 201.59 | 1.083 | 7492 |
| Hysteria2 v2.14.1（声明 100 Mbps） | 120 ms / GE 5% 均值、突发 4 | 76.97 | 96.58 | 96.81 | 566.6 / 720.1 / 841.2 | 189.84 | 1.092 | 6711 |

### 观察

- **T1/TLS-TCP 是唯一明显的高丢包悬崖。** 20 ms RTT 下从 10% iid 的 61.17 Mbps 跌到 20% 的 5.63 Mbps（p95 17,993 ms 对 830 ms），120 ms 下从 20.93 跌到 7.94 Mbps。内核 tc 整形不计 softirq CPU，因此其 CPU 口径已对它有利。StreamCoreV1 Fate 与 Hysteria2 在 20% iid 下官方仍保持 60+ Mbps，四个非 Xray 协议均完成精确字节传输。
- **StreamCoreV1 Fate 的官方 goodput 落后于 Hysteria2，但尾部窗口差距更小。** 20 ms/10% iid：StreamCoreV1 官方 78.95 对 Hysteria2 86.08 Mbps（尾部 92.69 对 100.86）；20 ms/20%：官方 67.86 对 83.42（尾部 89.29 对 96.31）；120 ms/10%：官方 69.82 对 70.05（尾部 88.60 对 95.88）；120 ms/20%：官方 66.69 对 56.02（尾部 87.36 对 72.96）。StreamCoreV1 官方与尾部的差距是稳态审计已记录的预热积压效应；Hysteria2 在 20/10 的尾部略超 100 Mbps，与整形器突发额度一致，不能解读为超越线速。以上为单次冒烟观察，不是统计上成立的反超结论。
- **GE 5% 均值、突发 4 未在 20/120 ms 触发 UDP 整形分支的性能悬崖**：StreamCoreV1 官方 75.91/71.11 Mbps（尾部 91.43/90.22），Hysteria2 官方 86.62/76.97 Mbps（尾部 98.52/96.81），均精确 SHA。整形器全生命周期线路/应用比为 StreamCoreV1 1.113/1.127，Hysteria2 1.083/1.092。
- **Tsubasa v314.72 的 UDP 与 fakeTCP 完整栈都在 A1 root 下结合 TUN 与 netem 实际运行**，这是这些模板首次完整栈成功。20 ms/10–20% 官方 goodput 为 UDP 66.12/60.59 Mbps、fakeTCP 62.22/60.58 Mbps；120 ms 为 56.63/52.99 与 55.85/51.45 Mbps。**注意：** 120 ms/10% 的预热后/尾部值（UDP 129.52/117.32、fakeTCP 131.27/118.89）超过 100 Mbps 整形链路速率；这与 TUN/流/TCP 出口缓冲将预热积压排入辅助窗口的现象一致。官方窗口值未显示该伪影，不做任何超过 100 Mbps 的能力声明。Tsubasa 行 CPU 不含内核 netem softirq。
- **不使用裸 StreamCore 引擎行作为完整栈对比。** HARQ/FEC/恢复计数只出现在新的裸引擎诊断字段中；完整产品分支不发布这些数据，因此产品栈的校验行/重传对等性仍未测量。

### 受阻分支与不作声明

- **Xray VLESS/REALITY** 在无限速下有效（2330.16 Mbps），但 20 ms/10% netem 下因等待目标抛出 `OperationCanceledException`；客户端记录 SOCKS accept，但服务端没有入站。隔离的 tc-netem 命名空间没有通往 REALITY 公网目标的外部路由/DNS。这是环境/拓扑阻塞，不是协议结论；重试前应使用 FairBench README 已有的路由 veth+NAT 命名空间方案。
- **FastTCP 产品裸路径** 本次未测量：裸 TUN 流量绕过基于回环端口的 tc netem qdisc，因此 T1/Tsubasa 的 netem 设置对它不是有效的同口径整形。需要 veth/隔离拓扑以及 t2-fasttcp 提供的 T2 实验 runner；不提出任何 FastTCP 速度或悬崖声明。
- **未运行 15% 丢包、双向丢包或预热/带宽参数扫描**；本次冒烟范围仅为 20/120 ms 下的 10%、20% iid 与 GE 5%/突发 4。结果来自单一种子/单次重复、100 Mbps/1024 KiB 队列/64 KiB 分块/32 MiB 总量（24 MiB 计量）、仅 A1 arm64。

## 复现

在 Linux arm64 上构建并发布/测试基准，然后使用已提交的示例 runner 和暂存在 git 之外且校验过的外部二进制运行。把占位符替换为暂存路径，把 `<netem-address>` 替换为隔离命名空间已分配的非回环 IPv4。`LINGRAN_FAIR_COMMIT` 仅作信息记录，必须与发布所用 FairBench 提交一致。

```bash
# FairBench：在仓库根目录构建、测试、发布
dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release
dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release
dotnet test tests/Lingran.TlsTcp.Tests/Lingran.TlsTcp.Tests.csproj -c Release --filter FullyQualifiedName~HighLossFallbackSmokeTests
dotnet publish tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release -r linux-arm64 --self-contained false -o <stage>/fairbench

# StreamCoreV1 产品栈，iid 丢包（此处为 20 ms；按需换 120 ms 与 10/20%）
dotnet <stage>/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp \
  --runner runners/streamcore-v1.product.linux-arm64.platform.runner.json --upstream-dir product \
  --streamcore-rate-control fate --rtt-ms 20 --loss-pct 10 --mbps 100 --queue-kib 1024 \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --timeout-seconds 90 \
  --steady-state --steady-state-skip-percent 10 --label smoke-streamcore-20-10-r1 --out runs/smoke-streamcore-20-10-r1.json

# 同一分支改用 GE 稳态丢包 5%、Bad 平均突发 4 包（此处为 20 ms）
dotnet <stage>/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp \
  --runner runners/streamcore-v1.product.linux-arm64.platform.runner.json --upstream-dir product \
  --streamcore-rate-control fate --rtt-ms 20 --loss-pct 5 --loss-ge-burst-mean 4 --mbps 100 --queue-kib 1024 \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --timeout-seconds 90 \
  --steady-state --steady-state-skip-percent 10 --label smoke-streamcore-ge5-b4-20-r1 --out runs/smoke-streamcore-ge5-b4-20-r1.json

# Hysteria2 runner 使用同样的 UDP 整形命令形式；替换 runner/upstream-dir 对：
# --runner runners/hysteria2.linux-arm64.runner.json --upstream-dir upstream（不传 --streamcore-rate-control）

# T1 / Tsubasa 完整栈：Linux root、不启用 FairBench UDP 整形、在隔离 netns 使用 tc-netem
sudo LINGRAN_FAIR_COMMIT=1110c3b9 dotnet <stage>/fairbench/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem --netem-address <netem-address> \
  --runner runners/t1.product.linux-arm64.runner.json --upstream-dir product \
  --rtt-ms 20 --loss-pct 10 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 \
  --chunk-kib 64 --seed 1 --timeout-seconds 90 --steady-state --steady-state-skip-percent 10 \
  --label smoke-t1-20-10-r1 --out runs/smoke-t1-20-10-r1.json
# Tsubasa：--runner runners/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json（或 .faketcp）
#          --upstream-dir upstream
```

无限速基线使用 `--transport-shape none`、`--arm proxy`、16/4 MiB 字节/预热与 60 s 超时；Hysteria2 的暂存无限速副本把 runner 生成的客户端配置中的 `{shaperClientPort}` 替换为 `{proxyPort}`。原始证据回收时排除了 root 所有的测试夹具与套接字，只归档运行 JSON、日志与清单，并在清理时删除了 A1 工作目录。

## 局限与下一步

- 在独占主机上按交替顺序、种子 = 重复编号并至少三次重复后再把任何行晋级为门槛，报告中位数与离散度。本次单次运行不能量化方差。
- 仅在另行批准的窗口增加 15% iid 与双向丢包。针对 Tsubasa TUN 缓冲，应延长预热并在固定跳过量下比较稳态窗口，或在信任预热后大于线速的数值前测量窗口间排空过程。
- 用路由 veth+NAT 命名空间方案修正 Xray VLESS/REALITY 暂存，然后在相同 netem 下测量。FastTCP 裸/fake-TCP 产品路径应经由 veth/tc-netem 或 runner 自有拓扑测量，并明确排除内核 softirq；T2 实验与完整产品栈分开报告。
- 审计得出的产品侧下一步：如果 StreamCoreV1 在丢包超过配置上限时仍保持 `Connected`，增加基于实测 UDP 质量/丢包阈值的策略来触发新流回退；这需要后续产品改动，不能由合成边界冒烟声称已完成。
- 若 netem 行需要与 UDP 整形分支对比 wire/app、pps 与端到端 CPU-s/GiB，应采集 tc 队列/丢包/字节计数，并单独计入内核 softirq CPU。
