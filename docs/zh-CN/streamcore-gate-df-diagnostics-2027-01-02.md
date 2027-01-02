# StreamCoreV1 gate-df 本地时序诊断、入口缓冲与分配优化记录（2027-01-02）

> 范围：`C:/Codes/Lingran-wt/streamcore-gate`，分支 `v1/agent/streamcore-gate`（基于 `134bfd5a`）。本文只记录本地 probe-off 对照、可复现诊断工具与代码优化；**没有新的 A1 运行结果，不改变公平性评分，不声明 gate 已通过**。默认率控/协议参数和 CLI 默认入口缓冲保持不变。

## 1. 背景与结论摘要

- A1 短窗（`docs/zh-CN/streamcore-gate-df-a1-2027-01-02.md`）显示 D/F official goodput 仍低于 Hysteria2，且 `warmupDrain` 约慢 107 ms（D fix 374.5 ms vs HY 267.6 ms）。
- 把 FairBench `state.bin` 的时钟与产品侧 session 探针按 QPC 对齐后，D/F 的 8 MiB warmup 总耗时只差约 10–30 ms；HY 的优势主要是 `submit128` 相对 `comp0` 晚约 84–99 ms，即 HY 让 generator 更晚提交 measured chunk、本地预提交积压更少，而不是 UDP 传输/重组更快。
- D 本地 ingress 探针显示 `submit128` 时 8 MiB 中约 5.2 MiB 在 generator→TCP/loopback 内核缓冲里，Entry relay 在途仅 256 KiB；Entry forwarded 与 StreamCore app_write 的时间几乎同步（8 MiB 里程碑相差 0.2 ms）。
- probe-off 筛选：将本地 accepted socket 128 KiB→32 KiB 虽然降 p95，但 D/F official/post 多数回退，**拒绝作默认**；relay 128/64/32 KiB × socket 128/64 KiB 组合在 Windows 共享机上方差过大，不能用现有 2-seed 结果选默认/选臂。
- 保留一项低风险 C# 分配优化：`EntryServer` relay 的两个 buffer 改为 `ArrayPool<byte>.Shared` 租还（CLI StreamCore 路径默认 256 KiB×2，即每连接少分配 512 KiB LOH），并加回归测试；线性时序对照 varA 两次均高于同轮 oldfix，但样本受共享机噪声影响，**不宣称 gate 收益**。
- 为后续 A1 单变量试验保留显式 opt-in 入口调节（默认 256/128 KiB，未设置为默认行为）：`LINGRAN_STREAMCORE_INGRESS_RELAY_KIB`、`LINGRAN_STREAMCORE_INGRESS_SOCKET_KIB`。

## 2. 仪器与复现方式

### 2.1 产品侧时序探针

- 文件：`src/Lingran.StreamCore/StreamCoreDiagnostics.cs`，挂在 `DuplexSession` 与 `StreamCoreStream`。默认关闭（`LINGRAN_STREAMCORE_DIAG_TIMELINE=1` 才输出）。
- 输出 `STREAMCORE_TIMELINE {json}`：`ev/role/sid/pid/qpc/freq/wallMs/tMs` 及事件字段（`session_start`、`state`、`send`、`recv`、`app_write`、`app_read`）。
- 事件缓存在内存、会话关闭时 flush 到 stderr，避免实时 JSON 写锁扰动；`sid` 区分同一连接的两个 `StreamCoreDuplexSession`（健康检查 session 先启动，数据 session 后启动）。
- 采样：默认稀疏模式（`app_write/app_read` 每 1 MiB 总量桶、`recv` 每 512 包、`send` 状态变化）；`LINGRAN_STREAMCORE_DIAG_TIMELINE_VERBOSE=1` 时回到 10 ms（前 1.5 s）/250 ms 采样。

### 2.2 本地入口（Entry relay）探针

- 文件：`src/Lingran.Entry/EntryIngressDiagnostics.cs`，挂在 `EntryServer.Socks5.cs` 的 `RelayTcpAsync` 泵计数。默认关闭（`LINGRAN_STREAMCORE_DIAG_INGRESS=1`）。
- 输出 `LINGRAN_INGRESS_TIMELINE {json}`：`totalRead`（从 accepted socket 读到的明文字节）、`totalForwarded`（写入 Entry flow 的字节）、`lastBytes`，按 256 KiB 桶变化触发；关闭时只多一次静态布尔判断，无分配/写日志。

### 2.3 时钟对齐

- FairBench `state.bin`：header 256 字节，`magic=LFBENCH2`；chunk 大小/计数、`bytesReceived`、`warmupDoneFlag`、`windowStartTicks`、`submits[off256+8*i]`、`completions[off256+8*ChunkCount+8*i]`（实现见 `tests/Lingran.FairBench/RunState.cs`）。
- Linux A1 的 state ticks 为 1e9/s，Windows 本地为 10 MHz（QPC）；对齐时用同一 session 的 client `session_start.qpc` 与 `state` 的 ticks 求差，固定数据 session 后比较 `comp0`、`submit128`、`warmupDone`。
- **仅结构定位**：开启探针（尤其 verbose/console 或 ingress+core 同时开启）会扰动 Fate 与共享机调度（例如同 binary probe-off D official≈82.6，sparse-on 曾出现 67.8/25.6 的慢样本）。所有 A/B 判定使用 **probe-off**；probe-on 数字只用于解释队列/时钟关系。

## 3. 关键观测

### 3.1 本地入口与核心边界（D，100 Mbps/20 ms/1% loss，32+8 MiB，seed1，probe-on 结构参考）

- 数据 session：`comp0` 时 Entry 已读 851,968 B、已转发 589,824 B、在途 262,144 B；`submit128=comp0+196.7 ms` 时 ingress `totalRead=2,949,120 B (2.81 MiB)`、`totalForwarded=2,686,976 B (2.56 MiB)`、Entry relay 在途 262,144 B (256 KiB)。
- 约 8 MiB 中其余约 5.2 MiB 位于 generator→Entry 的 TCP/loopback 本地管道（无 TUN；本地产品路径为 SOCKS5→Entry relay→TLS1.3→StreamCoreStream→UDP→ServerHost→TcpExit→target）。
- 里程碑：ingress read 1/2/4/8 MiB 相对 `comp0` 约 +6.3/+120.8/+295.0/+630.9 ms；forwarded 8 MiB 在 +650.4 ms，StreamCore `app_write` 8 MiB 在 +650.2 ms；`warmupDone` 在 +732.3 ms；official `warmupDrain` 535.6 ms。
- 结论：在 Entry 用户态与 StreamCore 写队列之间几乎没有可削减的积压；要显著缩短 warmupDrain，需要改变本地 TCP/loopback 预提交容积或产品入口背压策略，而不是只改 WAN carrier 的收包/重组。

### 3.2 A1 state.bin 温启动轮廓（现有归档的二次分析，非新运行）

单位为 ms，D/F 均为每格 3 个有效 run 的中位数，均相对各自 `comp0`；`drain = warmupDone − submit128`。

| 格 | 臂 | submit128 − comp0 | drain | warmupDone − comp0 |
|---|---|---:|---:|---:|
| D | fix | 360.0 | 374.5 | 734.3 |
| D | cab62 | 425.0 | 361.6 | 783.1 |
| D | hy_multi | 459.1 | 267.6 | 714.9 |
| D | hy_single | 437.2 | 279.4 | 716.7 |
| F | fix | 377.2 | 378.9 | 756.1 |
| F | cab62 | 437.0 | 386.3 | 827.3 |
| F | hy_multi | 460.8 | 278.6 | 746.5 |
| F | hy_single | 454.9 | 277.1 | 744.6 |

- HY 的 generator 提交 measured chunk 晚约 84–99 ms；fix 的 warmup 8 MiB 实际接收完成只比 HY 晚约 10–30 ms。official 窗口从 `submit128` 开始，因此 HY 的约 107 ms drain 优势主要来自**更晚开始计时的本地预提交策略**。
- 本地额外观测到同一路径每个连接有两个 StreamCore session（首个为健康检查），后续探针/对齐必须按 `sid` 过滤，避免把首 session 的 `app_write` 混入数据 session。

## 4. probe-off 筛选（Windows 共享机，不能替代 A1 gate）

### 4.1 入口 socket buffer 降低被否决

3-seed probe-off，同一构建，仅 `RelaySocketBufferBytes` 128 KiB→32 KiB（`RelayBufferSize` 256 KiB 不变）：

| 格 | 配置 | official Mbps (median) | post Mbps | tail Mbps | p95 ms | warmupDrain ms | CPU s/GiB |
|---|---|---:|---:|---:|---:|---:|---:|
| D | baseline 256/128 | 82.27 | 97.14 | 98.06 | 874.3 | 358.3 | 68.0 |
| D | candidate relay256/socket32 | 77.40 | 97.48 | 98.90 | 836.9 | 543.1 | 60.7 |
| F | baseline 256/128 | 75.49 | 95.33 | 95.85 | 892.6 | 555.6 | 54.7 |
| F | candidate relay256/socket32 | 74.00 | 92.43 | 93.24 | 867.4 | 542.3 | 77.3 |

D 全部 run 的 official/post 回退、warmupDrain 变差；F 多数 official/post 回退。**拒绝 32 KiB socket 默认值**。

### 4.2 relay/socket 组合 2-seed D 筛选

probe-off D（20 ms/1%/100 Mbps/32+8 MiB）两 seed 的 official goodput（Mbps；括号为 seed1/seed2 warmupDrain ms）：

| relay KiB / socket KiB | seed1 | seed2 | 备注 |
|---|---:|---:|---|
| 256 / 128 (base) | 76.180 | 77.339 | drain 547.1 / 550.9 |
| 128 / 128 | 82.870 | 75.814 | drain 352.0 / 598.9 |
| 64 / 128 | 76.729 | 71.925 | drain 540.0 / 671.1 |
| 32 / 128 | 77.335 | 57.946 | drain 534.7 / 782.0，seed2 疑似 Fate 塌缩 |
| 128 / 64 | 70.424 | 76.436 | drain 662.1 / 543.5 |
| 64 / 64 | 77.310 | 77.183 | drain 526.6 / 564.1 |
| 32 / 64 | 76.248 | 74.815 | drain 564.4 / 554.9 |

同一基线的 2-seed 方差和单次 Fate 状态波动足以反转排名；**没有足够证据选择任一组合为默认**。最终源码的 CLI 单 seed smoke 仍有效且 SHA/exact 通过：base 76.440 Mbps / post 96.505 / tail 95.550 / drain 0.5476 s / p95 884.8 ms / CPU 79.33 s/GiB；env `RELAY_KIB=64, SOCKET_KIB=64` 74.956 / 94.464 / 94.372 / 0.5547 s / 878.0 ms / 41.33 s/GiB。该 smoke 只验证 opt-in env 能生效，不构成默认变更依据。

### 4.3 UDP socket 缓冲临时筛选

仅作探索、未保留为默认：server UDP receive 8 MiB→1 MiB 在单次 D seed1 曾令 warmupDrain 535→468 ms、official 77.4→78.9 Mbps，但高 RTO/高损 CPU 与吞吐风险未验证；client send 4 MiB→512 KiB、all512/all1024 等组合无稳定收益或明显回退。临时 env 已在提交源码移除；默认客户端 4/4 MiB、服务端 8/4 MiB 不变。

## 5. 已落地的 C# 优化与回归覆盖

### 5.1 Entry relay 缓冲池化

- `src/Lingran.Entry/EntryServer.Socks5.cs`：`RelayTcpAsync` 的 `clientBuffer`/`flowBuffer` 由每连接 `new byte[RelayBufferSize]` 改为 `ArrayPool<byte>.Shared.Rent`，在 `Task.WhenAll` 后通过 `finally` 归还；`EntryIngressDiagnostics.Flush()` 保持在释放前执行。
- 收益（代码可核对）：CLI StreamCore 路径默认 `RelayBufferSize=256 KiB`，每连接原先分配两块 256 KiB 大对象（LOH），现为租用并在连接结束时归还；**每连接减少约 512 KiB 托管堆分配**，降低 GC/LOH 压力。未改变 relay 字节转发语义或 socket buffer 默认值。
- 曾同步把 `EntryBufferedReader` 的握手预读窗口限到 16 KiB，但隔离对照中该改动与入口提前放行相关，已还原为 `_options.RelayBufferSize`（见 `EntryServer.cs:357`），仅保留 ArrayPool pooling。
- 回归：`tests/Lingran.Entry.Tests/Socks5ConnectTests.cs` 新增 `Pipelined_bytes_larger_than_handshake_reader_buffer_are_forwarded_unchanged`，把 16 KiB+517 B payload 与 SOCKS5 CONNECT 请求流水发送并逐字节断言转发内容；覆盖 pool rent/return 与流水数据不被读取器截断/丢失。
- 共享机交替对照（D seed1，probe-off，oldfix=pre-pooling build，varA=pooling-only build）：

| 顺序 | 臂 | official Mbps | post Mbps | tail Mbps | p95 ms |
|---|---|---:|---:|---:|---:|
| A1 | oldfix | 72.047 | 92.393 | 92.869 | 908.2 |
| A1 | varA | 77.599 | 97.045 | 96.941 | 881.0 |
| A2 | oldfix | 77.111 | 97.004 | 96.423 | 857.1 |
| A2 | varA | 81.336 | 96.603 | 96.776 | 865.8 |

varA 两次均高于同轮 oldfix，但 oldfix 自身 72–81 Mbps 波动明显；只能视为方向性本地证据，不能替代 A1 或宣称 gate 改善。

### 5.2 可逆入口 tuning 开关（默认不变）

- `src/Lingran.Cli/CliCommandLine.cs`：仅 StreamCoreV1 的 `hostOptions` 读取 `LINGRAN_STREAMCORE_INGRESS_RELAY_KIB`（默认 256，有效 1–1024）与 `LINGRAN_STREAMCORE_INGRESS_SOCKET_KIB`（默认 128，有效 4–16384），经 `ResolveStreamCoreIngressKib` 校验；未设置/非法值回退默认，不改变 WAN 帧、率控或 FairBench 评分。
- 测试：`tests/Lingran.Cli.Tests/StreamCoreIngressTuningTests.cs` 14 项覆盖合法/边界/非法/默认回退。

### 5.3 诊断探针（默认关闭，非产品行为变更）

- `StreamCoreDiagnostics` + `DuplexSession`/`StreamCoreStream` 挂点，以及 `EntryIngressDiagnostics` + Entry relay 挂点；均只有显式设置环境变量时才启用，默认布尔判断下不产生事件/JSON。

## 6. 下一组单变量实验（计划，尚无新结果）

1. **弱网横向矩阵（与 Tsubasa/Hysteria2 公平对照）**：固定 100 Mbps、32 MiB measured + 8 MiB warmup、64 KiB chunk、同一 FairBench runner/窗口/seed（每格 n=3，先 smoke 1 rep）。第一层 loss sweep：20 ms RTT 下 loss 0/5/10/20/40%；第二层 RTT sweep：loss 0/5% 下 RTT 20/120/200 ms。StreamCore 使用 Fate 公平配置；Hysteria2 UDP 用公平 BBR runner；Tsubasa UDP/fakeTCP 仅作参考路线；**不得用 Brutal 固定速率 StreamCore 作 hard-gate 证据**。每格记录 official goodput、post/tail、wire/app 比、CPU-s/GiB（official 窗口口径）、p95、warmupDrain、SHA/exact/valid，原始 JSON 与配置一并归档。
2. **入口单独变量（A1 空闲且 lead GO 后）**：固定 D(20 ms/1%) 与 F(20 ms/5%)、fix 基线、同一 package 仅改 runner `client.env` 的 relay/socket 两变量；先单臂 3-rep 对比 default vs 候选，再决定是否换默认。建议候选按先前请求覆盖 socket 64/128 KiB × relay 128/64/32 KiB，但每次只改变一个变量；避免同窗加入过多臂导致无法统计。探针环境变量保持全部未设置。
3. **验证口径**：候选仅在 probe-off 3-rep 中位 official/post/tail 不退化且 p95/warmupDrain/CPU 有稳定改善时考虑采纳；仍须满足与 HY 的同场 hard gate 才可能合入 main，不以本地共享机单次结果或 probe-on 结果决策。

## 7. 实测命令与结果

- `dotnet test tests/Lingran.Entry.Tests/Lingran.Entry.Tests.csproj -c Release`：**120/120 通过**（2 s），含新增流水 payload 回归；聚焦 `Socks5ConnectTests` 15/15。
- `dotnet test tests/Lingran.Cli.Tests/Lingran.Cli.Tests.csproj -c Release --filter 'FullyQualifiedName~StreamCoreIngressTuningTests'`：**14/14 通过**（136 ms）。
- `dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release`：**182/182 通过**（20 s）。首次运行在其他子代理并发构建时 `DuplexLoopbackTests.WindowsLoopbackThroughputSmokeAtLeastOneGbpsClass` 报 384.32 Mbps（阈值 1 Gbps）失败；主机负载降低后该测试聚焦重跑 1/1、完整重跑 182/182 通过。之后同一 smoke 在主机调度/计时环境变化时又出现 184–251 Mbps 失败（其余 181 项仍通过），恢复代码顺序后仍出现；最终源码与 182/182 通过时的源码一致。该测试对共享机定时器/负载敏感，未修改其阈值/测试，也不把它计入本分支回归改动。
- 最终产品发布：`dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained false -p:PublishReadyToRun=false` 与 `src/Lingran.ServerHost/Lingran.ServerHost.csproj` 同参数，0 错误；FairBench proxy/udp loopback 两次 smoke 均 `valid=true, bytesExact=true, sha256Match=true`（见 §4.2）。

## 8. 未测边界与限制

- 本文所有本地数字来自 Windows 共享主机（调查时多个子代理构建/测试，dotnet/MSBuild 进程 33–66，单次 official 波动 72–83 Mbps，偶发 Fate 塌缩）；不能作 A1 替代、不能归因于单个变量除非有同窗 probe-off 重复。
- 探针只覆盖 SOCKS5→Entry→TLS→StreamCore→UDP→ServerHost→TcpExit 的本地产品路径，没有 TUN；没有新的 A1、Docker、Linux、WAN tc/shaping 或 Tsubasa/Hysteria2 实测。
- 入口 tuning 只影响本地 accepted TCP/Entry relay 缓冲，不改 WAN carrier；其是否能缩小 Linux A1 warmupDrain 与 HY 差距尚未验证（A1 历史数据表明差距主要来自 generator 侧提交时机，可能需要更靠近应用的背压/窗口机制）。
- 没有修改 FairBench 评分/runner 逻辑、StreamCore WAN 默认、main、workflow 或 PR；未伪造任何 A1/Tsubasa 数据。
