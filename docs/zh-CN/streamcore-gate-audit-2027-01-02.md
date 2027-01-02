# StreamCoreV1 1%/5% 硬门审计与预热 drain 归因（2027-01-02）

本审计只针对冻结门 C(120ms/1%)、D(20ms/1%)、E(120ms/5%)、F(20ms/5%) 在公平速率控制下与 Hysteria2 的差距。基线为 `main@44f6b811`（已包含 `f3d30858` 高损 HARQ 水位重试修复）；FairBench 计分、窗口、shaper 与 runner 全部未改。本轮未登录 A1，以下都是本地 Windows 完整产品栈诊断，不能替代 A1 三重复门禁。

## 结论（先给失败结论）

**（初稿失败结论，已被 §7 后续候选部分更新）** 初稿未找到可在不破坏吞吐/公平 CC 语义前提下稳定推到 >100% 的产品侧改动。后续按 lead 指示单变量复测 accepted socket receive 缓冲后，**32KiB 候选达到本地候选门槛，已实现为 C# 改动（§7）**；C/D/E/F 硬门仍未关闭，需 A1 三重复验证，不能引用本地数据当门禁结果。
- 本地完整产品栈上，官方窗口差距几乎全部是 `warmupDrainInsideOfficialWindowSeconds`：D 基线 official **83.53**、postWarmup **97.37**、tail **98.02 Mbps**，drain **342.8ms**。把 drain 假设性压到 HY A1 的 ~245ms 才能接近 87+ Mbps；稳态速率本身已与 A1/HY 同档。不能把假设推算当测量。
- 预热开始时 FairBench 已把 8 MiB warmup 写入客户端本地 TCP socket；官方时钟（首个 measured chunk 的 `WriteAsync` 调用前）启动时，仍有约 **4 MiB / 65 个 warmup chunk** 尚未完成。对 Entry 中继加入临时只读诊断后，首 measured submit 时 proxy 只读到 **4,521,984 / 8,388,608 bytes（54%）**，其余约 3.7 MiB 尚在 FairBench 写入端 TCP/OS 发送缓冲与回环栈，不在 StreamCore 可控流窗内。该诊断日志代码已还原，不在提交中。
- 收紧 StreamCore 流窗因子、启动流窗、流控 socket 缓冲或中继缓冲，在本地产品栈要么无可重复收益、要么触发另一档更高积压（official 77–79、drain 0.50–0.68s），要么 collapse（official 39、post48）；与仓库已记录的 WeakNet/产品实验结果一致。
- 因此**下一步不应继续在 32+8 MiB FairBench official 窗口内寻找隐藏缓冲技巧**。需由 lead 决策：在 A1 做一次只读诊断（state.bin + 现有 diag 日志）确认 Linux 上同样比例，或把硬门/对照改为 128+8 / 256+8 长跑或把 postWarmup/tail 作为辅助证据；同时继续优化真实稳态吞吐/p95/CPU，而不是改 benchmark 口径。

## 1. 环境与复现命令

- 主机：Windows 10.0.19045 x64，32 逻辑 CPU，.NET 11.0.1；本地共享主机，其他进程负载导致单次运行存在明显双峰噪声（见 §3）。
- 构建：`dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release -p:NuGetAudit=false`。
- 产品发布（自包含 win-x64，`PublishReadyToRun=false`）到 ignored `tmp/gate-win/{cli,server}`，并用经 SHA-256 校验的官方 MsQuic OpenSSL DLL（`7AAC9F08...CC9`，位于共享 `C:/Codes/Lingran/tmp/msquic-native/msquic.dll`）覆盖两端；该 DLL 未提交。
- 基线 D 单次命令（其他单变量只改标注项）：

```powershell
$env:LINGRAN_STREAMCORE_DIAG_SESSION_STATS='1'
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy ^
  --runner tests/Lingran.FairBench/examples/streamcore-v1.product.windows-amd64.runner.json ^
  --upstream-dir tmp/gate-win --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 ^
  --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --timeout-seconds 120 ^
  --label gate-base-D --out tmp/gate-local/gate-base-D.json ^
  --steady-state --steady-state-skip-percent 10 --streamcore-rate-control fate
```

- 全部运行的 `valid=true`、`bytesExact=true`、`sha256Match=true`；D loss0 基线 shaper forward `PacketsIn=PacketsOut=24461`、`QueueDropPackets=0`，wire/app `34343705/33600012 = 1.022`。原始 JSON 在本地 ignored `tmp/gate-local/`，未提交。

## 2. 单变量产品诊断结果（D：100Mbps/20ms/0% loss，32+8MiB，seed1，除非注明）

| 实验（仅一项变化） | official | postWarmup | tail | p95 ms | drain ms | total CPU-s/GiB | 判断 |
|---|---:|---:|---:|---:|---:|---:|---|
| 基线（默认 fate，factor3，socket128KiB，relay256KiB，init50） | 83.53 | 97.37 | 98.02 | 839.0 | 342.8 | 60.7 | 基线 |
| flow factor 1.0 | 38.97 | 48.23 | 48.34 | 1623.1 | 991.6 | 54.0 | collapse，否决 |
| flow factor 1.5 | 78.01 | 97.02 | 96.91 | 1536.3 | 505.8 | 77.3 | 回退，否决 |
| flow factor 2.0 | 82.33 | 95.93 | 96.19 | 857.8 | 346.7 | 52.0 | drain 无改善、post 回退 |
| flow factor 4.0 | 77.26 | 97.12 | 97.18 | 843.8 | 532.9 | 54.7 | 积压增多，否决 |
| initial rate 30 / 60 / 100 / 120 | 82.64 / 83.49 / 79.65 / 76.30 | 95.86 / 97.58 / 98.13 / 96.94 | — | 837–856 | 336 / 348 / 476 / 562 | 46.7–78.7 | 双峰噪声；无稳定收益 |
| accepted socket 16 / 32 / 64 / 256 KiB | 84.18 / 84.14 / 84.43 / 72.63 | 97.66 / 97.35 / 97.90 / 96.29 | — | 820 / 803 / 838 / 848 | 330 / 325 / 328 / 681 | 64.0 / 68.7 / 52.7 / 58.7 | ≤64KiB 仅 ~0.3–0.4 Mbps 级波动；256KiB 明显退化；不保留 |
| relayBuffer 64KiB + socket 16 / 32 / 64 KiB | 84.15 / 77.78 / 77.38 | 97.34 / 96.95 / 97.73 | — | 800 / 809 / 823 | 324 / 512 / 542 | 48.7 / 46.0 / 70.0 | 32/64KiB 组合落入高 drain 档；不保留 |
| 固定 100Mbps pacing（`brutal100`，仅机制诊断、非公平门证据） | 76.37 | 95.40 | 97.36 | 860.4 | 525.7 | 51.3 | 不能证明“尽早 100Mbps”可改善 official |

补充：服务端中继 `StreamBufferSize` 16KiB→64KiB 的试验（D/E/F）。D seed1 official84.48/post97.79/drain324ms，但同配置 D seed2 official48.88/post72.48/drain1341ms，E/F 也处于慢档（official76.08/74.46，drain557/588ms），无法从本机噪声中证明收益，代码已完整还原，未提交。Entry 逐次读日志诊断运行自身因日志开销使 CPU 偏高（total95.3），只用于定位，不作为性能样本。

## 3. 预热 drain 的机理证据

### 3.1 FairBench `state.bin` 时间线（基线 D）

- `submit0(default measured chunk 128)` = `751409602592` QPC ticks；warmup 完成 = `751413030394`；差值 **0.3427802s**，与 JSON `warmupDrainInsideOfficialWindowSeconds` 完全一致。
- 相对 submit0 的 warmup 完成时刻：chunk0 `-0.4138s`、chunk64 `+0.0095s`、chunk120 `+0.3056s`、chunk127 `+0.3428s`。即**首个 measured submit 时仍有 65/128 个 warmup chunk（4.125 MiB）未完成**，之后按约 97–98Mbps 速率排空。
- 同一运行中 measured chunk 128–139 在第一个 6ms 内即被提交（写入本地 proxy），而 warmup 仍在排空；说明 FairBench 写入端并未被产品反压阻止写入，而是先被本地 TCP/OS 发送缓冲吸收。

### 3.2 Entry 读取定位（独立诊断运行；临时诊断代码已还原）

- 在 `EntryServer.Socks5.cs` 的 `PumpClientToFlowAsync` 临时记录每次 `ReadAsync`/`WriteAsync` QPC（仅 `LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1` 时输出到 stderr），重发布 CLI 后同配置运行。
- 该运行 `submit0=755902790262`；submit0 前最后一次完成读取累计 **4,521,984 bytes**（warmup 8MiB 的 **54%**，读取开始于 `-0.0019s`），下一次读取完成在 `+0.0306s`。即**约 3.7 MiB warmup 尚未被 proxy 读取**，其余在 FairBench 的 TCP send buffer / OS 回环栈，不在 StreamCore `ByteRingBuffer` 或发送流窗内。
- 该诊断运行 official76.59/post95.24/drain514.6ms，受逐读取 stderr 开销及本机双峰影响；它证明数据位置，不用于性能结论。

### 3.3 为什么产品侧收紧缓冲不能稳定修复

- FairBench 上传端 `RunCommand` 用默认 `TcpClient` + `NetworkStream.WriteAsync` 顺序写 64KiB chunk；Windows 回环发送端会吸收数 MiB 未读数据。官方窗口从首个 measured chunk 发起 `WriteAsync` 起算，包含此前已写入但尚未投递的 warmup backlog（FairBench README §20 已审计该定义）。
- 产品若缩小自己的流窗/socket 缓冲：`flow factor 1.5/2` 使 startup 变慢或 collapse，drain 不降反升；`AcceptedSocketBuffer` 16–64KiB 只把 drain 从342.8ms量级降到324–330ms（噪声范围且吞吐收益不一致），不能把 32+8MiB official 推到 HY 的 87+Mbps；server relay更大缓冲没有可重复收益。
- 之前已合入的 bounded startup flow-window 实验（见 `docs/zh-CN/streamcore-udp-weaknet-integration-2027-01.md` §实验2：factor1.5/1000ms 使 D good69.99、firstSubmit1793ms；全局 factor2 使 D/F 回退）结论是“warmDrain 反升、D/F 严重回退”，本轮完整产品栈再次复现该方向不可行。
- 因而在这个 benchmark 定义下，官方 32+8MiB 的剩余差距主要是 **FairBench writer 领先量 + 操作系统 TCP 发送缓冲 + 官方窗口包含 warmup drain**，不是可由 StreamCore 在不破坏稳态语义下可靠压缩的产品内队列。**不通过修改 FairBench、客户端休眠、限速写入端或延长 warmup 来制造收益。**

## 4. 已知 A1 事实与本轮边界

- 既有 A1（非本轮新测）：cab62 A/D/F 三格3rep official83.73/82.89/81.62 vs HY fixed100 87.47/86.92/85.52（95–96%）；p95 432.8/445.5/452.7 vs353.3/371.8/391.7；wire SC1.0235/1.0416/1.0916 vs HY1.0218/1.0323/1.0757；warmDrain SC352.3/363/402ms vs HY245.4/254/281.5ms。SC post/tail约97.5–98.1/97.0–98.1。故 A/D/F 差距同样集中在 warmup drain。
- E20 261d7592 新窗结果：candidate 3rep mean44.03、p95avg875.7ms、CPU205.8s/GiB、wire1.3567；HY fair-BBR valid两rep mean41.02（第三rep 4.87为严重 outlier），candidate p95更低但CPU +43.7%/wire高。该格不是1%/5%硬门主路径，本轮未新动。
- 本轮没有 A1 GO，没有运行 A1，没有生成/暗示新 A1、Hysteria2 或 Tsubasa 实测；本地数字只做单变量归因，不具门禁资格。

## 5. 下一组单变量实验（申请 lead GO 后执行）

### 5.1 产品修复所需的最小 A1 只读诊断（优先）

1. 用当前候选（main44f6b811）跑 32+8MiB、100Mbps、seed1、RTT20/120 的 D/B 各1次，加 `--steady-state --steady-state-skip-percent 10` 和 `LINGRAN_STREAMCORE_DIAG_SESSION_STATS=1`；归档原始 JSON、client/server logs、`state.bin`、`shaper.json`。重点只读三个数：`warmupDrainInsideOfficialWindowSeconds`、submit0 后未完成的 warmup chunk 数、同窗 HY fair-BBR 的对应值。
2. 若需要区分“FairBench sender buffer”与“产品流窗”，仅在诊断分支临时加 Entry 只读读取累计日志，不改默认路径；A1 上若 submit0 时 proxy 已读取 warmup ≥80% 且 drain 仍>0.3s，则产品流窗是主因，才值得继续做启动窗口 C# 实验；若 proxy 读取同样只有 ~50–60%，结论与本地一致，应停止在32+8 official上追 drain。
3. 清理只删本次自己的临时目录/进程/netns/qdisc，报告 CLEANUP_OK；不碰其他任务目录。

### 5.2 公平对比下一组单变量矩阵（不伪报结果）

- 对象：完整产品栈 StreamCoreV1 `fate`（默认 Initial50/FlowFactor3）对 Hysteria2 Linux arm64 公平 BBR runner（固定100Mbps仅作独立诊断，不与 fair 行混表）；Tsubasa UDP/fakeTCP 仍为尽力参考，未拿到相同 runner/窗口时不声称严格对比。
- 单变量网格：RTT ∈ {20,120,200} ms × forward loss ∈ {0%,5%,10%,20%,40%}（iid），100Mbps，queue1024KiB，32+8MiB 先筛，再对 128+8、256+8 做长跑；每格3重复 seed=rep，交替 arm 顺序；64KiB chunk，`--steady-state --steady-state-skip-percent 10`，同一 A1 主机/4vCPU/同一 shaper 窗口。
- 每行必须记录：valid/failure、bytesExact、SHA256 match、official goodput与window、postWarmup、tail、warmupDrain、p95 chunk latency、wire/app（shaper forward BytesOut/AppBytesReceived）、queueDrop/randomLoss、CPU-s/GiB（total/endpoint/shaper/harness分列）、原始 runner/config/JSON SHA。
- 任何变化一次只改一个自变量；失败/回退立即记录并还原代码，不把单重复/噪声当结论，不改 FairBench 计分与窗口。

## 6. 本轮提交边界

- 保留：本审计文档；未保留临时 C# 诊断覆写、Entry 日志、server relay64K 试验，全部已 `git checkout --` 还原。
- 因此本分支不宣称完成 C/D/E/F 严格胜门，仅交付可复现证据、已否决方向与下一步 A1 诊断/对比协议。

## 7. 后续单变量：accepted socket SO_RCVBUF=32KiB 候选（2027-01-02 后续）

### 7.1 实现

- 根因回看：原 `EntryServer.AcceptConnection` 把 `AcceptedSocketBufferBytes`（CLI 默认128KiB）同时写到 accepted socket 的 `ReceiveBufferSize` 与 `SendBufferSize`。本轮将 receive 与 send 解耦：
  - `EntryServerOptions` 新增 `AcceptedReceiveBufferBytes`（默认0=回退到旧 `AcceptedSocketBufferBytes`，合法非零范围4096..16MiB）；`ClientHostOptions` 新增 `RelayReceiveSocketBufferBytes`（默认0，范围同上）；`ClientHost.BuildEntryOptions`、`FastTcpRawClientHostComposer.CopyHostOptions` 传递该字段。
  - CLI StreamCore 产品路径显式设置 `RelayReceiveSocketBufferBytes = 32 * 1024`，发送侧保持 `RelaySocketBufferBytes = 128 * 1024`。Entry 在 accept 后先设置 `client.ReceiveBufferSize = 32KiB`，再设置发送缓冲128KiB；不修改 FairBench 或公平 CC。
- 每流停止读取语义：Entry 的 `PumpClientToFlowAsync` 顺序执行 `await reader.ReadAsync(...)` → `await flow.WriteAsync(...)`。`StreamCoreTcpFlow.WriteAsync` 等待 `StreamCoreTlsSession.WriteAsync`，后者写入 `StreamCoreStream` 的有界 `ByteRingBuffer`（`MaxSendBufferBytes=128KiB`）；ring 满时 `ByteRingBuffer.WriteAsync` 等待可写空间，Entry 在该 await 返回前不会再次读取 socket。`EntryBufferedReader` 只保存握手期间首次 recv 的已读字节（上限 `RelayBufferSize=256KiB`），中继阶段无额外预读。因此没有把内核缓冲读空后藏入无界用户队列。

### 7.2 单变量结果（Windows 完整产品 FairBench，32+8MiB、100Mbps、seed1..6，fate，`--steady-state --steady-state-skip-percent 10`）

- 控制：只改 accepted socket 的接收缓冲（临时诊断 env 指定32/64/128/256KiB；发送缓冲固定128KiB），其余参数与产品 runner 不变。A=20ms/0% loss，D=20ms/1%，F=120ms/5%。32/128KiB 各6重复（seed1..6，奇偶重复交替先跑顺序），64/256KiB 各3重复；全部最终计入的运行 `valid=true`、`bytesExact=true`、`sha256Match=true`。运行期间有两次启动探针25s超时（entry_start_failed，非传输失败），已重跑替换并计入；临时诊断 env 已删除，正式候选使用 clean 配置。
- 中位数（official / postWarmup / tail Mbps，p95 ms，drain ms，total CPU-s/GiB）：

| 设置 | A（n=6/3） | D（n=6/3） | F（n=6/3） |
|---|---|---|---|
| 128KiB（基线） | 77.38 / 97.35 / 97.42 / 841.9 / 537.7 / 80.0 | 79.44 / 96.72 / 97.28 / 869.2 / 446.6 / 70.7 | 72.40 / 95.35 / 96.32 / 1048.2 / 674.9 / 53.0 |
| 32KiB（候选） | **83.21** / 97.16 / 97.84 / **818.5** / **339.7** / 69.3 | **80.65** / 96.65 / 97.09 / **836.7** / **345.9** / 88.0 | **74.88** / 96.48 / 96.97 / **1024.4** / **622.5** / 50.0 |
| 64KiB（n=3） | 84.17 / 97.66 / 97.97 / 839.1 / 337.5 / 56.0 | 81.36 / 96.53 / 96.38 / 877.6 / 389.0 / 79.3 | 70.94 / 95.95 / 97.10 / 1041.4 / 736.2 / 49.3 |
| 256KiB（n=3） | 75.70 / 97.08 / 97.55 / 849.0 / 585.7 / 70.0 | 76.95 / 96.82 / 96.92 / 880.5 / 545.9 / 77.3 | 70.84 / 96.54 / 97.40 / 1067.7 / 754.0 / 41.3 |

- 32KiB 相对128KiB 中位数：A/D/F official **+5.83 / +1.21 / +2.48 Mbps**，postWarmup −0.19 / −0.07 / +1.13，tail +0.42 / −0.19 / +0.65，p95 **−23.4 / −32.5 / −23.8 ms**，drain **−198 / −101 / −52 ms**；post/tail 变化在本地波动范围内，official/p95/drain 三格同向改善。代价：D 的 total CPU 中位数高17.3 s/GiB（A/F 更低，但本地共享主机 CPU 噪声大，需 A1 CPU列验证）。
- 原始逐次值（seed1..6，32 vs128 official Mbps）：A 83.92/83.19/83.23/78.17/71.88/83.87 vs 76.48/77.45/78.38/77.15/77.31/83.60；D 83.52/76.44/83.77/79.07/82.23/75.44 vs 81.97/83.41/82.82/75.22/76.92/76.18；F 70.86/70.14/76.73/74.00/76.10/75.76 vs 70.75/74.33/75.52/74.01/69.98/70.79。双峰波动明显（同设置可见慢档），故只报中位数、最小..最大，不挑单次。
- 1Gbps sanity（shaper 1000Mbps，queue1024KiB，32+8MiB；本机实际 post≈110–150Mbps，受 Windows 主机/本机 controller 上限制约，非1Gbps真实吞吐）：32 vs128 各3重复 A1G(20ms/0%) 中位数 official 110.03 vs 99.30、post 149.12 vs 133.63、tail 154.07 vs 137.85、p95 634.5 vs 667.5ms；B1G(120ms/0%) official 91.10 vs 85.16、post 109.92 vs 111.03、tail 112.15 vs 112.81、p95 752.2 vs 819.7ms。32KiB 未见显著高吞吐受伤，A1G 有1次慢档 outlier（75.41/105.37）。64/256KiB 单次 post≈138–143/110–112Mbps，未优于32KiB。
- 注意：本地公平 runner 与产品二进制均为同机多进程，其他任务负载导致双峰；32KiB 的收益必须用 A1 同窗 B/D/F 与 HY fair-BBR 各3重复确认。实验期 CLI 曾将 StreamCore 路径 receive设为32KiB/send128KiB；A1 结果出来后在 §8 已撤回该默认值，仅保留显式 opt-in 选项。

### 7.3 HY runner 本地入口缓冲证据与边界

- 本地 `tmp/fair/upstream/hysteria-windows-amd64.exe` 已随此前清理不存在，本轮无法重跑本地 HY；不伪造/不下载未校验二进制。
- [hysteria2.runner.json](C:/Codes/Lingran-wt/streamcore-gate/tests/Lingran.FairBench/examples/hysteria2.runner.json) 只配置 SOCKS5 监听与上下行带宽（第43–51行），没有 accepted socket receive buffer 覆写，HY 使用自身二进制默认入口缓冲。
- `tests/Lingran.FairBench/README.md` §20.2.1 的既有本地 HY 诊断已显示 HY 同样受预热窗口影响：warmup 1/4/8MiB 时 HY `warmupDrainInsideOfficialWindowSeconds` 为 0.108/0.291/0.470s，official 相应 92.31/83.89/77.02Mbps（postWarmup 96.00/93.62/93.88）。因此本地入口/OS 缓冲并非 StreamCore 独有；若 StreamCore 显式将 receive 收到32KiB而 HY 保持其默认，这是产品默认可控项差异，需在 A1 对比表如实标注 HY runner 无该覆写，并同表报告 warmup drain。

### 7.4 本轮候选状态

- 代码与测试改动：`src/Lingran.Entry/EntryServer.cs`、`EntryServerOptions.cs`、`src/Lingran.ClientHost/ClientHost.cs`、`ClientHostModels.cs`、`src/Lingran.StreamCore.Client/FastTcpRawClientHostComposer.cs`、`src/Lingran.Cli/CliCommandLine.cs`、`tests/Lingran.Entry.Tests/EntryServerOptionsTests.cs`、`tests/Lingran.ClientHost.Tests/StreamCoreClientHostComposerTests.cs`。
  - 聚焦测试：`EntryServerOptionsTests`（全部通过）与 `StreamCoreClientHostComposerTests`（29/29通过），默认/范围/透传单测已加。A1 同窗结果见 §8：candidate D/F 未达硬门；32KiB 默认已撤回，仅保留 opt-in 代码。

## 8. A1 同窗实测（2027-01-02 11:10–11:17，GO 窗口）与撤回默认

### 8.1 条件与有效性

- 使用 `streamcore-gate-candidate-42e16792-linux-arm64.tar.gz`（SHA-256 `e9d8890f9ffa5aa44cfe4a7d7723dd141f7bffb3ce3d7a3cfc938b68714f03f3`）；MANIFEST 全通过。HY Linux arm64 二进制 SHA-256 `01dc94b66fbe0b59e8ccf9884bf86436f705aa85d5ad91b41e4392edc2ac18`，fair-BBR runner 与 platform runner SHA 校验通过。
- 独占 A1，candidate 与同窗 HY fair-BBR 交替 3 reps × 4 格；顺序 D(20ms/1%)→F(20ms/5%)→E(120ms/5%)→C(120ms/1%)；32+8MiB、100Mbps、queue1024KiB、fate、`--steady-state --steady-state-skip-percent 10`。**24/24 全部 `valid=true`、`bytesExact=true`、`sha256Match=true`**；candidate forward `QueueDropPackets=0` 全格，HY D/F 为0、E median245、C median631。
- 拓扑与配置注意：candidate `multiEndpoint=true`（2 endpoint），HY `multiEndpoint=false`（1 endpoint），与 cab62 历史 setup 相同；HY runner 没有 accepted socket buffer 覆写，使用其二进制默认入口缓冲。该不对称必须随结果披露。
- 原始结果：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-a1-20270102-42e16792/streamcore-gate-a1-42e16792-results.tar.gz`（bytes195969，SHA-256 `6137223861239a4f88a8569d94f299515ad560160d40b8a80eda697c5d6a1e9a`），解压含24个 JSON、runner日志；同目录有 `matrix-rows.csv`、`matrix-groups.csv`。
- GO 10:10:28Z，最后 run 10:15:05Z（4m37s），清理完成 10:16:34Z（6m06s，≤9min硬timer）。清理仅删除本次自建 `/home/ubuntu/scgate-42e16792-20270102-1110`、tar与结果tar；检查无残留目录/进程/netns/qdisc，**CLEANUP_OK**。

### 8.2 同窗中位数（candidate / HY fair-BBR）

| 格 | official Mbps | ×HY | post Mbps | tail Mbps | drain ms | p95 ms | total CPU-s/GiB | endpoint CPU | wire/app | qDropFwd |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D 20ms/1% | 81.631 / 86.573 | 94.29% | 97.058 / 97.861 | 96.786 / 98.303 | 390.14 / 271.28 | 430.90 / 397.87 | 191.00 / 199.09 | 94.29 / 105.39 | 1.031 / 1.022 | 0 / 0 |
| F 20ms/5% | 80.088 / 83.504 | 95.91% | 96.151 / 95.152 | 96.504 / 94.261 | 419.96 / 287.61 | 441.62 / 391.29 | 193.25 / 203.14 | 99.84 / 105.39 | 1.037 / 1.022 | 0 / 0 |
| E 120ms/5% | 75.905 / 62.197 | **122.04%** | 96.102 / 79.613 | 97.516 / 79.527 | 566.31 / 602.28 | 621.04 / 900.24 | 162.93 / 205.25 | 70.40 / 106.67 | 1.038 / 1.022 | 0 / 245 |
| C 120ms/1% | 76.736 / 75.147 | **102.11%** | 96.000 / 100.353 | 97.865 / 98.221 | 506.88 / 663.87 | 605.30 / 739.40 | 161.59 / 181.87 | 68.69 / 96.85 | 1.032 / 1.022 | 0 / 631 |

- 逐reps official：D candidate 81.631/81.347/82.213 vs HY 86.885/86.573/86.444；F candidate 79.817/80.088/81.878 vs HY 83.504/83.934/82.988；E candidate 72.258/75.905/76.035 vs HY 64.608/61.948/62.197；C candidate 77.349/76.736/76.214 vs HY 75.061/75.542/75.147。
- **结论：E、C 两格 candidate 严格胜 HY 且 p95/CPU 更好；D、F 两格 official 未胜（约94.3%/95.9%）、p95 劣于 HY（drain约多119–132ms）。C/D/E/F 四格严格胜且 p95 不劣化的硬门仍未关闭。** candidate total/endpoint CPU 中位数四格都低于 HY，qDrop=0，但 wire/app 高约0.9–1.5%，不能抵消 D/F official 失败。C 格 HY post/tail 中位数高于 candidate，说明 official 优势部分来自 HY 更大的 drain；E 格 HY 出现利用率下降/丢包，candidate 优势需按原样报告不得外推。
- 与本地 Windows 中位数的方向不完全一致（本地32KiB在A/D/F看似提高了 official），说明本地共享主机双峰噪声不能作为门禁结论；不得挑选单次或本地数据宣称闭合。

### 8.3 默认撤回与后续边界

- lead m04982 决定：**32KiB accepted receive 不设默认、不合并 main，保持分支实验；E/C 胜、D/F 仍败，硬门未关；停止新实验确保分支 clean**。
- 本轮提交从 `src/Lingran.Cli/CliCommandLine.cs` 撤回 `RelayReceiveSocketBufferBytes = 32 * 1024`，产品默认继续走既有128KiB接收/发送设置。`EntryServerOptions.AcceptedReceiveBufferBytes`、`ClientHostOptions.RelayReceiveSocketBufferBytes` 及对应校验/映射/测试保留为显式 opt-in，未在任何生产默认配置启用。
- 不再占用 A1；如后续找到 D/F 明确机理候选，须先在本地做单变量验证并报告，再请求 lead 决定是否值得窗口；当前四格硬门仍未关闭，实验结论以本节 A1 原始数据为准。
