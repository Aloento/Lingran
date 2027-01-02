# StreamCoreV1 1%/5% 硬门审计与预热 drain 归因（2027-01-02）

本审计只针对冻结门 C(120ms/1%)、D(20ms/1%)、E(120ms/5%)、F(20ms/5%) 在公平速率控制下与 Hysteria2 的差距。基线为 `main@44f6b811`（已包含 `f3d30858` 高损 HARQ 水位重试修复）；FairBench 计分、窗口、shaper 与 runner 全部未改。本轮未登录 A1，以下都是本地 Windows 完整产品栈诊断，不能替代 A1 三重复门禁。

## 结论（先给失败结论）

- **未找到可在不破坏吞吐/公平 CC 语义前提下、稳定把官方 goodput 从 95–96% 推到 >100% 的产品侧改动，因此没有提交未经证实的默认值改动。** C/D/E/F 硬门仍未关闭，候选仍停在 `main@44f6b811`。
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
