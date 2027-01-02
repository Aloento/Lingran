# StreamCoreV1 本地入口分级接收窗实验（2027-01-02，NO-GO，默认关闭）

> 状态：**NO-GO，不申请 A1，不升默认；该旋钮已被 lead 否决并移除。** 本轮按 lead 指示只在本地验证更靠近应用的入口背压：初始 32 KiB accepted-socket 接收窗、随后放大到 128 KiB；三种触发方式（1 s、2 s、累计转发 8 MiB）均未在 D/F 上得到稳定且无回退的 official/drain 改善，D 多次出现窗口切换期间的严重慢 run。`b9b3f985` 的 opt-in 环境变量（`LINGRAN_STREAMCORE_INGRESS_RECEIVE_RAMP`）、Entry/ClientHost 字段、实现代码与对应测试均已由后续普通提交完整回退；只保留本报告与归档证据，**仓库中不再存在该死开关**。

## 1. 假设与实现（历史记录；相关产品代码已移除）

- 既有诊断：`submit128` 时 8 MiB 中约 5.2 MiB 在 generator→Entry 的本地 TCP/loopback 管道；Entry relay 在途仅 256 KiB。静态 32 KiB receive-only 候选在历史 W2/W3 A1 中未优于 cab62，且本地显示可降低 drain 但有 CPU/吞吐风险。
- 新机制：`EntryServer` 对 accepted socket 先设 `AcceptedReceiveBufferBytes=32 KiB`（发送侧保持128 KiB），在触发条件满足后执行 `client.ReceiveBufferSize = AcceptedReceiveBufferSteadyBytes(128 KiB)`，随后沿用原 256 KiB relay/无 WAN 改动。
- 代码：`EntryServerOptions`/`ClientHostOptions` 新增 `AcceptedReceiveBufferSteadyBytes`、`AcceptedReceiveBufferRampMilliseconds`、`AcceptedReceiveBufferRampAfterBytes` 及对应 `RelayReceiveSocketBuffer*` 字段；`ClientHost.BuildEntryOptions` 与 `FastTcpRawClientHostComposer` 透传；`EntryServer.Socks5.RelayTcpAsync` 启动 ramp 任务（边收边等待定时器/字节阈值，结束时取消）；CLI 环境开关选择初始32KiB、稳态128KiB、累计转发8MiB触发（delay=0）。
- 诊断增强：`EntryIngressDiagnostics.EmitBuffer` 在 accept/ramp 时记录实际 `client.ReceiveBufferSize`（默认关闭）。本地 probe-on 结构检查确认第二连接 `accepted_buffer requestedReceiveBytes=32768 actualReceiveBytes=32768 sendBufferBytes=131072`，即小窗确实设置在 accepted socket；该 probe-on 数据不用于 A/B。
- 未改 FairBench 评分/runner、warmup/submit 协议、StreamCore WAN/FEC/率控默认；探针在下列所有 A/B 中关闭（probe-off）。

## 2. 本地 probe-off 证据（Windows，100 Mbps/20 ms/32+8 MiB，Fate，seed1..3）

每格为 3 seeds 中位数；`subOff = submit128 − comp0`（ms，来自 state.bin）、`drain = warmupDone − submit128`。全部 run `valid=true / bytesExact=true / sha256Match=true`，queueDrop=0，wire≈1.045–1.046(D)/1.094–1.097(F)。

### 2.1 1 s 定时触发

| 格/臂 | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| D base | 77.05 | 97.121 | 97.545 | 871.5 | 209.1 | 540.0 | 48.00 |
| D ramp1s | 82.13 | 96.677 | 97.098 | 846.0 | 385.8 | 368.9 | 63.33 |
| F base | 74.771 | 94.863 | 96.805 | 895.5 | 190.0 | 570.3 | 59.33 |
| F ramp1s | 75.799 | 96.236 | 96.237 | 865.6 | 191.9 | 571.0 | 62.00 |

D 的 media 改善明显（official +5.08 Mbps、drain −171 ms、subOff +177 ms、p95 −25 ms），但 CPU total +15.3 s/GiB；F drain 几乎不变，only official +1.03/p95 −30 ms。1 s 位于启动提交边界附近，seed 间是否在 submit128 前放大窗口不同，机制不稳定。

### 2.2 2 s 定时触发

| 格/臂 | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| D base | 77.264 | 97.673 | 98.047 | 876.4 | 213.0 | 547.1 | 68.67 |
| D ramp2s | 76.934 | 94.871 | 98.251 | 850.4 | 305.8 | 468.8 | 51.33 |
| F base | 74.883 | 95.843 | 96.705 | 895.2 | 183.8 | 583.4 | 73.33 |
| F ramp2s | 75.890 | 96.359 | 97.021 | 859.3 | 177.2 | 563.5 | 65.33 |

F 三次 official 均高约 +1.0 Mbps且 p95 均下降约35 ms；D official 中位数略降0.33 Mbps，且 D seed1 出现严重慢 run（official 64.83、post 75.09、tail 131.28、p95 1719.5 ms，仍 valid/exact/SHA），说明在连接中段改 SO_RCVBUF 会引起 Windows TCP 窗口/节奏异常。drain/subOff 的 D 改善也被该异常污染，不能作为稳定收益。

### 2.3 累计转发 8 MiB 触发（当前 CLI 候选）

| 格/臂 | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| D base | 81.035 | 95.470 | 96.570 | 875.6 | 354.4 | 374.7 | 68.00 |
| D ramp8MiB | 77.444 | 95.260 | 95.420 | 860.4 | 408.3 | 558.4 | 62.00 |
| F base | 80.692 | 96.230 | 97.080 | 908.1 | 368.2 | 391.1 | 71.33 |
| F ramp8MiB | 80.936 | 95.700 | 95.850 | 871.5 | 374.9 | 383.8 | 67.33 |

D seed3 发生严重慢 run（official 45.30、post 68.10、tail 72.58、p95 1715.7 ms、drain 1487.9 ms、warmupDoneSpan 2151 ms，仍 valid/exact/SHA）；D 中位数 drain 从374.7升到558.4 ms、official −3.59 Mbps。F 仅 official +0.24 Mbps、p95 −36.6 ms，post/tail 各约 −0.5/−1.2 Mbps 且 CPU噪声大。**未达到稳定改善门槛。**

### 2.4 对照/完整性

- 另跑了静态32 KiB（延迟60 s后放大，等价小窗持续）与普通 base 的 D/F seed1 对照：D official 75.664→77.630、drain 565.3→525.6 ms；F official 82.470→80.928、drain 364.1→374.4 ms；方向不一致且单次，不构成门槛证据。
- 全部40条已归档 run 均 valid/exact/SHA、qDrop=0；两份 600 s 临时无效 run（延迟超过验证范围导致客户端配置拒绝）为诊断失误，不计入统计，最终代码范围为1..60000 ms；最终候选使用字节触发。
- 原始行 CSV/归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-receive-ramp-20270102/`（`rows.csv`、`time-1s/`、`time-2s/`、`bytes-8mib/`、runner 与 state.bin）。

## 3. 测试与默认状态

- Entry 聚焦/全量：23/23 focused、全量 **123/123** 通过；ClientHost composer 聚焦 **29/29**；CLI ingress 聚焦 **19/19**。测试覆盖：初始/稳态接收窗范围、必须提供 delay 或 afterBytes 触发、steady不得小于initial、accepted/ramp 实际选项 plumbing、定时与字节触发下 relay 前后数据/半关闭正常。
- 当前源码已与 `4a0041d7` 的默认入口和探针路径一致：不包含 receive-only32KiB 分级窗、不包含 `LINGRAN_STREAMCORE_INGRESS_RECEIVE_RAMP` 开关或 Entry/ClientHost ramp 字段，仍为 relay256KiB/socket128KiB；不请求 A1。
- 本报告与共享归档仅作失败证据；无死开关、无运行时可改窗代码。后续机制独立评估，不恢复本旋钮。

## 4. 结论与下一步

1. **NO-GO**：运行时改 accepted socket SO_RCVBUF 在 D 上产生不可接受的长尾/慢 run，F 增益不足以抵消风险；该方向不再调参或申请 A1。
2. 下一步应避免在连接中段修改 TCP socket 缓冲：优先研究无需改窗的入口读循环/有界批处理背压（例如 Entry 读取与 StreamCore flow 写入的同速率节流、或跨本地回环的无额外复制队列），并用同一 probe-off + state.bin（subOff/drain/goodput/post/tail/p95/CPU/qDrop）口径验证；没有稳定证据前不发 A1。
