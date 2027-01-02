# StreamCoreV1 Entry 有界上传读批背压：机制假设与收敛门（2027-01-02）

> 目的：在不改 live socket 缓冲、不改 WAN/FEC/率控/评分和官方 warmup/submit 协议的前提下，用单一固定候选验证 Entry 上传读循环的有界批处理能否缩短 `submit128` 相对 `comp0` 的偏移与 `warmupDrain`。**先写清假设/判定，再只测一个候选；不通过即停止并移除，不扫批大小。**

## 1. 机制假设

- 当前 `EntryServer.Socks5.RelayTcpAsync` 的 `PumpClientToFlowAsync` 每次 `ReadAsync` 可读取最多 `RelayBufferSize=256 KiB`，随后才 `flow.WriteAsync` 并等待下游接收。`EntryBufferedReader` 与 relay 每次只保留一个缓冲区，已经是有界的；但在启动阶段一次读空较大的 socket receive window 后，会让本地 loopback TCP 产生较大的连续 ACK/window 更新突发。
- 候选只改变**上传方向**：每次从 accepted socket 读取至多 **32 KiB**（接收窗口 128 KiB 的四分之一），写入并等待 `flow.WriteAsync` 完成后再读下一批；复用同一个 pooled buffer，不增加用户态队列或并发读。下载方向保持 256 KiB，不调整 `SO_RCVBUF/SO_SNDBUF` 或任何 socket 选项。
- 为什么可能缩短 `submit128` 偏移与 drain，而不仅是延迟读取：每次只在上一批被 StreamCore flow 接受后才从 socket 取下一批，接收窗口以 ≤32 KiB 的粒度重新打开，使 ACK/窗口更新与下游实际消费速率同步、而非以 256 KiB 突发打开。若这会抑制 loopback 发送端在启动阶段的 cwnd/sndbuf 自动膨胀，则 generator 在第 8 MiB warmup 写入本地 socket 时会**更早遇到发送缓冲/窗口背压**，`submit128` 发生得更晚（相对 `comp0` 的偏移增大）；同时已经提前积压在 generator 内核发送缓冲里的字节数 C 变小，接收端完成 warmup 所需的剩余时间 `drain ≈ C / 链路速率` 随之缩短。两者不是简单把整条时间线平移：仅仅 sleep/延迟读而不减少在途缓冲，只会把 submit128 和 warmupDone 一起推迟，drain 不会下降。
- 风险：更小的读批可能增加 syscall/续体次数与 CPU；若 TCP 自动调优仍按其他因素膨胀 sndbuf，或 32 KiB 批次在本地 loopback 无足够影响，则 drain/submit128 偏移不会稳定改善，候选应否决。

## 2. 单一候选与实现边界

- 候选开关：仅用于本地 A/B 的 `LINGRAN_STREAMCORE_INGRESS_UPLOAD_BATCH=1`（默认关闭）；开启时 CLI 对 StreamCoreV1 设置 `RelayUploadBatchBytes=32 KiB`。Entry 在 `PumpClientToFlowAsync` 用 `min(RelayBufferSize, RelayUploadBatchBytes)` 控制单次读上限；0 表示保持原 `RelayBufferSize`。
- 无 live socket 大小修改；无额外缓冲/队列；`ArrayPool` 复用、均匀背压、半关闭/取消/异常语义不变；下载路径与 WAN 默认不变。
- 相关自动测试：选项范围/默认/透传/非法值；支持 32 KiB 批次下上传数据逐字节一致、跨批边界、并发下载半关闭；默认关闭时现有 Enter/ClientHost/CLI 测试保持绿。

## 3. 本地 probe-off 验证口径与收敛时限

- 同一 Windows 主机、同一产品发布、probe-off；D=20 ms/1% loss、F=20 ms/5% loss，100 Mbps/1024 KiB queue/32+8 MiB/64 KiB chunk，seed1..3 各一次，base 与 candidate 交错运行。每次从 JSON+`state.bin` 计算：official/postWarmup/tail Mbps、p95、`submit128−comp0`、`warmupDrain`、CPU total/endpoint s/GiB、wire/app、queueDrop/randomLoss；必须 `valid=true/bytesExact=true/sha256Match=true`。
- **通过门**：D 与 F 两格 3-rep 中位 `submit128` 偏移或 drain 均向有利方向稳定改善（且不是靠个别慢 run 拉高偏移；剔除/保留均看的原始逐 run 方向一致更好），official/post/tail 不退化（允许本地小幅噪声但中位不得明显下降），CPU 不显著上升；至少两格中位 drain 均下降才考虑 A1 单候选 3-rep 同窗 HY。
- **收敛时限**：只测试这一个 32 KiB 候选、一轮 12 个 formal run（D/F×base/cand×3 seeds）；不尝试其他批大小/超时/混合触发。若未同时满足 D/F 稳定改善且不伤吞吐/CPU，立即 NO-GO、回退该 opt-in 产品代码/环境开关并汇报，不再继续扫参。
