# FastTcp v2：共享 StreamCore 之上的不可靠外观载体

[English](../en/fasttcp-streamcore-v2.md) | **简体中文** · [FastTCP 实验](fasttcp-experiment.md) · [文档索引](index.md)

> [!WARNING]
> 状态：仅为机制工作。本分支**没有 gate-eligible 结论**，没有 A1 主机运行，也没有远程测量记录。单元测试与进程内回环 transport 证明的是共享核心策略和生命周期修复的正确性，不是相对 Hysteria2、上游 Tsubasa 或 VLESS/REALITY 的吞吐、公平性或抗检测能力。本改动未把 FastTcp v2 外观载体接入任何产品宿主或配置档；载体原型位于独立的 `t2-fasttcp` 实验分支。

## 架构边界

- **FastTcp v2 是不可靠外观载体。** 每个伪 TCP 报文承载一个 StreamCore wire datagram。载体只负责原始 IP/TUN/WinDivert 抓包发包、类 TCP 报文封装、端口过滤、SYN 准入/封面与有界交接队列；不做 TCP 重传、重组、pacing、拥塞控制、RACK 或尾丢包探测。
- **StreamCore 是可靠的唯一交付与容量权威。** 共享的 `StreamCoreDuplexSession`、`StreamSender`、`StreamReceiver`、自适应 parity/FEC、HARQ、修复调度、pacing 与公平速率控制器运行在载体之上，并使用与 StreamCoreV1 over UDP 相同的 wire v2 会话。
- **TunnelCore 只保留 T1。** 它是内核 TCP 之上 TLS 的可靠字节外壳；T2 FastTcp v2 不调用 TunnelCore 可靠流。
- **共享核心审计。** `StreamCoreDuplexSession` 已接受任意 `IStreamCoreDatagramTransport`；FEC/HARQ/修复依据 wire 序列号与 REPORT 反馈工作，不依赖 UDP socket 状态。若 transport 同时实现 `IStreamCoreSyncSendTransport`，会话使用同步 `Send` 快路；否则用池化缓冲通过 `SendAsync` 发送。Linux sendmmsg/recvmmsg 批处理路径仅对 `SocketDatagramTransport` 启用，因此外观载体走托管发送/接收循环。

## 公平容量策略与执行

| 控制器 | 是否由投递反馈驱动 | 是否允许用于公平标记的 FastTcp v2 transport | 说明 |
| :--- | :--- | :--- | :--- |
| `Fate`（默认） | 是 | 是 | 基于投递速率与损失归因；随机丢包只做有界补偿，拥塞损失不补偿。 |
| `Bbr` | 是 | 是 | 延迟/损失感知的最大投递速率探测，具有有界启动超调、排空与短周期探测。 |
| `Brutal` | 否 | 否 | 运维固定速率、忽略容量反馈；仅为旧的非标记 transport（socket/UDP 兼容）和旧测试保留。 |
| `Cubic` / `Reno` | 不适用 | 否 | 共享 StreamCore 控制器集合中不存在；仅存在于下文所述已退役的 FastTcp v1 原型。 |

- `src/Lingran.StreamCore/FairRatePolicy.cs` 新增 `IStreamCoreFairRateRequiredTransport`（空能力标记）、`IStreamCoreClosedAwareTransport`（`bool IsClosed`）与 `StreamCoreFairRatePolicy`（`IsFairRateControlMode`、`EnsureFairCapacity`）。`EnsureFairCapacity` 校验配置并以 `ArgumentException` 拒绝 `RateControlMode.Brutal`。
- `StreamCoreDuplexSession` 在 transport 实现公平速率标记时于构造函数调用 `EnsureFairCapacity`。FastTcp v2 必须给外观 transport 加标记，并在配置入口调用同一 helper；未实现标记的 transport 保留 v2 之前契约，因此现有 UDP/`Brutal` 测试与 socket 行为不变。
- 通道契约：同步发送队列满时可以抛 `InvalidOperationException`。`SendLoop` 现在将该异常计入 `SendErrors`，丢弃已收集的这一批并继续运行，不再杀死发送线程；被丢弃报文的恢复由 StreamCore REPORT/修复/FEC/HARQ 负责。
- Transport 存活：若实现 closed-aware 的 transport 在接收或发送失败后 `IsClosed` 为真，`StreamCoreDuplexSession` 会停止两个循环并以 `IOException` Abort 流读写环形缓冲，使 FastTcp 对端 RST 能及时让挂起的读取和后续写入失败。未实现标记的 transport（包括连接 UDP 的瞬态 `SocketException`/`IOException`）保持旧重试路径。终止性失败对这次失败接收只将 `ReceiveErrors` 加一，不再忙等循环。
- 本分支聚焦验证（net11.0，Windows，Release，2027-01-01）：新增 `TransportLifecyclePolicyTests` 4/4；完整 `Lingran.StreamCore.Tests` 119/119；`Lingran.StreamCore.Security.Tests` 90/90；`Lingran.StreamCore.Carrier.Tests` 53/53。这些仅为回环/单元结果。

```powershell
dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --filter "FullyQualifiedName~TransportLifecyclePolicyTests"
# 4 passed
dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --no-restore
# 119 passed; Security 90 passed; Carrier 53 passed
```

## 旧可靠 TCP 栈的退出路径

- `src/Lingran.FastTcp` 下旧 v1 原型（`FastTcpConnection.cs`、`FastTcpStack.cs`、`FastTcpCongestionControl.cs`、`ByteQueue.cs`）是一套独立的类 TCP 可靠栈，拥有自己的重组、重传/RTO 与 Reno、CUBIC、受门控 Unbounded 拥塞控制。独立的 `t2-fasttcp` 实验分支还给该旧连接增加了 RACK 风格损失检测与尾丢包探测。这些都不是 T2 v2 设计。
- **v2 产品路径规则：** 只有 `FakeTcpAppearance*`/`FakeTcpStreamCoreServer` 载体代码可以接入 `StreamCoreTlsSecurity` 与 `StreamCoreDuplexSession`；v2 代码不得构造 `FakeTcpConnection`、`FastTcpStack`、`FastTcpCongestionControl` 或其 RACK/TLP 定时器。载体不执行 TCP 重传、pacing、CC 或重组，固定速率 `Brutal` 会被公平速率标记拒绝。
- 旧可靠栈仅保留为实验代码与负控材料，直至其实验命令/测试迁移或退役；本分支未接入产品。未来清理可在 v2 实验台不再需要该对照基线后删除旧栈及其模拟/透明封装。`TunnelCore` 未改动，继续作为 T1 可靠字节外壳。

## 相对上游 Tsubasa 与 VLESS 的公平弱网验证计划

- **当前结论：不具备 gate 资格。** 本分支尚未在受控弱网上执行相对上游 Tsubasa、VLESS/REALITY 或 Hysteria2 的对比。下面的计划是未来取证协议，不是结果。
- **对照与公平控制。** 使用未修改的官方上游 Tsubasa 二进制与标准 VLESS/REALITY 实现（记录精确版本、校验和与公开配置）作为 TCP 基线；所有实现使用相同主机、内核、MTU/MSS、FastTcp 的 TLS 终结点的位置、流数量与 CPU 配额。不得复制或翻译上游源码，只学习公开机制/配置。内核 TCP 基线保留标准 GSO/GRO/TSO；记录每项设置，不得为基线关闭它们，也不得暗中为 FastTcp 开启等效 offload。
- **路径与负载。** 在隔离 Linux 双主机或网络命名空间实验台上，用 `tc netem`/qdisc 构造共享 drop-tail FIFO 瓶颈，在 0%、1%、5% 丢包与 20/50/100/200 ms RTT、轻抖动/乱序以及上行/下行两个方向分别运行。所有实现使用同一长流批量传输、请求/响应混合与 3 流共享场景；瓶颈内加入并发内核 TCP CUBIC/BBR 流以测量公平性，而不仅是单流吞吐。
- **指标与重复。** 记录应用层有效吞吐、p50/p95/p99 完成时延、每 GiB 与每方向 CPU 秒、报文/修复/parity 开销、丢包恢复时间、内存以及跨流 Jain 公平性指数。每次运行前预热，交错执行各实现，至少重复五次，并在版本控制之外保存原始 JSON、精确命令与 commit SHA。报告中位数与离散度，而不是单次最好成绩。
- **晋升门槛（尚未满足）。** FastTcp v2 的性能声明要求在声明的 1%/5% 弱网矩阵下，相对上游 Tsubasa TCP 基线与标准 VLESS/REALITY TCP 基线均可复现且有统计可信度地更快，0% 丢包无实质回退，CPU/内存有界，并通过相对并发 TCP 流的公平性检查。在这些运行完成并复核之前，所有 FastTcp v2 表述仅为机制/正确性证据。
