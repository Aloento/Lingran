# FastTcp v2：共享 StreamCore 之上的不可靠外观载体

[English](../en/fasttcp-streamcore-v2.md) | **简体中文** · [FastTCP 实验](fasttcp-experiment.md) · [文档索引](index.md)

> [!WARNING]
> **历史机制说明：** 当前 main `e5dfbe80` 的后续候选工作已接入显式 opt-in 的 raw FastTCP 载体与三级回退（默认关闭且未过门）；这不改变本页的实验台证据或晋升门槛。
>
> 状态：机制工作，并已接入显式 opt-in 的 `lossyWan` 产品 raw 路径。本分支**没有 gate-eligible 结论**，也没有 A1 主机运行。单元测试与进程内回环 transport 证明的是共享核心策略和生命周期修复的正确性，不是相对 Hysteria2、上游 Tsubasa 或 VLESS/REALITY 的吞吐、公平性或抗检测能力。FastTcp v2 外观载体已接入显式 opt-in 的 `lossyWan` 产品 raw 路径（`FastTcpRawExitSession` 跨逻辑流延迟复用一条 admitted `TunnelClientSession`），default raw 仍保留直连兼容；载体原型及有限的私有实验台证据位于独立的 `t2-fasttcp` 实验分支（见下方 M1/M2 证据节）。FastTcp 是 v1.0.0 必须完成的线；T1 是 FastTcp 建设期间的兜底容量，不是淘汰标准。目标架构是一条长寿命共享 StreamCore 会话承载多路逻辑流；下文早期的每流测量只是分层基线，不代表最终架构。

## 架构边界

- **FastTcp v2 是不可靠外观载体。** 每个伪 TCP 报文承载一条长寿命共享 StreamCore 会话的 wire datagram（目标：通过 TunnelCore mux 在这条会话上复用多个逻辑流；当前每流实验保留为基线）。载体只负责原始 IP/TUN/WinDivert 抓包发包、类 TCP 报文封装、端口过滤、SYN 准入/封面与有界交接队列；不做 TCP 重传、重组、pacing、拥塞控制、RACK 或尾丢包探测。
- **StreamCore 是可靠的唯一交付与容量权威。** 共享的 `StreamCoreDuplexSession`、`StreamSender`、`StreamReceiver`、自适应 parity/FEC、HARQ、修复调度、pacing 与公平速率控制器运行在载体之上，并使用与 StreamCoreV1 over UDP 相同的 wire v2 会话。
- **在共享会话内复用 TunnelCore mux（已在显式 `lossyWan` 产品 raw 路径实现；独立 x64 Linux 实验网 4 并发流共享一条 admitted 会话，12/12 valid/exact/SHA）。** 一条长寿命 StreamCore 会话只维护一份 TLS 1.3 / TS1Q / FEC / HARQ / BBR 或 Fate / pacing 状态，TunnelCore 10 字节 mux 与 `TunnelClientSession` / `TunnelSessionServer` / `TcpExit` 在其上映射多个逻辑 flow id。本地 TUN 终结器把本地 TCP 流映射为逻辑 flow id，不再为每条流新建 StreamCore/TLS/pacing/BBR 会话。T1 仍是内核 TCP 之上 TLS 的可靠字节外壳，也是共享会话实现期间的兜底；不复制 T1 代码。
- **共享核心审计。** `StreamCoreDuplexSession` 已接受任意 `IStreamCoreDatagramTransport`；FEC/HARQ/修复依据 wire 序列号与 REPORT 反馈工作，不依赖 UDP socket 状态。若 transport 同时实现 `IStreamCoreSyncSendTransport`，会话使用同步 `Send` 快路；否则用池化缓冲通过 `SendAsync` 发送。`FakeTcpAppearanceSessionTransport` 现已实现 `IStreamCoreSyncBatchReceiveTransport` 并以池化缓冲租约批量交付，默认共享批量接收循环每次同步等待最多取 32 个数据报；Linux sendmmsg/recvmmsg 批处理路径仍仅对 `SocketDatagramTransport` 启用。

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

## M1/M2 实验台原型证据（实验分支）

`t2-fasttcp` 实验分支在上文共享核心之上带有一个原型；它未接入产品，也不改变下文晋升门槛。

- **原型路径。** `tests/Lingran.FastTcp.Experiment` 提供 `appearance-server` 与 `appearance-transparent-client`。HTTP 面是 TLS 1.3 之上的最小实验处理程序（`/health`、`/bytes/<n>`、404），由标准 curl 客户端访问；它不是生产 HTTP 服务器或通用 Web 封面。服务端使用临时实验 PKI，因此未验证公共证书链。
- **真实套接字实验台验证（私有 Linux netns 主机 172.16.0.137）。** 在两个命名空间的 `ftc`/`fts` TUN 设备上，三次 curl 会话经外观载体到达出口，使用 TLS 1.3 与 ALPN `ts1-streamcore/1`；`/health` 返回 200（3 字节），`/bytes/131072` 返回 200 且正文 SHA-256 精确等于 `2e6a4c5b7154ce3ac8705090aa774e29518f970764489a401792c400283fc7`，`/missing` 返回 404（10 字节）。curl 运行中服务端计数到 4 个 invalid packets（如实记录、未进一步调查；无会话失败）。默认封面模式下，未准入 SYN 得到实验封面页（HTTP 200，146 字节），同时已准入会话正常承载；加 `--no-cover` 后四次 SYN 探测均被拒绝，curl 超时且无封面响应。这些仅是私有实验台的连通性与封面控制，不构成主动探测或 DPI 抗性证据。
- **弱网丢包矩阵（同一私有实验台，在本地排空修复之前）。** 透明客户端上两条并发 curl 下载，`netem` 丢包并由每侧 veth 分担时延：1% 丢包 / 20 ms 时 3/3 次在客户端超时（每条 1 MiB 流约收到 0.86–1.03 MiB）；5% / 20 ms 时 1/3 完成；1% / 120 ms 与 5% / 120 ms 时 3/3 完成（单流中位约 1.6 s，约 5.2 Mbit/s）。20 ms 失败定位为本地中继在 TUN 终结器排空已排队字节/FIN 之前就释放了它，而非 stream-core 交付；修复（`cfab7ff2`）会等待本地流半关闭并进入 `Closed`。该弱网矩阵**尚未**在修复后重跑，且本地 Windows 主机无提权无法运行 TUN，因此这些数字是不完整的原型观察，不是性能或公平性结果。
- **公平容量守卫。** `FakeTcpAppearanceSessionTransport` 实现两个公平性标记接口，`V2AppearanceExperiment.Protocol` 调用 `StreamCoreFairRatePolicy.EnsureFairCapacity`；实验固定选择 `Bbr`，`RateControlMode.Brutal` 会被拒绝。M2 证据归档保留在仓库之外：`t2-faketcp-v2-m2-evidence.tar`（SHA-256 `4C91CDB9E4F1A00B94CDB3993F4434AF2A50437699C1101C8506C7BB73241F00`）。

### M3 复测（同一私有实验台，2027-01-01，基于合入的 main 37b67172）

- **丢包方向与可靠性。** 与 M2 相同的仅客户端 `v3tc` egress 加 netem 丢包会让批量下载方向无损；因此该 12 次矩阵（drain 修复后 12/12 次通过，1 MiB 每流 curl 在 20 ms 为 0.718–0.770 s、120 ms 为 1.481–1.546 s）仅为方向性对照。两个 veth egress 均对称丢包时，1 MiB × 2 curl：1%/20 ms 6/6 完成（0.705–0.746 s）；5%/20 ms 5/6 完成（一次 curl exit 52，StreamCore TLS cookie 握手约 2.05 s 失败）；1%/120 ms 6/6（1.456–1.560 s）；5%/120 ms 6/6（1.574–1.666 s）。所有成功正文均匹配 SHA-256 `bf05b572aa87c770096f80a813de14a8da99ed6ee3dec6c71ff03d324cfc1742`。5%/20 ms 的握手失败是可靠性缺口，不是性能胜出。
- **4 MiB 两流扫描（对称 1% 丢包）。** 默认配置（K=16/1200/1300）初始 50 Mbit/s：20 ms 每流 curl 1.44–1.51 s，120 ms 2.31–2.41 s。big 配置（K=64/1400/1500）初始 50：1.48–1.69 s 与 2.26–2.39 s（无提升；客户端 base parity rows 为 2 而非 1）。初始 10：2.54–3.51 s 与 4.51–4.56 s（服务端 pacing 10.8–32.8 Mbit/s，处于 Cruise/Probe/Startup）。初始 100：1.45–1.59 s 与 2.20–2.37 s（服务端 pacing 在 20 ms 为 97–119 Mbit/s、120 ms 为 100–139；delivered max 95–110 Mbit/s）。多数服务端会话报告 `Startup`/`app-limited`；客户端 pacing 等于其初始速率。在这台 2 vCPU 实验机上，客户端进程两条流共消耗 3.2–3.7 CPU 秒，而墙钟为 3.5–4.5 s；原始终结器重传为 0、泛洪/零窗口事件为 0、appearance 丢包/非法包为 0。本窗口未执行 FlowWindow 与 report cadence 扫描、更细的阶段计时，以及加入内核 TCP 竞争流的公平性测试。
- **16 MiB 两流稳态检查（每流基线，非最终架构）。** 初始 100、对称 1%：curl 在 20 ms 为 4.89/5.13 s、120 ms 为 5.54/5.11 s（每流约 24–27 Mbit/s）；客户端墙钟 7.2–7.6 s 内消耗 CPU 11.0–11.7 s（约 2 核中的 1.5 核）；服务端每 16 MiB 流发送约 15.8–16.0k 数据报，客户端经 FEC 恢复约 930 块中的 123–137 块；服务端 pacing 在 Startup/Cruise app-limited 状态为 99–139 Mbit/s。该每流原型的稳态限制来自托管 CPU/逐包处理，而非 BBR 的 pacing 上限；这一结果不作为架构结论，已由下方共享会话方向取代。这不是与 T1、VLESS 或上游 Tsubasa 的对比。
- **ReportAuthenticationFailures 已定位（历史问题；已在下方本地后续节修复）。** `StreamCoreDuplexSession` 的收发循环在 `NegotiateReportAuthenticationAsync` 启用 TS1Q 后的 HMAC 密钥之前就已启动。pre-key 窗口发出的 REPORT 在对方启用密钥后到达，被 `StreamSender.ProcessReport` 拒绝（fail-closed），因此该计数随 RTT 增长：服务端每会话在 20 ms 为 4–6、120 ms 为 19–24，客户端 1–2。会话仍正常完成，且无重放/非法报告失败；这是阶段切换的计数问题，不是安全绕过的证据，但该计数器把在途 pre-auth REPORT 与真正认证失败混在一起。修复方向是 nonce 交换期间暂缓发送 REPORT，或单独统计该过渡。
- **证据与清理。** 原始 JSON/日志/meta 已归档到本地（正文替换为每轮 SHA-256SUMS）：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/t2-fasttcp-v3-20270101/t2-fasttcp-v3-20270101-results.tar.gz`（SHA-256 `C62EB1B98DD76B86F28E0301C4F1222C984EFC2AC6EADD9FD7E98F528C99023C`），未提交。远端清理核验为 `CLEANUP_OK`：0 个 netns，仅 `lo`/`enp0s3`，无实验进程，自建目录与归档已删除，宿主 qdisc 均为默认。

### 合并 main ed5d7505 / 92bc6f96 后的本地后续（Windows 回环，2027-01-01；未占主机）

- **Report-auth 过渡修复。** TLS/TS1Q 会话构造时要求报告认证，`StreamCoreDuplexSession` 在握手后 HMAC 密钥安装之前既不构建也不发送 REPORT；启用后的第一份报告即带签名。接收侧在不削弱 fail-closed 的前提下分类：本地启用后到达的未签名报告、或本地启用前到达的带认证标记报告，计入新增的 `ReportAuthenticationPreKeyRejections`；只有本地已有密钥时带标记但验证失败的帧计入 `ReportAuthenticationFailures`。测试覆盖启用前门控、拆分计数、伪造 END ack 重置与全双工签名传输。
- **Accept 丢失 / 握手交接修复。** `FakeTcpStreamCoreServer` 在发出 Accept 后立即把已接受会话交给调用方，并登记有界的每流重放项。外观层拦截器消费重传的合法 cookie Hello 并重发内容相同的签名 Accept，直到首个握手后数据报到达；超时后发送 RST 且同时 abort 服务端一侧。新增聚焦测试覆盖首个 Accept 丢失后重放、首个握手后数据报丢失（在无 pre-key 报告时经 parity/FEC 恢复）、客户端收到重复 Accept、全部 Accept 丢失时有界超时与重置。
- **外观接收快路。** `FakeTcpAppearanceSessionTransport` 在池化缓冲之上实现 `IStreamCoreSyncBatchReceiveTransport`，每个数据报单独释放租约；共享批量循环现在将 closed-aware transport 的关闭视为终止失败，不再无限重试。wire-v3 感知的丢包注入测试改为解析 StreamCore symbol 帧，而非过时的原始负载长度。本片段的发送侧逐报文体格式化仍使用 Channel pump；共享会话 mux 与更薄的外观 I/O 是下一步工程工作。
- **验证（仅本地）。** Release 实验台构建 0 警告；`Lingran.FastTcp.Tests` 79/79；`Lingran.StreamCore.Tests` 131/131；`Lingran.StreamCore.Security.Tests` 90/90。本次本地后续没有采集新的主机吞吐、时延或公平性数据，因此上文 M3 每流基线数字仅作为历史证据保留。
- **下一架构片段（进行中）。** 一条长寿命共享 StreamCore 会话（一份 TLS 1.3/TS1Q/FEC/HARQ/BBR 或 Fate/pacing 状态）通过 TunnelCore mux 与 TcpExit 承载多个逻辑流，本地 TUN 终结器把本地 TCP 流映射为 flow id；分层归因基准（仅本地终结器、外观空载 datagram、StreamCore-over-UDP、T2 全栈）将记录 CPU 秒/GiB、包/秒、p95 与 CPU profile，之后再做下一次主机对比。

## 旧可靠 TCP 栈的退出路径

- `src/Lingran.FastTcp` 下旧 v1 原型（`FastTcpConnection.cs`、`FastTcpStack.cs`、`FastTcpCongestionControl.cs`、`ByteQueue.cs`）是一套独立的类 TCP 可靠栈，拥有自己的重组、重传/RTO 与 Reno、CUBIC、受门控 Unbounded 拥塞控制。独立的 `t2-fasttcp` 实验分支还给该旧连接增加了 RACK 风格损失检测与尾丢包探测。这些都不是 T2 v2 设计。
- **v2 产品路径规则：** 只有 `FakeTcpAppearance*`/`FakeTcpStreamCoreServer` 载体代码可以接入 `StreamCoreTlsSecurity` 与 `StreamCoreDuplexSession`；v2 代码不得构造 `FakeTcpConnection`、`FastTcpStack`、`FastTcpCongestionControl` 或其 RACK/TLP 定时器。载体不执行 TCP 重传、pacing、CC 或重组，固定速率 `Brutal` 会被公平速率标记拒绝。
- 旧可靠栈仅保留为实验代码与负控材料，直至其实验命令/测试迁移或退役；本分支未接入产品。未来清理可在 v2 实验台不再需要该对照基线后删除旧栈及其模拟/透明封装。`TunnelCore` 未改动，继续作为 T1 可靠字节外壳。

## 相对上游 Tsubasa 与 VLESS 的公平弱网验证计划

- **当前结论：不具备 gate 资格。** 本分支尚未在受控弱网上执行相对上游 Tsubasa、VLESS/REALITY 或 Hysteria2 的对比。下面的计划是未来取证协议，不是结果。
- **对照与公平控制。** 使用未修改的官方上游 Tsubasa 二进制与标准 VLESS/REALITY 实现（记录精确版本、校验和与公开配置）作为 TCP 基线；所有实现使用相同主机、内核、MTU/MSS、FastTcp 的 TLS 终结点的位置、流数量与 CPU 配额。不得复制或翻译上游源码，只学习公开机制/配置。内核 TCP 基线保留标准 GSO/GRO/TSO；记录每项设置，不得为基线关闭它们，也不得暗中为 FastTcp 开启等效 offload。
- **路径与负载。** 在隔离 Linux 双主机或网络命名空间实验台上，用 `tc netem`/qdisc 构造共享 drop-tail FIFO 瓶颈，在 0%、1%、5% 丢包与 20/50/100/200 ms RTT、轻抖动/乱序以及上行/下行两个方向分别运行。所有实现使用同一长流批量传输、请求/响应混合与 3 流共享场景；瓶颈内加入并发内核 TCP CUBIC/BBR 流以测量公平性，而不仅是单流吞吐。
- **指标与重复。** 记录应用层有效吞吐、p50/p95/p99 完成时延、每 GiB 与每方向 CPU 秒、报文/修复/parity 开销、丢包恢复时间、内存以及跨流 Jain 公平性指数。每次运行前预热，交错执行各实现，至少重复五次，并在版本控制之外保存原始 JSON、精确命令与 commit SHA。报告中位数与离散度，而不是单次最好成绩。
- **工程目标与非声明（尚未满足）。** FastTcp 是 v1.0.0 必须完成的线，T1 是建设期间的兜底；相对上游 Tsubasa、T1 与 VLESS/REALITY 的对比是基准目标，不是淘汰规则。先把 120 ms / 1% 量级拉回至少 60 Mbit/s 并追平 fakeTCP 的 CPU 效率，再攻 20 ms / 5%，同时要求 CPU/内存有界、0% 丢包无实质回退，并通过相对并发 TCP 流的公平性检查。在这些运行完成并复核之前，所有 FastTcp v2 表述仅为机制/正确性证据。
