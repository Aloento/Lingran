# 传输研究：StreamCoreV1、FastTCP 与 T1 的三级隧道与共享核心

[English](../en/transport-research.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> 仅文档的设计研究，日期 2027-01-01。遵循最新架构决定：固定回落 **StreamCoreV1（UDP）→ FastTCP（fake-TCP）→ T1（内核 TCP + TLS 1.3）**、同一隧道核心、每一级唯一容量权威。本页不新增代码、脚本、基准运行、门禁声明，也不占用 A1 或主机。Tsubasa 仅通过公开 [README](https://github.com/AFK-in-RL/tsubasa/blob/main/README.md)、[CHANGELOG](https://github.com/AFK-in-RL/tsubasa/blob/main/CHANGELOG.md) 与 [v314.72 发布说明](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72) 研究；未阅读、复制或翻译上游源码，未提交任何上游二进制。

## 决定与范围

最终数据面是三级回落，载体适配器背后是三个**独立的可靠性域**：StreamCoreV1 over UDP 自有 FEC/HARQ/pacing/CC；FastTCP over 类 TCP 线包自有 TCP 线协议、状态机、重传、校验、窗口缩放、SACK/RACK/TLP 与公平 CC；T1 over 内核 TCP + TLS 1.3 使用内核 TCP 与内核 CC。共享层位于**每一级的可靠有序字节流之上**，包含 TLS 1.3、TS1Q 准入、FlowMux、TcpExit 策略、会话与流生命周期、缓冲池与少拷贝 framing、调度与批量 I/O 框架、指标/日志，以及带退避和回切策略的三档选择器。载体保留自己的传输语义；会违反这些语义的层不强行共享。

- 当前代码树已有两级 StreamCoreV1 → T1 回落；FastTCP 是未接入产品的独立实验引擎。FastTCP 只有通过下文同场淘汰线后才成为中间级；在此之前，FastTCP 不可用或不合格时直接跳到 T1。
- 选择和回切只发生在**新流或新会话边界**。已建流绝不跨档迁移、重放或复制。所有档都不可用时给出显式失败关闭结果；没有静默直连。
- 每一级独占自己的容量与可靠性权威。共享 mux 和入口层可以施加流控 credit 与有界队列，但不得按配置的恒定速率做 pacing、不得覆盖载体的 CC、不得增加第二层重传。

## 当前架构位置

### 已有数据（仅作背景）

以下数字均为所引仓库页面或 Tsubasa 公开记录中的已有结果，本页没有重跑。主机、整形、版本和 CPU 计账不同，因此这些值是背景，不是跨主机门禁证据。

| 臂与条件 | 记录结果 | 对本页的意义 |
| :--- | :--- | :--- |
| T1/TLS-TCP 与 Xray VLESS/REALITY，A1 四核 netns 回环，100 Mbps、32+8 MiB、64 KiB 块、seed 1–3、3 次重复、精确字节/SHA-256 | 格（20 ms/0%、120 ms/0%、120 ms/1%、20 ms/1%）：T1 goodput 74.41/74.78/57.11/73.61 Mbps，Xray 73.79/73.73/62.93/73.32；120 ms/1% 的 p95 1249.7 对 939.8 ms；T1 CPU 53.00/35.28/21.74/51.42 对 Xray 25.12/17.55/14.51/22.25 s/GiB | FastTCP 必须在同场追平或超过的 T1 基线；T1 尚未通过硬门。见 [T1/TLS-TCP](tls-tcp.md)。 |
| Hysteria2 v2.14.1 完整栈，本机 Windows 回环，A/B/C = 20 ms/0%、120 ms/0%、20 ms/1% | Goodput 77.15/75.11/75.26 Mbps；p95 780.6/632.7/611.7 ms；总 CPU 50.67/58.00/46.00 s/GiB | 最终产品在同环境硬门中必须严格胜过的 UDP 参考。历史对照摘要见[状态与限制](status.md)；旧专属页面已随退役配置移除。 |
| FastTCP 原型，Linux TUN 实验台，4 流 × 8 × 1 MiB，Cubic | 76.965 Mbps、0 次重传；同机内核回环基线 5,150.5–5,267.2 Mbps（约 1.5%）；CPU 211–220%（单核百分比）；Windows 非管理员主机打不开 WinDivert（Win32 错误 5）；回环 shim 协商的是 TLS 1.2 | 用户态 TCP 终结经 TUN 通道的可行性证据，**不是** FastTCP 线载体、TLS 1.3 捕获或速度结论。见 [FastTCP 实验](fasttcp-experiment.md)。 |
| Tsubasa 公开记录（README 与 CHANGELOG；不是 Lingran 测量） | README：1 Gbps/120 ms 线路上的 UDP 隧道，在每向 0/1/5/10% 丢包时为 895/721/651/587 Mbps；CHANGELOG：fake-TCP 在 namespace 间从 482 到 582 Mbps、从 967 到 1189 Mbps；真实线路上 `-transport auto` 从 491/552 到 657/683 Mbps | 展示仅换 TCP 头的 fake-TCP 加共享包修复核心公开达到的效果；它是设计边界的背景，不是可直接比较的基准。 |

### 仓库中的当前边界

#### StreamCoreV1：UDP 档

- `src/Lingran.StreamCore` 是 UDP 优化的可靠字节流引擎：wire v2 40 字节头与 Data/Parity/RepairData/Report/End/KeepAlive 包；GF(256) Cauchy FEC，带自适应/基础 parity 与 HARQ `RepairData`；有界块/报告预算；`RateControlMode { Fate, Brutal, Bbr }`、token-bucket pacing、`SendWaiter`，以及通过 `EnableLinuxBatchIo=true` 可选启用的 Linux `sendmmsg`/`recvmmsg`。本树的引擎没有 GSO/GRO，它们属于单独的 UDP offload 后续。见 [StreamCore README](../../src/Lingran.StreamCore/README.md)。
- `StreamCoreDuplexSession` 将数据报传输封装为 `StreamCoreStream`；[StreamCoreTlsSecurity](../../src/Lingran.StreamCore.Security/StreamCoreTlsSecurity.cs) 在其上放置 TLS 1.3 与 TS1Q。当前产品为每条 TCP 流创建一个 StreamCore + TLS 会话，没有共享 mux。这种每流形态不得照搬到 FastTCP；T2 档应复用共享会话/mux，而不是再加一套每流握手。
- UDP 档把 FEC/HARQ/report/pacing/CC 保留为自己的专属包处理与容量机制；它们不是可以在 FastTCP 或 T1 上启用的通用层。

#### FastTCP：中间的 fake-TCP 档（尚未接入）

- `Lingran.FastTcp` 是 C# 用户态类 TCP 引擎：[FastTcpStack](../../src/Lingran.FastTcp/FastTcpStack.cs) 与 `FastTcpPacketCodec`/`FastTcpConnection` 提供 IPv4/IPv6 校验和、被动打开、MSS/窗口缩放/SACK 选项、有界乱序重组、RTO 退避、快速重传，以及带 Reno、CUBIC 和显式 gated `Unbounded` 负控的 `IFastTcpCongestionControl`。[FastTcpOptions](../../src/Lingran.FastTcp/FastTcpOptions.cs) 保存这些边界。
- 平台捕获与注入以 [TransparentTcpFrontEnd](../../src/Lingran.FastTcp/Transparent/TransparentTcpFrontEnd.cs) 中的 `IPacketChannel` 存在：Windows 用 WinDivert，Linux 用 TUN 设备加 `TcpDestinationPortPacketChannel`；front end 把栈绑到通道并发布已建立的 `FastTcpClient.Stream` 流。原型目前把捕获的流转发到回环 HTTP 后端，仍缺主动打开的客户端发送器、对等 FastTCP 载体、生产 TLS/TS1Q/flow-mux 集成，以及只协商 TLS 1.3 的捕获实测。见 [FastTCP 实验](fasttcp-experiment.md)。
- 最终架构中 FastTCP 是中间的 **fake-TCP 线载体**：客户端主动打开、服务端被动接受，在 Lingran 对等端之间承载有序字节流；线编解码、TCP 状态机、重传、校验、窗口缩放、SACK/RACK/TLP 与公平 CC 全部专属 FastTCP。TUN/WinDivert 通道只是捕获/注入其原始类 TCP IP 包的方式；仅完成 TUN 接管不等于 T2 完成。FastTCP 向共享隧道核心提供 `Stream`；其上不配置任何 StreamCore FEC/HARQ/pacing，也不配置上层恒定速率泵。

#### T1：内核 TCP + TLS 1.3 回退档

- `Lingran.TlsTcp` 是真实内核 TCP + TLS 1.3 + TLS 内 mux 档；内核 TCP 拥有可靠性与 CC。[TlsTcpProtocol](../../src/Lingran.TlsTcp/TlsTcpProtocol.cs) 定义 10 字节大端头（type、flags=0、flowId u32、payload length u32），类型为 Open、OpenResult、Data（1–65,536 字节）、WindowUpdate、Fin 与 Reset；`TlsTcpMuxConnection`/`TlsTcpMuxFlow` 实现顺序 flow ID、逐流 credit、半关闭与 fail-closed 校验。默认每连接最多 64 条并发流，逐流 credit 4 MiB（允许 4 KiB–16 MiB），服务端接收窗口预算 256 MiB，总计 4 个会话/64 条流；credit 消耗约四分之一后发送 WindowUpdate。见 [T1/TLS-TCP](tls-tcp.md)。
- T1 仍是标准 TLS/TCP 参考和最终回退；其可用的 mux、credit、帧编解码与会话接线是最先抽到共享隧道核心的部分。FastTCP 不得复用 T1 的内核 TCP 或 T1 的路径来做自己的可靠性；T1 不得复用 FastTCP 的 TCP 栈。

## Tsubasa 公开记录：哪些共享、哪些不可照搬

### Tsubasa 在 UDP 与 fake-TCP 之间共享什么

- README 描述一条 UDP 隧道：重建丢包而不是等待重传；TCP 在 yamabiko 与服务器两端分别结束和开始；测量多条 route；可以看起来像浏览器 HTTP/3 或走 TCP；使用抗量子的密钥交换加密。
- CHANGELOG 记载：在 TCP 头下，连接像两台 Linux 系统那样逐段打开，它的包拥有与所有其他包相同的修复。Fake-TCP 在 Windows 用 WinDivert，在 macOS 用无需驱动或防火墙规则的捕获/BPF 路径。314.72 修复了包必须很短的路径（IPv4 1321 字节、IPv6 1341 字节）上的 TCP 头会话：重组握手，并让重传分段放得下。
- CHANGELOG 明确写出 fake-TCP **不**做什么：什么都不再发一遍，所以拼装字节流的设备仍会看到空洞；修复来自会话自己的 FEC。这正是同一套会话修复、pacing 与 route 计分板能同时覆盖 UDP 与 fake-TCP 的原因。
- CHANGELOG 还记载：fake-TCP 快一倍（namespace 间 482→582 Mbps、967→1189 Mbps）；配合 `-transport auto`，它是会话的又一条路径，流量无停顿地进入和离开；真实线路例子从 491/552 到 657/683 Mbps。314.72 还会在网络对每条长连接限速时更换新连接，并按新连接自身丢包计量。另外，公开 changelog 记录了“一条 TCP 连接里的隧道（`-tcp-listen` 与 `streamconn`）”因 TCP inside TCP 每次丢包都会停滞而被删除，并指向 `-transport auto`。

### 公开 changelog 记载的自动切换策略

公开 CHANGELOG（313.x 条目，v314.72 发布说明链接的 changelog 中仍保留）把 `-transport auto` 的计分策略描述为：

- 统计每条线路**应用实际收到**的字节，而不是原始丢包百分比。UDP 有丢包且承载流量时，在 fake-TCP 上建立会话；只有连续四个 2 秒计数都明显高于 UDP 之所交付（超过 UDP 自身各次计数之间的差异），或数值相等且往返明显更短时才留下。第一个不满足的计数就把它送回去。
- 四次成功后，会话回到 UDP 测两个计数；只有 UDP 再次交付得比 fake-TCP 的最低计数还少时，才永久回到 fake-TCP。不更快的线路每十分钟只获得四秒会话试跑。完全不回应的 UDP 在 fake-TCP 连接一旦接通时就被放弃。
- 公开例子：在 30 Mbps/30 ms namespace 中把 UDP 压到 5 Mbps，下载从第八到第十七秒及第二十八秒起达到 27 Mbps；两条线路都丢 3% 时，`auto` 为 23.6–23.8 Mbps，只用 UDP 为 23.7；下载中途丢弃 UDP，会话六秒后转到 fake-TCP。在一条把两条线路压到同一速率的真实 230 ms 路径上，八次一分钟下载没有一次最终停在 fake-TCP。
- 314.72 的逐连接续订与计分板的逐路径计账互补：计分板为会话选择线路类别；逐连接续订更换被单独限速的连接，并用替代连接自己的丢包计量。

### 可复用想法与边界

| Tsubasa 公开想法 | Lingran 可复用什么 | 什么绝不能照搬或强行共享 |
| :--- | :--- | :--- |
| 用重复窗口统计应用实际交付 goodput、以高于主线路自身波动的滞回确认、RTT 打破平局、试跑窗口与对不更快线路的冷却 | 三档选择器策略及计分板/日志事件（适配固定优先级 UDP → FastTCP → T1，且只在新流/新会话边界切换） | 不做档间逐包或同会话迁移；不无日志切换；不盲目照搬未经 Lingran 校准的阈值 |
| UDP 与 fake-TCP 共享会话修复/pacing，因为 fake-TCP 不重传任何字节 | “包修复核心”与“外观 framing”可以分离的架构原则 | Lingran FastTCP 是真正带重传与公平 CC 的 TCP 状态机，不是只换头的 fake-TCP；不得在其上叠 StreamCore FEC/HARQ/pacing；不复制 Tsubasa 代码/协议/线头 |
| TCP 头外观逐段打开，并用放得下的握手/重传分段处理短 MTU | T2 自己的 TCP 线编解码、MSS/PMTU 处理与状态机需求；经 TUN/WinDivert 的平台包注入 | 不复制 Tsubasa 的精确 TCP 头拟态、时序或混淆模板；FastTCP 线语义是 Lingran 自己的净室设计 |
| 长连接被限速时更换连接，并按新连接自身丢包计分 | 未来选择器/连接生命周期思路：替换整个会话，绝不迁移其已建流；每条连接保持一个容量权威 | 不属于首版三级实现；未经精确恢复/重放评审，禁止在流中途替换 |
| 跨传输的批处理与系统调用合并 | 在数据模型匹配处共享批量 I/O 框架与队列 | UDP `sendmmsg`/`recvmmsg`/GSO/GRO 仍只属于 UDP；FastTCP 包突发与 T1 内核 socket 写入仍属各自档 |

## 所有权模型与不变量

### 一层一个所有者

| 关注点 | 共享隧道核心（位于可靠有序字节流之上） | StreamCoreV1 UDP 适配器 | FastTCP 适配器 | T1 适配器 |
| :--- | :--- | :--- | :--- | :--- |
| 加密会话、证书/名称校验、ALPN | 是：每条载体连接一个 TLS 1.3 会话，使用外壳选择的平台或便携 TLS 后端；无 0-RTT、PSK 或 ticket | 提供可靠字节 `Stream`；不再跑第二层 TLS | 提供可靠字节 `Stream`；自身不跑 TLS，也没有第二套 TLS 栈 | 提供内核 TCP socket 流；TLS 只在其上运行一次，不做 TLS-in-TLS |
| TS1Q 准入与流策略 | 是：每会话准入一次，逐流 TcpExit allowlist/authorizer/connector、流限制与预算 | 无 | 无 | 无 |
| FlowMux、credit、半关闭、reset | 是：共享帧编解码与状态机（从 T1 可用的 mux 抽出），一个会话承载多条流 | 无 | 无 | 无（其内核 TCP 只做传输可靠性） |
| framing、缓冲池、少拷贝、调度、批量 I/O 框架 | 共享接口、有界池、公平写队列、公共计数器与批量抽象 | 40 字节 wire v2 包、FEC 符号、UDP 批处理/系统调用及 GSO/GRO 钩子（仅 UDP） | TCP 分段 framing/MSS、窗口缩放、经 TUN/WinDivert 的原始 IP 捕获/注入、FastTCP 包突发（仅 FastTCP） | 经平台 TLS 后端的 kernel TCP 流与 TLS record 写入（仅 T1） |
| 可靠性与丢包恢复 | 无：mux 只有流控 credit，没有载体包重传或 ACK | FEC parity、HARQ 修复、report、End/KeepAlive、块/settle 逻辑 | TCP 序号/ACK、校验和、RTO、快速重传、SACK/RACK/TLP、重组 | 内核 TCP 重传/SACK/RTO 与内核缓冲 |
| 容量权威、CC 与 pacing | 无：只有流控背压与有界队列；没有速率目标、token bucket 或恒定速率泵 | StreamCore Fate/Brutal/BBR、token-bucket pacing、`SendWaiter`、`sendmmsg`/`recvmmsg`、GSO/GRO | FastTCP 公平 CC（CUBIC/Reno；`Unbounded` 仅负控）、自己的发送窗口/cwnd；只有当自身公平 CC 实现时才有档内 pacing | 内核拥塞控制（OS 设置；只有另行验证后才可用显式 socket 选项） |
| 档位选择、资格、退避、回切 | 是：有序选择器、能力/权限门、计分板、试跑窗口、退避、显式失败关闭 | 只通过共享指标契约报告观测 | 报告 FastTCP 健康/资格与观测；自身绝不切换 | 报告健康/观测；在服务端与信任路径已配置时始终是合格的最后一档 |
| 指标、日志、诊断 | 共享 schema 与事件名，用于会话/流/决定/档位比较 | UDP 细节（FEC/HARQ/report/pacing/队列/offload 计数） | FastTCP 细节（RTO/SACK/RACK/TLP、cwnd、flight、窗口缩放、校验和、公平性） | T1 细节（内核 socket 计数、TLS 后端） |

### 唯一容量权威不变量

1. **INV-1（唯一 CC 所有者）：** 任何路径上恰好只有一个档位组件决定发送容量。共享隧道核心与 FlowMux 绝不做固定目标 pacing，绝不覆盖 cwnd/rate，也绝不暴露为 FastTCP 或 T1 设置恒定发送速率的配置旋钮。
2. **INV-2（唯一可靠性所有者）：** 每一档恰好只有一种机制恢复丢包：UDP 用 StreamCore FEC/HARQ，fake-TCP 用 FastTCP 重传，T1 用内核 TCP。TLS record、FlowMux 帧与入口中继不重传。
3. **INV-3（StreamCore 机制不超过 UDP）：** 在 FastTCP 或 T1 上启用 StreamCore FEC/HARQ/pacing 或 `RateControlMode { Brutal, Bbr, Fate }` 是配置错误，不是优化。
4. **INV-4（无双层 TLS、无双 TCP 栈）：** TLS 1.3 只在载体字节流之上运行一次。FastTCP 不跑在内核 TCP 之上；T1 不跑在 FastTCP 之上；内核 TCP 不得应答属于 FastTCP 载体的包（必须验证 TUN/WinDivert 范围限定与内核 RST/SYN-ACK 抑制）。
5. **INV-5（credit 是流控，不是容量控制）：** FlowMux credit 限制缓冲字节并防止停滞流独占内存；它不设置载体速率，也不得被改作恒定速率泵。载体内部背压必须被等待；载体队列满时不得用无界上层缓冲掩盖。
6. **INV-6（已建流固定）：** 流留在其载体上直到关闭或失败。选择器决定只适用于新流/新会话；载体失败时该载体的流确定性失败或 reset，不重放、不迁移。
7. **INV-7（显式、可观测的回落）：** 档位转换记录原因与测量窗口数据。没有静默直连、没有静默降级、没有无日志定时器触发的载体切换。
8. **INV-8（FastTCP 受门控）：** 在下文矩阵淘汰线以冻结提交在同场通过前，FastTCP 作为中间级保持禁用；在此之前选择器跳过它并落到 T1。

### 为什么不能在 FastTCP 或 T1 上叠加 FEC、HARQ 与 pacing

- Tsubasa 的 fake-TCP 能共享会话 FEC/HARQ，因为公开 changelog 说它什么都不重发：流由会话核心修复，TCP 头只是外观。Lingran FastTCP 有意做成真正的 TCP 栈，含序号/ACK、重传、SACK/RACK/TLP 与公平 CC。在 FastTCP 下或上放 StreamCore FEC/HARQ/pacing 会让同一批字节出现两个恢复/CC 循环：额外 parity 与修复流量、重传放大，以及绕过 FastTCP 公平 CC 的恒定速率 pacer。
- 在 T1 上叠 StreamCore FEC/HARQ/pacing 是同样的错误，再加上公开 Tsubasa 的教训：TCP inside TCP 每次丢包都会停滞；CHANGELOG 正因此记录删除了“一条 TCP 连接里的隧道”。T1 的 TLS 1.3 + FlowMux 直接位于内核 TCP 之上；内核 TCP 是唯一可靠性与 CC 所有者。
- 反过来也成立：不得把 FastTCP 的 TCP 栈插到 UDP 档下面或上面。UDP 使用自己的 FEC/HARQ 与 pacing；其上的共享层只有 TLS/TS1Q/FlowMux/TcpExit。
- 每档自己的 CC 可以使用其自身实现提供的 pacing（StreamCore token bucket、内核 TCP pacing/autotuning；FastTCP 只有在自身公平 CC 日后实现时才有）；那是唯一权威的内部实现。禁止的是上层（mux、TLS writer、入口中继、选择器或隐藏的 rate 选项）再加一个固定速率泵。

## 可靠字节流之上的共享隧道核心

### 层边界

```text
入口（SOCKS5 / HTTP CONNECT / TUN） -> ClientHost 策略
  -> 共享隧道核心（每条载体连接一次）：
       TLS 1.3 + TS1Q 准入（平台或便携后端）
       FlowMux：Open / OpenResult / Data / WindowUpdate / Fin / Reset
       flow credit + 有界队列 + 半关闭/reset + 共享指标
       TcpExit authorizer/connector（逐流）
  -> 可靠有序字节流（唯一载体边界）
       [UDP 档] StreamCoreV1 引擎：wire v2 + FEC/HARQ/report
                  + Fate/Brutal/BBR + pacing + sendmmsg/recvmmsg（+ 验证后的 GSO/GRO）
       [FastTCP 档] fake-TCP 线编解码/状态机/重传/SACK/RACK/TLP + 公平 CC
                      + 经 TUN/WinDivert 的原始 IP 包注入
       [T1 档] 内核 TCP socket + 内核 TCP CC；TLS record 经平台/便携 TLS
```

共享核心永远看不到载体包。它收到一个可靠、有序的 `Stream`，带异步读写与取消。每个载体适配器拥有自己的握手、连接/接受、丢包恢复、容量控制、载体专属缓冲与遥测；它返回该 `Stream` 加一个快照。TLS 1.3（无 0-RTT、PSK 或 ticket）、TS1Q 准入与 FlowMux 无论哪个适配器提供流，每个隧道会话只运行一次。这就是让同一份 TLS/TS1Q/mux/TcpExit/策略/指标实现服务三档而不重复公共层的方式。

### 载体适配器

- **StreamCoreV1 UDP 适配器：** 保持 `StreamCoreDuplexSession` 及其包引擎不变；把可靠的 `StreamCoreStream` 包装为共享核心的输入 `Stream`。UDP 适配器拥有全部 FEC/HARQ/report/pacing/CC 与 UDP 批处理/GSO/GRO 代码；共享核心不设置其速率模式、Brutal 速率或 parity。
- **FastTCP 适配器：** 一条 FastTCP 连接在 Lingran 对等端之间承载一条可靠字节流（客户端主动打开、服务端被动接受），原始类 TCP IP 包经 TUN/WinDivert 包通道传输。TLS 1.3 + TS1Q + FlowMux 跑在该字节流之上；多条用户 TCP 流作为 FlowMux 流承载。FastTCP 绝不位于 StreamCoreV1 之下；其自己的栈是这条路径上唯一的可靠性/CC 权威。
- **T1 适配器：** 一条真实内核 TCP 连接，由同一 TLS 1.3 + TS1Q + FlowMux 核心包装。T1 是标准表现参考与最终回退；其现有 10 字节 mux 与 credit 逻辑是共享 FlowMux 的种子。
- **公共 ABI，分档引擎：** TLS、TS1Q、FlowMux、TcpExit 策略、连接/接受编排、选择器、指标/日志 schema、有界缓冲池与调度原语共享。引擎内部（StreamCore 包/FEC/pacing、FastTCP 线/状态/CC、内核 TCP/TLS record I/O）仍属各档，并隐藏在载体适配器之后。

### 共享 FlowMux 与 TcpExit

- 抽出 T1 已有的 mux，而不是再设计一套：10 字节大端头 `type u8`、`flags u8`（必须为 0）、`flowId u32`、`payloadLength u32`；类型 Open、OpenResult、Data、WindowUpdate、Fin、Reset；Data 载荷 1–65,536 字节。客户端 flow ID 顺序分配且永不复用；Open 携带 TcpExit 请求（出口强制数值目标 allowlist），流在收到 OpenResult 前不得收到 Data。
- 默认值像 T1 一样有界：每连接最多 64 条并发流（可配置到 1024），逐流接收 credit 4 MiB（4 KiB–16 MiB），服务端接收窗口预算 256 MiB，参考配置总计 4 个会话/64 条流。这些是共享默认初值，不是对所有部署的声明。
- 任何协议违规——未知类型、非零 flags、非法长度、未来/乱序 flow ID、OpenResult 前的 Data、重复 Fin、credit 溢出、未知 flow ID——都以 fail-closed 关闭连接。OpenResult 反映现有 TcpExit 状态；策略拒绝绝不打开目标。
- 除能力与指标外，共享核心不关心 TLS 后端或载体种类；`TcpExit` 策略、allowlist 与 connector 授权对三档始终只有一份实现。

### 并发与背压

- 每条载体连接一个 TLS/TS1Q/FlowMux 会话，内含多条并发流。会话有固定流上限与总 credit 预算；每条流有自己的有界发送队列、接收环/队列与 credit。流状态逐流维护；会话写路径公平且有界。
- 慢流不得阻塞其他流：FlowMux 读取端绝不在没有逐流有界队列时等待慢流的应用写入；共享 writer 一次合并一帧，并使用有界公平队列与小配额（例如多条流就绪时每条 16 KiB），使某条流的 64 KiB 帧不能独占连接写者。
- 两端背压都是显式的：发送端 credit 用尽时，其 `WriteAsync` 等待 WindowUpdate；载体自身发送缓冲/队列满时（StreamCore 发送环/pacer、FastTCP 发送缓冲/cwnd、T1 内核 socket），共享 TLS writer 等待载体 `Stream.WriteAsync`。没有层会静默丢弃 mux 帧；除非流被显式 Reset 或会话 fail-closed 关闭，取消只中止调用者的等待。
- 只有在接收流实际消费字节后才用 WindowUpdate 补充 credit（参考 T1 策略在窗口约消耗四分之一后通告）；因此停止读取的流只限制自己。接收缓冲、待处理 open、排队帧与会话总计都有界；内存预算跨流强制，而非只限逐流。
- 流限制与 credit 只是流控机制，不分配带宽份额或发送速率；载体 CC 决定字节过路径的速度，上层只等待其背压。

### 半关闭、reset 与失败语义

- 流级半关闭由 Fin 承载：发送方写完后，FlowMux 把 Fin 排在该流所有先前数据之后；对端在该方向读到 EOF，同时反方向仍可写。`CompleteWritingAsync` 幂等；重复 Fin 或 Fin 后仍有数据是协议违规，以 fail-closed 关闭连接。
- 流级 reset 由 Reset（或取消/中止该流）承载：该流两个方向停止，其排队数据被丢弃并计数，会话上其他流继续。会话级载体失败或 TLS/TS1Q 失败使该会话所有流失败；已完成的流保留精确交付字节，未完成的流报告错误，绝不静默在另一档重试。
- 载体级关闭不是流半关闭：FastTCP FIN/RST 或 T1 socket FIN/RST 关闭整个隧道会话（及其 TLS/FlowMux）。流半关闭绝不能拆掉载体；TLS close_notify 只在整个隧道会话关闭时发送。mux 移入共享核心时保留 T1 当前 Fin/Reset 语义。
- 已建流固定在其载体上。某档不可达时，新流/新会话可按策略选择其他合格档；失败档上的既有流确定性失败（或等待其载体有界超时后 reset），绝不在第二档重复或重放。

### 指标、日志与遥测

| 范围 | 共享字段（每档同名） | 分档字段 |
| :--- | :--- | :--- |
| 会话 | 载体种类、会话状态、TLS 后端与 ALPN、TS1Q 结果、握手时长、选中档原因、起止时间戳、活跃/总流数、open/完成/拒绝/reset 流计数、上下行载荷字节、队列高水位、背压等待次数/时长、协议错误、关闭原因 | 无；任何额外会话细节放在档位前缀下 |
| 流 | Flow ID、状态、OpenResult 状态、读写字节、接收窗口/credit、待发送字节、读写背压等待、半关闭/reset 结果、生命周期 | 目标族/端口类别（不含秘密）、逐流时长与入口中继计数 |
| 失败与选择 | 时间戳、前/后载体、触发条件、资格结果、观测窗口、交付字节、RTT、原因、退避/冷却状态、已建流处置 | 除档位前缀外无额外字段 |
| StreamCoreV1 UDP 细节 | 仅公共流/会话字段 | wire 字节、Data/Parity/RepairData 次数、parity 行、恢复块、HARQ 修复字节、report 次数/滞后、RTT、速率模式、估计速率、pacer 等待、队列丢弃、`sendmmsg`/`recvmmsg`/GSO/GRO/批量计数、`IoMode` |
| FastTCP 细节 | 仅公共流/会话字段 | 线状态、协商的 MSS/窗口缩放/SACK、RTT/RTO、cwnd/ssthresh/flight、重传字节、快速重传/RACK/TLP/超时次数、重复 ACK/乱序队列、校验和丢弃、SYN backlog/cookie 丢弃、队列延迟、公平性/Jain 观测、主动打开/探测统计 |
| T1 细节 | 仅公共流/会话字段 | 可用的内核 socket 发送/接收队列状态与重传计数、TLS record/后端信息、mux 队列/credit 状态 |

指标是含单调计数器与有界基数标签的快照；公共字段的语义名称三档一致，日志与仪表盘可直接比较。不记录载荷字节、凭据、目标主机名或 TLS 秘密。选择器比较只使用公共的可达性与应用交付字节观测；分档字段用于诊断、资格与校准。

### 最小接口

下列名称是共享抽取的提案，不是本树的新公共 API。括号中现有类型是当前源码锚点。

- 载体边界（每档一个实现）：`CarrierKind Kind`、`CarrierCapabilities Capabilities`、`ValueTask<ICoreByteStream> OpenAsync(CarrierOpenRequest request, CancellationToken ct)` 与 `IAsyncEnumerable<ICoreByteStream> AcceptAsync(CancellationToken ct)`。`ICoreByteStream` 暴露 `Stream Stream { get; }`、`CarrierSnapshot Snapshot { get; }` 与 `ValueTask DisposeAsync()`；它只提供可靠有序字节流及其自身遥测。`CarrierCapabilities` 包含可靠性所有者、是否需要捕获权限、是否存在 FEC/pacing；共享核心校验自己绝不在 FastTCP/T1 上配置这些。
- 共享隧道会话：`ITunnelSession : IAsyncDisposable` 暴露 `CarrierKind Kind`、`ValueTask<IFlowStream> OpenFlowAsync(TcpExitRequest request, CancellationToken ct)`、`IAsyncEnumerable<AcceptedFlow> AcceptFlowsAsync(CancellationToken ct)`（服务端，在 on-open 授权之后）与 `TunnelSessionSnapshot GetSnapshot()`。`IFlowStream : IAsyncDisposable` 暴露 `uint FlowId`、`ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct)`、`ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct)`、`ValueTask CompleteWritingAsync(CancellationToken ct)` 与 `ValueTask ResetAsync(CancellationToken ct)`。它有意不包含 rate、cwnd 或 pacing 成员。
- 原型缺少、FastTCP 专属的新增：用于主动打开的 `ValueTask<FastTcpClient> ConnectAsync(IPEndPoint local, IPEndPoint remote, CancellationToken ct)`；接到 `FastTcpListener.AcceptAsync`/`FastTcpClient.Stream` 的服务端 accept 路径；实现 `ICoreByteStreamCarrier` 的对等载体适配器；以及分阶段列出的线级 SACK/RACK/TLP、窗口缩放、校验和与公平 CC 工作。现有 `TlsTcpMuxConnection`/`TlsTcpMuxFlow` 与 `TlsTcpProtocol` 是要通用化的 mux/编解码源码；现有 `FastTcpStack`/`FastTcpTransparentTerminator` 是 TUN/WinDivert 捕获锚点。
- 选择器：`ValueTask<CarrierDecision> SelectAsync(CarrierSelectContext context, CancellationToken ct)`、`void Report(PathObservation observation)`、`ValueTask OnCarrierFailedAsync(CarrierKind kind, CarrierFailure failure, CancellationToken ct)`。`PathObservation` 携带 `PathId`、`CarrierKind`、`WindowId`、`DeliveredApplicationBytes`、`Rtt`、`Reachable`、`EstimatedCapacityClass`（可选诊断）与 `Eligible`。`CarrierDecision` 携带所选档、原因、窗口证据以及是否只适用于新流。`CarrierSelectContext` 包含配置的档位顺序、FastTCP 启用/门控状态、服务端能力、本地捕获权限/可用性与已固定流的处置。选择绝不为已建流返回不同载体。

### 三档选择器与策略选项

| 策略项 | 建议初值 | 规则 |
| :--- | :--- | :--- |
| 档位顺序 | StreamCoreV1 UDP → FastTCP → T1 | 固定优先级。只有门控标志在两端启用、服务端通告且本地捕获权限/驱动可用时 FastTCP 才合格；否则跳到 T1。 |
| 主档不可达 | 失败会话立即重新评估；下一个新连接选择下一个合格档 | 建立连接失败或在有界连接超时内无交付，触发新流/新会话回落；退避用于重试失败档。不做在途迁移。 |
| 计分窗口 | 2 秒、应用交付载荷字节 | 按路径/窗口统计交付字节，而不是原始丢包率；与当前档自身近期窗口的中位数和离散度比较。 |
| 确认与试跑 | 连续四个 2 秒窗口明显高于主档（或相等且 RTT 明显更短）；四次成功后回测主档两个窗口；第一个失败窗口即返回 | 借鉴 Tsubasa 公开策略；滞回阈值按环境校准，不盲目照抄。试跑期间新流可用候选档；已建流保持固定。 |
| 不更快线路的冷却 | 每条路径每十分钟最多约 4 秒试跑 | 不反复打扰稳定的主档；仅在策略规定的重大环境变化或新会话后重置冷却。 |
| 退避 | 失败/半开档指数退避（例如 1 s、×2、上限 60 s）加显式探测 | 现有回落外壳已使用有界指数恢复；共享选择器拥有该调度并记录日志。不做逐包探测。 |
| 所有档不可用 | 显式 fail-closed 结果 | 无静默直连；向用户/CLI/UI 报告最后错误与档位状态。 |

## 分阶段交付

| 阶段 | 范围（只有在前一阶段退出证据齐备后才开始） | 进入下一阶段前的退出证据 |
| :--- | :--- | :--- |
| P0 — 设计冻结（本页） | 写清三级边界、不变量、接口、选择器策略与门禁；不改代码或配置 | 本文件评审通过；同一变更不含源码或脚本修改 |
| P1 — 共享隧道核心抽取 | 把 T1 的 TLS 1.3 + TS1Q + FlowMux + credit + 半关闭 + TcpExit 接线移入载体无关类型；保持 T1 线/行为与 ALPN 兼容；增加公共指标/缓冲/调度接口与 T1 适配器；StreamCore UDP 引擎不动 | T1 产品测试保持全绿；精确字节的会话/流测试；T1 的 goodput/CPU 回归不超过噪声；不存在第二套 mux/TLS 路径 |
| P2 — FastTCP 中间载体 | 在 FastTCP 栈上实现主动打开客户端发送器与被动服务端接受；接通 TUN（Linux netns 优先）与 WinDivert（Windows，经许可/来源审核后打包）；实现 SACK/RACK/TLP、窗口缩放、校验和/MSS/PMTU 健壮性与公平 CC；暴露 `ICoreByteStreamCarrier`；在其上放共享 TLS 1.3 + TS1Q + FlowMux；此路径继续禁止 StreamCore FEC/HARQ/pacing | Linux TUN 与提权 Windows WinDivert 上真实对等 FastTCP 载体 E2E；SOCKS/TcpExit 标准客户端流精确字节/SHA-256；仅 TLS 1.3 会话；捕获权限被拒时跳到 T1；无内核 RST/SYN-ACK 干扰；FastTCP 测试与公平 CC 负控通过 |
| P3 — 三档选择器与回落 | 增加有序选择器、资格门、应用交付计分板、试跑/确认/回测/冷却、退避、回切与结构化日志；接入 StreamCoreTcpFallbackClientHostComposer/ServerHost 监听器（UDP + FastTCP + T1）；只有新流/新会话切换 | 受控 UDP 阻断/限速与等速场景通过；已建流固定并确定性失败；全不可用 fail-closed；FastTCP 门控标志在 P4 前默认关闭 |
| P4 — 基准、门禁与打包 | FairBench FastTCP runner 臂；对 T1、Hysteria2 与 VLESS/REALITY 的同场矩阵；冻结提交/配置/seed，并把原始证据归档在 ignored tmp；完成 WinDivert 许可/NOTICE/SHA/打包审核；决定是否启用中间级 | 下文 G0–G5 通过；若 FastTCP 未过 G2/G3 则禁用或跳过，T1 保持第二档；无门禁记录不得改产品默认值 |

### 未来可选说明（不属于本次实现）

“把 T2 当作 StreamCore UDP 隧道之上的透明 TCP 边缘”（在本地终结任意捕获的客户端 TCP 流，并作为 FlowMux 流多路复用到 StreamCoreV1 UDP 上）是未来透明捕获的可选优化。它不替代用户决定的 FastTCP 中间载体，不得混入首版三级实现；任何考虑之前都需要单独的边界评审、权限/安全分析与门禁记录。

## 评测矩阵与淘汰线

### 矩阵

所有格使用冻结提交/runner、相同主机/网络 namespace/内核/CPU、3 个 seed × 3 次重复且臂顺序交替、精确载荷字节与 SHA-256、原始日志放在 ignored `tmp/`（绝不提交）；CPU 计账须说明是否包含内核 softirq。除非另注，格为双向 100 Mbps、32+8 MiB、64 KiB 块、1 MiB 队列上限；1 Gbps 抽查单独覆盖大 BDP 行为，不替代门禁。任何来自旧页面或其他主机的数值都不是门禁结果。

| 门 | 受控格与臂 | 通过标准 | 淘汰条件 |
| :--- | :--- | :--- | :--- |
| G0 — 正确性、安全与所有权 | 所有臂：T1 基线、StreamCoreV1 UDP、FastTCP-with-shared-core；进程内单元/协议测试加真实 socket 的 Linux TUN、提权 Windows WinDivert 与 TLS 1.3 会话；流数、credit 耗尽、半关闭、Reset、协议违规、取消、会话失败 | 每次重复都有效且精确字节/SHA-256；仅 TLS 1.3、严格信任根/serverName、TS1Q 一次、无 0-RTT/PSK/ticket；配置拒绝 FastTCP/T1 上的 StreamCore FEC/HARQ/pacing；计数器可观测到唯一可靠性/CC 所有者；协议违规或全档不可用时 fail-closed | 任一无效运行、字节不匹配、重复/重放流数据、第二套 CC/可靠性路径、日志含秘密/载荷，或静默直连 |
| G1 — 共享核心抽取与 T1 回归 | 抽取 FlowMux/TLS/TS1Q 核心而保持 T1 线与测试；跑现有 T1 整形格（20 ms/0%、120 ms/0%、120 ms/1%、20 ms/1%）加 64 流与半关闭压力 | T1 行为/线兼容；现有 T1 协议/安全测试全过；精确字节；goodput/CPU 在记录 T1 基线的运行间噪声内（无系统性 >2% goodput 损失或 >5% CPU 上升）；每会话一个 TLS，无每流握手 | 任何 T1 安全/协议回归、无迁移方案的线断裂、每流重复 TLS/TS1Q，或可重复的性能回归 |
| G2 — FastTCP 中间级工程淘汰线 | FastTCP 臂对 T1 臂，使用同一共享核心与工作负载；上文 A/B/C/D 格加 120 ms/5% E 与 64 流混合；真实 FastTCP 载体而非 TUN 回环中继；比较 goodput、p95、CPU、重传计数 | A/B 的 goodput ≥ T1 的 95% 且总 CPU ≤ 1.25× T1；C 或 D 的 goodput ≥ T1 +10% 或 p95 降低 ≥20% 且 goodput 不降；所有运行有效；FastTCP 重传只解释自身线路丢包（无 StreamCore 修复）；竞争流测试中的公平性/Jain 与队列丢弃行为可接受 | 任一无效运行、A/B goodput < T1 的 95%、CPU > 1.25× T1、C/D 无可测收益、第二修复层、启用 Unbounded CC 或公平性失败；则 FastTCP 保持禁用，选择器跳到 T1 |
| G3 — 速度硬门与目标声明 | 同环境完整产品栈、冻结提交/配置、三臂与未修改的参考 Hysteria2（UDP）和 VLESS/REALITY（TCP）；格与有效性同 G0/G2 | 在同环境可复现地严格胜过 Hysteria2 与 VLESS/REALITY（不能相等或“接近”）；记录 p95、CPU、wire/app 与每次重复。只有此时才可称 FastTCP 为目标 TCP 承载并启用中间级 | 任何打平/落后、缺少有效重复、非对称调参或未归档原始证据；保留 T1 为标准回退，不宣称目标达成 |
| G4 — 选择器、自动切换与回切 | 受控场景：(a) 传输中途丢弃 UDP；(b) UDP 被限速/压制到 ≤1/6 容量，而 FastTCP 与 T1 能通过；(c) 两条线路 goodput/RTT 相等；(d) FastTCP 运行时失败且 T1 可用；(e) 所有档不可用 | UDP 阻断：合格时新流 10 秒内转到 FastTCP（否则 T1）；限速：首次试跑 10 秒内恢复被压掉的 UDP goodput 的 ≥50%；等速线路：四窗口确认与两窗口回测后没有持久切换，不抖动；FastTCP 失败：新流走 T1；全不可用：显式 fail-closed；已建流绝不迁移；探测/切换额外 wire 字节 ≤2% | 抖动、阈值内未恢复、已建流迁移/重放、静默直连、缺少决定日志，或试跑 wire 开销 >2%；退化为仅显式 failover（无自动回切）并保留固定优先级 |
| G5 — 平台、打包与权限 | Linux TUN/netns：真实 FastTCP 线与捕获；Windows：提权 WinDivert E2E 加非管理员跳过路径；端口过滤负控；WinDivert 许可/来源/SHA 审核 | 真实 FastTCP 包被捕获/注入；内核 TCP 不应答载体包；其他端口流量不受影响；权限被拒时跳到 T1 而不是崩溃；operator-supplied/随包的 WinDivert 符合已审核许可/NOTICE/SHA；无新内核驱动或其他语言 helper | Windows 捕获仍不可用、内核 RST/SYN-ACK 干扰、端口范围泄漏、缺失权限回落，或未批准的二进制/许可；FastTCP 保持 opt-in/未接线，并在选择中跳过 |

### 选择器场景

| 场景 | 主档 UDP 状态 | 预期三档行为 | 保留的证据 |
| :--- | :--- | :--- | :--- |
| 启动时 UDP 端口被阻断/黑洞 | 有界连接超时前无交付 | 新会话在 FastTCP 合格时尝试它（否则 T1）；无已建流；显式日志显示资格与原因 | 每档连接时延、TLS/TS1Q 结果、决定日志、用户可见档位 |
| 下载中途 UDP 被限速 | 交付字节窗口明显低于候选，而 FastTCP/T1 能通过 | 先试跑候选；四个 2 秒窗口胜利确认；四胜后在十分钟内回测 UDP 两个窗口；已建流留在原档；新流遵循确认后的策略 | 窗口序列、交付字节、RTT、切换/确认时间线、每批流的 wire 字节与 p95 |
| 两条线路等速 | UDP 与 FastTCP 交付字节在波动内相等；RTT 相等或不明显更短 | 没有持久迁往 FastTCP；回测不明显更差时回 UDP；不抖动；遵守试跑预算 | 每 10 分钟试跑窗口数、切换次数、交付字节离散度 |
| FastTCP 不可用或失去权限 | UDP 已在失败；FastTCP 无法打开 | 选择器跳过 FastTCP，新流用 T1；记录显式原因；不逐流重试循环 | 资格原因、T1 连接时间、错误类别 |
| 所有档不可用 | StreamCoreV1、FastTCP 与 T1 都无交付 | 显式错误 fail-closed；无直连、无静默降级 | 每档最后错误、状态转换、用户可见失败 |

## 护栏与禁止捷径

| 禁止捷径 | 为什么有害 | 必须采用 |
| :--- | :--- | :--- |
| 在 FastTCP 或 T1 上启用 StreamCore FEC/HARQ/pacing 或 Fate/Brutal/BBR | 两个可靠性所有者或隐藏恒定速率泵；重传放大与不公平；违背公开 Tsubasa “TCP inside TCP 每次丢包都停滞”的教训 | 把 UDP 专属机制保留在 StreamCoreV1 适配器内；FastTCP 用自己的公平 CC 与重传；T1 用内核 TCP/CC |
| 通过 FlowMux/TLS/入口中继添加上层恒定速率泵或 pacer，或暴露绕过载体 CC 的逐流速率旋钮 | 违反唯一容量权威；即使载体退让也可能打爆瓶颈并饿死竞争流 | 只有载体设定容量；上层等待其 `Stream.WriteAsync` 背压，只施加有界流控 credit |
| 在 FastTCP 产品代码中使用 `Unbounded` 或不退让的 CC | 原型把它记录为负控：填满队列、饿死竞争者并导致超时 | CUBIC/Reno 公平 CC（或之后验证过的公平 CC）；`Unbounded` 只为测试 gated |
| 把当前 TUN/WinDivert 透明 TCP 原型当作完成的 FastTCP 载体 | 原型转发到回环 HTTP、缺主动打开/发送器、无仅 TLS 1.3 捕获证据，Linux TUN 实验台仅约内核回环的 1.5% 且 CPU 很高 | 构建主动打开的对等载体与共享核心集成；过 G0/G2/G5；绝不把原型实验数字当作载体结果 |
| 在档间迁移或重放已建流，或在 UDP 与 FastTCP/T1 之间做同会话无缝切换 | 可靠性域不同；会产生重复字节或需要决定范围外的恢复/0-RTT 语义；Tsubasa 的无缝 auto 只适用于其仅换头 fake-TCP | 只在新流/新会话切换；固定流确定性失败；完整 TLS 握手，无 0-RTT/PSK/ticket |
| 复制或翻译 Tsubasa 源码、协议表、头部或混淆模板；提交上游二进制 | PolyForm Noncommercial 1.0.0；净室 C# 要求；仓库不得含上游二进制/数据 | 只读公开 README/CHANGELOG/发布说明；实现原创 C#；外部黑盒工具只可留在仓库外 ignored tmp，并校验官方 SHA-256 |
| 在同一载体路径同时跑内核 TCP 与 FastTCP、TLS 套 TLS，或让内核应答 FastTCP 包 | 一条路径两套 TCP 栈或两层 TLS；双重传、record 开销、内核 RST/SYN-ACK 干扰 | 一个可靠字节流之上一个 TLS 1.3 会话；验证 TUN/WinDivert 范围与 RST 抑制；T1 只用内核 TCP；FastTCP 只用其用户态栈 |
| 在 G2/G3/G5 通过前默认启用 FastTCP、删除 T1 或削弱 T1 回退 | FastTCP 尚不是合格载体；T1 是标准 TLS/TCP 参考与最后回退；发布要求经验证的三级行为 | G2 起 FastTCP 保持 gated/禁用直到门禁记录通过；选择器跳过它到 T1；保留 T1 与显式失败关闭行为 |
| 修改校验脚本或添加其他语言/C/shell/Python helper、削弱检查、只调 Lingran、丢弃失败运行，或隐藏修复/重传字节 | 任务与 v1 约束；现有文档/校验脚本原样运行；非对称调参与不报字节不是门禁证据 | 只做文档设计；实现开始时产品代码只用 C#；现有检查脚本不动；成对同设置运行与完整计数 |

## 未决问题

- 抽出的共享核心的项目/类型命名，以及确切的 wire/ALPN 版本策略：既要让 T1 当前 `ts1-tls-tcp/1` 行为保持可测，又要让 FastTCP 使用同一 FlowMux；抽取不应冻结出第二套不兼容 mux。
- FastTCP 主动打开/服务端探测设计，以及 TUN/WinDivert 通道如何在客户端与服务端选择和限定包而不干扰主机 TCP 栈；首个目标是 Linux TUN/netns，然后是提权 Windows WinDivert 打包。
- FastTCP 交付哪种公平 CC（CUBIC/Reno 基线）以及如何测量相对内核 TCP 的公平性；`Unbounded` 保持负控，FastTCP 上不暴露任何 StreamCore 速率模式。
- 在 Lingran 自己的矩阵上校准选择器阈值（波动余量、RTT 平局规则、连接超时、试跑/冷却）；上文 Tsubasa 数值是参考策略，不是断言的常量。
- 未来的“透明 TCP 边缘 over StreamCore”优化是否值得其权限/安全成本；它明确不在首版三级交付内，且不得替代 FastTCP 载体。

## 来源

- Tsubasa 公开文档仅限：[README](https://github.com/AFK-in-RL/tsubasa/blob/main/README.md)、[CHANGELOG](https://github.com/AFK-in-RL/tsubasa/blob/main/CHANGELOG.md)、[v314.72 发布说明](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72)。PolyForm Noncommercial 1.0.0；未复制任何源码或二进制。
- 仓库记录：[T1/TLS-TCP](tls-tcp.md)、[FastTCP 实验](fasttcp-experiment.md)、[状态与限制](status.md)、[StreamCore README](../../src/Lingran.StreamCore/README.md)，以及源码锚点 [StreamCoreTlsSecurity](../../src/Lingran.StreamCore.Security/StreamCoreTlsSecurity.cs)、[TlsTcpProtocol](../../src/Lingran.TlsTcp/TlsTcpProtocol.cs)、[FastTcpStack](../../src/Lingran.FastTcp/FastTcpStack.cs)、[FastTcpOptions](../../src/Lingran.FastTcp/FastTcpOptions.cs)、[TransparentTcpFrontEnd](../../src/Lingran.FastTcp/Transparent/TransparentTcpFrontEnd.cs)。
- 架构决定参考：最终三级优先级与唯一容量权威规则（2027-01-01）；本页仅文档，不改变默认值、代码、脚本或声明。

---

[English](../en/transport-research.md) | **简体中文**
