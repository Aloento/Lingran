# 传输研究：StreamCoreV1、FastTCP 与 T1 的三级隧道与共享核心

[English](../en/transport-research.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> 仅文档的设计研究，日期 2027-01-01。遵循最新架构决定：固定回落 **StreamCoreV1（UDP）→ FastTCP（fake-TCP）→ T1（内核 TCP + TLS 1.3）**、同一隧道核心、每一级唯一容量权威。本页不新增代码、脚本、基准运行、门禁声明，也不占用 A1 或主机。Tsubasa 仅通过公开 [README](https://github.com/AFK-in-RL/tsubasa/blob/main/README.md)、[CHANGELOG](https://github.com/AFK-in-RL/tsubasa/blob/main/CHANGELOG.md) 与 [v314.72 发布说明](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72) 研究；未阅读、复制或翻译上游源码，未提交任何上游二进制。

## 决定与范围

最终数据面是三级回落，载体适配器背后是三个**独立的可靠性域**：StreamCoreV1 over UDP 自有 FEC/HARQ/pacing/CC；FastTCP over 类 TCP 线包自有 TCP 线协议、状态机、重传、校验、窗口缩放、SACK/RACK/TLP 与公平 CC；T1 over 内核 TCP + TLS 1.3 使用内核 TCP 与内核 CC。共享层位于**每一级的可靠有序字节流之上**，包含 TLS 1.3、TS1Q 准入、FlowMux、TcpExit 策略、会话与流生命周期、缓冲池与少拷贝 framing、调度与批量 I/O 框架、指标/日志，以及带退避和回切策略的三档选择器。载体保留自己的传输语义；会违反这些语义的层不强行共享。

- 默认代码树已有两级 StreamCoreV1 → T1 回落；当前 main 把 opt-in 的 raw FastTCP 载体作为显式中间级接入（默认关闭，raw-only 或三级）。FastTCP 只有通过下文同场淘汰线后才成为默认中间级；在此之前，FastTCP 不可用或不合格时直接跳到 T1。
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

#### FastTCP：中间的 fake-TCP 档（显式 opt-in raw 载体已接入；未成为合格默认）

- `Lingran.FastTcp` 是 C# 用户态类 TCP 引擎：[FastTcpStack](../../src/Lingran.FastTcp/FastTcpStack.cs) 与 `FastTcpPacketCodec`/`FastTcpConnection` 提供 IPv4/IPv6 校验和、被动打开、MSS/窗口缩放/SACK 选项、有界乱序重组、RTO 退避、快速重传，以及带 Reno、CUBIC 和显式 gated `Unbounded` 负控的 `IFastTcpCongestionControl`。[FastTcpOptions](../../src/Lingran.FastTcp/FastTcpOptions.cs) 保存这些边界。
- 平台捕获与注入以 [TransparentTcpFrontEnd](../../src/Lingran.FastTcp/Transparent/TransparentTcpFrontEnd.cs) 中的 `IPacketChannel` 存在：Windows 用 WinDivert，Linux 用 TUN 设备加 `TcpDestinationPortPacketChannel`；front end 把栈绑到通道并发布已建立的 `FastTcpClient.Stream` 流。最初的 TUN 实验台把捕获的流转发到回环 HTTP 后端。当前 main 已扩展为显式 opt-in 的 raw 载体（`Lingran.FastTcp.Raw`）：主动打开的客户端/服务端、bootstrap、真实 Kestrel cover、TLS 1.3+TS1Q+TcpExit 与可选三级回退；真实提权 Windows 抓包、损伤资格与合格默认仍未完成。见 [FastTCP 实验](fasttcp-experiment.md)。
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

## 差链路跟进：缩小 1% 与 5% 丢包相对 Hysteria2 的差距

2027-01-01 桌面跟进，仅文档；本轮未在 A1 或主机上跑实验。lead 提供的 r6c A1 丢包格：C 中 StreamCoreV1 75.02 Mbps 对 Hysteria2 78.53 Mbps（差 3.51 Mbps，为 Hysteria2 的 4.5%），D 中 79.60 对 86.92（差 7.32 Mbps，8.4%）。这些是优先验收条件；93.8 Mbps 等无损数字只是对照，不是本条线的进展。C/D 按所提供的数值记录，不假定各标签对应的 RTT；下文矩阵按丢包率、丢包方向和 RTT 显式列出。

### 1%/5% 丢包下的机制对比

| 实现 | 公开机制概览 | 为什么在 1–5% 随机丢包下强 | 代价、公平性与抗检测取舍 |
| :--- | :--- | :--- | :--- |
| Hysteria2 v2.14.1 | 公开 Protocol 要求 QUIC（RFC 9000）+ 不可靠 DATAGRAM（RFC 9221）+ HTTP/3；可靠流数据使用 QUIC ACK 驱动的丢包检测与重传（RFC 9002）；不可靠数据报不恢复。公开 Protocol 与完整客户端/服务端配置文档没有定义包级 FEC 层，因此恢复是对实际丢失流数据的选择性重传，而不是 parity 修复。Brutal 是固定带宽 CC，带可选 loss compensation（有丢包时尝试略高于配置带宽发送；文档称可能有利也可能更糟）；不用 Brutal 时采用 BBR v1 或 Reno，服务端 `ignoreClientBandwidth` 强制非 Brutal。 | 只有可靠流上实际丢失的字节被重发，代价约 1%/5%，而不是每块固定 parity 税；Brutal 不因随机丢包降速，loss compensation 恢复配置目标；ACK 选择性重传只修真实空洞。 | 固定速率高于真实容量会堆队列和丢包，并可能饿死竞争流量；服务端可用非 Brutal 模式保证公平；用户态 QUIC 耗 CPU；loss compensation 不保证有利；HTTP/3 伪装依赖真实 HTTP/3/Web 行为或反向代理，Tsubasa 则提供转发到真实站点的外观，各有取舍。 |
| Tsubasa（公开文档） | 流数据按 64–256 包分块，用随机系数 repair 和修复，任意足够多的包即可恢复。接收方报告每块还缺多少，发送方发送相应数量的新 repair（不是点名重传）。预先发送多少 repair 取决于最近 512 包的丢包，并在 64 包内感知变化，尾部会多给。包路径单独处理：60 ms 滑动窗口 repair、每 20 ms 报告、缺包 12 ms 后请求、突发末尾 repair 并在 25 ms 后重复一次、乱序等待 40 ms；当队列或限速已让包被淹没时不发 repair。单次系统调用最多 64 KB（由 OS/NIC 拆分），AVX-512/AVX2/GFNI/SSSE3/NEON 与 Apple matrix unit 向量修复，不轮询。已发布旧版 100 Mbps/120 ms 双向丢包：经 yamabiko 在 1%/5% 下 91.0/88.0 Mbps（`tsubasa-tun` 逐包路径为 76.3/72.4）。 | 新修复方程与重发一个丢失包同样有用，且能补任何洞；repair 主动发送、64 包内适应，尾部有储备。SIMD 与 64 KB 批处理避免 GF 运算与系统调用占主导。 | FEC/repair 流量增加 wire 成本；GF 运算与拷贝耗 CPU 和内存；64–256 包块可能推迟修复；速率控制依据交付/队列/丢包随速率增长，而不是盲目固定速率；PolyForm Noncommercial 许可。 |
| Xray-core 上的 VLESS/REALITY | VLESS+REALITY 跑在真实 TCP 上。REALITY/uTLS 改变 TLS 握手外观，XTLS Vision splice 减少 TLS-in-TLS 的拷贝与上下文切换，但都不增加 FEC 或逐包 HARQ。内核 TCP 拥有恢复与 CC（SACK/RACK/TLP、RTO、cwnd；Linux 可用 sockopt 选择 BBR，否则 OS 默认）；TLS 1.3 record 上限 16 KiB。 | 只重传丢失的 TCP 字节，无固定 parity 税；ACK clock/SACK 约一个 RTT 修复，合适的 CC 在 1% 下可保持大 BDP 满载。 | 5% 丢包时 CUBIC 反复降 cwnd，BBR 也受丢包/速率信号影响，结果对 OS/CC 敏感；单 TCP 流仍有队头阻塞；120 ms RTT 拖慢修复；REALITY 握手伪装不改变丢包行为。 |
| 当前 StreamCoreV1（对照） | GF(256) Cauchy FEC，K=64，自适应 base 行，最多 8 个 extra repair 行和 HARQ `RepairData`；固定 5 ms report 携带逐块掩码；默认 Fate（Bbr/Brutal 可选）；Linux `sendmmsg`/`recvmmsg` 批处理；本引擎没有 GSO/GRO。 | parity 到达后 base parity 在块内恢复丢包；extra 行与 report 修复超出 base 的洞；Linux 批处理摊薄系统调用。 | 即使无丢包也为每块付 base parity；4/8 行在 TLS/mux、report、extra repair 之前就带来约 11–18% wire/app 开销（含 IP/UDP 头）；Fate 在丢包下可能保守；extra repair 需等待反馈和 settle guard。 |

### parity 行审计：4/8 行安全，但在 100 Mbps 下代价高

假设默认完整块几何：K=64 个 1400 B 数据符号、40 B StreamCore 头、28 B IPv4+UDP，因此 L3 路径每个常规包 1468 B，每块 StreamCore 应用字节 64 × 1400 = 89,600 B。有 b 个 base parity 行时，在 report、HARQ、TLS/mux 及任何整形器开销之前的稳态天花板为 `100 Mbps × 89,600 / ((64 + b) × 1468)`（100 Mbps 路径按 IPv4 字节计账）。下表按单块二项丢包模型计算，不是实测运行。

| base 行数 b | 100 Mbps 下天花板（Mbps） | 1% 时需 extra 的块概率 | 5% 时需 extra 的块概率 | 5% 时每块平均 extra parity 行 |
| :--- | :--- | :--- | :--- | :--- |
| 2 | 92.48 | 2.6512% | 62.65% | 1.401 |
| 3 | 91.10 | 0.3944% | 39.86% | 0.775 |
| 4 | 89.76 | 0.0467% | 21.56% | 0.376 |
| 5 | 88.46 | 0.0046% | 10.01% | 0.161 |
| 6 | 87.19 | 0.0004% | 4.03% | 0.061 |
| 7 | 85.97 | <0.0001% | 1.42% | 0.020 |
| 8 | 84.77 | <0.0001% | 0.44% | 0.006 |

- **可靠性并没有过度。** 1% 下 b=4 仅 0.0467% 的块不够（约每 2,140 块一次），b=3 为 0.3944%（约每 254 块一次）。5% 下 b=8 为 0.4439%（约每 225 块一次），b=6 为 4.03%（约每 25 块一次）。平均额外 parity 成本很小：1% 下 b=4 为 0.0005 行/块，5% 下 b=8 为 0.006、b=6 为 0.061。随机 1%/5% 丢包主要靠 base parity 加少量 extra parity 行，不靠符号重传；只有一块超过 b+8 才会进入常规 HARQ `RepairData` 回退，5% 下 b=4..8 该概率最多约 0.0015%，1% 下可忽略。
- **但吞吐代价很大。** 每个 base 行相当于常规包流的 1/64：约 1.56 个百分点 wire 成本，100 Mbps 下即 1.56 Mbps。4 行预留约 6.25 Mbps 包预算，8 行约 12.5 Mbps；Hysteria2 只为实际丢失的流字节约 1–5 Mbps 付费，没有 FEC 税。100 Mbps 下 b=8、7、6 的天花板分别是 84.77、85.97、87.19 Mbps。Hysteria2 的 D 结果 86.92 已高于 b=8 与 b=7 天花板，所以在这个速率下 7–8 行即使没有 TLS/report/其他开销也追不上 D；b=6 在 TLS/mux 与 report 前也只高出 0.27 Mbps，b≤5 才有实际余量。1% 下 b=4 天花板 89.76、b=2 为 92.48；即使 b=4→2 最大天花板增益 2.72 Mbps（按相对天花板同效率约 2.3 Mbps）也小于 C 的 3.51 Mbps 缺口，因此 C 还必须修非 parity 因素。
- **5% 下 b=4 与 b=5 的失败概率和 repair 预算。** 5% 下 b=4 有 21.56% 的块 base 覆盖失败（约 1/4.6），平均每块需 0.376 个 extra parity 行；b=5 为 10.01%（1/10），需 0.161 行。若每个 extra 行为 1440 B 包，100 Mbps 下约耗 0.54 Mbps（b=4）、0.23 Mbps（b=5）、0.085 Mbps（b=6）；而且 extra 行只有在 report 加 settle guard 后才发，overflow 块要再等一轮修复（120 ms RTT 下 guard 可达 150 ms）。绝大多数仍可恢复：8 个 extra 行之后超出 b+8 的残余失败概率，b=4 仅 0.00144%（P(X>12)），b=5 仅 0.00027%（P(X>13)），平均成本最多约 0.0001 行/块。首轮实验保持 `MaxExtraRepairRows=8`；对均匀 5% 丢包不要默认提到 12，除非遥测显示现有 repair 队列/token buckets（1024 项/2 MiB、每 report 8 KiB、8 MiB/s）成为瓶颈，否则不要扩大。首轮预算建议：extra parity 平均 ≤链路速率的 1%（b=5 很宽裕；b=4 在 100 Mbps 约 0.54%），`RepairQueueDropped=0`，gap/尾块之外的 `HarqRepairPacketsSent` 可忽略，并显式计入 report+extra-repair 字节。b=5 是比 b=4 更有前景的激进吞吐候选；b=4 主要适合作低 parity 诊断和修复路径压力测试。
- **启动行数对短传输有影响。** 默认 `AdaptiveInitialLossEstimate=0.05` 使每个新会话从 8 个 base 行起步（`InitialBaseParityRows`），即使在无丢包或 1% 路径上也是如此。自适应档位为 <0.5% 用 0 行、<2% 用 4 行、<6% 用 8 行、<12% 用 18 行、否则 20 行；EWMA alpha 为 0.10，每次丢包样本至少需要 64 个新包。从 5% 初值降到 1% 路径时，要降到 2% 以下约需 14 次合格更新（100 Mbps 下首 RTT 后至少约 105 ms 的包量，受 report 节奏影响会更久）。因此短的 1% 传输会多付。从 4 行或经验证的 3 行候选起步并快速向上适应，是中小流量的单独实验。
- **本轮桌面审计建议。** 保留当前 4/8 作为对照。首批完整栈候选为 **1% 用 b=3、5% 用 b=6**；激进候选为 b=2 与 b=5，安全备选为 b=4 与 b=7。只有在完整栈矩阵通过 goodput、p95、CPU 与有效性标准后，才可把自适应映射调整为低于 2% 约 3 行、低于 6% 约 6 行。不得依据裸引擎或无损链路结果上线；减少行数会更依赖下一节描述的 extra-repair 路径。

### HARQ 选择、report 延迟与反馈

- **对普通未完成块，应继续保持 extra parity 优先于 `RepairData`。** 新的 parity 行是一个新方程，可覆盖任意缺失数据符号，避免点名重传可能再次丢失；Tsubasa 的流修复也是报告缺口数量并发送新 repair。当前代码在 `receivedParityCount < missingCount` 且已发 extra 行少于 8 时发送下一个未用 extra parity 行，然后才回退到最低缺失数据位的 `RepairData`。随机 1%/5% 丢包下，除 EndGap/尾块外 `HarqRepairPacketsSent` 应接近 0；如果不是，先查 gap 处理再改优先级。
- **当前 extra-repair 触发故意较慢。** 它要求所有 base parity 已发送、report watermark 已覆盖、块龄至少 `max(RepairMinIntervalMs, 2×ReportIntervalMs, 1.25×SRTT)`。20 ms RTT 下 guard 为 25 ms；120 ms 下为 150 ms。extra parity 行随后还要一次前向传播才能到达。对 overflow 块，这会多一个修复往返并拖住按序交付；降低 base 行数会增加这种情况，因此必须与下面的反馈实验配对，并关注 p95 而不只是均值 goodput。
- **5 ms report 很快但并非免费。** 5 ms 定时器生成一个 pending report（新 report 覆盖旧 pending，不排队），在发送循环的数据批之后发送。每份 report 为 60 B 固定 + 每 entry 24 B + TLS/TS1Q 启用后的 16 B report-auth tag。15 个未完成 entry 时约 436 B（200 report/s 单向约 0.70 Mbps）；32 个 entry 全满时 844 B（单向约 1.35 Mbps）。5% 丢包和 120 ms RTT 下最早 32 个未完成块可能填满 entry 上限，尤其在降低 base 行数后；之后的块要等前面块完成。提出修改 wire 上限前，先加仪表记录最大 entry 数及 count=32 是否频繁。
- **修复调度有多个限制。** 发送方在 report entries 上轮转 cursor，每份被接受的 report 最多考虑 `RepairMaxPerReport=4` 个 entry，并受每 report 8 KiB 与 8 MiB/s repair token bucket 以及 1024 项/2 MiB 修复队列约束。有多个未完成 entry 时，一个块可能等数个 report 周期才轮到；5% 且 base 更低时会表现为额外延迟。report 是累计的，丢失一份 report 后下一次累计计数可以自愈，但在 `L*B`（双向丢包）格中反向丢包会同时延迟修复与率控反馈。
- **先做只改配置的试验：** 在最佳 base 行候选上测试 `ReportIntervalMs` 2/5/10 ms、`RepairMinIntervalMs` 10/25 ms、`RepairMaxPerReport` 4/8、`MaxExtraRepairRows` 8/12（保持总 parity 行 ≤32；b≤8 时 12 行最多到 20）。不要同时改全部。预期更短 report 周期换几毫秒但增加 CPU/report 字节；更高 repair 上限只在 report 含多个 entry 时有帮助；更多 extra 行只对超 base 块有帮助。
- **仪表完成后的代码级候选：** (1) 当某块所有 base parity 已确定仍缺数据时立即触发紧急 report，而不是等下一个 5 ms tick；(2) 仅在 report watermark 覆盖该块时把 settle guard 放宽到约 1.0×SRTT，同时保留乱序安全；(3) 用近期超额丢包估计主动发送 extra parity（类似 Tsubasa 最近 512 包调整 repair 数量），但设严格字节预算；(4) 在 `StreamCoreSessionStats` 暴露 Fate 的 `Congested`/drain 次数、`LowLoss`、`HighLoss`、`LossFactor`，以及逐块修复等待时间和 report entry 填充度。当前快照只暴露 Fate 的 probes/state/reason，没有其丢包分类或 drain 次数；BBR 的 congestion events 有暴露，Fate 没有。做行为改动前先补测量。

### 丢包下的 FEC 解码 CPU、批处理与率控/pacing

- **编码随 base 行数增长；解码随丢包增长。** 当前 GF(256) kernel 是 AVX2 或 AdvSimd nibble-table 批处理加标量回退；每个 sealed 块计算其 base parity 行，因此 4→3 或 8→6 行使 base parity 运算、parity 内存、包拷贝与加密工作量减少 25%。解码在收到数据加 parity 达到 DataCount 时触发，所以几乎所有有丢包的块都会解码：1% 时约 47.4% 的块，5% 时 96.25%。恢复符号数 s 的均值在 1% 为 0.64，5% 为 3.2。Recovery plan cache 保存 256 个键 `(DataMask, DataCount, first missingCount received parity rows)`，满后清空；miss 会做高斯求逆并分配 RHS 数组。5% 下 s=2/3 的掩码模式远多于 256，因此 plan churn 与分配是可能热点。降低 base 行数不会减少 s 或解码次数；overflow 块只是在 extra parity 到达时解码。优化前先测 `PlanCacheHits/Misses/Count`、`DecodeFailures`、`BlocksRecoveredWithFec`、分配/GC 与 CPU s/GiB 分段。
- **批处理确实是 Tsubasa 的优势，但不要混淆机制。** Tsubasa 单次系统调用最多 64 KB，使用向量 repair（含 GFNI/AVX-512 与 Apple matrix unit）且不轮询。StreamCore 已有 Linux `sendmmsg`/`recvmmsg` 批处理（`EnableLinuxBatchIo=true`、`BurstPackets=128`、带回退的批量收发循环）以及 AVX2/AdvSimd FEC。本引擎没有 UDP GSO/GRO；它们是 parity/反馈/CC 实验之后的独立 UDP-only offload 工作。GFNI/AVX-512/VPCLMULQDQ kernel 只在 profiling 显示 FEC 解码占大 CPU 份额后考虑；用 C# intrinsics 或 P/Invoke 既有许可原生库实现，绝不新增其他语言代码或复制 Tsubasa 源码/二进制。
- **随机丢包下的 Fate：机制与待检验假设。** Delivered rate 由累计接收包计数在 clamp 到 2×SRTT（200–500 ms）的窗口内估计，并保留 500 ms 最大滤波器；巡航目标为 `delivered × LossFactor × (1−0.012)`（LowLoss<0.005 时零丢包 margin 为 0.996），带 5% 死区。只有非 `Congested` 时 `LossFactor = min(1/(1−LowLoss), 1.5)`。丢包按发送时速率区间归因：Cruise 为低速率，Startup 与 Probe 为高速率且其丢包不补偿。拥塞告警要求低速率已发 ≥100 且高速率已发 ≥40 且 `HighLoss > LowLoss + max(0.02, LowLoss/2)`；Probe 每 8 个 round、增益 1.10，持续 `clamp(ceil((SRTT+60ms)/50ms), 1, 8)` 个 round；拥塞进入 Drain 到 0.8×delivered，并最多 4 个 200 ms cooldown round。120 ms RTT 下 Probe 持续 4 round（200 ms），所以 probe/drain/cooldown 周期与 1.25×SRTT 修复 guard 都更长。假设：1% 时 40+ 包的高速率样本波动可能超过 2 个百分点并造成误告警；5% 时未补偿的 probe 丢包或重复告警可能降低速率。这里没有用 r6c 证明；测 `ControlState`、`ControlReason`、`PacingRateMbps`、`ControlDeliveredMaxMbps`、`ControlProbes` 以及缺失的 Fate drain/丢包字段。
- **不要把我们的 Brutal 等同于 Hysteria2 的 Brutal。** 可选 `BrutalRateController` 是纯固定速率 pacer：反馈永不改变其速率，`LossFactor` 恒为 1.0。Hysteria2 的 Brutal 文档描述 loss compensation：有丢包时尝试略高于配置带宽发送，且可关闭（`disableLossCompensation`）。StreamCore 默认是 Fate，而 r6c 的 Hysteria2 臂可能用 Brutal；这是任何对比中的 CC 混淆项。每份 manifest 记录确切模式、配置速率与 loss-compensation 设置。低于已知容量的固定速率实验室诊断臂可区分开销与自适应 CC 行为，但不得成为生产默认，也不得绕过唯一载体容量权威。
- **pacing 突发性可测。** Token bucket 上限为 `BurstPackets×PacketWireBytes`（128 × 1440 B = 184,320 B，100 Mbps 下约 14.7 ms），目标 refill quantum 约 1 ms，750 µs 以上用定时器等待。Linux 批处理路径可一次 `sendmmsg` 发出整个突发。100 Mbps/1 MiB 队列下这不应占主导，但在 1%/5% 丢包、更小队列或双向负载下，更小突发可减少微队列丢包，代价是更多唤醒。只在 parity/report 实验之后测试 `BurstPackets` 32/64/128，并观察 CPU 与 p95。

### StreamCoreV1 1%/5% 实验矩阵

每个格使用完整产品栈（TLS 1.3 + TS1Q + FlowMux + TcpExit，不是裸引擎）、同一 A1 主机/安静窗口与冻结 commit/config；若 r6c 采用 100 Mbps 整形器和 1 MiB 队列则沿用，否则用 r6c 确切整形配置并记录。沿用 r6c 载荷大小/分块/seed 调度；门禁运行用 3 seeds × 3 次交替顺序重复，精确字节与 SHA-256，原始日志只存 ignored `tmp/`。`F` 表示只在正向服务器到客户端下载路径丢包；`B` 表示相同丢包率同时作用于双向，因此反向 report/反馈也会丢失，但载荷方向仍为下载。每格参考臂：同一 runner 下的 Hysteria2 v2.14.1 并记录其真实配置；T1 与 VLESS/REALITY 至少在 120 ms 格作为 TCP 对照。0% 无损格只是对照。

| 格 | 丢包率与方向 | RTT（ms） | StreamCoreV1 臂与主要问题 |
| :--- | :--- | :--- | :--- |
| F0-20 / F0-120 | 0%，无损 | 20 / 120 | 当前 b=4/8 + Fate；测相对 parity 天花板的效率以及无损下延迟影响。绝不能用这些格作为丢包门禁的进展。 |
| L1F20 | 1% 正向 | 20 | b=4 对照、b=3 候选、b=2 激进，同一 Fate；低 RTT 下筛查 parity 成本。 |
| L1F120 | 1% 正向 | 120 | 同样臂；检验 b=3/2 能否恢复 goodput 而不因 150 ms 修复 guard 导致 p95 爆炸。 |
| L1B20 | 1% 双向 | 20 | 同样臂；反向丢包可能丢 report、延迟控制反馈。 |
| L1B120 | 1% 双向 | 120 | 同样臂；report 丢失叠加长 guard；检查 report 大小与 HARQ/反馈。 |
| L5F20 | 5% 正向 | 20 | b=8 对照、b=6 候选、b=5 激进、b=7 安全，同一 Fate；核对 overflow/extra 行成本与行数节省。 |
| L5F120 | 5% 正向 | 120 | 同样臂；150 ms guard 与 32 entry report 上限在这里最受考验。 |
| L5B20 | 5% 双向 | 20 | 同样臂；report 与 repair 也暴露于反向丢包。 |
| L5B120 | 5% 双向 | 120 | 同样臂；最难的反馈/修复格；检查 p95、report entry 饱和与 CPU。 |

### 可证伪实验顺序与判定规则

1. **E1 — parity 扫描（只改配置，代码风险最低）。** 设 `AdaptiveParity=false` 并固定 `BaseParityRows=b`，其余保持默认 Fate/report/pacing；先在四个 F 格（L1F20/L1F120/L5F20/L5F120）跑 1% 的 b=4/3/2 与 5% 的 b=8/7/6/5。先用 1 seed × 3 次交替运行筛查，再用 3 seeds × 3 次确认胜者。**成功：** L1F120 的 b=3 比 b=4 goodput 至少高 1.0%，L5F120 的 b=6 比 b=8 至少高 2.0%；精确字节/SHA 有效，p95 增幅 ≤10%，总 CPU 增幅 ≤10%；不能用无损格补偿。**被证伪：** 增益 <0.5%，或延迟/CPU 回归超限，或增益不可复现；则缺口不是 parity-only，E3/E4 优先。预期天花板移动约 1.5–3 Mbps，而不是全部缺口。
2. **E2 — 在 E1 胜者上调整 report 与 repair 时序。** 一次只改一个旋钮：`ReportIntervalMs` 2/5/10、`RepairMaxPerReport` 4/8、`RepairMinIntervalMs` 10/25、`MaxExtraRepairRows` 8/12（总 parity 行 ≤32）。**成功：** L1F120/L5F120 goodput 比 E1 胜者高 ≥1.0% 或 p95 低 ≥10%，同时 wire 字节增加 ≤2%、CPU 增加 ≤10%，精确字节有效。**被证伪：** report/CPU 开销或新增延迟抵消增益，或重复修复/冗余 HARQ 明显上升、report entry 饱和；保留最小改动。记录 `ReportsBuilt/Received`、report wire 字节、`ExtraRepairRowsSent`、`HarqRepairPacketsSent`、`HarqRedundantRepairs`、`RepairBytesRateLimited/ReportLimited`、`RepairQueueDropped` 及 decode/plan-cache 计数。
3. **E3 — 率控诊断（不是改默认值）。** 在最佳 parity/report 配置上，于 1% 和 5% 的 20/120 ms 四个 F 格比较 Fate、`RateControlMode=Bbr` 与仅实验室使用的固定速率 Brutal 臂（设在已知链路容量以下的安全值）。**成功：** 固定速率/Bbr 比 Fate goodput 高 ≥3%，或在队列丢包不增加时降低 p95/完成时间，且 Fate 自己的 `ControlState/Reason`、probe 速率以及（补字段后）drain/丢包计数能解释差异；则 Fate 保守性是限制因素。**被证伪：** 所有模式聚集在相同开销受限值，或固定臂造成拥塞/队列丢包；不得凭一次胜利用固定 Brutal 或 BBR 替换默认，且得出机制结论前先补 Fate 计数。
4. **E4 — FEC/CPU 与批处理 profiling。** 测总 CPU s/GiB（若有则区分进程与内核 softirq）、`PlanCacheHits/Misses/Count`、分配/GC、`DecodeFailures`、`BlocksRecoveredWithFec`、`BlocksCompletedDirect`、`PlanCacheCount`；比较 1% 的 b=3 对 b=4、5% 的 b=6 对 b=8，并在 E1/E2 胜者上比较 `BurstPackets` 32/64/128。**成功：** 能把 ≥20% CPU 归因于一个可改动组件（FEC 解码/plan churn、加密、report、系统调用/唤醒）并降低它；降低行数应减少编码/拷贝/加密 CPU，而解码 CPU 应维持在由丢包决定的水平附近。**被证伪：** 没有组件超过实质阈值或改动不改变 CPU；则推迟 kernel/plan-cache 工作，只在吞吐门禁通过时保留更小行数。32 包突发在 goodput 差异 ≤1%、p95/队列延迟改善、CPU 增幅 ≤10% 时通过。
5. **E5 — 启动适应与确认。** 对 L1F120 的短 8–32 MiB 传输，比较默认初始 8 行与初始 4/3 行并向上适应；成功为完成时间中位数改善 ≥1% 且无早期 overflow/丢包回归。然后把胜出配置跑完矩阵全部八个丢包格（含双向），3 seeds × 3 次、精确字节/SHA-256，报告中位数、离散度、p95 与 CPU。**晋升线：** 候选必须在每个 1%/5% 完整栈丢包格有效，且至少与同格 Hysteria2 参考一样快（产品硬门要求严格更快），p95/CPU 没有未报告回归；低于 Hysteria2 的丢包格记为失败，绝不能用 0% 对照掩盖。如果 parity+repair 只补了部分缺口，继续做代码级反馈候选，而不是停在 NO-GO。

### 可证伪 1%/5% 验收标准（供 lead 决策）

以下是 streamcore-loss5 实验的判定规则，不是实验结果。适用于完整栈运行（不是裸引擎），同一 A1 安静窗口/主机、冻结 commit/config；每臂 3 seeds × 3 次交替顺序有效运行；精确载荷字节与 SHA-256；沿用 r6c 的整形速率/队列与 Hysteria2 设置。0% 无损格永不进入验收。

| 标准 | 通过线 | 被证伪或拒绝的条件 |
| :--- | :--- | :--- |
| 丢包格全覆盖 | 八个格 L1F20、L1F120、L1B20、L1B120、L5F20、L5F120、L5B20、L5B120 全部运行并报告；1% 与 5% 分开判定，正向与双向丢包都要展示。 | 跳过任何丢包格、只引用无损/0% 数据，或省略双向/反向丢包失败。 |
| 主硬门（UDP 必须胜 Hysteria2） | 每个丢包格候选 goodput 中位数严格高于同主机同格 Hysteria2 中位数；稳健晋升要求中位数至少领先 +1.0%，且 9 次运行都有效；报告每次离散度与参考配置。 | 任何格中位数 ≤ Hysteria2、有效性失败，或丢包格低于当前 StreamCore 基线。 |
| parity 候选 E1 | L1F120 的 b=3 对 b=4 goodput 增益 ≥1.0%（b=2 对 b=4 ≥1.5% 且仅当 p95 守住），L5F120 的 b=6 对 b=8 ≥2.0%（b=5 对 b=8 ≥2.5% 且 p95 守住）；20 ms 格不得回归。 | 两个 RTT 下增益都 <0.5%、p95 比同格基线差 >10%、总 CPU 高 >10%，或精确字节有效性失败。 |
| 反馈/修复候选 E2 | 在 E1 胜者上，L1F120/L5F120 goodput 至少 +1.0% 或 p95 比 E1 胜者低 ≥10%，report/extra-repair wire 字节增加 ≤2 个百分点、CPU 增幅 ≤10%；测 report entry 数与 extra 行。 | 没有任何格改善、延迟或 CPU guardrail 失败、report entries 在 32 饱和并留下未解延迟，或重复修复/冗余 HARQ 明显上升。 |
| 率控诊断 E3 | 在最佳 parity/report 设置上，诊断模式（Bbr 或安全固定速率实验室臂）在至少 L1F120 或 L5F120 比 Fate goodput 高 ≥3%，且不增加队列丢包，可导出的 Fate 计数能解释差距；此时应修 Fate 而不是切换产品默认。 | 所有 CC 模式聚集在相同吞吐（开销/HOL 受限），或固定臂造成队列丢包；本实验不改变生产默认值。 |
| CPU/开销 guardrail | 胜出配置：总 CPU s/GiB 比当前 4/8 基线高不超过 +10%，逐方向报告 wire/app 比，`RepairQueueDropped=0`，无速率/report 限流饥饿，并且每个丢包格 p95 chunk 延迟 ≤基线 ×1.10。 | CPU 或 p95 回归超限、线计账隐藏丢包/重传、或吞吐只有靠牺牲有效性才上升。 |
| 晋升/继续 | 只有通过上述所有适用标准的臂才可晋升（仅完整确认后才把自适应映射改为 <2% 3 行、2–6% 6 行）；若 b=5/b=6 与反馈调优都未补齐丢包缺口，继续代码级反馈/主动修复实验并报告被证伪假设——不得停在 NO-GO，也不得以无损 93.8 Mbps 替代。 | 失败的或不确定的假设被报告为成功、用无损结果充当丢包进展，或在未检验三个硬目标时冻结架构。 |

### 对三个硬目标的意义

- **StreamCoreV1 — 差链路 UDP 必须胜过 Hysteria2。** 优先级：E1 降 base 行（先 1% 用 3 行、5% 用 6 行；2/5 为激进）、E2 反馈/修复延迟、E3 Fate 诊断、E4 CPU/CPU 占比 profiling。验收是 20/120 ms、正向与双向丢包的完整栈 1%/5%；无损 93.8 Mbps 只是对照。
- **T1 — 普通 TCP 必须胜过 VLESS/REALITY。** 两者都依赖内核 TCP；在 T1 上叠加 StreamCore FEC/HARQ 会重复恢复并增加开销，因此 T1 的收益必须来自按主机验证的内核 CC/socket 选择、按 BDP 配置的缓冲、平台 TLS 1.3（A1 上 OpenSSL）而非较慢回退、更少拷贝与更低的 mux/TLS record 开销。在同样 1%/5% 丢包格比较；REALITY 的握手伪装与 XTLS splice 不提供 FEC。
- **FastTCP — fake-TCP 载体至少要达到 Tsubasa fake-TCP 的同场水平。** Tsubasa 公开速度来自新 FEC repair、按丢包主动调整、不点名重传、感知交付/队列的率控、64 KB 系统调用与向量 FEC。FastTCP 若仍是真正的 TCP 载体，就不能照搬无重传 FEC 模型；必须靠自己的 SACK/RACK/TLP、精确 RTT/ACK 时序、公平且容忍丢包的 CC、快速 TUN/WinDivert 批处理/拷贝/校验与 BDP 窗口取得可比速度；任何 FEC/HARQ 想法都必须作为明确的栈内架构变更，过自己的公平与重复恢复门——绝不能把 StreamCore FEC 叠到 FastTCP 上，或加上层恒定速率泵。
- **共同护栏：** 仅桌面研究；未经 lead 协调不使用 A1；只能写 C# 产品代码（允许 P/Invoke 既有许可原生库，不允许新增其他语言代码/脚本）；不复制上游源码、不把上游二进制提交入库；不得把无损或裸引擎结果当作完整栈验收证据。

## 来源

- Tsubasa 公开文档仅限：[README](https://github.com/AFK-in-RL/tsubasa/blob/main/README.md)、[CHANGELOG](https://github.com/AFK-in-RL/tsubasa/blob/main/CHANGELOG.md)、[工作原理](https://github.com/AFK-in-RL/tsubasa/blob/main/docs/how-it-works.md)、[测量](https://github.com/AFK-in-RL/tsubasa/blob/main/docs/measurements.md)、[v314.72 发布说明](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72)。PolyForm Noncommercial 1.0.0；未复制任何源码或二进制。
- Hysteria2 v2 公开文档：[Protocol](https://github.com/HyNetworks/hysteria-website/blob/master/docs/docs/developers/Protocol.md)、[完整客户端配置](https://github.com/HyNetworks/hysteria-website/blob/master/docs/docs/advanced/Full-Client-Config.md)、[完整服务端配置](https://github.com/HyNetworks/hysteria-website/blob/master/docs/docs/advanced/Full-Server-Config.md)。未复制任何上游源码或二进制。
- 仓库记录：[T1/TLS-TCP](tls-tcp.md)、[FastTCP 实验](fasttcp-experiment.md)、[Hysteria2 UDP 对照](hysteria2-udp-comparison.md)、[StreamCore README](../../src/Lingran.StreamCore/README.md)，以及源码锚点 [StreamCoreTlsSecurity](../../src/Lingran.StreamCore.Security/StreamCoreTlsSecurity.cs)、[TlsTcpProtocol](../../src/Lingran.TlsTcp/TlsTcpProtocol.cs)、[FastTcpStack](../../src/Lingran.FastTcp/FastTcpStack.cs)、[FastTcpOptions](../../src/Lingran.FastTcp/FastTcpOptions.cs)、[TransparentTcpFrontEnd](../../src/Lingran.FastTcp/Transparent/TransparentTcpFrontEnd.cs)。
- 架构决定参考：最终三级优先级与唯一容量权威规则（2027-01-01）；本页仅文档，不改变默认值、代码、脚本或声明。

---

[English](../en/transport-research.md) | **简体中文**
