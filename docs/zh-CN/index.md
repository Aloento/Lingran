# Tsubasa-Sharp 文档

**简体中文** | [English](../en/index.md) · [README](../../README.md)

> [!NOTE]
> **项目阶段：预发布基础阶段。** 目前没有 v1.0.0 发布、可安装包或完整主机。这套手册介绍仓库中已有的有界切片，并明确说明每个切片的边界在哪里。

## 概览

Tsubasa-Sharp 是独立从零构建的网络传输与路由基础。它把不依赖载体的会话与流内核（TS1）、策略评估、传输载体、回环代理入口与数值出口服务组合在一起。目标是给出精确、可检查、并且如实说明能力边界的实现。

这里是手册的地图。请从你最想回答的问题开始。

## 从这里开始

| 如果你想…… | 请阅读 |
| :--- | :--- |
| 理解各部分如何组合 | [架构](architecture.md) |
| 找到某种行为所属的项目 | [模块参考](modules.md) |
| 了解现在能做什么、哪些需要显式开启、哪些不可用 | [项目状态](status.md) |
| 审查信任边界与安全行为 | [安全模型](security.md) |
| 构建、测试或参与贡献 | [开发与测试](development.md) |
| 从整体了解这个项目 | [README](../../README.md) |

## 一览

| 层次 | 今天已有的内容 |
| :--- | :--- |
| **TS1 会话运行时** | 由开发客户端和服务器主机使用的库切片；支持可靠字节流、可靠 IP 包流与不可靠消息流。默认可靠流接收窗口与发送预算为 32 MiB（27,963 单位），处于会话级 32 MiB 发送与 64 MiB 接收字节预算之内，并按需惰性分配；不含簿记与修复元数据。 |
| **HTTP/2 载体（旧路径）** | 仍由桌面壳以及 `ServerHost` 的旧路径使用（服务器文档未配置 `quicStream` 时的可选 `httpLane`）；CLI 不再选择它。基于 TLS 1.3 的认证全双工通道。自有的客户端处理程序默认使用 16 MiB 流窗口与 64 MiB 连接窗口；两侧使用 256 帧队列，并将至少一个完整的已编码帧（`Mps + 5` 字节，默认 16,389 字节）至多 256 KiB 即时合批写入。Cover 仅通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）启用更大的 Kestrel 服务器窗口，`ServerHost` 只在接通 HTTP/2 通道时设置该选项；仅 cover 的服务保留 Kestrel 的普通窗口。调用方提供的 HttpClient 自行管理窗口设置。HttpLane 与 ClientHost.Http2 库目前仍保留在解决方案中。 |
| **客户端 CLI** | 边界明确的开发主机，唯一载体是通过 `QuicStreamClientHostComposer.CreateHost` 组合的 QUIC-STREAM/1 薄 TCP 出口配置（`ts1-quic-stream/1`）：回环 SOCKS5 CONNECT 与 HTTP CONNECT、数值 TCP 出口目标、显式自定义 DNS 域名 TCP 目标、`run` 与 `check-config --check-secrets` 必需的 `--trust-root`、可选的 `quicStream` 调优，以及通过真实已编译求值器对严格合成事实运行的离线 `simulate-policy` what-if。由于 v0 禁用 DATAGRAM 与 UDP 出口，SOCKS5 UDP ASSOCIATE 不可用。 |
| **ServerHost** | HTTPS Cover 站点、bearer 令牌生命周期、通过 `quicStream` 启用的 QUIC-STREAM/1 TCP 出口监听器（真实 cover 主机加单独 QUIC 监听器，从 cover 复制证书；`check-config` 只校验不绑定，`serve` 使用 `QuicStreamServerHost`）、未配置 `quicStream` 时通过 `httpLane` 启用的旧 HTTP/2 TS1 通道，以及主机自持的 ACME 证书生命周期。 |
| **策略与规则集** | 有序首命中路由、规则集匹配与校验，以及通过 CLI 显式参数接入的订阅更新。 |
| **DNS** | 工具包与主机库：DoH、DoT、UDP/TCP 上游、缓存、Fake-IP 与回环监听器。CLI 只使用其中的进程内自定义 DNS 路径。 |
| **桌面壳** | Fluent 2 浅色/深色 Avalonia 壳，提供会话级主题选择、七个页面与共享进程内运行时：严格配置加载、经一个回环 SOCKS5/HTTP 入口的 TLS 1.3 HTTP/2 客户端会话、实时 TS1 出口健康、已编译策略卡片，以及只显式运行配置派生诊断并如实展示全部 25 项结果的 Tools。Settings 区分结构有效性与运行时准入。尚未迁移到 QUIC-STREAM/1（仍使用 HTTP/2）；不含 HTTP/3、TUN、系统代理控制、网络/操作系统诊断、指标或打包构建；GUI 信任根/存储选项与等待完成的窗口退出清理仍暂缓。 |
| **平台集成** | TUN 规划与路由后端、Windows Wintun 设备与有界 IPv4 路由事务后端，以及事务式系统代理适配器。尚未端到端接通。 |
| **Linux TCP 自动调优** | 仅管理员可用的 Linux `tsubasa network-tuning status` / `apply --consent [--persist]` / `restore --consent` 命令组，作用于当前网络命名空间；仅把 `tcp_wmem`/`tcp_rmem` 最大值提高到至多 32 MiB，使用封条日志与可选的自有 `sysctl.d` drop-in。`run`/`check-config` 从不调优。测试只用伪文件系统/单元接缝；真实 Linux 适配器尚未经实机验证。 |
| **实验性原生 MsQuic 载体** | 较低层的 `TsubasaSharp.MsQuic` 库把每个 TS1 包映射为一个 QUIC 数据报，或在一条 QUIC 双向流上承载 `TS1_PACKET` 帧；它不是 HTTP/3 或 WebTransport。配套的 `TsubasaSharp.MsQuic.Hosting` 库新增需显式选择、仅从代码调用的宿主组合：`MsQuicServerHost`、`MsQuicClientHostComposer` 与 `MsQuicSessionServer` 使用真实 ClientHost/ServerHost，在 TS1 前进行 TLS 1.3 证书校验与 bearer 准入（`EnableDatagrams=false`，仅流）。CLI、配置与 Desktop 未接入它。需要运营者提供且位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时；未达到生产级验证。 |
| **QUIC-STREAM/1 TCP 出口配置** | `TsubasaSharp.QuicStreams` 库以单独的监听器与客户端出口（`QuicStreamServerHost`、`QuicStreamClientHostComposer`、`QuicStreamExitSession`）在 QUIC v1 与 TLS 1.3 上运行 `ts1-quic-stream/1`：客户端 0 号双向流承载既有 `TS1Q` bearer 准入并返回单字节状态；之后每条客户端发起的双向流是一条可靠 TCP 出口流，以既有 `TcpExitProtocol` 开放头与两字节状态开头，随后转发原始中继字节。它复用现有授权器、连接器、令牌认证与严格证书校验，不承载 TS1 包、不提供 UDP 出口，v0 禁用 0-RTT 与 DATAGRAM。CLI 每次 `run` 都通过 `QuicStreamClientHostComposer.CreateHost` 组合它（`check-config --check-secrets` 也会组合并释放它）；`ServerConfig` 通过可选的 `quicStream` 段选择它（`check-config` 只校验不绑定，`serve` 在 cover 主机旁启动；与 `httpLane` 及 `--tls12-compatibility` 冲突）。客户端 `quicStream` 调优可选，默认 16 MiB 流窗口 / 64 KiB 缓冲 / 64 MiB 连接窗口与 CUBIC。桌面尚未迁移，仍使用 HTTP/2。需要运营者提供的本地应用目录 MsQuic 2.6.5 OpenSSL 运行时；未达到生产级验证，也不作远程或生产性能主张。 |

## 如何理解状态用语

以下用语在整本手册与根 README 中含义一致。

| 用语 | 含义 |
| :--- | :--- |
| **已实现的库切片** | 代码已存在，并有独立的单元测试或回环测试。它可能尚未组合进任何主机。 |
| **已接入** | 通过文档化的路径组合进可运行的开发宿主——`tsubasa` CLI、`ServerHost`，或经由自身运行时的桌面壳。它仍然是开发阶段代码。 |
| **显式开启** | 默认关闭，只能通过具名的配置字段或 CLI 参数启用，并且通常有自己的校验与失败路径。 |
| **未接入** | 独立库或构件，目前没有任何主机组合使用它。 |
| **明确禁用或不支持** | 有意不提供。使用不可用选项会被拒绝；不会回退到其他协议或静默降级。 |
| **已验证** | 有具体证据支撑，例如自动化检查、回环测试或无头渲染。每项主张出现处都会说明证据覆盖的范围。 |

逐项能力（包括明确不做的范围）见[项目状态](status.md)。保持边界诚实的规则见[安全模型](security.md)。

## 相关文档

- [根 README](../../README.md) —— 产品定位、快速导览与文档地图
- [架构](architecture.md) —— 分层、请求流与组合规则
- [模块参考](modules.md) —— 按职责列出的所有项目
- [安全模型](security.md) —— 信任边界与验证局限
- [项目状态](status.md) —— 能力矩阵与当前证据
- [开发与测试](development.md) —— 构建、测试与贡献流程
- [许可](../../LICENSE) 与[第三方声明](../../THIRD-PARTY-NOTICES.md)

---

**简体中文** | [English](../en/index.md)
