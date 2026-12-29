# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp 标志" width="160" />
</p>

**独立从零构建的网络传输与路由基础，按有边界的切片逐步实现并验证。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [项目状态](docs/zh-CN/status.md)

> [!IMPORTANT]
> **预发布基础阶段，尚未成为可发布产品。** Tsubasa-Sharp 是仍在积极开发中的独立净室实现。目前没有 v1.0.0 标签、可安装包、安装器或可完整部署的主机，代码也尚未经过生产级验证。

## 概览

Tsubasa-Sharp 是面向现代、会话式代理路径的网络传输与路由基础。核心是 **TS1**：一个不依赖承载方式的会话与流协议内核。围绕它的是策略评估、传输载体、回环代理入口与数值出口服务——每个都是有明确边界的小型库，而不是单体里看不见的一部分。

项目为 v1 线路从零编写：配置、协议决策与安全行为都在本仓库内定义，不继承旧实现。每个切片都力求可检查、严格校验，并如实说明它连接到了哪里。

### 一览

| 方面 | 当前状态 |
| :--- | :--- |
| **阶段** | v1 净室基础；积极开发中 |
| **发布** | 尚无 v1.0.0 标签、软件包、安装器或托管服务 |
| **协议核心** | TS1 会话与流运行时，支持可靠字节流、可靠 IP 包流与不可靠消息流 |
| **载体** | **QUIC-STREAM/1**（ALPN `ts1-quic-stream/1`）承载于 QUIC v1 与 TLS 1.3，是 `tsubasa` CLI 始终组合的载体，也是服务器文档包含 `quicStream` 时 `ServerHost` 使用的载体：在 Cover HTTPS 主机旁启动单独的直连 QUIC 监听器，先由一条 `TS1Q` bearer 准入流完成认证，之后每条客户端双向流承载一条可靠 TCP 出口流，只承载 TCP 出口（v0 禁用 DATAGRAM、UDP 出口与 0-RTT）。客户端与服务器 `quicStream` 段提供有界调优；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root`。未配置 `quicStream` 的服务器文档仍走旧路径，包括可选的 `httpLane` HTTP/2 TS1 通道。Desktop 壳尚未迁移，仍使用经 TLS 1.3 的 HTTP/2。旧的 HTTP/2、HttpLane、ClientHost.Http2 以及 MsQuic/MsQuic.Hosting 库目前仍保留在解决方案中；实验性 `TsubasaSharp.MsQuic.Hosting` 库不被 CLI、配置或 Desktop 选择。 |
| **主机** | `tsubasa` 客户端 CLI、`ServerHost` 开发服务器、由进程内运行时支撑的 Avalonia 桌面壳 |
| **许可** | AGPL-3.0-only |

## 能力

| 领域 | 仓库中已有的内容 | 状态 |
| :--- | :--- | :--- |
| **TS1 会话内核** | 不依赖载体的会话运行时：可靠字节流、可靠 IP 包流、不可靠消息、建立、窗口、生命周期、ping/pong 与可选修复。默认可靠流接收窗口与发送预算为 32 MiB（27,963 单位），会话级发送与接收字节预算为 32 MiB 与 64 MiB，并按需惰性分配。这些计入载荷与信用的字节预算不含每流单元簿记与修复元数据，不是严格的总内存上限。 | 已实现的库切片；由开发主机承载 |
| **策略与路由** | 不可变的已编译快照、有序首命中规则、规则集匹配、失败关闭的默认值与保护底线。新流的出口健康来自实时出口状态（已连接的 TS1 会话运行时，或已连接的薄直连出口）。 | 已接入 `ClientHost` 与 CLI |
| **载体** | **QUIC-STREAM/1**（`ts1-quic-stream/1`）承载于 QUIC v1 与 TLS 1.3，是 CLI 唯一的载体，也是 `ServerHost` 通过 `quicStream` 提供的可选路径（单独的直连 QUIC 监听器与客户端出口，`EnableDatagrams=false`，仅 TCP 出口，不使用 0-RTT）。它校验 TLS 1.3、非空的调用方 `TrustRoots`、精确主机名与 serverAuth EKU；不做吊销检查；客户端调优默认 16 MiB 流窗口、64 KiB 流缓冲、64 MiB 连接窗口与 CUBIC。较旧的经认证 HTTP/2 全双工通道（基于 TLS 1.3）仍保留在树中，并继续由 Desktop 与服务器旧路径（未配置 `quicStream`、可选 `httpLane`）使用：自有客户端处理程序默认使用 16 MiB 流窗口与 64 MiB 连接窗口；两侧默认使用 256 帧队列，并将至少一个完整的已编码帧（`Mps + 5` 字节，默认 `Mps` 时为 16,389 字节）即时合批写入，最高 256 KiB。Cover 仅通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）选择采用更大的 32 MiB/64 MiB Kestrel 服务器窗口；`ServerHost` 只在接通已认证的 HTTP/2 通道时启用该选项。客户端默认值仍为 .NET 11 运行时上限 16 MiB，除非操作者在运行时初始化前设置 `DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432` 并显式请求 32 MiB。没有 HTTP/3 载体。独立的实验性原生 MsQuic TS1 载体及其 `TsubasaSharp.MsQuic.Hosting` 组合仍仅限库，不被 CLI、配置或 Desktop 选择。 | CLI 与 `ServerHost` 的 `quicStream` 路径：仅 QUIC-STREAM/1 TCP 出口；Desktop 与未配置 `quicStream` 的服务器文档：旧 HTTP/2 TS1 通道。未实现 HTTP/3。 |
| **本地入口** | 回环 SOCKS5（CONNECT 与 UDP ASSOCIATE）和 HTTP CONNECT。默认只接受数值目标；域名目标仅在显式自定义 DNS 下可用。在 CLI 的 QUIC-STREAM/1 薄路径上只承载 TCP 出口流；由于 v0 未实现 DATAGRAM 与 UDP 出口，SOCKS5 UDP ASSOCIATE 不可用。 | 已接入 `tsubasa` CLI（SOCKS5 CONNECT / HTTP CONNECT，仅 TCP 出口） |
| **出口服务** | 基于 TS1 流的数值 TCP 请求/状态协议和 UDP 数据报出口，由调用方提供授权器与连接器。 | 库；仅旧 TS1/`ServerHost` 通道使用。QUIC-STREAM/1 只使用 TCP 出口协议、授权器与连接器，没有 UDP 出口。 |
| **服务器主机** | HTTPS Cover 站点、bearer 令牌生命周期、可选的 QUIC-STREAM/1 TCP 出口监听器（`quicStream`，真实 cover 主机 + 单独 QUIC 监听器）、可选的旧 HTTP/2 TS1 通道（未配置 `quicStream` 时的 `httpLane`），以及主机自持的 ACME 证书生命周期。 | 边界明确的开发可执行程序 |
| **规则集** | 内嵌的规范规则集、经过校验的本地存储、显式开启的授权订阅更新与离线初始化。 | 通过显式 CLI 参数接入 |
| **桌面壳** | Fluent 2 浅色/深色 Avalonia 壳，共享进程内运行时：经过校验的配置加载、会话生命周期、实时 TS1 出口健康、已编译策略卡片、按需运行的配置派生诊断，以及区分结构有效性与运行时准入的设置。 | 本地优先的开发者预览；经一个回环 SOCKS5/HTTP 入口提供 TLS 1.3 HTTP/2 客户端会话（尚未迁移到 QUIC-STREAM/1）；尚未打包 |
| **平台集成** | Linux TUN 路由后端；Windows Wintun 设备与有界的 IPv4 路由事务后端；系统代理计划与主机适配器。 | 多为独立库，尚未端到端接通 |
| **Linux TCP 自动调优** | 单独的显式管理员 `tsubasa network-tuning` 命令组：仅 Linux，要求有效 root 与 `--consent`，只作用于当前网络命名空间。它只把 `net.ipv4.tcp_wmem` 与 `tcp_rmem` 的最大值提高至至多 32 MiB，保留最小值与默认值，写入带 SHA-256 封条的日志并读回校验与回滚，还可选安装自有 `sysctl.d` drop-in。 | 永不在 `run` 或 `check-config` 中运行；没有守护进程、看门狗、自动还原或跨进程锁。测试使用注入文件系统；真实 Linux 适配器尚未经实机验证。 |
| **DNS 工具包** | DoH、DoT 与 UDP/TCP 上游、按池隔离的缓存、Fake-IP 与回环监听器。 | 库；CLI 只使用其进程内自定义 DNS 路径 |
| **诊断** | 25 项检查目录、证据分类、脱敏报告与按需选择的主机探针适配器。 | CLI 不运行探针。桌面 Tools 仅在显式操作后运行配置派生检查（含规则集快照）并展示全部 25 项结果；不可用或不确定的检查会如实保留，不执行网络或操作系统探针，也不执行修复。 |

完整的[能力矩阵](docs/zh-CN/status.md)说明了已实现的库切片、已接通的主机路径与明确不支持的范围之间的区别。

## 架构

当前开发切片是一条由策略驱动的路径：从回环代理入口出发，到达数值出口。`tsubasa` CLI 组合 QUIC-STREAM/1 薄客户端主机：策略放行的 TCP 出口流从回环入口经直连 QUIC 出口，到达 `ServerHost` 在服务器文档包含 `quicStream` 时于 Cover HTTPS 主机旁启动的单独 QUIC-STREAM/1 监听器。旧的 HTTP/2 TS1 通道仍保留在树中，供 Desktop 壳（尚未迁移）以及未配置 `quicStream` 而配置 `httpLane` 的服务器文档使用。

```mermaid
flowchart LR
    App["支持代理的应用程序"] --> Entry["入口<br/>SOCKS5 CONNECT · HTTP CONNECT"]
    CLI["tsubasa CLI"] --> Host["ClientHost<br/>策略 + 直连 QUIC-STREAM/1 出口"]
    Entry --> Host
    Host -- "QUIC-STREAM/1 · ts1-quic-stream/1<br/>QUIC v1 + TLS 1.3 · bearer 准入" --> Thin["带 quicStream 的 ServerHost<br/>Cover HTTPS + QUIC-STREAM/1 监听器"]
    Thin --> Exit["数值 TCP 出口<br/>授权器 + 连接器"]
    Exit --> Target["目标"]
    Desktop["桌面壳"] -.->|旧 HTTP/2 通道，尚未迁移| Legacy["未配置 quicStream 的 ServerHost<br/>Cover HTTPS + 可选 httpLane"]
```

这是今天实际存在的切片，不是完整的 VPN 设计。没有 HTTP/3 载体。实验性 `TsubasaSharp.MsQuic` 库是基于原生 QUIC 的 TS1 载体，不是 HTTP/3 或 WebTransport。配套的 `TsubasaSharp.MsQuic.Hosting` 库可通过显式代码把它组合进真实 ClientHost 与 ServerHost 实例，使用单独的直连 QUIC 监听器及每条连接一条双向流（`EnableDatagrams=false`）；CLI、配置与 Desktop 不会选择它，也不提供回退。两者都依赖运营者提供的原生 MsQuic 2.6.5 OpenSSL 运行时；原生 DLL 未提交进仓库。`TsubasaSharp.QuicStreams` 库实现了 CLI 与服务器 `quicStream` 路径现在组合的 QUIC-STREAM/1 TCP 出口配置（`ts1-quic-stream/1`）：专用的直连 QUIC 监听器与客户端出口先承载一条 `TS1Q` bearer 准入流，之后每条客户端双向流承载一条可靠 TCP 出口流，沿用既有 `TcpExitProtocol` 开放头、授权器、连接器与严格证书校验。v0 在该路径上禁用数据报、0-RTT 与 UDP 出口；它需要相同的 MsQuic 2.6.5 运行时。Desktop 尚未迁移，仍使用 HTTP/2。它是在其接入节点上绑定的唯一传输：ALPN 拒绝或任何其他启动失败都会干净失败，不创建旧 TS1 载体、连接、bearer 尝试或本地代理。旧的 HTTP/2/HttpLane 与 MsQuic/MsQuic.Hosting 库目前仍保留在解决方案中。

1. **入口**接受回环 SOCKS5 或 HTTP CONNECT 请求，并将其转换为有类型的流请求。
2. **ClientHost**依据已编译的策略快照评估请求，按需执行显式自定义 DNS 解析，并选择出口；CLI 的薄路径直接打开 QUIC-STREAM/1 流，而不建立 TS1 会话，Desktop 与旧服务器路径则通过 HTTP/2 建立 TS1 会话。
3. **TS1** 在 Desktop 与旧服务器路径上通过经认证的 HTTP/2 通道承载该流。CLI 的 QUIC-STREAM/1 薄路径则针对每条放行的 TCP 出口流，以既有 `TcpExitProtocol` 打开一条可靠的 QUIC 双向流；它不承载 TS1 会话或数据包，也没有 UDP 出口。
4. **出口**收到数值目标，通过调用方提供的连接器与授权器拨号。这里不做 DNS，也不会自动回退直连。

关于组件分层与组合规则，请读[架构](docs/zh-CN/architecture.md)；关于每个项目，请读[模块参考](docs/zh-CN/modules.md)。

## 使用

目前尚未打包。请使用[开发与测试](docs/zh-CN/development.md)所述的固定 .NET SDK 从源码构建。示例使用 CLI 程序集名称 `tsubasa`。

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

先校验严格的客户端配置，再运行前台客户端：

```bash
tsubasa check-config --config client.json
tsubasa check-config --config client.json --check-secrets --trust-root ./pki/ts1-ca.pem
tsubasa run --config client.json --trust-root ./pki/ts1-ca.pem
```

`run` 与 `check-config --check-secrets` 必须提供 `--trust-root <file>`：一个包含 1–64 个 `CERTIFICATE` 锚点（至多 1 MiB）的 UTF-8 PEM 包，用于替换 QUIC-STREAM/1 的平台信任，绝不存入配置。凭据沿用既有显式规则：环境变量，或 `--secret-file-root` 下仅所有者可读的文件。

CLI 只监听回环地址，并通过 QUIC-STREAM/1 转发获准的数值 TCP CONNECT 请求；由于薄配置没有 UDP 出口且 v0 禁用 DATAGRAM，SOCKS5 UDP ASSOCIATE 不会被承载。`tsubasa simulate-policy --config client.json --facts flow-facts.json` 是离线 what-if：严格合成的流事实（版本 1，至多 256 条流、262,144 字节）由真实的已编译策略求值；只有带已选出口的 `Route` 才标记为可派发。它输出有序解释，可用只读的 `--rule-set-store`，从不打开套接字或监听器、解析域名、读取密钥或修改设置。

需要主动启用的能力如下：

| 要启用 | 需要添加 |
| :--- | :--- |
| **域名目标** | 自定义 DNS，设置 `dns.mode: custom`；只要配置了任何 DoH 或 DoT 上游，就必须提供 `--dns-trust-root <file>`。 |
| **规则集存储与订阅** | `--rule-set-store <dir>`。新存储请用 `tsubasa rule-sets-bootstrap --store <dir>` 做一次离线初始化。 |
| **系统代理应用与还原** | `systemProxy.enabled: true`，再加上单次运行的同意参数与应用数据目录；确切参数见架构页。 |

CLI 没有载体选择参数：`run` 始终通过 `QuicStreamClientHostComposer.CreateHost` 组合 QUIC-STREAM/1，不回退到旧 TS1。可选的客户端 `quicStream` 段只调优薄载体（`streamReceiveWindowBytes`、`streamReceiveBufferBytes`、`connectionFlowControlWindowBytes`、`congestionControl` `cubic|bbr`）；省略字段使用 16 MiB / 64 KiB / 64 MiB / CUBIC 默认值。服务器端用 `serve --config server.json` 启动 Cover HTTPS；当文档包含 `quicStream` 时，它还会通过 `QuicStreamServerHost` 启动单独的 QUIC-STREAM/1 监听器，`check-config` 只校验该路径而不绑定端口。未配置 `quicStream` 时旧路径保留，只有配置了 `httpLane` 才有 TS1 HTTP/2 通道。Desktop 仍使用 HTTP/2。组合规则见[架构](docs/zh-CN/architecture.md)，运行命令见[开发与测试](docs/zh-CN/development.md)。

### 显式管理员命令与仅库组合

仅限 Linux 的 TCP 自动调优命令组有意独立于普通代理运行：

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

apply 与 restore 要求 Linux 有效 root 和 `--consent`；`run` 与 `check-config` 从不调优。它只允许把当前网络命名空间的 `net.ipv4.tcp_wmem` 与 `tcp_rmem` 最大值提高至至多 32 MiB；保留最小值、默认值及原本更大的最大值，也绝不改动 `net.core.*`。apply 以 SHA-256 封条记录精确基线，读回校验并在失败时回滚。`--persist` 拥有 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`，其生效取决于发行版的启动加载器；没有自动还原、守护进程、看门狗或跨进程锁。测试使用注入文件系统；真实 Linux 适配器尚未经实机验证。原生 MsQuic 宿主组合同样仅限库：调用方需显式使用 `MsQuicServerHost`、`MsQuicClientHostComposer` 或 `MsQuicSessionServer`，它不在 CLI、配置或 Desktop 中。`TsubasaSharp.QuicStreams` 库是 CLI 与服务器 `quicStream` 路径现在组合的薄 TCP 出口配置：`tsubasa run` 始终调用 `QuicStreamClientHostComposer.CreateHost`，`check-config --check-secrets` 组合并释放同一主机，带 `quicStream` 的 `ServerHost serve` 使用 `QuicStreamServerHost`（真实 cover 主机加单独 QUIC-STREAM/1 监听器，从 cover 复制证书，失败与关闭时清理）。Desktop 尚未迁移。旧的 HTTP/2 与 MsQuic/MsQuic.Hosting 库目前仍保留在解决方案中。

## 验证与当前状态

- [x] TS1 核心、不依赖载体的会话运行时，以及基于 TLS 1.3 的认证 HTTP/2 通道
- [x] 边界明确的 CLI：回环 SOCKS5 CONNECT / HTTP CONNECT、经 QUIC-STREAM/1 并需显式信任根的数值 TCP 出口、仅为显式自定义 DNS 开放的域名 TCP 范围，以及独立的显式管理员 Linux TCP 自动调优命令组
- [x] 通过显式开关接入的有序策略规则与授权规则集订阅
- [x] 以实时已连接 TS1 状态为依据的运行时出口健康，用于新流的故障切换
- [x] Fluent 2 浅色/深色 Avalonia 桌面壳，提供会话级主题选择，以及由真实进程内运行时承载的有界 TLS 1.3 HTTP/2 客户端会话
- [x] Windows TUN 有界 IPv4 路由事务后端（以伪 PowerShell 运行器验证），以及只读快照探针
- [ ] 可安装的发布、完整主机、安装器或服务
- [ ] 端到端接通的 TUN、中继或网关，或在 GUI 中接入的网络/操作系统诊断探针（其中只开放配置派生检查）
- [ ] Windows 实际路由变更、生产级验证、独立安全审计，以及性能、公平性或抗检测门禁

传输默认值现在使用更大但有界的资源：自有的 HTTP/2 客户端处理程序默认使用 16 MiB 流窗口与 64 MiB 连接窗口；两侧默认使用 256 帧队列与最高 256 KiB 的即时写入批次，且至少需要一个完整的已编码帧（总共 `MaxPacketSize + 5` 字节，在默认包长下为 16,389 字节）。Cover 仅通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）选择采用更大的 Kestrel 服务器窗口；`ServerHost` 只在接通已认证的 HTTP/2 通道时启用该选项，因此仅 cover 的监听器保留 Kestrel 的普通窗口，因为未认证的 cover 访问者共享其连接信用。TS1 可靠流默认使用 32 MiB（27,963 单位）的接收窗口与发送预算，处于会话级 32 MiB 发送与 64 MiB 接收字节预算之内，并按需惰性分配。这些计入字节预算不含每流单元簿记与修复元数据，不是严格的总内存上限。在本机原始 h2c 回环的调优测试中，上传/下载中位数在较早基线为 2,581.74/2,038.12 Mbps，在调优测试配置中为 5,589.80/5,082.91 Mbps，仅启用合批并使用较小窗口时为 4,263.10/5,232.85 Mbps。更早一次每次单向延迟 60 ms 的回环下行实验使用 16 MiB TS1 窗口测得 262.5 与 271.7 Mbps，对照的旧 2 MiB 预算为 93.6 与 93.2 Mbps；这些数字早于当前的 32 MiB 默认值。以上只是不同测试配置下的本机描述性观测，不是生产、远程网络或受门禁约束的性能结论。实验性原生 MsQuic 载体提供可选的库宿主组合（不在 CLI、配置或 Desktop 中）；较低层载体与该宿主库的证据均为使用运营者提供的 2.6.5 OpenSSL 运行时的本机 Windows 回环证据。thin-QUIC 合并之后，QUIC-STREAM/1 配置是 CLI 唯一的载体，也是服务器可选的 `quicStream` 路径：`TsubasaSharp.QuicStreams` 套件记录 45 项原生通过（含 11 项非门控单元用例），CLI 套件记录 110 项原生通过（包含服务器 CLI `serve` 与客户端 CLI `run` 经 SOCKS5→QUIC-STREAM/1→TCP 出口的本机回环端到端用例），`ServerHost` 记录 145 项通过并有 11 项无关跳过，`Config` 记录 332 项通过。这些是在本机 Windows x64 上使用合成证书与运营者提供运行时的结果；不作远程或生产性能主张，不设置或声称吞吐或抗检测阈值，且 QUIC-STREAM/1 上的 UDP 出口尚未实现（v0 禁用 DATAGRAM）。分组 HTTP/2 通道与 Linux TCP 自动调优命令是可选增补，只有有界测试覆盖；不作生产性能主张。[状态页](docs/zh-CN/status.md)是面向读者的权威总结。

桌面的证据包括自动调色板与对比度检查、真实 Avalonia 窗口的 Skia 无头渲染，以及在默认尺寸窗口上记录的原生 Windows 10 走查。真实指针与 Invoke 操作切换了浅色/深色外观，并将 Dashboard 从中文切换为英文；原生无障碍树暴露了七个导航入口、Light/Dark/System 主题单选控件与语言控件。这不是完整的键盘、读屏或 DPI 审计，原生覆盖也仅限于默认尺寸窗口。无头渲染与原生走查早于当前检查卡片；尚无这些新卡片的原生截图。自动测试覆盖真实运行时的检查数据绑定与生命周期保护。本机 Windows 10 上尚未验证真实对外连接成功。

## 安全与边界

- **开发阶段，未经审计。** 目前没有生产级验证，也没有独立安全审计。除非某切片另有说明，测试只使用回环、本地夹具与合成对端。
- **失败关闭。** 拒绝不是路由，也没有直连回退。只有明确的有序规则才能放行；保护底线适用于默认路由，受平台保护的目标保持受保护。
- **信任必须显式声明。** 认证通道使用 TLS 1.3 与 bearer 凭据，不使用 0-RTT。自定义 DNS 有独立的信任根设置，不存在隐式的系统 DNS 回退。
- **密钥留在本地。** 令牌存储只保存摘要，不保存令牌明文。配置中的密钥引用来自环境变量或仅所有者可读的文件。ACME 与身份密钥在磁盘上未加密，依赖主机文件权限；项目不附带密钥保护器。
- **不是 VPN。** TUN 抓取尚未接入 CLI 或完整主机，默认也不会修改系统级 DNS、防火墙或路由。Linux TCP 自动调优只在显式管理员命令下运行；它在当前网络命名空间内是宿主全局的，永不属于 `run` 或 `check-config`。系统代理变更需要单次运行的同意，并且只在注入后端上测试过。
- **不使用其他语言的载体。** 不存在 Go 辅助进程，也不使用替代协议。CLI 在运营者提供的原生 MsQuic 运行时上使用托管代码实现的 QUIC-STREAM/1 TCP 出口配置；Desktop 仍使用托管 HTTP/2 通道。旧的 MsQuic.Hosting 与 HTTP/2 库目前仍保留在解决方案中；较旧的 HTTP/2/TS1 库尚未达到生产级验证。QUIC-STREAM/1 仅承载 TCP 出口，不实现 UDP 出口、TUN/L3 抓取，也不作远程节点主张。

信任边界、资源限制与验证证据的确切含义见[安全模型](docs/zh-CN/security.md)。

## 相关文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图，以及如何理解其中的状态用语 |
| [架构](docs/zh-CN/architecture.md) | 分层、请求流、当前已接通范围与组合规则 |
| [模块参考](docs/zh-CN/modules.md) | 按职责划分的所有项目，并链接到各模块工程说明 |
| [安全模型](docs/zh-CN/security.md) | 信任边界、认证、失败关闭行为与验证局限 |
| [项目状态](docs/zh-CN/status.md) | 能力矩阵，以及库切片、主机路径与显式禁用的区别 |
| [开发与测试](docs/zh-CN/development.md) | 构建要求、测试层次、仓库布局与贡献规则 |

## 许可

Tsubasa-Sharp 以 **AGPL-3.0-only** 许可发布。完整条款见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
