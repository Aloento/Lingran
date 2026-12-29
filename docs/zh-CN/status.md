# 项目状态

**简体中文** | [English](../en/status.md) · [文档索引](index.md)

> [!IMPORTANT]
> **v1.0.0 尚未发布。** 目前没有标签或发布产物，也没有可安装包、安装器、服务或完整主机。Tsubasa-Sharp 是仍在开发中的净室基础项目，拥有一批真实且有明确边界的切片——还不是生产产品。

## 概览

Tsubasa-Sharp 处于**独立基础**阶段。仓库中有经过测试的库、边界明确的客户端 CLI 与开发服务器，以及由进程内运行时支撑的 Avalonia 桌面客户端壳。本页区分三个容易混淆的问题：代码是否存在，主机实际组合了什么，以及哪些事情尚未得到验证。

- **已实现的库切片** —— 代码已存在并在隔离环境中测试。主机可能尚未使用它。
- **已接入** —— 已沿文档化路径组合进 `tsubasa` CLI、`ServerHost`，或经由自身运行时接入桌面壳。它仍是开发阶段代码。
- **明确不支持或未验证** —— 有意不提供，或缺少证据。不可用的选项会被拒绝，而不是静默替换。

### 一览

| 问题 | 回答 |
| :--- | :--- |
| v1.0.0 发布了吗？ | 没有。没有标签、软件包、安装器、服务或可完整部署的主机。 |
| 基础是什么？ | TS1：一个不依赖载体的会话与流运行时，Desktop 与旧服务器通道通过 HTTP/2 使用它；此外还有 CLI 与可选的 `ServerHost` `quicStream` 路径所使用的 QUIC-STREAM/1 薄 TCP 出口配置。 |
| 从源码能运行什么？ | `tsubasa` CLI 与 `ServerHost`：经 QUIC-STREAM/1 的回环代理入口与数值 TCP 出口、面向域名 TCP 目标的显式自定义 DNS、策略与规则集流程，以及基于严格合成事实的离线 `simulate-policy` what-if。薄路径未实现 UDP 出口与 SOCKS5 UDP ASSOCIATE。桌面检查可查看经 HTTP/2 的实时运行时 TS1 出口、已编译策略卡片与按需配置派生诊断。 |
| 什么是明确禁用或仅供实验的？ | 仍未实现 HTTP/3。原生 MsQuic TS1 载体及其 MsQuic.Hosting 组合仍是可选库 API，CLI、配置与默认宿主不会选择它们。QUIC-STREAM/1 薄 TCP 出口配置（`ts1-quic-stream/1`，`TsubasaSharp.QuicStreams`）现在是 CLI 唯一的载体，也是 `ServerHost` 通过 `quicStream` 提供的可选路径，而 Desktop 尚未迁移到它。旧的 HTTP/2、HttpLane、ClientHost.Http2 与 MsQuic/MsQuic.Hosting 库目前仍保留在解决方案中。分组 HTTP/2 通道仍是可选库实验。薄路径上的 UDP 出口/DATAGRAM 与 TUN/L3 尚未接入。产品不包含其他语言的辅助进程，也不使用替代协议。 |
| 没有声称什么？ | 生产可用性、独立安全审计、性能或抗检测阈值，以及完整 VPN。 |

## 能力矩阵

| 能力 | 已实现的库切片 | 已接入主机或 CLI | 明确不支持或未验证 |
| :--- | :--- | :--- | :--- |
| **TS1 会话内核** | 可靠字节流、可靠 IP 包流、不可靠消息、建立、窗口、生命周期、ping/pong 与可选修复；不依赖载体的运行时。默认可靠流接收窗口与发送预算为 32 MiB（27,963 单位），处于会话级 32 MiB 发送与 64 MiB 接收字节预算之内，并按需惰性分配；不含簿记与修复元数据。 | 由 ClientHost 与 ServerHost 在 Desktop 与旧服务器路径上通过 HTTP/2 通道使用；QUIC-STREAM/1 薄路径不承载 TS1 会话。 | 没有流迁移：替换意味着新建 TS1 会话。没有外部互操作声明。 |
| **HTTP/2 载体（旧路径）** | 基于 TLS 1.3 的认证全双工通道，带 bearer 准入与有界的 TS1 包记录。自有的客户端处理程序默认使用 16 MiB 流窗口与 64 MiB 连接窗口；两侧使用 256 帧队列，并将至少一个完整的已编码帧（`MaxPacketSize + 5` 字节，默认 MPS 时为 16,389 字节）至多 256 KiB 即时合批写入。 | Desktop 运行时，以及未配置 `quicStream` 且配置了 `httpLane` 的 `ServerHost` 旧路径；CLI 不再选择它。 | Cover 仅通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）启用更大的服务器 Kestrel 窗口；`ServerHost` 只在接通已认证的 HTTP/2 通道时启用该选项，因此仅 cover 的服务保留 Kestrel 的普通窗口。TLS 1.2 与自签名模式是显式的本地测试选项，不是默认值。使用 Schannel 的 Windows 10 无法协商 TLS 1.3。调用方提供的 HttpClient 自行管理窗口设置。HttpLane 与 ClientHost.Http2 库目前仍保留在解决方案中。 |
| **分组 HTTP/2 通道（实验性）** | 用一个 TS1 会话聚合恰好 1、2、4 或 8 条独立 TLS HTTP/2 子通道的客户端分组；完整包轮询发送，入站包在有界窗口（默认 64，范围 1–1024）内重排，每个子通道都必须满足生产就绪安全证据。宿主只有在全部成员共享同一已认证 bearer 主体、group id/能力且索引互异时才接受分组。 | 只能通过 `BindBonded`/`BindBondedExits`/`CreateHostBonded` 或 `HttpLaneBondSessionServer` 显式选择；默认单通道路径与 CLI/配置不变。 | 任一子通道失败或取消都会关闭整个分组；没有重连或单通道替换。测试包括回环 h2；后续主干 CI 记录显示真实 TLS 1.3 测试所在的 Ubuntu 构建成功（任务级证据，不等于生产级验证）。 |
| **实验性原生 MsQuic 与宿主库** | `TsubasaSharp.MsQuic` 提供较低层载体：每个 QUIC 数据报承载一个 TS1 包，或在 QUIC 流上承载 `TS1_PACKET` 帧；不是 HTTP/3。`TsubasaSharp.MsQuic.Hosting` 在真实 ClientHost/ServerHost/TS1 之上增加 `MsQuicServerHost`、`MsQuicClientHostComposer` 与 `MsQuicSessionServer`：仅 TLS 1.3，要求调用方 `TrustRoots`、精确主机名与 serverAuth 校验，在 TS1 前进行真实 bearer 准入，并使用 cover 证书快照。 | 只能从显式选择的库代码调用。宿主路径仅支持流（`EnableDatagrams=false`），没有 HTTP/3、WebTransport 或回退；CLI、配置、默认宿主与 Desktop 不会选择这条 MsQuic.Hosting 路径。 | 未达到生产级验证。需要运营者提供位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时（未提交）；没有 Linux/ARM64 证据。没有内置出口处理器、吊销检查、证书热重载或 UDP 出口；`MaxConcurrentSessions` 有界（默认 4，范围 1–1024）。较低层载体由调用方负责 TLS 校验；宿主库自行进行严格校验。宿主证据为单元测试与本机 Windows x64 环境开关控制回环测试。 |
| **QUIC-STREAM/1 TCP 出口配置** | `TsubasaSharp.QuicStreams` 以原生 MsQuic 运行 `ts1-quic-stream/1`，作为独立监听器与客户端出口，组合真实 ServerHost/ClientHost/TcpExitService。0 号客户端流上的准入沿用既有 `TS1Q` bearer 帧并返回单字节 Accepted/Rejected 回复；之后每条客户端双向流承载一个既有 `TcpExitProtocol` 开放头（IPv4 9 字节 / IPv6 21 字节）、两字节 `[1, TcpExitStatus]` 回复与原始中继字节，并复用现有授权器、连接器与严格证书校验。默认值：服务器入站双向流上限 66（宣告值为 max(66, MaxConcurrentFlowsPerConnection + 2)，最大 256 条流时为 258）、每连接 64 条活跃流、16 MiB 流接收窗口 / 64 MiB 连接流控窗口（位于 256 MiB 预算内）、64 KiB 流缓冲、5 s 开放头超时、握手/认证/连接各 10 s 超时。客户端 `quicStream` 调优可选：`streamReceiveWindowBytes`（默认 16 MiB）、`streamReceiveBufferBytes`（默认 64 KiB）、`connectionFlowControlWindowBytes`（默认 64 MiB）、`congestionControl` `cubic`（默认）或 `bbr`。 | CLI 唯一的载体：`run` 始终通过 `QuicStreamClientHostComposer.CreateHost` 组合，`check-config --check-secrets` 也会组合并释放同一主机；两者都必须提供 `--trust-root <file>`（1–64 个 PEM 锚点），且绝不存入配置。`ServerConfig.quicStream` 可选：必需 `bind` IP 字面量、`port`、已存在的 `tokenStoreDirectory`、非空数值 `allow` 列表；可选接收窗口/缓冲/预算、`congestionControl`、`maxConcurrentSessions`（4）、`maxConcurrentFlowsPerConnection`（64）、`maxConcurrentFlows`（64）。`check-config` 只校验不绑定；`serve` 使用 `QuicStreamServerHost`（真实 cover 主机 + 单独 QUIC-STREAM/1 监听器，从 cover 复制证书，两者都会被清理）。`quicStream` 与 `httpLane` 或 `--tls12-compatibility` 组合会被拒绝。未配置 `quicStream` 的服务器文档保留旧路径。 | 实验性 v0 配置；禁用 DATAGRAM 与 UDP 出口，拒绝 0-RTT，该路径不承载 TS1 包，因此无法承载 SOCKS5 UDP ASSOCIATE。薄配置是其接入节点上绑定的唯一传输：ALPN 拒绝（`no_application_protocol`，传输错误 `0x178`）或任何其他启动失败都会干净失败，不创建旧 TS1 载体、连接、bearer 尝试或本地代理。TUN/L3 尚未接入。Desktop 尚未迁移，仍使用 HTTP/2。需要运营者提供位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时（未提交）。未达到生产级验证，不作远程节点运行或吞吐/抗检测主张；合并后本机 Windows x64 证据：QuicStreams 45 项原生通过（11 项非门控单元测试）、CLI 110 项原生通过（包含服务器 CLI serve + 客户端 CLI run 的 SOCKS5→QUIC-STREAM/1→TCP 出口端到端用例）、ServerHost 145 项通过并有 11 项无关跳过、Config 332 项通过。Linux/ARM64 未验证。 |
| **客户端入口与 CLI** | Entry（`SOCKS5 CONNECT`、`SOCKS5 UDP ASSOCIATE`、`HTTP CONNECT`）、ClientHost，以及薄的 `QuicStreamClientHostComposer` 出口；旧的 `ClientHost.Http2` 库仍保留给 Desktop。 | 回环监听器；CLI 只承载 TCP 出口流：经 QUIC-STREAM/1 的数值 TCP CONNECT，以及在显式自定义 DNS 下的域名 TCP CONNECT；SOCKS5 UDP ASSOCIATE 不可用。`check-config`、`run`、离线 `simulate-policy`、`rule-sets-bootstrap` 与系统代理命令。`simulate-policy` 使用严格的版本 1 事实（至多 256 条流、262,144 字节）、真实求值器及可选的只读存储；它不打开套接字、不解析域名、不读取密钥，并且只有带已选出口的 Route 才标记为 permit-route。 | 不支持 LAN 共享、本地 DNS 服务器、安装器或服务；独立的桌面 GUI 见下方。尚未实际运行过真实远程节点。薄路径未实现 UDP 出口/DATAGRAM；TUN/L3 尚未接入；CLI 拒绝 TUN 与存储型密钥引用。单独的 `network-tuning` 管理员命令从不在 `run` 或 `check-config` 中运行。 |
| **策略与路由** | 不可变快照、三值匹配、有序规则、出口池、保护底线与失败关闭的默认值。 | ClientHost 与 CLI 中的有序 `policy.rules` 和 `policy.ruleSetIds`；依据实时会话状态为新流做故障切换。 | 不做主动的延迟、目标或出口探测；不做流中改道；没有直连回退。ClientHost 没有接口地址集合。 |
| **规则集与订阅** | 确定性编译器与匹配器；固定的 16 套内置规则集包；经校验的存储、严格清单、订阅、回滚与离线初始化。 | `--rule-set-store` 激活存储；`run` 启动订阅调度器；`rule-sets-bootstrap` 离线初始化首个存储。更新在重启后生效。 | 没有热重载；每个存储只有一个写入者。订阅没有离线发布者签名或固定订阅密钥，依赖 GitHub HTTPS 与摘要。构建工具格式只是原型，不是生产格式。 |
| **DNS** | DNS 线格式编解码、DoH、DoT、UDP/TCP 上游、按池缓存、Fake-IP、回环监听器与进程内解析。 | CLI 自定义 DNS：只有进程内 `DnsHost`。策略先放行域名，再逐一重新评估每个 A/AAAA 结果；自定义信任根必须显式提供。 | 没有系统解析器挂钩、默认 DNS 使用、CLI DNS 监听器、DNSSEC、DoQ 或基于 HTTP/2 的 DoH。没有明文回退。正则超时时失败关闭。Dns.Host 的监听器尚未接入。 |
| **ServerHost、令牌与证书** | ServerHost 开发主机、Cover HTTPS、Auth bearer 生命周期、ACME 操作与托管，以及 QUIC-STREAM/1 薄监听器组合（`QuicStreamServerHost`，cover 主机 + 单独监听器）。 | `serve` 与 `check-config`；令牌签发、列出、撤销与轮换；可选 `quicStream` QUIC-STREAM/1 监听器（`check-config` 只校验不绑定；`serve` 启动真实 cover + 监听器并清理）；未配置 `quicStream` 时可选旧 `httpLane` TS1 HTTP/2 通道；ServerHost 中主机自持的 ACME 生命周期。 | 未针对公共 CA 或实时 DNS 验证，也没有 ACME CLI。没有应用处理器、安装器、服务管理器或管理 UI。密钥在磁盘上未加密。`quicStream` 不能与 `httpLane` 或 `--tls12-compatibility` 组合。 |
| **平台集成** | TUN 规划与后端库；Linux 路由后端；Windows Wintun 设备与有界 IPv4 路由事务后端；系统代理适配器。 | 系统代理应用与还原是显式同意后、按单次运行的 CLI 选项。 | TUN 尚未接入 CLI 或主机。Windows 路由变更只经过伪运行器测试，外加一个只读快照探针——没有实际变更证据。没有 macOS TUN。真实操作系统代理变更尚未验证。 |
| **Linux TCP 自动调优（仅管理员）** | `TsubasaSharp.SystemTuning`：有效 root Linux、显式 `--consent`，只作用于当前网络命名空间；只把 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值提高至至多 32 MiB，保留最小值/默认值。使用带 SHA-256 封条的日志、读回校验与回滚；可选安装自有的 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`。 | `tsubasa network-tuning status`（只读）、`apply --consent [--persist]`、`restore --consent`。`run` 与 `check-config` 从不调用它。 | 没有守护进程、看门狗、自动还原、跨进程锁或命名空间切换。绝不改动 `net.core.*`。对当前命名空间内每个 TCP 套接字都是宿主全局的。测试只用伪文件系统/单元接缝；真实 Linux 适配器尚未经实机验证。 |
| **诊断** | 25 项检查目录、证据分类、报告与可选的主机探针适配器。 | CLI 不运行探针。桌面 Tools 只显式运行配置派生检查（含规则集快照）；全部结果都会列出，不可用或不确定的检查如实保留。这里不运行网络/TLS/本地代理探针或操作系统检查。 | 最多八项检查可以有探针，结果也不能证明执行或连通性。没有自动扫描或修复执行器。 |
| **桌面** | Fluent 2 浅色/深色 Avalonia 壳：七个页面、会话级主题与进程内运行时控制器。 | 加载严格配置，并通过一个回环 SOCKS5/HTTP 入口与真实 HTTP/2 TLS 1.3 ClientHost 连接、取消、断开与重试。Nodes 显示真实 TS1 出口状态，只有经核实的已连接出口才显示载体与健康；Policy 显示已编译指纹、出口池、选择器与规则；Tools 只显式运行配置派生诊断并列出全部 25 项结果，如实保留不可用或不确定状态；Settings 区分结构有效性与运行时准入。Refresh 清除过期的 Connected/载体状态，只有全部出口均为 Healthy 时汇总健康才为 Healthy；取消校验会释放已组合资源，释放后的操作会被拒绝或返回有类型的已释放结果。 | 尚未迁移到 QUIC-STREAM/1（仍使用 HTTP/2 TLS 1.3）；不含 HTTP/3、TUN、系统代理变更、Fake-IP、LAN 共享、流量或延迟指标、网络/操作系统诊断、修复或持久化设置；没有打包构建。GUI 的信任根与规则集存储选项，以及等待完成的窗口退出清理仍暂缓。证据是调色板/对比度测试、无头渲染与原生默认窗口走查，不是完整键盘、读屏或 DPI 审计；这些渲染与走查早于检查卡片，尚无新卡片的原生截图。未验证 Windows 10 成功建立真实对外连接。 |
| **身份、中继与网关** | P-256 身份、已签名的成员日志归约器、分享授权账本；TS1 中继；部分的网关与内核网关辅助。 | 无。 | 尚未接入，也不是账户系统。中继的每一跳都能看到明文。没有特权端到端验证。 |

## 本仓库中已验证的内容

- 在回环与合成载体测试中验证了 TS1 会话与流，包括窗口、生命周期、ping/pong 与可选修复。
- 在 TLS 1.3 上验证 HTTP/2 通道；在无法使用 TLS 1.3 的地方使用显式的本地测试接缝。覆盖认证、凭据失效与回环出口流。
- CLI 与 ServerHost 切片经过严格配置校验、回环 SOCKS5/HTTP CONNECT、经 QUIC-STREAM/1 的数值 TCP 出口、面向 TCP 的自定义 DNS 域名准入与地址再评估、规则存储生命周期，以及注入式系统代理后端的测试；CLI 旧的 HTTP/2 与 UDP 端到端路径已移除，薄路径未实现 UDP 出口。
- 桌面检查覆盖 Fluent 2 浅色/深色调色板、对比度、无障碍元数据，以及对真实 Avalonia 窗口的 46 次 Skia 无头渲染，涵盖双语、窄布局、已加载运行时与无效配置状态。一次记录在案的 Windows 10 原生走查在默认尺寸窗口上通过真实无障碍树看到了七个导航入口、主题单选控件与语言控件；指针与 Invoke 操作切换了浅色/深色外观，并将 Dashboard 切换为英文。这些渲染与走查早于新的检查卡片；尚无新的 Nodes、Policy 或 Tools 卡片原生截图。bc506cfb 上有针对性的本地 Release 运行通过了 51 项 Desktop.Runtime 测试与 84 项 Desktop 测试，涵盖真实运行时检查绑定与生命周期保护。只截取了默认尺寸窗口，这不是完整的键盘、读屏或 DPI 审计；未声称在 Windows 10 上成功建立真实 TLS 1.3 连接。
- Windows TUN 快照探针用生产解析器解析了真实命令输出。路由事务后端只使用伪 PowerShell 运行器运行，覆盖准备、应用、回滚、幂等、冲突与外部变更拒绝，以及恢复。
- 传输调优由单元测试与本机回环测试覆盖。自有 HTTP/2 客户端默认使用 16 MiB 流窗口与 64 MiB 连接窗口；两侧使用 256 帧队列和 256 KiB 即时写入批次，且至少包含一个完整的已编码帧（`MaxPacketSize + 5` 字节，默认包长时为 16,389 字节）；TS1 可靠流默认使用 32 MiB（27,963 单位）接收窗口与发送预算，处于会话级 32 MiB 发送与 64 MiB 接收字节预算之内，并按需惰性分配；不含簿记与修复元数据。更大的 Kestrel 服务器窗口通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）显式启用；`ServerHost` 只在接通已认证的 HTTP/2 通道时启用它们，因此仅 cover 的监听器保留 Kestrel 的普通窗口，因为未认证的 cover 访问者共享其连接信用。在调优测试中，本机原始 h2c 回环的上传/下载中位数在较早基线为 2,581.74/2,038.12 Mbps，在调优测试配置中为 5,589.80/5,082.91 Mbps，仅启用合批并使用较小窗口时为 4,263.10/5,232.85 Mbps。更早一次每次单向延迟 60 ms 的回环下行实验使用 16 MiB TS1 窗口测得 262.5 与 271.7 Mbps，对照的旧 2 MiB 预算为 93.6 与 93.2 Mbps；这些数字早于当前的 32 MiB 默认值。以上只是不同测试配置下的本机描述性观测，不是生产级验证，也不是硬性的性能、公平性或抗检测门禁。实验性原生 MsQuic 载体只在本机 Windows 回环上观测过（其中一条连接上完整 TS1 会话的汇总吞吐约为 1,010.8 Mbps），不构成产品性能主张。MsQuic.Hosting 项目增加 19 项非门控单元测试与两项环境开关控制的本机回环测试（Windows x64、获准的 2.6.5 OpenSSL）；门控用例默认跳过。TCP 自动调优测试只使用注入文件系统与固定时钟；分组通道测试覆盖回环与环境开关控制的 TLS 1.3 路径。上述都不是真实 Linux sysctl 验证或生产级主张。thin-QUIC 合并后的本机 Windows x64 证据：QuicStreams.Tests 45 项原生通过（11 项非门控单元用例），Cli.Tests 110 项原生通过（包含服务器 CLI `serve` 与客户端 CLI `run` 的 SOCKS5→QUIC-STREAM/1→TCP 出口本机回环用例），ServerHost.Tests 145 项通过并有 11 项无关跳过，Config.Tests 332 项通过；门控原生用例在缺少开关时跳过，且不作远程节点、薄路径 UDP、吞吐或抗检测主张。

已记录的 `e4e79f1b` CI 在工作流运行 `52523108551` 与隐私闸门运行 `52523108605` 成功。该修订的解决方案包含 102 个项目（53 个源代码项目、49 个测试项目）。移除未被引用的旧 Crypto 项目与 AWS-LC 载荷后，当前树包含 100 个项目（51 个源代码项目、48 个测试项目）。本地仓库检查通过了 100 个项目与六对文档页面且链接均可解析；隐私扫描未发现问题，Release 解决方案构建无警告或错误，聚焦的 TS1 测试套件通过 99 项测试。已记录的 CI 修订包含可选分组 HTTP/2 通道与隐私扫描夹具，且其 Ubuntu 构建成功，但早于本次清理。这些是任务级且有界的结果，不是生产级验证。

## 尚未证明

- 可安装的 v1.0.0、完整主机、系统级 TUN 抓取或任何端到端 VPN 路径。
- 生产级传输验证、独立安全审计或认证。
- 生产级吞吐、公平性、抗检测或六大平台声明；完整的键盘、读屏或 DPI 无障碍审计；新检查卡片的原生走查或默认尺寸窗口之外的走查；GUI 的信任根或规则集存储选择；等待完成的窗口退出清理；Windows 10 桌面宿主成功建立真实对外连接；已打包的桌面构建。
- 公共 ACME 证书签发、实时 DNS 验证、真实操作系统系统代理变更、Windows 实际路由变更，或针对真实远程节点的 CLI 运行。
- 生产级 HTTP/3、生产级直连 QUIC 宿主路径、由 CLI/配置/默认宿主选择的原生 MsQuic TS1 载体（`MsQuic.Hosting`）、QUIC-STREAM/1 上的 UDP 出口/DATAGRAM 或 TUN/L3、Desktop 向 QUIC-STREAM/1 的迁移、经 QUIC-STREAM/1 的 CLI 远程节点运行，或自动调优适配器的真实 Linux sysctl 变更/验证。

## 兼容性

- 实现是 .NET 上的 C#，目标为 `net11.0`。仓库在 `global.json` 中固定 .NET SDK 11.0.101；构建说明见[开发与测试](development.md)。
- 配置是严格的版本 1：未知或重复字段会被拒绝，版本 0 的文档不予接受。旧规则的规则集输入不属于这条流程。
- HTTP/2 通道要求 TLS 1.3。存在一个用于本地兼容性测试的 TLS 1.2 兼容开关，但它不是默认值，也不能用于抗检测主张。
- 不存在通用的操作系统支持矩阵。TUN 库分别存在于 Linux 与 Windows，成熟度不同；没有 macOS TUN 实现。CLI 只使用 QUIC-STREAM/1，没有协议选择器，也没有旧 TS1 回退；Desktop 使用 HTTP/2 TLS 1.3，尚未迁移；`ServerHost` 在配置 `quicStream` 时使用薄路径，否则保留旧 cover/`httpLane` 路径。旧的 HTTP/2、HttpLane、ClientHost.Http2 与 MsQuic/MsQuic.Hosting 库目前仍保留在解决方案中；较低层 MsQuic 载体仍可由代码单独使用。`quicStream` 要求 TLS 1.3，拒绝 `--tls12-compatibility`；CLI 的 `--http2-stream-window-mib` 选项已移除。

## 相关文档

- [架构](architecture.md) —— 组件、流与组合规则
- [安全模型](security.md) —— 信任边界与验证局限
- [模块参考](modules.md) —— 按职责列出的所有项目
- [开发与测试](development.md) —— 构建、测试与贡献流程
- [文档索引](index.md) · [README](../../README.md)

---

**简体中文** | [English](../en/status.md)
