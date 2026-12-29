# 模块参考

**简体中文** | [English](../en/modules.md) · [文档索引](index.md)

> [!NOTE]
> 一个模块就是一个职责狭窄的项目。链到的模块 README 是该项目的工程说明；本页是地图。这里有某个库切片，不代表某个主机会组合它——见[项目状态](status.md)。

## 概览

Tsubasa-Sharp 被拆成许多小项目，以便每个边界都能独立审查和测试。下表沿着流的路径展开：传输与会话、客户端入口、服务器边缘、策略与规则数据、DNS、配置与身份、平台集成、诊断与桌面壳。支持性库放在最后。 解决方案包含 100 个项目：51 个源代码项目与 48 个测试项目。

### 传输与会话

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.TS1](../../src/TsubasaSharp.TS1/) | TS1 核心协议：流类型、帧、窗口、会话生命周期、ping/pong 与可选修复。可靠流接收窗口与发送预算默认为 32 MiB（27,963 单位），处于会话级 32 MiB 发送与 64 MiB 接收字节预算之内，并按需惰性分配；不含簿记与修复元数据。 | 定义协议，不是主机。会话运行时提供载体、时间与执行；每流硬上限为 64 MiB（1,048,576 单位）。 |
| [TsubasaSharp.Session](../../src/TsubasaSharp.Session/) | 开发主机使用的不依赖载体的会话运行时与载体接口；负责流的建立、生命周期与投递。 | 不做监听、发现或策略；需要注入的载体与对端身份。 |
| [TsubasaSharp.HttpLane](../../src/TsubasaSharp.HttpLane/README.md) | 旧版认证 HTTP/2 全双工通道：面向 TS1 包记录的成帧、bearer 准入与 TLS 1.3 要求；仍由 Desktop 与旧服务器路径使用。自有的客户端处理程序默认使用 16 MiB 流窗口与 64 MiB 连接窗口；两侧默认使用 256 帧队列与最高 256 KiB 的即时合批写入。 | 每个连接一条通道；不做路由、出口选择或会话策略。批次只含完整的已编码帧且至少需要一个（MaxPacketSize + 5 字节；默认包长时为 16,389 字节）；借用的回调视图仅在回调期间有效；保留内存更大但有界。目前仍保留在解决方案中；CLI 已不再引用它。 |
| [TsubasaSharp.HttpLane.Bond](../../src/TsubasaSharp.HttpLane.Bond/) | 实验性客户端分组，跨恰好 1、2、4 或 8 条独立的 T1 TLS HTTP/2 子载体：完整 TS1 包在可用通道间轮询发送，入站包按 TS1 序列在一个有界窗口（默认 64，范围 1–1024）内重排一次，归属同一个 TS1 会话。 | 仅作为可选库，默认单通道路径不变。每个子载体都必须证明 TLS 1.3、认证且无 0-RTT；任一子载体失败或取消都会关闭整个分组，没有重连或单通道替换。未接入 CLI 或配置。 |
| [TsubasaSharp.HttpLane.Hosting](../../src/TsubasaSharp.HttpLane.Hosting/README.md) | 把旧版 HTTP/2 通道接入会话运行时：HTTPS 客户端栈、托管适配器与凭据轮询；还包含实验性的分组通道路由服务器。 | 旧版 TS1 载体适配器，仍由 Desktop 与旧服务器路径使用；CLI 已不再使用。分组通道准入需显式开启，把一个分组的全部成员绑定到同一个已认证主体并要求成员齐全。 |
| [TsubasaSharp.MsQuic](../../src/TsubasaSharp.MsQuic/README.md) | 较低层的实验性直连 TS1 载体：通过 MIT 许可的 Meziantou.Framework.MsQuic 1.0.4 绑定调用原生 MsQuic，每个 QUIC 数据报承载一个 TS1 包，或在一条双向流上承载 `TS1_PACKET` 帧。不是 HTTP/3 或 WebTransport。 | 独立库候选；其较低层数据报模式未接入任何主机或 CLI。此层的调用方必须在提交 `Ts1CarrierSecurityEvidence` 前校验 TLS 1.3、信任链、主机名与 serverAuth EKU；此包装器本身不验证证书。数据报大小遵循两端协商的最大值，不截断、不回退到流。需要运营者提供、获准且位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时；原生 DLL 未提交。只有本机 Windows 回环测试；未达到生产级验证。 |
| [TsubasaSharp.MsQuic.Hosting](../../src/TsubasaSharp.MsQuic.Hosting/README.md) | 直接原生 MsQuic 的可选库宿主组合：`MsQuicClientHostComposer.CreateHost`、`MsQuicServerHost.StartAsync` 与 `MsQuicSessionServer` 使用真实 ClientHost/ServerHost、TS1 会话、调用方 `TrustRoots`、TLS 1.3 证书校验，并在 TS1 前通过 `BearerTokenService` 进行真实 bearer 准入。 | 实验性、仅流（`EnableDatagrams=false`），不是 HTTP/3 或 WebTransport；不在 CLI、配置、默认宿主或 Desktop 中。没有内置出口处理器、证书热重载或吊销检查；使用 cover 证书快照，并要求运营者提供位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时，且不随包附带。19 项非门控单元测试与 2 项环境开关控制的 Windows x64 回环测试；Linux/ARM64 与生产级验证未验证。 |
| [TsubasaSharp.QuicStreams](../../src/TsubasaSharp.QuicStreams/README.md) | QUIC-STREAM/1 薄 TCP 出口配置（ALPN `ts1-quic-stream/1`）：`QuicStreamServerHost`、`QuicStreamClientHostComposer` 与 `QuicStreamExitSession` 把单独的 QUIC 监听器和客户端出口组合进真实 ServerHost/ClientHost/TcpExitService。0 号客户端流上的准入沿用既有 `TS1Q` bearer 格式并返回单字节状态；之后每条客户端双向流承载一个既有 `TcpExitProtocol` 开放头（IPv4 9 字节 / IPv6 21 字节）、两字节 `[1, TcpExitStatus]` 状态与原始中继字节，复用现有授权器、连接器与严格证书校验。 | CLI 唯一的载体（`run` 始终通过 `QuicStreamClientHostComposer.CreateHost` 组合；`check-config --check-secrets` 也会组合并释放同一主机），也是 `ServerHost` 通过服务器 `quicStream` 段提供的可选路径（`check-config` 只校验不绑定；`serve` 启动真实 cover 主机加单独监听器、复制 cover 证书并清理；与 `httpLane` 和 `--tls12-compatibility` 冲突）。客户端 `quicStream` 调优可选；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root`。Desktop 尚未迁移，仍使用 HTTP/2。不承载 TS1 包、UDP 出口、0-RTT 或 DATAGRAM（v0 禁用）；不是 HTTP/3 或 WebTransport。需要运营者提供位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时。45 项测试：11 项非门控单元测试与 34 项环境开关控制的 Windows x64 原生用例；Linux/ARM64 与生产级验证未验证。 |
| [TsubasaSharp.Client.Net](../../src/TsubasaSharp.Client.Net/) | IP 包、流、包写入器与拦截原语。 | 只是构件；不是主机或完整 TCP/IP 栈。 |
| [TsubasaSharp.TcpStack](../../src/TsubasaSharp.TcpStack/) | TCP 终止辅助与统计。 | 只是辅助库，不是集成的网络栈。 |

### 客户端入口

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Entry](../../src/TsubasaSharp.Entry/README.md) | 本地监听入口：把 SOCKS5 CONNECT、SOCKS5 UDP ASSOCIATE 与 HTTP/1.1 CONNECT 转成一条有类型的流请求。 | 不做 DNS、拨号或策略。默认仅回环；LAN 需要显式白名单与校验器。 |
| [TsubasaSharp.ClientHost](../../src/TsubasaSharp.ClientHost/README.md) | CLI 与 Desktop 运行时背后的库：在回环 SOCKS5/HTTP CONNECT 后面组合策略快照、注入的出口准入校验（TS1 会话或直连 TCP 出口）。 | 从不自动发现载体或修改系统；调用方提供的域名解析器是唯一的域名解析路径。薄直连出口不承载 UDP 流，因此 CLI 路径上的 SOCKS5 UDP ASSOCIATE 不可用。 |
| [TsubasaSharp.ClientHost.Http2](../../src/TsubasaSharp.ClientHost.Http2/README.md) | 旧版 HTTP/2 组合辅助器：把已校验的客户端计划绑定到 HTTP/2 通道载体，并为每个出口绑定一个凭据受限的准入校验；还暴露实验性分组通道组合入口 `BindBonded`、`BindBondedExits` 与 `CreateHostBonded`。 | 仍由 Desktop 使用，目前保留在解决方案中；CLI 已不再引用它。不做网络 I/O，也没有隐式的载体选择。把调优后的窗口、队列与合批默认值复制进自有处理器；调用方提供的 HttpClient 自行管理窗口设置。分组通道通过一个共享节点准入校验使用 1/2/4/8 个独立自有处理器，普通 `Bind` 路径不变。 |
| [TsubasaSharp.Cli](../../src/TsubasaSharp.Cli/README.md) | 边界明确的前台主机：check-config、run、离线 simulate-policy、rule-set bootstrap、system-proxy restore/recover、显式管理员 Linux network-tuning（status/apply/restore）与 help。仅回环，仅 QUIC-STREAM/1 薄 TCP 出口。 | 不是服务、安装器或 GUI。`run` 始终通过 `QuicStreamClientHostComposer.CreateHost` 组合 QUIC-STREAM/1，没有协议选择器，也没有旧 TS1 回退；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root`。客户端 `quicStream` 段仅用于调优（默认 16 MiB 流窗口 / 64 KiB 缓冲 / 64 MiB 连接窗口 / CUBIC）。没有任何 `HttpLane`/`ClientHost.Http2` 引用；UDP 出口/DATAGRAM 与 TUN/L3 尚未接入，因此 SOCKS5 UDP ASSOCIATE 不可用。`simulate-policy` 用真实已编译求值器评估严格的版本 1 合成事实（至多 256 条流、262,144 字节），不打开套接字、不解析域名、不读取密钥；只有带已选出口的 Route 才标记为 permit-route。不支持 TUN、LAN 共享或存储型密钥引用；域名目标必须显式配置自定义 DNS。`network-tuning` 从不在 `run`/`check-config` 中运行；它要求有效 root Linux 与 `--consent`，只把当前命名空间的 tcp_wmem/tcp_rmem 最大值提高至至多 32 MiB，写入封条日志，且只用注入文件系统接缝测试。 |
| [TsubasaSharp.Socks5](../../src/TsubasaSharp.Socks5/) | SOCKS5 与 HTTP 代理协议的解析与应答辅助。 | 只是协议辅助库。 |

### 服务器边缘

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.ServerHost](../../src/TsubasaSharp.ServerHost/README.md) | 把严格的 ServerConfig 变成 Kestrel HTTPS 开发主机：Cover 站点、令牌 CLI、可选的 QUIC-STREAM/1 TCP 出口监听器（`quicStream`）、可选的旧 HTTP/2 通道（未配置 `quicStream` 时的 `httpLane`）与可选的主机自持 ACME 生命周期。 | 没有应用处理器、API 网关、TUN、服务管理器或通用热重载。`check-config` 校验 `quicStream` 与已存在的令牌存储但不绑定；`serve` 使用 `QuicStreamServerHost`（真实 cover 主机 + 单独监听器，复制 cover 证书，失败/关闭时清理）。`quicStream` 与 `httpLane`、`--tls12-compatibility` 冲突；未配置 `quicStream` 时保留旧路径。配置与库 HTTP/2 通道沿用队列与合批默认值；ServerHost 只在接通已认证的 HTTP/2 通道时启用 Cover 的较大 Kestrel 窗口（`CoverServerOptions.EnableHttpLaneHttp2Tuning`），因此仅 cover 的服务保留 Kestrel 的普通窗口。 |
| [TsubasaSharp.Cover](../../src/TsubasaSharp.Cover/README.md) | Kestrel HTTPS 站点，支持欢迎页、静态目录或只读镜像模式；含证书加载、校验与热重载。 | 是库，不是独立可执行程序。TLS 1.2 与自签名模式是需要显式确认的测试选项。仅当显式设置 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 false）时，才在启动前一次性启用更大的 Kestrel HTTP/2 流与连接窗口（32 MiB/64 MiB）；否则 Kestrel 保留普通窗口。 |
| [TsubasaSharp.Auth](../../src/TsubasaSharp.Auth/README.md) | 不透明 bearer 令牌：仅存摘要、过期、轮换、撤销，以及可选的回环管理 API。 | 不是账户系统，也不含 OAuth、限流或 TLS 终止；活动凭据通过轮询收敛。 |
| [TsubasaSharp.Acme](../../src/TsubasaSharp.Acme/README.md) | ACME v2 证书操作：账户与订单处理、挑战模型与持久的本地状态。 | 只针对本地测试机构验证，未对公共 CA 验证。密钥在磁盘上未加密；没有 ACME CLI。 |
| [TsubasaSharp.Acme.Hosting](../../src/TsubasaSharp.Acme.Hosting/) | ACME 路径的挑战应答托管，以及证书选择与重载辅助。 | 由 ServerHost 使用的构件，不是独立服务。 |
| [TsubasaSharp.Exit](../../src/TsubasaSharp.Exit/README.md) | 可靠字节流上的数值 TCP 请求/状态协议，以及不可靠消息上的 UDP 数据报出口。 | 由调用方提供授权器与连接器，默认拒绝；QUIC-STREAM/1 薄路径只使用 TCP 出口协议。不做 DNS、NAT 或防火墙；UDP 没有可靠回退，属于旧 TS1 通道。 |
| [TsubasaSharp.Exit.Hosting](../../src/TsubasaSharp.Exit.Hosting/README.md) | 在托管的 TS1 会话上提供 TCP 与可选 UDP 出口协议的服务器端适配器。 | 仅用于旧 TS1 通道；自身没有策略，准入与白名单由主机提供。 |

### 策略、规则集与命名

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Policy](../../src/TsubasaSharp.Policy/README.md) | 纯进程内编译器与求值器：不可变快照、三值匹配、有序动作、出口池与保护底线。健康观测由调用方提供。 | 不联网、不探测、不做 DNS 分配，也没有持久化或 UI。 |
| [TsubasaSharp.Policy.Entry](../../src/TsubasaSharp.Policy.Entry/README.md) | 面向 Entry 的失败关闭门：把有类型的 Entry 流请求接到真实 Policy 求值；符合条件的规则路由只委托一次。 | 尚未接入 ClientHost、CLI 或 TUN；被选中的出口不会穿过调度器接口。 |
| [TsubasaSharp.Policy.RuleSets](../../src/TsubasaSharp.Policy.RuleSets/README.md) | 把 Policy 的规则集接口接到已编译规则集与只读存储目录。 | 自身不联网、不做文件 I/O，也不做策略决定。 |
| [TsubasaSharp.RuleSets](../../src/TsubasaSharp.RuleSets/README.md) | 确定性的进程内 SRS v5 编译器与匹配器，带严格的解析上限与非回溯正则支持。 | 临时配置档：尚未证明可互操作，也没有完整的线上格式规范。 |
| [TsubasaSharp.RuleSets.Builtin](../../src/TsubasaSharp.RuleSets.Builtin/README.md) | 内嵌的规范规则集包：16 套规则集，以及清单、许可与声明。 | 不做 I/O，没有订阅或源网络。 |
| [TsubasaSharp.RuleSets.Feed](../../src/TsubasaSharp.RuleSets.Feed/README.md) | 由主机驱动的、仅传输数据的拉取：从授权的公开 GitHub 发布元数据与 JSON 源进入经过校验的本地存储。 | 没有定时器或守护进程。信任锚是 GitHub HTTPS、摘要与上游哈希；调度由调用方负责。 |
| [TsubasaSharp.RuleSets.Update](../../src/TsubasaSharp.RuleSets.Update/README.md) | 本地存储的严格清单、全套校验、分阶段切换、上一版本或内置版本回退，以及手动回滚。 | 每个根目录只允许一个写入者；只用 HTTPS，可选固定 P-256 验签；没有调度器。 |
| [TsubasaSharp.RuleSets.Tool](../../src/TsubasaSharp.RuleSets.Tool/README.md) | 不联网的原型规则集数据构建工具。 | 源格式不是生产契约；法律审查仍未完成。 |
| [TsubasaSharp.Dns](../../src/TsubasaSharp.Dns/README.md) | DNS 线格式编解码、DoH（HTTP/1.1 POST）与 DoT 客户端、UDP/TCP 上游、按池路由与缓存、Fake-IP 以及回环 DNS 服务器。 | 不支持 DoH GET 或 HTTP/2、DNSSEC、DoQ、系统解析器挂钩或明文回退。正则匹配超时时失败关闭。 |
| [TsubasaSharp.Dns.Host](../../src/TsubasaSharp.Dns.Host/README.md) | 围绕 Dns 的受校验生命周期：回环优先的 UDP 与可选 TCP 监听器、进程内解析、状态与释放。 | 除 CLI 的进程内路径外未接入任何主机；非回环绑定需要显式允许客户端列表。没有守护进程、重载或持久化。 |

### 配置、节点与身份

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Config](../../src/TsubasaSharp.Config/README.md) | 带版本的严格 JSON 契约（服务器与客户端文档，含可选的 `quicStream` 段）、确定性序列化与脱敏序列化、密钥引用以及本地数据路径规划。 | 只是解析库；无效输入以结果返回而不是抛出异常。解析不读取密钥或令牌存储；存储存在性与运行时冲突由主机适配器强制校验。 |
| [TsubasaSharp.Nodes](../../src/TsubasaSharp.Nodes/README.md) | 节点清单、访问凭据、带校验和的本地快照、分享 URI，以及一次性有界订阅读取。 | 没有调度器、运行时切换或主机集成；凭据存储只存在于进程内。 |
| [TsubasaSharp.Identity](../../src/TsubasaSharp.Identity/) | P-256 节点与成员密钥及 ID、已签名的成员日志归约器、邀请令牌与进程内分享授权账本。 | 不是账户系统，也未接入传输或主机。除非调用方提供保护器，文件密钥未加密。 |
| [TsubasaSharp.Qr](../../src/TsubasaSharp.Qr/) | Nodes 使用的 QR 载荷渲染辅助。 | 只是展示辅助，不是凭据存储。 |
| [TsubasaSharp.Rollout](../../src/TsubasaSharp.Rollout/) | 发布清单的签名与验签布局辅助。 | 不是发布流水线或更新机制。 |

### 平台集成

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Tun](../../src/TsubasaSharp.Tun/README.md) | TUN 设备与操作系统路由适配器：Linux 的 /dev/net/tun 与 iproute2 后端，Windows 的 Wintun 设备与有界 IPv4 路由事务后端。 | 是库，不是守护进程。Windows 路由变更只有伪运行器覆盖，外加一个只读快照探针；实际变更未测试。没有 macOS 实现。 |
| [TsubasaSharp.Tun.Primitives](../../src/TsubasaSharp.Tun.Primitives/) | 共享的底层 TUN 原语。 | 只是构件。 |
| [TsubasaSharp.SplitTun](../../src/TsubasaSharp.SplitTun/README.md) | 完整与分流 TUN 的抓取规划、保护排除、Fake-IP 覆盖，以及事务日志状态机。 | 日志在内存中，不抗崩溃；没有主机组合该规划器。 |
| [TsubasaSharp.SystemProxy.Host](../../src/TsubasaSharp.SystemProxy.Host/README.md) | 校验系统代理计划、记录原始值，并在 Windows、GNOME、macOS 与子进程环境覆盖层上以事务方式应用、还原或恢复设置。 | 需要显式同意；只有注入后端，真实操作系统行为未验证。没有看门狗、管理员范围、WinINet/WPAD/PAC。 |
| [TsubasaSharp.SystemTuning](../../src/TsubasaSharp.SystemTuning/README.md) | 仅 Linux 的显式管理员 TCP 自动调优，位于 `tsubasa network-tuning` 背后：只把 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值提高至至多 32 MiB，保留最小值与默认值，写入带 SHA-256 封条的日志并读回校验与回滚，可选安装自有的 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` drop-in。 | 要求有效 root 与同意，作用于当前网络命名空间（在该空间内为宿主全局），绝不改动 `net.core.*`；没有自动还原、守护进程、看门狗、跨进程锁或命名空间切换。测试只用注入文件系统；真实 Linux 适配器尚未经实机验证。 |
| [TsubasaSharp.Firewall](../../src/TsubasaSharp.Firewall/) | Linux nftables 泛洪防护辅助。 | 只是辅助库；尚未接入。 |
| [TsubasaSharp.Gateway](../../src/TsubasaSharp.Gateway/) | 部分的 TS1 可靠 IP 包网关适配器与监听声明。 | 尚未接入；只在内存中测试。 |
| [TsubasaSharp.KernelGateway](../../src/TsubasaSharp.KernelGateway/) | 部分的 Linux 内核网关 TUN、路由与防火墙辅助，带日志。 | 尚未接入；没有特权端到端验证。 |
| [TsubasaSharp.Relay](../../src/TsubasaSharp.Relay/README.md) | 不依赖主机的 TS1 ReliableBytes 中继内核：严格的路由封套、逐跳授权与单个已编译下一跳。 | 每一跳都能看到明文；失败关闭，没有通配或兜底。尚未接入。 |

### 诊断与桌面

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Diagnostics](../../src/TsubasaSharp.Diagnostics/README.md) | 25 项检查目录、证据分类、双语消息、报告生成、泄漏防护评估（不是强制）、修复预览，以及内存中的报告存储。 | 不附带探针，不做网络 I/O，也没有修复执行器。脱敏是尽力而为；导出需要确认。 |
| [TsubasaSharp.Diagnostics.Host](../../src/TsubasaSharp.Diagnostics.Host/README.md) | 白名单式主机探针适配器：默认只有规则快照，最多一个 TLS 探针、一个本地代理探针，以及五个可选的配置派生检查。 | 25 项检查中最多八项能有探针；它从不读取密钥，也不能证明执行、连通性或信任；未接入 CLI；桌面运行时只显式组合配置派生探针，绝不使用网络探针。 |
| [TsubasaSharp.Desktop](../../src/TsubasaSharp.Desktop/README.md) | Fluent 2 浅色/深色 Avalonia 壳：七个页面、会话级主题与共享进程内运行时。Nodes 显示实时已配置 TS1 出口及经核实的载体/健康；Policy 显示已编译快照、出口池、选择器与规则；Tools 显式运行配置派生诊断并展示全部 25 项结果，不可用或不确定的状态如实保留。Settings 区分结构有效性与运行时准入。 | 自动化调色板/对比度检查、无头渲染与默认窗口的 Windows 10 原生走查，不是完整的键盘、读屏或 DPI 审计。这些渲染与走查早于检查卡片，尚无新卡片的原生截图。尚未迁移到 QUIC-STREAM/1（仍使用 HTTP/2 TLS 1.3）；不含 HTTP/3、TUN、系统代理变更、Fake-IP、LAN 共享、流量指标、网络/操作系统诊断、修复或持久化设置；没有打包构建。GUI 的信任根与规则集存储选项以及等待完成的窗口退出清理仍暂缓。Windows 10 上真实对外连接成功尚未验证。 |
| [TsubasaSharp.Desktop.Core](../../src/TsubasaSharp.Desktop.Core/) | 桌面壳背后的本地工作区、配置、快照与导入预览模型。 | 与 UI 无关，也不联网。 |
| [TsubasaSharp.Desktop.Runtime](../../src/TsubasaSharp.Desktop.Runtime/README.md) | 桌面壳背后的进程内控制器：严格配置加载与校验、策略与密钥准入、进程内 DNS、真实 HTTP/2 TLS 1.3 ClientHost 组合、生命周期控制、脱敏快照、已编译规则检查、真实 TS1 出口健康，以及仅限配置派生的诊断。 | 仅一个回环 SOCKS5/HTTP 入口。不运行网络或操作系统探针，也不执行修复。尚未迁移到 QUIC-STREAM/1，仍使用 HTTP/2 TLS 1.3；不进行 HTTP/3、QUIC-STREAM/1、系统代理、TUN、Fake-IP、LAN 或中继变更，也不持久化设置。取消校验会释放已组合资源；宿主或经核实出口丢失时，Refresh 会清除过期的 Connected/载体状态；只有全部出口均为 Healthy 时汇总健康才为 Healthy。预期失败返回结构化结果；日志有界，快照不含密钥。本机 Windows 10 宿主尚未验证真实 TLS 1.3 对外连接成功。 |

### 支持性库与工具

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.NetemBench](../../src/TsubasaSharp.NetemBench/) | 网络仿真基准测试工具。 | 只是基准工具；结果不构成生产证据。 |
| [TsubasaSharp.UdpIoBench](../../src/TsubasaSharp.UdpIoBench/) | UDP I/O 基准测试工具。 | 只是基准工具；结果不构成生产证据。 |

## 怎样阅读模块 README

模块 README 会更深入地说明线格式、API、限制与测试范围。如果本页与某个项目的 README 不一致，以 README 与代码为准——也请告诉我们，因为文档漂移就是缺陷。

库切片、已接入主机与明确非目标之间的完整边界，见[项目状态](status.md)。端到端路径见[架构](architecture.md)。

## 相关文档

- [架构](architecture.md) —— 各切片如何组成已接通的流路径
- [项目状态](status.md) —— 能力矩阵与明确非目标
- [安全模型](security.md) —— 信任边界、限制与证据
- [开发与测试](development.md) —— 构建与测试流程
- [文档索引](index.md)

---

**简体中文** | [English](../en/modules.md)
