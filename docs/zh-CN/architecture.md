# 架构

[English](../en/architecture.md) · **简体中文** · [文档索引](index.md)

> 本页描述计划中的设计以及现有模块的边界。它不是一个可工作的端到端系统的描述：目前没有完整的端到端宿主。

## 计划中的总体形态

v1 的方向是一套面向会话的传输基础，用于在本地入口与远端端点之间承载应用流量。在设想的产品中，各部分大致按以下方式衔接。图中的标注指出目前存在的有限切片；其余连接仍然**未接线**。

```text
 应用 / 被捕获的数据包
        │
        ├─ 支持代理的客户端 ──► V1.Entry（SOCKS5、HTTP CONNECT）   [ClientHost 中仅回环 TCP 部分]
        └─ 被捕获的流量     ──► V1.SplitTun 捕获计划 + V1.Tun Linux 路由适配器 / Windows Wintun 设备   [未接线]
        │                                    │
        │                       DNS（V1.Dns）与策略（V1.Policy、V1.RuleSets）
        │                                    │
        └─────────────────────► V1.Session 中的 TsubasaSharp.TS1 会话
                                     ├─ HTTP/2 通道：V1.HttpLane.Hosting + V1.HttpLane   [适配器已存在]
                                     └─ HTTP/3 通道：V1.Edge.H3 + V1.H3Bridge   [可选 ServerHost 边车]
                                           │
                                           ▼
                                        远端端点
```

在面向公众的一侧，Cover 提供 HTTPS 监听器，有界的 V1.ServerHost 可执行文件从 V1.Config 提供 Cover。ServerHost 可通过显式服务器配置和类型化宿主生命周期 API 管理选择启用的 ACME 证书签发与续期，包括持久订单/续期状态与租约、HTTP-01 与手动 DNS-01 流程、已配置的 TLS-ALPN-01 响应器、通过真实提供方适配器的 Cloudflare DNS-01、已存证书采用、带退避的后台续期以及经 Cover 的证书重载与回滚。ACME 没有 CLI 命令；测试使用隔离的模拟服务与本地 Pebble CA，从未使用公共 CA 或实时 DNS。该可执行文件还可从严格可选的 ServerConfig.httpLane 启用一条经认证、仅 TLS 1.3 的 HTTP/2 TS1 通道。该配置要求已有 JsonFileBearerTokenStore 目录，以及非空、显式的规范数字 CIDR 与 TCP 端口允许列表；它组合真实 TCP 出口处理程序与 socket 连接器，并在连接前对每个目标授权。同一可执行文件为该存储提供 token issue、list、revoke、rotate 命令：明文仅返回一次，存储只保留摘要与元数据。或者，.NET 调用方可以通过库选项选择启用 HTTP/2 通道，自行提供处理程序与调用方拥有的 bearer 令牌存储；V1.HttpLane.Hosting 与 V1.Auth 提供此路径。配置方式与库方式的 HTTP/2 不能合并使用。单独的需显式启用的 Go HTTP/3 边车可通过 ServerConfig 中严格可选的 `h3` 节或库选项 ServerHostOptions.H3 选择。它默认使用同一数字 UDP 端口、已接受的 TLS 1.3 证书快照、私有 Cover 内容源、经认证的回环 introspection 与 fabric 通道及现有 TS1 服务器会话运行时。两条通道默认关闭。配置 h3 要求已有的 bearer 令牌文件存储与规范数字 CIDR/TCP 端口的默认拒绝允许列表，且只在准入后接线 TCP 出口处理程序与 socket 连接器。它不能与库 H3 选项、TLS 1.2 兼容模式或 ACME 组合；没有 CLI 的 H3 开关。配置 HTTP 通道只处理 TCP 出口，不能与库 HTTP 通道合并。两者同时启用时，普通 HTTP/3 请求得到 Cover 内容而不是 HTTP/2 通道；该通道仍仅支持 HTTP/2。V1.Dns.Host 与 V1.Diagnostics.Host 是显式库组合，不是服务器宿主的功能；Identity、网关、Relay、TUN 与系统代理应用接线仍未连接，没有服务同时提供这些功能。Nodes 提供节点、凭据与订阅数据。配置契约 **V1.Config** 由下文的有界宿主与客户端 CLI 加载；网关组件仍在任何组合宿主之外。

在出口侧，**V1.Exit** 定义版本 1 的数字 TCP 请求/应答协议与经认证的 UDP 出口协议。TCP 承载于 TS1 可靠字节流；UDP 只使用 TS1 不可靠消息，每条消息只承载一个完整数据报，不回退到可靠字节流。两者都要求调用方提供授权器与连接器钩子，默认全部拒绝，并且只接受数字地址与端口。**V1.ClientHost** 发送 TCP 请求，只在收到 Success 应答后才把流交回本地入口；当显式组合了具备 UDP 能力的出口服务与会话按流类型路由后，它还会把 SOCKS5 UDP ASSOCIATE 数据报经 TS1 UnreliableMessages 流分派到 UdpExitService，并在 Success 后才交给 Entry；这是数字 UDP 出口，不是 TUN 或原始 IP 路径。**V1.Exit.Hosting** 在调用方提供授权器与连接器时，把已准入的 HTTP 通道会话接入 TcpExitService。**V1.Cli** 是有界的前台客户端可执行程序，**V1.Desktop** 是局部 Avalonia 外壳，**V1.ClientHost.Http2** 为每个节点显式组合 HTTP/2 通道载体及其认证闸门，**V1.H3Client** 与 **V1.ClientHost.H3** 则通过独立 Go 辅助程序显式组合标准 HTTP/3 数据报载体及其认证闸门。**V1.SystemProxy.Host** 是仅限库使用的 V1.Entry 方案事务应用器，不是正在运行的代理。**V1.Dns.Host** 将 DNS 库组合为显式的仅限库监听器宿主，**V1.Relay** 是独立、宿主无关的 TS1 下一跳转发核心；两者都未接入宿主。回环端到端测试组合 ClientHost、ServerHost 的可选 HTTP/2 通道、V1.Exit.Hosting 与 TcpExitService；不存在完整的可打包宿主。

## 当前边界

### 本地入口与流量捕获

- **V1.Entry** 默认在回环上接受 SOCKS5 CONNECT、SOCKS5 UDP ASSOCIATE 与严格的 HTTP/1.1 CONNECT，把它们转换为类型化的 Flow 请求并交给注入的 dispatcher。它自身不做 DNS 查询、出站连接、策略处理或回退。局域网接入需要显式选项与凭据校验器。有界 V1.ClientHost 切片使用回环 Entry 处理 TCP CONNECT，并在组合了具备 UDP 能力的服务时处理 SOCKS5 UDP ASSOCIATE。
- **V1.SplitTun** 是捕获规划与平台无关的事务核心：捕获前缀、保护排除项、Fake-IP 覆盖、后端接缝与事务状态。它本身不打开 TUN 设备、不修改路由或 DNS、不检查或搬运数据包；其捕获与保护决策保持权威。
- **V1.Tun** 是该设计中的操作系统 TUN 设备边界与 Linux 路由事务库。其 Linux `/dev/net/tun` 设备与 Linux 路由适配器具有严格边界：每次操作只处理一个完整的 IPv4/IPv6 数据包，不支持多包批次或分片重组。Linux 适配器落实 SplitTun 平台方案：执行碰撞检查，仅修改其拥有的链路 MTU/状态、显式宿主地址、专用捕获表与策略规则，用参数向量调用绝对 `ip` 路径而不经过 shell 或 `sudo`，并记录带所有权检查的回滚/恢复事务。Windows 只有 Wintun 设备：它把官方 Wintun DLL 封装在同一严格单数据包契约、独占读写闸门、取消与释放处理之下；未提供显式绝对 DLL 路径时，它只从`AppContext.BaseDirectory`（应用程序目录）加载 wintun.dll，绝不经当前目录、PATH 或其他搜索路径，因此调用方必须保护该目录。这一查找保证只针对 wintun.dll 本身；传递依赖遵循操作系统加载器与 Wintun API-set 规则，该目录或显式路径需要可信写保护，且二进制签名尚未固定。它不配置适配器地址、路由、DNS、MTU 或防火墙策略，也没有 Windows 路由平台后端。macOS 没有设备或路由后端。限制：它是库，不是守护进程；不处理 DNS、Fake-IP、策略、代理或远端转发。它未接入 ClientHost、ServerHost 或组合数据包路径。其内存事务日志不具备崩溃持久性；非持久链路在关闭或退出时消失，而策略规则可能保留。后端不会重建已消失的链路：链路缺失是未解决的回滚状态。持久存储、单一串行所有者和传输流量前的恢复仍是部署要求。已记录的 Windows Release V1.Tun 套件通过，两项需显式启用的真实路径测试被跳过；普通测试套件使用注入的原生调用、脚本化 Wintun 失败与模拟 `ip` 运行器。另一次已记录的本地 Windows Wintun 适配器缺失探针通过 3/3，它只尝试打开不存在的适配器，不会创建适配器。未执行真实 Windows 适配器流量，也未执行 Linux 真实内核往返测试。

### 命名、规则与决策

- **V1.Dns** 提供加密 DNS 客户端构件（DoH POST、DoT）、bootstrap、按池缓存、Fake-IP 映射与回环 UDP/TCP DNS 监听器。它不是操作系统解析器、DNSSEC 验证器或强制执行机制。
- **V1.Dns.Host** 显式把这些库组合为真正的 UDP/TCP DNS 监听器。Create 只校验并构建，不绑定；StartAsync 一次性绑定回环优先的 UDP 和/或 TCP 监听器，报告实际端点（允许临时端口）或类型化错误；DisposeAsync 停止监听器并清空内存缓存与 Fake-IP 租约。非回环绑定要求显式客户端允许列表；该模式只经过结构验证，尚未实测。新增的数字 UDP/TCP 上游类型每次仅向一个字面单播服务器发送一个查询，不升级协议也不重试其他传输。DoH/DoT 校验主机名；主机名需要显式 bootstrap 地址或按池覆盖。提供时信任根替换平台根。每个池拥有自己的缓存和并发状态；每次查询只选择一个上游（默认 primary-only，否则确定性 round-robin），失败时返回 SERVFAIL，不在池间故障转移。Fake-IP 需要显式选项、规则与前缀，只帮助会分类其返回虚拟地址的调用方。限制：不更改操作系统解析器、hosts 文件、防火墙、路由或 TUN；没有 CLI、守护进程、入站加密 DNS 监听器、重载、持久化、DNSSEC 验证、递归或区域托管。测试使用回环与合成输入。

- **V1.RuleSets** 编译并匹配自己的暂定规则集配置档；**V1.Policy** 将流事实评估为决策（Direct、Block、Reject、Dns、Route）并选择出口。策略引擎不分配 DNS 答案，也不探测健康状态。有界的 ClientHost 在打开回环代理 TS1 流之前会查询已编译的策略快照；它只接受数字 TCP 目标，不提供一般性的宿主级执行。
- **V1.Policy.Entry** 是仅限库使用的闸门：它把真实 V1.Entry 流请求映射为真实事实，交由真实 Policy 评估器对一份已编译不可变快照评估；快照发布失败时会原子地保留上一份有效代，缺少快照则失败关闭。只有符合条件的、基于规则的 Route 才会恰好一次委托给调用方 dispatcher；Block、Reject、Direct、DNS、未知事实与无效目标从不委托。它未接入 ClientHost、CLI、TUN 或宿主级执行路径，且 dispatcher 接缝不携带选中的出口，因此调用方必须按其返回的选择执行端到端路由。
- **V1.Policy.RuleSets** 是内存内适配器，将 Policy 的规则集接缝接到内嵌内置目录或调用方提供的 v5 资产。**V1.RuleSets.Builtin** 内嵌固定的 16 集规范数据包，并在使用前校验并编译每一集；它只提供资产。**V1.RuleSets.Update** 是纯数据更新库：校验全部 16 集，以原子方式切换数据包，并保留上一份或内置数据包以供回滚。它只使用 HTTPS，支持可选的固定 P-256 签名（否则仅由 TLS 保证传输，不是发布者认证），且没有真实 feed、密钥或后台调度器。这三个模块均未接入 ServerHost 或 ClientHost。
- **V1.Nodes** 定义节点清单、凭据与配置文档，一次性订阅读取、带校验和的本地快照和分享 URI。它没有调度器、运行时切换或宿主集成。
- 没有完整宿主把这些决策用于一般流量处理：ClientHost 路径只有一个有界 TCP 切片，而且它不做 DNS 解析。

### 配置、有界宿主与网关基础

- **V1.Config** 定义带版本的服务器与客户端配置契约：严格解析并校验第 1 版 schema、确定性序列化、脱敏输出，以及纯本地数据的路径规划。该库自身不进行文件、密钥、证书、网络或监听操作；其有界宿主使用方见下。
- **V1.ServerHost** 是带 `serve` 与 `check-config` 命令的可执行切片。它加载显式 `ServerConfig`，应用证书与密钥解析器策略，并运行真正的 Kestrel HTTPS Cover 监听器（欢迎、静态或镜像）。手动 PEM/PFX 证书文件需要显式选择启用，自签名证书需要确认风险，默认使用 TLS 1.3。显式 ACME 配置会启用宿主拥有的生命周期：通过现有密钥边界导入账户密钥、持久订单/续期状态、HTTP-01 与手动 DNS-01 流程（包括跨新宿主实例续接）、已配置的 TLS-ALPN-01 响应器、通过真实宿主提供方适配器的 Cloudflare DNS-01、已存证书采用、带失败退避的后台续期，以及经 Cover 的证书重载/回滚。其签发与续期测试使用隔离模拟服务或本地 Pebble CA，Cloudflare DNS-01 使用伪 HTTPS 与本地模拟 DNS；没有公共 CA、实时 DNS 或节点验证。ACME 没有 CLI 命令；续期租约是本地文件锁，不是分布式锁，存储的私钥依赖操作系统文件权限。如果证书准备期间监听器绑定后因失败、取消或暂停等待手动 DNS 而退出，该监听器会被释放，待处理的手动 DNS 状态仍可由后续启动继续。严格可选的 `ServerConfig.httpLane` 可通过 Cover 预处理器增加一条经认证、仅限 TLS 1.3 的 HTTP/2 TS1 通道：其路径、现有 `tokenStoreDirectory` 以及规范数字 CIDR 与 TCP 端口的显式允许列表在绑定前校验，允许判断发生在 socket 连接器之前。宿主组合 Auth 的 `JsonFileBearerTokenStore`、`HttpLaneTcpExitAllowlistAuthorizer`、`TcpExitHttpLaneSessionHandler` 与真实 `SocketTcpExitConnector`，并自动复查活动通道凭据；它只处理 TCP 出口，没有 UDP 或 HTTP/3。该可执行文件的 `token issue`、`token list`、`token revoke` 与 `token rotate` 命令管理该文件存储：密钥明文只返回一次，存储仅保留摘要与元数据，revoke 或 rotate 会使旧令牌及现有通道失效。.NET 调用方也可以设置仅限库使用的 `ServerHostOptions.HttpLane`，提供处理程序与调用方拥有的 `IBearerTokenStore`，通过 Cover 预处理器增加一条经认证、仅限 TLS 1.3 的 HTTP/2 TS1 通道，并自动复查活动通道凭据；配置与库 HTTP/2 通道不能合并使用。一个单独的需显式启用的 HTTP/3 sidecar 可通过 ServerConfig 中严格可选的 `h3` 节或库选项 `ServerHostOptions.H3` 选择。两种路径均会针对一个配置的字面 IP 监听器启动外部构建的 Go HTTP/3 子进程（默认使用相同的数字 UDP 端口），提供来自自身配置的已接受 TLS 1.3 证书快照及提供已配置 Welcome、Static 或 Mirror 内容的私有回环源，并通过现有 TS1 服务器会话运行时交付已准入通道。配置形式要求已有的 bearer 令牌文件存储，命名一个字面 IP 监听器，并使用规范数字 CIDR 与 TCP 端口的显式默认拒绝允许列表；只有在经签名的本地认证与 TS1 准入之后，它才调用带真实 socket 连接器的 TCP 出口处理程序，且没有 UDP 出口适配器。库形式则要求调用方处理程序与调用方拥有的 bearer 存储。两种形式不能同时使用；配置 `h3` 也不能与 TLS 1.2 兼容模式或 ACME 组合。`serve` 与 `check-config` 会遵循该节，但没有 CLI 的 H3 开关。验证该端点的客户端必须获得显式信任根。宿主没有 watchdog、自动重启或证书热重载；配置 H3 下的静态或镜像 Cover 尚未单独演练。两条通道在默认配置中都未启用。当两条通道同时启用时，普通 HTTP/3 请求得到的是 Cover 内容，而不是 HTTP/2 通道；该通道仍仅支持 HTTP/2。宿主没有内置应用处理程序、Identity、网关、TUN、管理监听器、通用配置热重载、操作系统服务、安装器或管理界面；`check-config` 不绑定监听器，也不联系 CA。
- **V1.ClientHost** 是供 V1.Cli 使用的库，本身不是可执行文件。它把校验后的 ClientConfig 文档转换为计划，要求通过显式解析器接缝提供密钥，并由调用方按节点注入载体工厂与安全闸门，随后驱动真正的 TS1 会话运行时、策略评估与回环 Entry 服务器。它只接受 SOCKS5 CONNECT 或 HTTP/1.1 CONNECT 指向数字 IPv4/IPv6 TCP 目标的请求，并在已连接且被选中的出口上使用 TS1 可靠字节流。打开可靠字节流后，它发送 V1.Exit 的严格数字 TCP 请求并等待两字节状态应答；只有 Success 才把流交回 Entry，其他状态或畸形应答都会失败关闭并重置该流，不会回退到旧出口协议。自定义 DNS 或 Fake-IP、TUN、系统代理、局域网共享等不支持的配置会被拒绝，而不是被忽略；没有直连回退，宿主也不会创建或发现载体。它不支持 DNS、UDP、TUN、系统代理、局域网共享或 HTTP/3。
- **V1.ClientHost.Http2** 是有界客户端宿主与 HTTP/2 载体之间的显式组合辅助库。它为每个计划节点绑定一个自有 HTTPS 的 `HttpLaneCarrierFactory` 与一个显式认证闸门，要求每个节点都有匹配且仍有效的凭据实例，并校验 HTTPS 端点与服务器名称断言。它拒绝 h2c、调用方提供的客户端和回退传输选项。组合过程不做网络 I/O，也不是传输鉴定；每个闸门只在一次连接尝试之前复查凭据是否存在与到期时间，不会终止已建立的连接。
- **V1.H3Client** 是可组合进生产路径的客户端 TS1 载体，以标准 HTTP/3 Datagrams 承载，并实现 ITs1CarrierFactory 与 ITs1CarrierConnection 接缝。其独立 Go 辅助程序使用 quic-go 提供 TLS 1.3、QUIC 版本 1 与 HTTP/3，使用扩展 CONNECT `:protocol ts1` 以及 RFC 9221/9297 数据报。它要求运维提供的 PEM 信任根及主机名校验，不支持平台根回退、0-RTT、会话票据、不安全校验或明文回退。数据包大小由初始 QUIC 数据包大小得出固定的保守上限（默认 1,240 字节），不是路径 MTU 发现；过大的发送会失败而不是被截断。Bearer 令牌由 .NET 通过私有 stdin 交给辅助程序，本地 IPC 使用每次启动的 HMAC 完整性校验，但这不是操作系统边界。部署辅助程序及其路径是运维责任。**V1.ClientHost.H3** 为 ClientHost 出口或宿主将每个计划节点显式组合为一个 H3ClientCarrierFactory 与一个绑定凭据的认证闸门。绑定时不做网络 I/O；闸门在每次连接尝试前检查凭据是否存在及其新鲜度，而 HTTP/3 服务端策略负责已建立通道的准入与复查。CLI 仅在显式指定 `--carrier h3` 时选择它，并要求 `--trust-root` 与运维构建的辅助程序路径；HTTP/2 为默认，配置文件不能选择载体。不声明性能、抗检测或生产鉴定。
- **V1.Exit.Hosting** 通过 `ServerHostOptions.HttpLane` 使用的处理程序接口，把已准入的 HTTP 通道会话接入 V1.Exit 的 `TcpExitService`。它要求调用方提供 `ITcpExitAuthorizer` 与 `ITcpExitConnector`；全部拒绝授权器是显式安全默认值。每次准入调用获得一个单次使用的出口服务，取消跟随通道/会话生命周期。它自身不增加 DNS、UDP、NAT、防火墙、租户隔离或认证。
- **V1.Cli** 是有界前台客户端宿主（`tsubasa`），提供 `check-config`、`run` 与 `help`。`check-config` 校验严格的客户端配置，并在指定 `--check-secrets` 时组合所选的真实客户端宿主进行校验，不打开监听器、不建立连接，也不启动辅助程序。`run` 仅针对数字 IPv4/IPv6 TCP 提供回环 SOCKS5 与 HTTP CONNECT，使用运维提供的环境变量或文件密钥、指向配置 default pool 的唯一终止路由，并通过已配置的 TS1 出口转发。HTTP/2 是默认载体。`--carrier h3` 显式选择通过 HTTP/3 Datagrams 承载的 Go 辅助程序，并要求同时提供 `--trust-root <file>` 与 `--h3-helper <绝对可执行文件路径>`；可选的 `--h3-server-name` 为每个节点设置 SNI 与证书主机名目标。H3 辅助程序不随 CLI 分发。解析凭据后，CLI 在启动辅助程序前从自身环境中清除已解析的密钥环境变量；凭据绝不会经由辅助程序参数、日志或文件传递。`check-config` 与 `run` 都接受可选的 `--trust-root <file>`：至多 1 MiB、含 1–64 个 CERTIFICATE 块的严格 UTF-8 PEM 文件，替换所有已配置节点的平台根；默认载体仍要求 HTTPS、HTTP/2、TLS 1.3，并校验证书有效期与已配置主机名；无效或不可读文件会在查找密钥前以经过脱敏的诊断失败关闭。选择 H3 时不会回退到 HTTP/2。节点按健康但延迟未知处理；没有健康探测、跨节点重试、DNS/域名或 UDP 支持、TUN、系统代理、安装器、服务、ACME 命令或 GUI。本地尚未对真实远端节点执行 `run`。编译后的 CLI 子进程回环测试驱动真正的 `run` 命令，连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据及信任根，并检查监听前拒绝 DNS 配置以及令牌不会被打印；Windows 10 上跳过 TLS 测试。另有一项需显式启用的编译后 CLI HTTP/3 端到端测试，通过真实 Go 辅助程序与边缘，以 TLS 1.3/QUIC 和 TS1 连到回环 TCP 出口；Ubuntu CI 在 3c6db3d 运行了它。
- **V1.Desktop** 与 **V1.Desktop.Core** 是部分 Avalonia 桌面外壳。七个导航视图为 Dashboard、Network、Nodes、Policy、Insights、Tools 与 Settings。只有四个本地切片实际工作：严格的 workspace 配置校验与诊断（输出脱敏 JSON）、只读的本地 TS1 节点快照列表/详情、不持久化令牌的 manifest/config 导入预览、以及不含探针的诊断目录。其余视图为空状态；它不打开运行时连接，不做 TUN 或代理工作，尚未经过交互验证。对 XAML 无障碍元数据与本地化诊断的静态自动检查不等同于视觉、键盘或屏幕阅读器验证。它也不是可打包产品。
- **V1.SystemProxy.Host** 是仅限库使用的应用器，以事务方式处理已校验的 V1.Entry SystemProxyPlan，该方案指定一个带显式端口的数字回环端点。它先记录将变更字段的原值，再执行写入；遇冲突或损坏状态失败关闭，并且只在调用方对确切方案表示同意后通过显式调用恢复或恢复性处理。后端分别编辑当前用户的 Windows Internet Settings、GNOME 用户级设置、调用方选择的某个现有 macOS 网络服务的 web、secure web 与 SOCKS 字段，或提供子进程环境覆盖；失败的恢复会报告其结果状态。限制：没有监听器、宿主或 CLI 接线、自动启动、watchdog、服务、崩溃恢复、系统级设置、WinHTTP、WPAD 或非空 PAC 处理。测试使用注入的存储与执行器，从未使用真实操作系统代理设置。
- **V1.Gateway** 包含局部网关构件：校验 IPv4/IPv6 数据包并将待处理的入站 TS1 可靠 IP 包流（仅 TCP）绑定到注入的数据包接收器，再把应答送回所属流；解析监听器声明；以及仅限 Linux 的 nftables 监听器防火墙方案与执行器，它通过注入的命令运行器操作并检查表归属。它不是载体工厂，也没有完整的路由/NAT 或 TCP 终止；测试使用内存会话与模拟运行器。
- **KernelGateway** 是 Linux 专用转发后端库：能力探测与激活选择，私有路由、防火墙与 sysctl 规划，以及可打开 TUN 并管理私有路由表、规则和 nftables 表的运行时，带产物日志与清理。它未接入 V1.Gateway、V1.ClientHost 或 V1.Session，没有记录在案的特权端到端验证，也不是受支持的宿主。

### 传输核心与载体

- **TsubasaSharp.TS1** 定义会话与流的协议核心：可靠字节流、可靠 IP 包流、不可靠消息、流的建立与接受、窗口、生命周期、ping/pong 以及可选的修复记录。拥塞控制与字节额度归载体所有。它没有套接字、TLS、拥塞控制或宿主。
- **V1.Session** 是与载体无关的运行时，只有两种载体类型：QUIC 上的 HTTP/3，以及 TLS 1.3 上的 HTTP/2。它选择已注册且健康的工厂，先认证，并且只接受具备生产可用安全证据的载体。替换连接总是新建 TS1 会话，不转移流状态。**V1.HttpLane.Hosting** 提供 HTTP/2 通道适配器与载体工厂。没有 HTTP/3 载体工厂注册到 V1.Session；可选 ServerHost H3 路径把已准入的通道封装为 `ITs1CarrierConnection`，并直接使用现有 `Ts1ServerSession` 运行时。H3Bridge 仍是回环桥，不是 V1.Session 载体。
- **V1.HttpLane** 为 TS1 数据包帧提供 HTTP/2 通道，默认强制 TLS 1.3。**V1.HttpLane.Hosting** 把该通道接入 V1.Session：`HttpLaneSessionServer` 接纳服务端通道，`HttpLaneCarrierFactory` 创建 HTTP/2 客户端载体。其自有的 HTTPS 客户端要求 HTTP/2、TLS 1.3 与平台证书校验；由调用方提供的客户端或回环 h2c 不具备这些证据，会被生产闸门拒绝。服务端会复查每条通道绑定的 bearer 凭据：内置 Auth 存储对本地已提交的失效发出通知，每条通道还按有界间隔（默认一秒，可配置为 50 毫秒至五分钟，且不晚于到期时间）轮询有效状态，失效时以 `TokenInvalidated` 强制关闭；宿主适配器将其映射为致命的 `AuthenticationFailed`。不发出通知的自定义存储和跨进程变更在轮询间隔内收敛。HTTP/2 通道客户端只有在响应与本地请求体的帧序列都干净完成时才报告 `Completed`：有效响应帧之后，如果本地请求体尚未完成便遇到响应 EOF，则会报告 `TransportError`（`IOException`），而不是已完成的通道，因此某些 HTTP/2 栈用来表示服务端重置或强制失效的提前 EOF 不会被误判为优雅完成。双方都确实干净结束后，远端恶意或中止关闭带来的后续零字节 EOF 在本层不可区分，取决于 HTTP 栈是否报告重置。由于所记录的 Windows 10 主机缺少 TLS 1.3，本地适配器测试使用回环 h2c 或 TLS 1.2 组合。3c6db3d 的 CI 在 push 与 pull-request 两条工作流中全部五个任务均通过，包括 Ubuntu 为可选 ServerHost 通道运行的有界真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试，以及编译后的 CLI 子进程测试；两项隐私闸门也通过。Ubuntu HTTP/3 客户端集成任务运行了真实 Go 辅助程序、Go 边缘与 .NET 回环 HTTP/3 客户端，以及编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试。没有连接池、丢包、公平性、长时间运行或生产鉴定证据。
- **V1.Edge.H3** 是独立的 Go 边车，在同一 UDP 套接字上结合 HTTP/3 反向代理与经认证的 TS1 数据报通道，接到回环 .NET 桥 **V1.H3Bridge**。其回环两跳使用每次启动的 256 位 HMAC 密钥：边缘在发送 bearer 令牌前先向 .NET introspection 端点证明自身，并通过 HMAC 握手与一次性能力令牌认证每个 fabric OPEN。h2c introspection 与 fabric 链路虽经认证但未加密，也不是操作系统进程隔离。准入后，Go 边缘通过同一端点的经签名轮询复查每个活动的已验证 subject/token 组（默认一秒，可配置为 50 毫秒至五分钟），且不签发新的能力令牌。令牌特定的拒绝会关闭该组的通道；其他 introspection 传输或协议失败会关闭全部活动组。检测基于轮询，并非即时，也不增加逐数据报认证。V1.ServerHost 可通过严格可选的 ServerConfig h3 节或 ServerHostOptions.H3 显式选择启用，在一个已配置的 UDP 端口上管理真实 Go 子进程，使用已接受的 TLS 1.3 证书快照、只提供 Welcome、Static 或 Mirror 内容的私有源、经认证的回环链路，以及现有 TS1 服务器会话运行时来处理调用方提供的处理程序。该路径上的边缘声明标准 HTTP/3 与 ALPN h3，并禁用 0-RTT。默认测试用合成回环探针驱动真正的宿主组合，可选本地脚本则用 quic-go 客户端驱动真实 Go 子进程；两者都不是生产鉴定。该组合不由默认配置或 CLI 启用，没有 watchdog、自动重启或证书热重载。H3Bridge 仍是回环传输接缝而非 V1.Session 载体，V1.Session 也没有 QUIC 上 HTTP/3 的载体工厂。
- 加密传输应当证明 TLS 1.3、已完成认证且未使用 0-RTT。多数已记录的 HTTP 通道、HTTP/2 宿主与 Cover 测试使用回环明文或 TLS 1.2；Ubuntu CI 上真实宿主的有界 TLS 1.3 HTTP/2 测试是例外。这些测试是开发证据，不是端到端生产路径；参见[安全模型](security.md)。

### 边缘、身份与诊断

- **V1.Cover** 是 HTTPS Kestrel 监听器库：内置自包含欢迎站点、静态文件或单个源站的只读镜像。证书来源可以是手动文件、显式启用的仅开发用自签名，或证书来源接缝。其回环管理监听器在路由前校验 `Host` 与任何 `Origin` 是否匹配所绑定的回环权威；它仍是匿名的纯 HTTP，不是认证。V1.ServerHost 用有界配置加载器封装它，并通过 Cover 的证书来源接入 ACME 签发的证书；Cover 自身没有宿主、CLI 或证书签发。
- **V1.Auth** 实现不透明 Bearer 令牌生命周期、Cover 前门集成与传输守卫。当 ServerHost 启用配置或库 HTTP/2 通道时，它用于 bearer 准入与活动通道复查；其 `BearerTokenService` 通过调用方存储，为可选 H3 边车的 H3Bridge introspection 路径提供经签名活动令牌检查。**V1.Identity** 定义 P-256 节点/成员密钥、邀请、成员日志与分享授权闸门，未接入 ServerHost。**ACME** 是带托管辅助的实验性证书签发客户端。ServerHost 通过显式 ACME 配置与类型化生命周期 API 组合它：经密钥边界导入账户密钥、持久订单/续期状态与租约、HTTP-01 与手动 DNS-01（包括跨宿主实例续接）、已配置的 TLS-ALPN-01 响应器、通过真实提供方适配器的 Cloudflare DNS-01、已存证书采用、带失败退避的后台续期，以及经 Cover 的重载/回滚。测试使用隔离模拟服务与本地 Pebble CA：Cloudflare DNS-01 使用伪 HTTPS 提供方端点和本地模拟 DNS，不是真实凭据或实时 DNS。没有公共 CA、实时 DNS、真实 Cloudflare API 或节点验证的记录。ACME 没有 CLI；文件租约是本地的，不是分布式，且没有 TTL/心跳，存储密钥依赖操作系统权限。
- **V1.Diagnostics** 使用注入的探针编排诊断定义、审查证据（含泄漏防护策略）并生成脱敏报告。它不附带探针或修复执行器；没有宿主提供的探针时，检查结果为不可用。
- **V1.Diagnostics.Host** 是面向三种宿主探针的显式库适配器。无参数调用 `HostProbeRegistration.Create()` 只注册 `config.rules-snapshot`，它校验内嵌内置 RuleSets 目录及公开元数据；提供选项时最多增加一个 `net.tcp-tls` 探针（一个显式主机名和端口，仅公共单播地址，真实证书校验 TLS 握手，不发送应用数据）与一个 `net.local-proxy` 探针（一个显式回环端点，应答有界 SOCKS5 greeting 或 HTTP OPTIONS）。25 项目录检查中的其余 22 项仍为 `Unavailable`；不会自动运行，适配器也不执行修复或系统更改。`HostProbeRegistration.CreateRegistry()` 只加入该注册拥有的探针。正向 TLS 1.3 探针测试在 Linux 上运行，并在尚未验证正向握手的 Windows 测试宿主上跳过。该适配器尚未接入其他宿主或 CLI。


## 尚未连接的部分

- 没有完整或可打包的宿主。ServerHost 默认提供 HTTPS Cover；其可选的配置 HTTP 通道提供内置 TCP 出口处理程序与允许列表，库 HTTP 通道可使用调用方处理程序，需显式启用的配置或库 H3 选项运行显式托管的 Go HTTP/3 边车；它也具有宿主拥有的 ACME 生命周期。它没有内置的通用应用处理程序、Identity、网关或 TUN。ClientHost 是有界 V1.Cli 背后的库，依赖调用方注入的载体与已编译的策略快照，而 V1.Desktop 只暴露相互独立的本地切片。回环端到端测试组合 ClientHost、ServerHost 的可选通道、V1.Exit.Hosting 与 TcpExitService；这不是生产服务。V1.Policy.Entry 对已编译的 Policy 快照评估真实 V1.Entry 请求，但没有接入 ClientHost 或 CLI，且下游接缝不携带其选中的出口。没有宿主组合 TUN 捕获路径、全系统 DNS 执行、经 V1.SystemProxy.Host 的系统代理应用、V1.Dns.Host、V1.Diagnostics.Host、V1.Relay、网关组件，或 Policy/RuleSets.Update 接线。V1.H3Client 与 V1.ClientHost.H3 是显式库组合；CLI 仅在显式指定 `--carrier h3` 时选择 H3 载体，配置文件不能选择载体；ClientHost 与 Entry 在显式组合具备 UDP 能力的服务时会通过 SOCKS5 UDP ASSOCIATE 使用 UdpExitService；它未接入宿主。独立的 V1.Tun Linux 路由适配器与 Windows Wintun 设备未接入宿主、网关或组合数据包路径。也没有管理界面、服务监管器、安装器、更新器、遥测导出或打包发布。
- 经生产验证的 TLS 1.3 HTTP/2 载体路径、经生产鉴定的 HTTP/3 QUIC 路径、完整组合宿主、宿主侧诊断探针、更多平台适配器以及生产验证仍属计划。三种诊断探针只通过 V1.Diagnostics.Host 存在，其余目录仍无探针。有界、可选的 H3 边车组合不是生产鉴定。这些是计划，不是已交付能力；参见[项目状态](status.md)。

## 设计原则

- **失败关闭。** 未加载策略快照或没有合格出口时失败关闭，不会静默改为直连。ClientHost 会拒绝不支持的配置，也没有直连回退。不可用或不符合安全要求的载体不会被选中。
- **在边界注入 I/O。** 决策与解析组件为内存内运行，不做网络 I/O。有界宿主执行显式配置加载、监听器与（对 ClientHost 而言）TS1 流建立；网关组件接受注入的数据包接收器或命令运行器。完整宿主仍负责组合、套接字、时钟、平台修改与执行，而目前没有完整宿主。
- **不隐式支持旧设计。** 没有旧协议回退、旧配置导入或兼容开关。 3c6db3d 的 CI 已通过，涵盖 SOCKS5 UDP 出口集成与共享会话按流类型路由。


这些 CI 结果来自 3c6db3d。本次更新时 aeee1d5 的 CI 仍在运行，因此未宣称其成功。
