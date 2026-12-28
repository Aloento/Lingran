# 架构

[English](../en/architecture.md) · **简体中文** · [文档索引](index.md)

> 本页描述计划中的设计以及现有模块的边界。它不是一个可工作的端到端系统的描述：目前没有完整的端到端宿主。

## 计划中的总体形态

v1 的方向是一套面向会话的传输基础，用于在本地入口与远端端点之间承载应用流量。在设想的产品中，各部分大致按以下方式衔接。图中的标注指出目前存在的有限切片；其余连接仍然**未接线**。

```text
 应用 / 被捕获的数据包
        │
        ├─ 支持代理的客户端 ──► V1.Entry（SOCKS5、HTTP CONNECT）   [ClientHost 中仅回环 TCP 部分]
        └─ 被捕获的流量     ──► V1.SplitTun 捕获计划 + V1.Tun Linux 适配器   [未接线]
        │                                    │
        │                       DNS（V1.Dns）与策略（V1.Policy、V1.RuleSets）
        │                                    │
        └─────────────────────► V1.Session 中的 TsubasaSharp.TS1 会话
                                     ├─ HTTP/2 通道：V1.HttpLane.Hosting + V1.HttpLane   [适配器已存在]
                                     └─ HTTP/3 通道：V1.Edge.H3 + V1.H3Bridge   [未接线]
                                           │
                                           ▼
                                        远端端点
```

在面向公众的一侧，Cover 提供 HTTPS 监听器，有界的 V1.ServerHost 可执行文件根据 V1.Config 提供 Cover。ServerHost 可通过显式服务器配置与类型化宿主生命周期 API 管理选择启用的 ACME 证书签发与续期，包括持久订单/续期状态与租约、HTTP-01 与手动 DNS-01 流程、已存证书采用，以及经 Cover 的证书重载与回滚。.NET 调用方还可通过库选项在同一 HTTPS 监听器上启用经认证的 TS1 HTTP/2 通道，提供处理程序与 bearer 令牌存储；V1.HttpLane.Hosting 与 V1.Auth 提供这条路径。该通道选项默认关闭，不出现在 ServerConfig 或 CLI 中。Identity、网关与 TUN 组件仍未接线，也没有服务把这些功能组合在一起。Nodes 提供节点、凭据与订阅数据。配置契约 **V1.Config** 由下述有界宿主与客户端命令行加载；网关组件仍在任何组合宿主之外。

在出口侧，**V1.Exit** 定义版本 1 的数字 TCP 出口请求/应答协议，承载于 TS1 可靠字节流之上。**V1.ClientHost** 发送该请求，只在收到 Success 应答后才把流交回本地入口。**V1.Exit.Hosting** 在调用方提供授权器与连接器时，把已准入的 HTTP 通道会话接入该服务。**V1.Cli** 是有界的前台客户端可执行程序，**V1.Desktop** 是局部 Avalonia 外壳，**V1.ClientHost.Http2** 为每个节点显式组合 HTTP/2 通道载体及其认证闸门。回环端到端测试组合 ClientHost、ServerHost 的可选通道、V1.Exit.Hosting 与 TcpExitService；不存在完整的可打包宿主。

## 当前边界

### 本地入口与流量捕获

- **V1.Entry** 默认在回环上接受 SOCKS5 CONNECT、SOCKS5 UDP ASSOCIATE 与严格的 HTTP/1.1 CONNECT，把它们转换为类型化的 Flow 请求并交给注入的 dispatcher。它自身不做 DNS 查询、出站连接、策略处理或回退。局域网接入需要显式选项与凭据校验器。系统代理支持仅限为回环端点计算方案。有界的 V1.ClientHost 切片只使用 Entry 的回环 TCP CONNECT 流。
- **V1.SplitTun** 是捕获规划与平台无关的事务核心：捕获前缀、保护排除项、Fake-IP 覆盖、后端接缝与事务状态。它本身不打开 TUN 设备、不修改路由或 DNS、不检查或搬运数据包；其捕获与保护决策保持权威。
- **V1.Tun** 是该设计中仅限 Linux 的原生 TUN 后端库。其 `/dev/net/tun` 设备具有严格边界：每次操作只处理一个完整的 IPv4/IPv6 数据包，不支持多包批次或分片重组。Linux 适配器落实 SplitTun 平台方案：执行碰撞检查，仅修改其拥有的链路 MTU/状态、显式宿主地址、专用捕获表与策略规则，用参数向量调用绝对 `ip` 路径而不经过 shell 或 `sudo`，并记录带所有权检查的回滚/恢复事务。限制：它是库，不是守护进程；不处理 DNS、Fake-IP、策略、代理或远端转发。没有 Windows/macOS 后端（其他系统抛出 `PlatformNotSupportedException`；不支持 Wintun、WFP 或 utun）。它未接入 ClientHost、ServerHost 或组合数据包路径。其内存事务日志不具备崩溃持久性；非持久链路在关闭或退出时消失，而策略规则可能保留。后端不会重建已消失的链路：链路缺失是未解决的回滚状态。持久存储、单一串行所有者和传输流量前的恢复仍是部署要求。已记录的普通测试使用注入的原生调用与模拟 `ip` 运行器（90 通过，1 个需显式启用的 Linux 真实内核测试被跳过）；此处未进行真实内核验证。

### 命名、规则与决策

- **V1.Dns** 提供加密 DNS 客户端构件（DoH POST、DoT）、bootstrap、按池缓存、Fake-IP 映射与回环 UDP/TCP DNS 监听器。它不是操作系统解析器、DNSSEC 验证器或强制执行机制。
- **V1.RuleSets** 编译并匹配自己的暂定规则集配置档；**V1.Policy** 将流事实评估为决策（Direct、Block、Reject、Dns、Route）并选择出口。策略引擎不分配 DNS 答案，也不探测健康状态。有界的 ClientHost 在打开回环代理 TS1 流之前会查询已编译的策略快照；它只接受数字 TCP 目标，不提供一般性的宿主级执行。
- **V1.Policy.RuleSets** 是内存内适配器，将 Policy 的规则集接缝接到内嵌内置目录或调用方提供的 v5 资产。**V1.RuleSets.Builtin** 内嵌固定的 16 集规范数据包，并在使用前校验并编译每一集；它只提供资产。**V1.RuleSets.Update** 是纯数据更新库：校验全部 16 集，以原子方式切换数据包，并保留上一份或内置数据包以供回滚。它只使用 HTTPS，支持可选的固定 P-256 签名（否则仅由 TLS 保证传输，不是发布者认证），且没有真实 feed、密钥或后台调度器。这三个模块均未接入 ServerHost 或 ClientHost。
- **V1.Nodes** 定义节点清单、凭据与配置文档，一次性订阅读取、带校验和的本地快照和分享 URI。它没有调度器、运行时切换或宿主集成。
- 没有完整宿主把这些决策用于一般流量处理：ClientHost 路径只有一个有界 TCP 切片，而且它不做 DNS 解析。

### 配置、有界宿主与网关基础

- **V1.Config** 定义带版本的服务器与客户端配置契约：严格解析并校验第 1 版 schema、确定性序列化、脱敏输出，以及纯本地数据的路径规划。该库自身不进行文件、密钥、证书、网络或监听操作；其有界宿主使用方见下。
- **V1.ServerHost** 是带 `serve` 与 `check-config` 命令的可执行切片。它加载显式 `ServerConfig`，应用证书与密钥解析器策略，并运行真正的 Kestrel HTTPS Cover 监听器（欢迎、静态或镜像）。手动 PEM/PFX 证书文件需要显式选择启用，自签名证书需要确认风险，默认使用 TLS 1.3。显式 ACME 配置会启用宿主拥有的生命周期：通过现有密钥边界导入账户密钥、持久订单/续期状态与租约、HTTP-01 与手动 DNS-01 流程、已存证书采用、续期检查，以及经 Cover 的证书重载/回滚；Cloudflare DNS-01 与 TLS-ALPN-01 的宿主接线尚未测试，ACME 没有 CLI 命令，签发仅使用模拟 CA 与本地 Pebble CA 验证过。.NET 调用方还可以设置仅限库使用的 `ServerHostOptions.HttpLane`，提供处理程序与调用方拥有的 `IBearerTokenStore`；这会通过 Cover 预处理器增加一条经认证、仅限 TLS 1.3 的 HTTP/2 TS1 通道，并自动复查活动通道的凭据。该通道选项不出现在 ServerConfig 或 CLI 中。宿主没有内置应用处理程序、Identity、网关、TUN、管理监听器、通用配置热重载、操作系统服务、安装器或管理界面；`check-config` 不绑定监听器，也不联系 CA。
- **V1.ClientHost** 是供 V1.Cli 使用的库，本身不是可执行文件。它把校验后的 ClientConfig 文档转换为计划，要求通过显式解析器接缝提供密钥，并由调用方按节点注入载体工厂与安全闸门，随后驱动真正的 TS1 会话运行时、策略评估与回环 Entry 服务器。它只接受 SOCKS5 CONNECT 或 HTTP/1.1 CONNECT 指向数字 IPv4/IPv6 TCP 目标的请求，并在已连接且被选中的出口上使用 TS1 可靠字节流。打开可靠字节流后，它发送 V1.Exit 的严格数字 TCP 请求并等待两字节状态应答；只有 Success 才把流交回 Entry，其他状态或畸形应答都会失败关闭并重置该流，不会回退到旧出口协议。自定义 DNS 或 Fake-IP、TUN、系统代理、局域网共享等不支持的配置会被拒绝，而不是被忽略；没有直连回退，宿主也不会创建或发现载体。它不支持 DNS、UDP、TUN、系统代理、局域网共享或 HTTP/3。
- **V1.ClientHost.Http2** 是有界客户端宿主与 HTTP/2 载体之间的显式组合辅助库。它为每个计划节点绑定一个自有 HTTPS 的 `HttpLaneCarrierFactory` 与一个显式认证闸门，要求每个节点都有匹配且仍有效的凭据实例，并校验 HTTPS 端点与服务器名称断言。它拒绝 h2c、调用方提供的客户端和回退传输选项。组合过程不做网络 I/O，也不是传输鉴定；每个闸门只在一次连接尝试之前复查凭据是否存在与到期时间，不会终止已建立的连接。
- **V1.Exit.Hosting** 通过 `ServerHostOptions.HttpLane` 使用的处理程序接口，把已准入的 HTTP 通道会话接入 V1.Exit 的 `TcpExitService`。它要求调用方提供 `ITcpExitAuthorizer` 与 `ITcpExitConnector`；全部拒绝授权器是显式安全默认值。每次准入调用获得一个单次使用的出口服务，取消跟随通道/会话生命周期。它自身不增加 DNS、UDP、NAT、防火墙、租户隔离或认证。
- **V1.Cli** 是有界前台客户端宿主（`tsubasa`），提供 `check-config`、`run` 与 `help`。`check-config` 校验严格的客户端配置，并可组合真正的 HTTP/2 客户端组合来检查密钥，不打开监听器。`run` 仅针对数字 IPv4/IPv6 TCP 提供回环 SOCKS5 与 HTTP CONNECT，使用运维提供的环境变量或文件密钥、指向配置 default pool 的唯一终止路由，并通过真正的 HTTP/2 客户端连接到已配置 TS1 出口。`check-config` 与 `run` 都接受可选的 `--trust-root <file>`：至多 1 MiB、含 1–64 个 CERTIFICATE 块的严格 UTF-8 PEM 文件，替换所有已配置节点的平台根，但仍强制 HTTPS、HTTP/2、TLS 1.3、证书有效期与已配置主机名校验；无效或不可读文件会在查找密钥前以经过脱敏的诊断失败关闭。节点按健康但延迟未知处理；没有健康探测、跨节点重试、DNS/域名或 UDP 支持、TUN、系统代理、安装器、服务、ACME 命令或 GUI。本地尚未对真实远端节点执行 `run`。编译后的 CLI 子进程回环测试驱动真正的 `run` 命令，连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据及信任根，并检查监听前拒绝 DNS 配置以及令牌不会被打印；Windows 10 上跳过 TLS 测试。
- **V1.Desktop** 与 **V1.Desktop.Core** 是部分 Avalonia 桌面外壳。七个导航视图为 Dashboard、Network、Nodes、Policy、Insights、Tools 与 Settings。只有四个本地切片实际工作：严格的 workspace 配置校验与诊断（输出脱敏 JSON）、只读的本地 TS1 节点快照列表/详情、不持久化令牌的 manifest/config 导入预览、以及不含探针的诊断目录。其余视图为空状态；它不打开运行时连接，不做 TUN 或代理工作，尚未经过交互验证。对 XAML 无障碍元数据与本地化诊断的静态自动检查不等同于视觉、键盘或屏幕阅读器验证。它也不是可打包产品。
- **V1.Gateway** 包含局部网关构件：校验 IPv4/IPv6 数据包并将待处理的入站 TS1 可靠 IP 包流（仅 TCP）绑定到注入的数据包接收器，再把应答送回所属流；解析监听器声明；以及仅限 Linux 的 nftables 监听器防火墙方案与执行器，它通过注入的命令运行器操作并检查表归属。它不是载体工厂，也没有完整的路由/NAT 或 TCP 终止；测试使用内存会话与模拟运行器。
- **KernelGateway** 是 Linux 专用转发后端库：能力探测与激活选择，私有路由、防火墙与 sysctl 规划，以及可打开 TUN 并管理私有路由表、规则和 nftables 表的运行时，带产物日志与清理。它未接入 V1.Gateway、V1.ClientHost 或 V1.Session，没有记录在案的特权端到端验证，也不是受支持的宿主。

### 传输核心与载体

- **TsubasaSharp.TS1** 定义会话与流的协议核心：可靠字节流、可靠 IP 包流、不可靠消息、流的建立与接受、窗口、生命周期、ping/pong 以及可选的修复记录。拥塞控制与字节额度归载体所有。它没有套接字、TLS、拥塞控制或宿主。
- **V1.Session** 是与载体无关的运行时，只有两种载体类型：QUIC 上的 HTTP/3，以及 TLS 1.3 上的 HTTP/2。它选择已注册且健康的工厂，先认证，并且只接受具备生产可用安全证据的载体。替换连接总是新建 TS1 会话，不转移流状态。**V1.HttpLane.Hosting** 提供 HTTP/2 通道适配器与载体工厂；没有任何 HTTP/3 适配器接线，H3Bridge 也不是 Session 载体。
- **V1.HttpLane** 为 TS1 数据包帧提供 HTTP/2 通道，默认强制 TLS 1.3。**V1.HttpLane.Hosting** 把该通道接入 V1.Session：`HttpLaneSessionServer` 接纳服务端通道，`HttpLaneCarrierFactory` 创建 HTTP/2 客户端载体。其自有的 HTTPS 客户端要求 HTTP/2、TLS 1.3 与平台证书校验；由调用方提供的客户端或回环 h2c 不具备这些证据，会被生产闸门拒绝。服务端会复查每条通道绑定的 bearer 凭据：内置 Auth 存储对本地已提交的失效发出通知，每条通道还按有界间隔（默认一秒，可配置为 50 毫秒至五分钟，且不晚于到期时间）轮询有效状态，失效时以 `TokenInvalidated` 强制关闭；宿主适配器将其映射为致命的 `AuthenticationFailed`。不发出通知的自定义存储和跨进程变更在轮询间隔内收敛。由于所记录的 Windows 10 主机缺少 TLS 1.3，本地适配器测试使用回环 h2c 或 TLS 1.2 组合。CI 在 597a14f 的所有工作流任务均已通过，包括 Ubuntu 为可选 ServerHost 通道运行的有界真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试，以及三项编译后的 CLI 子进程端到端测试。没有连接池、丢包、公平性、长时间运行或生产鉴定证据。
- **V1.Edge.H3** 是独立的 Go 边缘进程，在同一 UDP 套接字上结合 HTTP/3 反向代理与经认证的 TS1 数据报通道，接到回环桥 **V1.H3Bridge**。其回环两跳使用每次启动的 256 位 HMAC 密钥：边缘在发送 bearer 令牌前先向 .NET introspection 端点证明自身，并通过 HMAC 握手与一次性能力令牌认证每个 fabric OPEN。h2c introspection 与 fabric 链路虽经认证但未加密，也不是操作系统进程隔离。准入后，Go 边缘通过同一端点的经签名轮询复查每个活动的已验证 subject/token 组（默认一秒，可配置为 50 毫秒至五分钟），且不签发新的能力令牌。令牌特定的拒绝会关闭该组的通道；其他 introspection 传输或协议失败会关闭全部活动组。检测基于轮询，并非即时，也不增加逐数据报认证。已记录的本地 .NET 到 quic-go 集成检查使用仅测试用的宿主组合；H3Bridge 仍是回环传输接缝而非 V1.Session 载体，Session 运行时也没有 QUIC 上 HTTP/3 的载体类型。
- 加密传输应当证明 TLS 1.3、已完成认证且未使用 0-RTT。多数已记录的 HTTP 通道、HTTP/2 宿主与 Cover 测试使用回环明文或 TLS 1.2；Ubuntu CI 上真实宿主的有界 TLS 1.3 HTTP/2 测试是例外。这些测试是开发证据，不是端到端生产路径；参见[安全模型](security.md)。

### 边缘、身份与诊断

- **V1.Cover** 是 HTTPS Kestrel 监听器库：内置自包含欢迎站点、静态文件或单个源站的只读镜像。证书来源可以是手动文件、显式启用的仅开发用自签名，或证书来源接缝。其回环管理监听器在路由前校验 `Host` 与任何 `Origin` 是否匹配所绑定的回环权威；它仍是匿名的纯 HTTP，不是认证。V1.ServerHost 用有界配置加载器封装它，并通过 Cover 的证书来源接入 ACME 签发的证书；Cover 自身没有宿主、CLI 或证书签发。
- **V1.Auth** 实现不透明 Bearer 令牌生命周期、Cover 前门集成与传输守卫。只有当 ServerHost 启用可选 HTTP/2 通道时，它才用于 bearer 准入与活动通道复查。**V1.Identity** 定义 P-256 节点/成员密钥、邀请、成员日志与分享授权闸门，未接入 ServerHost。**ACME** 是带托管辅助的实验性证书签发客户端。ServerHost 通过显式 ACME 配置与类型化生命周期 API 组合它：经密钥边界导入账户密钥、持久订单/续期状态与租约、HTTP-01 与手动 DNS-01、已存证书采用，以及续期和经 Cover 的重载/回滚。Cloudflare DNS-01 与 TLS-ALPN-01 的宿主接线尚未测试；签发仅使用模拟 CA 与本地 Pebble CA 测试过，未使用公共 CA 或实时 DNS。
- **V1.Diagnostics** 使用注入的探针编排诊断定义、审查证据（含泄漏防护策略）并生成脱敏报告。它不附带探针或修复执行器；没有宿主提供的探针时，检查结果为不可用。

## 尚未连接的部分

- 没有完整或可打包的宿主。ServerHost 默认提供 HTTPS Cover，可选择启用处理程序由调用方提供的 HTTP/2 TS1 通道，并拥有宿主拥有的 ACME 生命周期；它没有内置处理程序、Identity、网关或 TUN。ClientHost 是有界 V1.Cli 背后的库，依赖调用方注入的载体与已编译的策略快照，而 V1.Desktop 只暴露相互独立的本地切片。回环端到端测试组合 ClientHost、ServerHost 的可选通道、V1.Exit.Hosting 与 TcpExitService；这不是生产服务。没有宿主组合 Go HTTP/3 边缘、TUN 捕获路径、全系统 DNS 执行、系统代理应用、网关组件，或 Policy/RuleSets.Update 接线。独立的 V1.Tun Linux 后端未接入宿主、网关或组合数据包路径。也没有管理界面、服务监管器、安装器、更新器、遥测导出或打包发布。
- 经生产验证的 TLS 1.3 HTTP/2 载体路径、经 Go 边缘与 H3Bridge 的 HTTP/3 QUIC 路径、完整组合宿主、宿主侧诊断探针、更多平台适配器以及生产验证仍属计划。这些是计划，不是已交付能力；参见[项目状态](status.md)。

## 设计原则

- **失败关闭。** 未加载策略快照或没有合格出口时失败关闭，不会静默改为直连。ClientHost 会拒绝不支持的配置，也没有直连回退。不可用或不符合安全要求的载体不会被选中。
- **在边界注入 I/O。** 决策与解析组件为内存内运行，不做网络 I/O。有界宿主执行显式配置加载、监听器与（对 ClientHost 而言）TS1 流建立；网关组件接受注入的数据包接收器或命令运行器。完整宿主仍负责组合、套接字、时钟、平台修改与执行，而目前没有完整宿主。
- **不隐式支持旧设计。** 没有旧协议回退、旧配置导入或兼容开关。
