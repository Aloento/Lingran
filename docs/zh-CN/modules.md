# 模块参考

[English](../en/modules.md) · **简体中文** · [文档索引](index.md)

> 以下内容全部是开发中的库、原型、工具或有界宿主切片，不是可安装产品；依赖任何描述前，请先阅读[项目状态](status.md)。

.NET 解决方案 `TsubasaSharp.slnx`（以及项目列表相同的 `TsubasaSharp.Core.slnf`）包含 44 个源代码项目和 41 个测试项目（共 85 个）：v1 模块、有界宿主、共享支撑库及其测试。Go 模块 V1.Edge.H3 单独维护，不属于 .NET 解决方案。

## 协议核心与会话运行时

**TsubasaSharp.TS1** — 树内的 TS1 会话与流协议核心及状态机。三类流：可靠字节流、可靠 IP 包流、不可靠消息。它定义包与记录帧、流的打开/接受/拒绝/结束/重置、流控窗口、ping/pong、报告及可选修复记录，以及有界状态和超时。不含套接字、传输、TLS、拥塞控制或宿主：字节额度由载体负责。本树没有完整的用户态可靠传输、没有拥塞控制实现、没有套接字/TUN 接线，也没有外部互操作验证。

**TsubasaSharp.V1.Session** — 与载体无关的会话运行时：状态、工厂注册、健康检查、认证闸门、候选偏好、重连/退避以及切换上限。只有两种载体类型：QUIC 上的 HTTP/3，以及 TLS 1.3 上的 HTTP/2。服务端会话只接受同时满足 TLS 1.3、已认证且未使用 0-RTT 的安全证据。替换总是新建 TS1 会话，不携带流状态。范围限制：接口、注册表与编排。没有生产级载体通过验证。**TsubasaSharp.V1.HttpLane.Hosting** 提供 HTTP/2 通道载体工厂与服务端适配器；没有 HTTP/3 载体适配器接线，H3Bridge 不是 Session 载体，运行时自身不做握手。

## 配置与网关基础

**[TsubasaSharp.V1.Config](../../src/TsubasaSharp.V1.Config/README.md)** — 带版本的服务器与客户端配置契约，由 V1.ServerHost、V1.ClientHost 以及有界 V1.Cli 与 V1.Desktop.Core 客户端使用。严格解析并校验第 1 版文档、确定性序列化、脱敏输出、类型化密钥引用及纯本地数据路径规划。限制：该库自身不做文件 I/O、密钥解析、证书加载、网络或监听操作、TUN 或系统代理修改；校验不是执行。许多合法契约设置仍不受有界宿主支持或被其拒绝，没有一般性宿主使用整份契约。

**[TsubasaSharp.V1.ServerHost](../../src/TsubasaSharp.V1.ServerHost/README.md)** — 带 `serve` 与 `check-config` 命令的可执行有界宿主切片。它把显式、严格校验的 ServerConfig 转换为真正的 Kestrel HTTPS Cover 监听器（欢迎、静态或镜像），并应用证书材料策略与密钥解析器接缝。手动 PEM/PFX 文件需要显式选择启用，自签名证书需要确认风险，默认使用 TLS 1.3。仅限库使用的 `ServerHostOptions.HttpLane` 可通过 Cover 预处理器，在同一监听器上选择启用经认证的 TS1 HTTP/2 通道，处理程序由调用方提供，bearer 令牌存储归调用方所有。显式 ACME 配置驱动宿主拥有的证书生命周期：导入账户密钥、持久订单/续期状态与租约、HTTP-01 与手动 DNS-01、已存证书采用、续期检查及经 Cover 的证书重载/回滚；Cloudflare DNS-01 与 TLS-ALPN-01 的宿主接线尚未测试，ACME 没有 CLI 命令。限制：默认与 CLI 路径仍仅有 Cover；该可选通道仅为此通道使用 Auth，复查其绑定凭据，拒绝 TLS 1.2 与 h2c，要求应用处理程序。ACME 仅使用模拟 CA 与本地 Pebble CA 测试过，未使用公共 CA 或实时 DNS。宿主没有内置应用处理程序、Identity、网关、TUN、管理监听器、通用配置热重载、操作系统服务、安装器或管理界面。`check-config` 不绑定监听器，也不联系 CA。测试使用回环；本地 Windows 10 因 Schannel 缺少 TLS 1.3 会跳过这些测试，而 CI 在 597a14f 的所有工作流任务均已通过，包括 Ubuntu 为可选通道运行的真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试及三项编译后的 CLI 子进程端到端测试。

**TsubasaSharp.V1.ClientHost** — 供有界 V1.Cli 使用的库形态宿主切片；本身不是可执行文件。它把校验后的 ClientConfig 转换为计划，要求调用方显式提供密钥，并按节点注入载体工厂与安全闸门，随后驱动真正的 TS1 会话运行时、策略评估与回环 Entry 服务器。它只处理指向数字 IPv4/IPv6 TCP 目标的 SOCKS5 CONNECT 或 HTTP/1.1 CONNECT，并在已连接且被选中的出口上打开 TS1 可靠字节流。流建立后，它发送 V1.Exit 的严格数字 TCP 请求并等待两字节状态应答；只有 Success 才把流交回 Entry，非成功或畸形应答都会重置该流，且不会回退到旧出口协议。限制：自定义 DNS/Fake-IP、TUN、系统代理与局域网共享会被拒绝，而不是被忽略；不支持 DNS 查询、UDP、HTTP/3、TUN、系统代理或局域网共享；没有自带载体、直连回退或路由发现；有界 V1.Cli 会组合它，回环端到端测试还把它与 ServerHost 的可选 HTTP/2 通道组合。集成测试使用仅测试用载体注入，不是生产级传输验证。

**[TsubasaSharp.V1.ClientHost.Http2](../../src/TsubasaSharp.V1.ClientHost.Http2/README.md)** — 针对现有 ClientHost 与 HTTP/2 通道载体的显式组合辅助库。它为每个计划节点恰好绑定一个自有 HTTPS 的 `HttpLaneCarrierFactory` 与一个显式认证闸门，要求每个节点都有匹配且仍有效的凭据实例，并校验 HTTPS 端点与服务器名称断言。它拒绝 h2c、调用方提供的客户端和回退传输选项。限制：组合不做网络 I/O，也不是载体鉴定；每个闸门只在连接尝试前复查凭据是否存在及其到期时间，不会终止已建立的连接。
**[TsubasaSharp.V1.Exit.Hosting](../../src/TsubasaSharp.V1.Exit.Hosting/README.md)** — 通过 ServerHostOptions.HttpLane 所用的处理程序接口，把已准入的 HTTP 通道会话接入 V1.Exit 的 TcpExitService。它要求调用方提供 ITcpExitAuthorizer 与 ITcpExitConnector；全部拒绝授权器是显式安全默认值。每次调用获得单次使用的出口服务，取消跟随通道/会话生命周期。自身不增加 DNS、UDP、NAT、防火墙、租户隔离或认证。
**[TsubasaSharp.V1.Cli](../../src/TsubasaSharp.V1.Cli/README.md)** — 有界前台客户端宿主 `tsubasa`，提供 `check-config`、`run` 与 `help`。`check-config` 校验严格客户端配置，带 `--check-secrets` 时组合真正的 HTTP/2 客户端组合而不打开监听器。`run` 使用运维提供的环境变量或文件密钥，通过指向配置 default pool 的唯一终止路由与经真正 HTTP/2 客户端的 TS1 出口，仅为数字 IPv4/IPv6 TCP 提供回环 SOCKS5 与 HTTP CONNECT。两条命令都接受可选的 `--trust-root <file>`：严格 UTF-8 PEM 包含 1–64 个 `CERTIFICATE` 块且不超过 1 MiB，它替换所有已配置节点的平台信任，但仍要求 HTTPS、HTTP/2、TLS 1.3、证书有效期与主机名校验；无效输入会在查找密钥前以脱敏诊断失败关闭。节点按健康但延迟未知处理。限制：无健康探测、跨节点重试/监管器、DNS/域名或 UDP、TUN、系统代理、安装器、服务、ACME 命令或 GUI；拒绝规则集与 Store 密钥引用；本地未对真实远端节点执行 `run`。编译后的 CLI 子进程回环测试以真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口运行真正可执行文件：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据与信任根，并验证监听前拒绝 DNS 配置与令牌不泄露；Windows 10 上跳过 TLS 路径。
**TsubasaSharp.V1.Desktop** 与 **TsubasaSharp.V1.Desktop.Core** — 部分 Avalonia 桌面外壳及其本地核心。它有七个导航视图（Dashboard、Network、Nodes、Policy、Insights、Tools、Settings），只有四个本地切片：严格的 workspace 配置校验/诊断及脱敏 JSON、只读本地 TS1 节点快照列表/详情、不持久化令牌的 manifest/config 导入预览，以及不含探针的诊断目录。其余视图为空状态。限制：无运行时连接、TUN 或代理工作；记录了自动启动及对 XAML 无障碍资源与本地化诊断的静态自动检查，但没有交互、视觉、键盘或屏幕阅读器验证；不是可打包产品。

**TsubasaSharp.V1.Gateway** — 局部的服务器侧网关构件。它接受待处理的入站 TS1 可靠 IP 包流（仅 TCP），校验 IPv4/IPv6 数据包，将其泵送到注入的数据包接收器，并把来自 TUN 的应答包送回所属流。它还提供经过校验的监听器声明，以及仅限 Linux、带归属检查的 nftables 监听器防火墙方案和执行器。限制：适配器为单线程，调用方必须与所属会话串行化；没有完整的路由/NAT 或 TCP 终止、UDP/ICMP 流处理或完整宿主接线；测试使用内存 TS1 测试装置与模拟命令运行器，不使用真实套接字或特权。

**TsubasaSharp.KernelGateway** — Linux 专用的内核转发后端库。能力探测与激活选择；规划私有路由、规则、防火墙状态与 sysctl；运行时可以打开 TUN，并通过日志与清理机制管理其自有的路由、规则和 nftables 产物。限制：没有记录在案的特权端到端验证；单元测试使用桩或注入的命令运行器。未接入 V1.Gateway、V1.ClientHost 或受支持的宿主。

## 传输、入口与边缘

**[TsubasaSharp.V1.HttpLane](../../src/TsubasaSharp.V1.HttpLane/README.md)** — 服务器中间件与客户端：一条 HTTP/2 通道以长度前缀承载 TS1 包并使用 Bearer 令牌。默认强制 HTTPS 与 TLS 1.3，拒绝错误的方法或协议以及同一连接上的第二条通道，并提供队列背压与半关闭语义。客户端传输安全区分自行校验的 TLS 1.3 处理器、调用方声明的未知安全性以及回环明文测试。服务端在撤销、轮换、设备撤销或过期时强制关闭已建立的通道：内置 Auth 存储对本地已提交的失效发出信号，每条通道还按 `TokenRevalidationInterval`（默认一秒；允许 50 毫秒至五分钟；不晚于到期时间）轮询有效状态；自定义存储或跨进程变更在轮询间隔内收敛。限制：无连接池、重传、拥塞控制、自动重连或替换；宿主必须禁用 0-RTT。本地测试使用回环明文或 TLS 1.2 组合。CI 在 597a14f 的所有工作流任务均已通过，包括 Ubuntu 为可选 ServerHost 通道运行的有界真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试及三项编译后的 CLI 子进程端到端测试。

**[TsubasaSharp.V1.HttpLane.Hosting](../../src/TsubasaSharp.V1.HttpLane.Hosting/README.md)** — 将 HTTP/2 通道接入 V1.Session 的适配器与会话宿主：服务端通道接纳（`HttpLaneSessionServer`）与面向 `T1TlsHttp2` 的 `HttpLaneCarrierFactory`。其自有的 HTTPS 客户端要求 HTTP/2、TLS 1.3 与平台证书校验，并报告已认证、未使用 0-RTT 的证据；由调用方提供的客户端或回环 h2c 不具备这些证据，会被生产闸门拒绝。功能测试通过仅测试用安全接缝，在实际的回环 Kestrel HTTP/2 宿主上运行，覆盖并发流、新通道重连、背压、排空一条 1.5 MB 流，以及凭据失效使已建立的运行时会话进入故障态。ServerHost 可通过其仅限 TLS 1.3 的通道准入选择性启用该适配器。限制：已记录的本地 Windows 10 测试会跳过 TLS 1.3；CI 在 597a14f 的所有工作流任务均已通过，包括为可选 ServerHost 通道运行的真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试及三项编译后的 CLI 子进程端到端测试。没有连接池、丢包、公平性证明、长时间运行测试或生产鉴定。

**[TsubasaSharp.V1.H3Bridge](../../src/TsubasaSharp.V1.H3Bridge/README.md)** — 仅供 Go HTTP/3 边缘使用的回环桥接组件：h2c Bearer introspection 服务器（`POST /introspect`）以及带帧的回环 TCP 监听器（`OPEN`/`DATA`/`CLOSE`）。两段本地链路都以每次启动在边缘与 .NET 模块间共享的 256 位密钥进行 HMAC-SHA256 认证；introspection 在发送 bearer 前完成经签名的质询/认证交换，fabric 握手签发与已认证 subject 和 token 绑定的一次性能力令牌。限制：它是传输接缝，不是 TS1 握手或 V1.Session 载体。h2c introspection 与 fabric 虽经认证仍是明文，该密钥不提供操作系统进程隔离，能力令牌仅在进程内保存，活动 TS1 通道不逐数据报复查。桥接也提供经签名的复查阶段：成功的应答证明同一令牌仍有效，且不会签发新的能力令牌；.NET 端点不运行后台轮询器。没有宿主组合、指标、限速或客户端工厂。

**[TsubasaSharp.V1.Edge.H3](../../src/TsubasaSharp.V1.Edge.H3/README.md)**（Go） — 独立 Go 模块（Go 1.27.5），暴露一个 UDP 套接字，同时提供面向一个受控回环 HTTP/1.1 源站的小型 HTTP/3 反向代理，以及通往仅回环可达的 fabric IPC 连接的经认证 HTTP/3 数据报通道（`:protocol ts1`）。HTTP/3 设置声明数据报与扩展 CONNECT；服务端 0-RTT 与会话票据关闭。边车以每次启动必需的 256 位密钥对 h2c introspection 与 fabric 两跳进行 HMAC-SHA256 认证。它在发送 bearer 令牌前验证服务器质询证明，再通过 HMAC 握手与绑定到已 introspect 的 subject 和 token 的一次性能力令牌认证 fabric。这些链路未加密。bearer 准入与本地认证在通道打开时发生；不会逐数据报复查。准入后，边缘只为活动 subject/token 组保留 bearer，并轮询经签名的 introspection 端点：每个已验证组一个工作线程，默认每秒一次（可配置为 50 毫秒至五分钟），每次组合交换期限为三秒，并经过共享的串行闸门。经签名的非活动结果或 401/403 会关闭该令牌组的所有通道；其他复查传输或协议失败会关闭全部活动组。复查不会签发新的能力令牌。检测基于轮询，并非即时：调度或串行负载可能延迟检测，已经准入的数据报仍可能到达。失效会等待在途发送经过发送栅栏后停止新发送，每次 Fabric DATA 写入有三秒期限。该边缘要求桥接实现经签名的复查阶段：部署此边缘前须先更新 .NET 桥接。监听器可能在边缘写入 OPEN 并发送 HTTP 200 后才拒绝会话准入；没有肯定的准入确认，收到 OPEN 不能证明已准入。状态：回环测试使用 quic-go 客户端与合成设置；已记录的本地集成检查让仅测试用的 .NET 桥接与 Auth 宿主对 quic-go 运行，并覆盖活动通道的撤销、轮换与过期。这不是跨厂商测试或生产鉴定。它不在 .NET 解决方案中，但仓库 CI 会运行其 Go 检查脚本。未进行生产级加固、性能或抗检测评估。缺少：此 HTTP/3 边缘的生产宿主组合与 TS1 会话运行时适配器、证书自动化/重载、多个源站、公网源站代理、指标/追踪。

**[TsubasaSharp.V1.Entry](../../src/TsubasaSharp.V1.Entry/README.md)** — 本地代理前端库。在一个监听器上接受 SOCKS5 CONNECT、UDP ASSOCIATE 及 HTTP/1.1 CONNECT，转换为类型化 Flow 请求交给注入的 dispatcher，并实施严格解析与资源上限。默认仅回环；局域网需要显式启用、来源白名单与凭据校验器。其 SystemProxy 命名空间只计算方案，不执行也不回滚。限制：不做 DNS、出站拨号、TLS、真实 Cover 或公网监听、策略、账户存储/界面或 CLI；不会应用系统代理。有界的 ClientHost 只使用其回环 TCP CONNECT 分发。

**[TsubasaSharp.V1.Cover](../../src/TsubasaSharp.V1.Cover/README.md)** — HTTPS 监听器库，支持三种站点模式：内置欢迎站点、静态目录，以及单个配置公网源站的只读镜像。默认 TLS 1.3，支持 HTTP/1.1 与 HTTP/2，未启用 HTTP/3。证书来源包括手动 PEM/PFX（校验与热重载）、显式启用的开发用自签名，或供 ServerHost 接入 ACME 签发证书的证书来源接缝。其回环管理界面在路由前针对已绑定的回环权威校验 `Host` 与任何 `Origin`，仍是匿名纯 HTTP，不是认证。另有独立的回环健康/状态监听器。限制：Cover 自身是库，没有独立可执行文件、CLI 或配置模式；V1.ServerHost 是独立的有界使用方。Cover 自身不签发证书；ServerHost 把 ACME 生命周期接入该接缝。测试仅使用合成证书与回环。只有显式配置时才允许 TLS 1.2，并会标记为不符合抗检测资格；自签名路径同样如此。

## 数据、策略与命名

**[TsubasaSharp.V1.Dns](../../src/TsubasaSharp.V1.Dns/README.md)** — DNS 客户端/服务器工具集：HTTP/1.1 上的 DoH POST、DoT、显式 bootstrap、按池隔离的缓存、Fake-IP 映射、回环 UDP/TCP 服务器与诊断接口。失败时不会回退到明文或另一池。限制：不支持 DoH GET 或 HTTP/2，不支持 DNSSEC 验证，不支持 DNS-over-QUIC，也没有操作系统解析器或 TUN 集成，不是宿主；DoT 每次查询一条连接；缓存与租约在内存中。

**[TsubasaSharp.V1.SplitTun](../../src/TsubasaSharp.V1.SplitTun/README.md)** — 捕获规划（默认双栈、全隧道、显式分流），带强制保护排除项和 Fake-IP 覆盖检查；平台 TUN 后端接缝与带事务日志的状态机。限制：它是规划与事务核心，不是操作系统后端：它本身不创建 TUN 设备、不修改路由或 DNS、不检查数据包、不执行策略，也没有宿主组合其方案。其内存事务日志存储不具备崩溃持久性。

**[TsubasaSharp.V1.Tun](../../src/TsubasaSharp.V1.Tun/README.md)** — 仅限 Linux 的原生 TUN 后端库。其 `/dev/net/tun` 设备强制严格的 IPv4/IPv6 单数据包边界，并在写入前校验 IPv4 首部校验和。其 Linux 路由适配器应用 SplitTun 平台方案：只读碰撞检查；仅修改其拥有的链路设置、显式宿主地址、专用捕获表路由与策略规则；直接执行绝对 `ip` 路径而不经过 shell 或 `sudo`；幂等的日志化写入，以及拒绝已变化或外来资源的回滚/恢复。限制：没有 Windows/macOS 后端（其他系统抛出 `PlatformNotSupportedException`），不支持 Wintun/WFP/utun、DNS、Fake-IP、策略、守护进程、代理或远端转发，且未接入宿主数据路径。内存事务日志不具备崩溃持久性；非持久链路可能消失而策略规则保留，缺失链路不会被当作已回滚状态。部署需要持久存储、单一串行所有者以及传输流量前的事务恢复。普通测试使用脚本化原生调用与模拟 `ip` 运行器（已记录的 Windows 运行：90 通过，1 个需显式启用的 Linux 真实内核测试被跳过）。

**[TsubasaSharp.V1.Policy](../../src/TsubasaSharp.V1.Policy/README.md)** — 纯内存策略编译器与引擎：将规则、路由策略与出口池编译为不可变快照；三值匹配；失败关闭默认；保护下限；动作 Direct、Block、Reject、Dns、Route；出口选择使用调用方提供的健康观测；带模拟器与解释器。限制：无网络、无探测、无 DNS 分配、无持久化、无界面、无一般性执行。有界的 ClientHost 为其回环数字 TCP 流查询评估后的快照；其他宿主尚未接入。规则集通过目录接缝集成，由 V1.Policy.RuleSets 单独实现。

**[TsubasaSharp.V1.Policy.RuleSets](../../src/TsubasaSharp.V1.Policy.RuleSets/README.md)** — Policy 规则集目录接缝与已编译 SRS v5 资产之间的内存内适配器。它暴露内嵌的 V1.RuleSets.Builtin 目录与调用方提供的资产，解析不可变目录，并明确报告不支持或不可用的资产。它不增加线协议、网络 I/O、feed、调度器或执行；未接入 ServerHost 或 ClientHost。

**[TsubasaSharp.V1.RuleSets](../../src/TsubasaSharp.V1.RuleSets/README.md)** — 该项目暂定规则集线格式的确定性进程内编译器与匹配器。严格解析上限、不可变编译匹配器、非回溯正则，事实由调用方提供。限制：**尚未证明与其他实现互操作**：仓库内没有完整的公开线格式规范或样例，该配置档由本项目的测试定义。本库不做网络 I/O、更新或编码；单独的 Builtin、Policy.RuleSets 与 RuleSets.Update 项目在此基础上构建。部分可选字段是暂定的，默认会被拒绝。

**[TsubasaSharp.V1.RuleSets.Builtin](../../src/TsubasaSharp.V1.RuleSets.Builtin/README.md)** — 内嵌数据包：固定、规范的 v5 数据包，包含 16 个规则集，加载时经 `SrsV5.Load` 校验并编译。它不读取文件系统中的源 JSON，不做网络更新，也不签名或调度更新。资产只是数据，不能证明与其他实现线格式互操作。

**[TsubasaSharp.V1.RuleSets.Update](../../src/TsubasaSharp.V1.RuleSets.Update/README.md)** — 纯数据的规则集更新库。它校验严格的 manifest、全部 16 集的哈希、长度、声明计数与编译结果，写入暂存数据包，原子切换状态，并保留上一份或内置数据包以供校验回退和手动回滚。传输仅限 HTTPS，重定向仅同源，有界大小与重试，可选固定 P-256 ECDSA 签名。限制：未提供真实 feed、域名、签名密钥或 PKI；没有固定密钥时仅为 TLS 传输，不是发布者认证。没有后台定时器、守护进程、调度器或宿主集成；未接入 ClientHost 或 ServerHost，且每个数据包根目录要求单一写入者。

**[TsubasaSharp.V1.RuleSets.Tool](../../src/TsubasaSharp.V1.RuleSets.Tool/README.md)** — 无需网络的二阶段命令行构建工具。它校验固定快照中的 JSON 源包，并输出本项目的规则集文件、清单与归属声明文件。只输出数据：不做嵌入、签名、发布或更新索引。原型状态：其源格式不是生产输入，法律审查尚未完成。

**[TsubasaSharp.V1.Nodes](../../src/TsubasaSharp.V1.Nodes/README.md)** — 严格的节点清单、凭据、配置与快照文档，带版本控制与未知字段拒绝。一次性有界订阅读取器、分享 URI、带校验和的本地快照存储。限制：无调度器、运行时切换或宿主集成；快照只是存储，不会生效；凭据存储仅在进程内。

## 安全、身份与诊断

**[TsubasaSharp.V1.Auth](../../src/TsubasaSharp.V1.Auth/README.md)** — ASP.NET Core 的不透明 Bearer 令牌生命周期库（签发、过期、轮换、按令牌/设备撤销）：256 位令牌仅存 SHA-256 摘要、常量时间比较、统一的空 401 响应、文件与内存存储、提交后的失效通知、活动令牌查询、Cover 前门集成、HTTPS/TLS 1.3 传输守卫，以及可选的仅回环管理 API。配置选择性启用的 HTTP 通道时，ServerHost 使用 Auth 完成 Bearer 准入与活动通道复查。限制：不终止 TLS，不管理证书或 ACME，没有限速器、审计、OAuth/OIDC/DPoP/mTLS 或多主机存储。宿主必须禁用 0-RTT。撤销会立即影响新请求，并通过内置失效信号与有界轮询强制关闭活动的 .NET HTTP/2 通道；Go H3 边缘则通过经签名的轮询复查活动通道；.NET 桥接应答这些检查，但不运行轮询器（见[安全模型](security.md)）。

**TsubasaSharp.V1.Identity** — P-256 节点/成员密钥及由公钥派生的 ID、签名辅助、文件密钥存储、邀请令牌（静态仅存摘要）、签名成员日志 reducer 与进程内分享授权台账。限制：不是账户系统；无登录/注册、界面、网络传输或宿主集成。除非附加调用方提供的可选保护器，文件密钥存储以未加密 PKCS#8 保存；当前没有附带保护器。成员与分享权限只覆盖本库的控制操作，不是操作系统或传输权限。

**[TsubasaSharp.V1.Diagnostics](../../src/TsubasaSharp.V1.Diagnostics/README.md)** — 诊断编排：25 个内置检查定义、证据分类（已测量/缓存/不可用/不支持 → 支持/不支持/不确定）、双语消息、报告生成、泄漏防护评估、修复预览与内存报告存储。限制：**不附带探针**，无网络 I/O，无修复执行器。没有宿主提供的探针时结果为不可用。泄漏防护评估器不是内核执行。脱敏是尽力而为；导出需要用户明确确认。

**[TsubasaSharp.Acme](../../src/TsubasaSharp.Acme/README.md)** 与 **TsubasaSharp.Acme.Hosting** — 实验性 ACME v2 客户端：本地 P-256 密钥、JWS、三种挑战类型、finalize/下载与续期簿记；可选的 Kestrel HTTP-01 与 TLS-ALPN-01 响应器、证书选择与重载辅助。状态存放在私有文件；密钥仅受操作系统权限保护，以未加密形式保存。ServerHost 现在通过显式 ACME 设置与类型化生命周期 API 组合该客户端，拥有持久订单/续期状态与租约、已存证书采用及经 Cover 的续期证书重载/回滚。仅 HTTP-01 与手动 DNS-01 宿主流程已接线；Cloudflare DNS-01 与 TLS-ALPN-01 的宿主接线尚未测试。限制：没有 ACME CLI 命令；未使用或验证任何公共 CA、实时 DNS 提供商或公共 DNS。默认测试用模拟 CA；可选测试在回环使用本地测试 CA。ACME 状态目录密钥为明文，依赖操作系统权限。低层续期运行器没有内置定时器；ServerHost 负责间隔/租约调度，其后台路径尚未端到端测试。Hosting 辅助测试仅在 Windows 上进行。TLS-ALPN-01 响应器选项限制并发握手（默认 32）、每个来源的连接数（默认 4）与握手时间（默认 10 秒），对接受错误以 50 毫秒至 2 秒为范围退避，并暴露不含对等方身份的粗粒度指标。这些是资源限制，不是认证或生产加固。尚未达到生产可用状态。

## 支撑库

以下共享库为 v1 模块提供构件或工具，不是独立产品，也不构成验证结果。

| 模块 | 当前作用 |
| --- | --- |
| `TsubasaSharp.Crypto` | 共享 AES-256-GCM 辅助与本机后端封装。 |
| `TsubasaSharp.Client.Net` | IP 包、流与包写入辅助，以及拦截模型。 |
| `TsubasaSharp.Dns` | DNS 线格式编解码与共享模型（不同于 `V1.Dns`）。 |
| `TsubasaSharp.Firewall` | Linux nftables 洪泛防护规则的辅助。 |
| `TsubasaSharp.Qr` | 二维码渲染辅助。 |
| `TsubasaSharp.Rollout` | 发布清单签名/校验与 rollout 布局辅助；不是发布流水线。 |
| `TsubasaSharp.Socks5` | SOCKS5/HTTP 代理协议辅助。 |
| `TsubasaSharp.TcpStack` | TCP 连接终止辅助与统计。 |
| `TsubasaSharp.Tun` | 共享 TUN 设备抽象（区别于 v1 的 `V1.Tun` Linux 后端）。 |
| `TsubasaSharp.NetemBench`、`TsubasaSharp.UdpIoBench` | 网络模拟与 UDP 吞吐工具；不是生产吞吐证据。 |
