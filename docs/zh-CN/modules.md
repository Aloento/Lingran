# 模块参考

[English](../en/modules.md) · **简体中文** · [文档索引](index.md)

> 以下全部是开发库、原型、工具或有界宿主切片。它们都不是可安装产品；依赖某项描述之前，请先阅读[项目状态](status.md)。

.NET 解决方案 `TsubasaSharp.slnx`（以及 `TsubasaSharp.Core.slnf` 中的相同项目列表）包含 51 个源代码项目和 48 个测试项目（共 99 个）：v1 模块、有界宿主、共享支撑库及其测试。V1.Edge.H3 是一个独立的 Go 模块，不属于 .NET 解决方案。

## 协议核心与会话运行时

**TsubasaSharp.TS1** — 仓库内的 TS1 会话与流协议核心及状态机。共有三种流：可靠字节流、可靠 IP 包流与不可靠消息。它定义数据包与记录分帧、流打开/接受/拒绝/完成/重置、流量控制窗口、ping/pong、报告与可选修复记录，以及有界状态和超时。没有套接字、传输、TLS、拥塞控制或宿主：字节额度属载体所有。本仓库没有完整的用户空间可靠传输、没有拥塞控制实现、没有套接字/TUN 集成，也没有与外部实现互操作性的验证。

**TsubasaSharp.V1.Session** — 与载体无关的会话运行时：状态、工厂注册、健康检查、认证闸门、候选偏好、重连/退避与切换限制。只有两种载体类型：QUIC 上的 HTTP/3 与 TLS 1.3 上的 HTTP/2。服务端会话只接受同时满足 TLS 1.3、已认证且未使用 0-RTT 的安全证据。替换总是新建 TS1 会话，不转移流状态。范围限制：接口、注册表与编排。没有经过生产验证的载体。**TsubasaSharp.V1.HttpLane.Hosting** 提供 HTTP/2 通道载体工厂与服务端适配器；没有注册 HTTP/3 载体工厂，可选的 ServerHost H3 路径把已准入的通道封装为 `ITs1CarrierConnection`，并直接使用现有 `Ts1ServerSession` 运行时。H3Bridge 不是 Session 载体，运行时自身不执行握手。

## 配置与网关基础

**[TsubasaSharp.V1.Config](../../src/TsubasaSharp.V1.Config/README.md)** — 带版本的服务器与客户端配置契约，由 V1.ServerHost、V1.ClientHost 以及有界的 V1.Cli 与 V1.Desktop.Core 客户端使用。严格解析并校验版本 1 文档、确定性序列化、脱敏输出、类型化密钥引用和纯本地数据路径规划。限制：库自身不做文件 I/O、密钥解析、证书加载、网络或监听操作、TUN 更改或系统代理更改；校验不是强制执行。许多有效的契约设置仍不受有界宿主支持或被其拒绝，也没有通用宿主消费整个契约。

**[TsubasaSharp.V1.ServerHost](../../src/TsubasaSharp.V1.ServerHost/README.md)** — 具有 `serve` 和 `check-config` 命令的可执行有界宿主切片。它把显式且经过严格校验的 ServerConfig 转为真正的 Kestrel HTTPS Cover 监听器（欢迎、静态或镜像），并应用证书材料策略与密钥解析器接缝。手动 PEM/PFX 文件需要显式选择启用，自签名证书需要确认风险，默认使用 TLS 1.3。显式 ACME 配置驱动宿主拥有的生命周期：通过密钥边界导入账户密钥、持久订单/续期状态与租约、HTTP-01、含跨宿主实例续接的手动 DNS-01、已配置的 TLS-ALPN-01 响应器、通过真实提供方适配器的 Cloudflare DNS-01、已存证书采用、带失败退避的后台续期，以及经 Cover 的证书重载/回滚。测试使用隔离模拟服务或本地 Pebble CA；Cloudflare DNS-01 使用伪造 HTTPS 端点与本地模拟 DNS；没有记录过公共 CA、实时 DNS、真实提供方凭据或节点验证。ACME 没有 CLI 命令；租约是没有 TTL 或心跳的本地文件锁，存储的私钥依赖操作系统文件权限。若证书准备期间监听器绑定后因失败、取消或暂停等待手动 DNS 而退出，该监听器会被释放，待处理的手动 DNS 状态仍可由后续启动继续。可执行的 ServerHost 还提供 `token issue`、`token list`、`token revoke` 与 `token rotate` 命令。严格的 `ServerConfig.httpLane` 可经 Cover 预处理器增加一条经认证、仅 TLS 1.3 的 HTTP/2 TS1 通道：路径、现有 `tokenStoreDirectory`、规范数字 CIDR 与 TCP 端口的显式允许列表在绑定前校验，允许判断发生在 socket 连接器前，组合真实 `TcpExitHttpLaneSessionHandler` 与 `SocketTcpExitConnector`，并自动复查活动凭据；它只处理 TCP 出口，没有 UDP 或 HTTP/3，且拒绝 TLS 1.2 兼容模式。存储只保留令牌摘要与元数据，明文只返回一次；撤销与轮换会使旧令牌及现有通道失效。另一种方式是仅限库的 `ServerHostOptions.HttpLane`：调用方提供处理程序与属于自己的 bearer 令牌存储，自动复查活动通道；配置与库 HTTP/2 通道不能合并使用。需显式启用的 HTTP/3 边车可通过 ServerConfig 中严格可选的 `h3` 节或仅限库的 `ServerHostOptions.H3` 选择。两种路径均针对一个配置的字面 IP 监听器启动外部构建的 Go HTTP/3 子进程（默认使用相同的数字 UDP 端口），使用来自自身配置的已接受 TLS 1.3 证书快照、私有回环 Welcome/Static/Mirror 源、经认证的 H3Bridge introspection/fabric 及现有 TS1 服务器会话运行时。配置 h3 要求已有的 bearer 令牌文件存储及规范数字 CIDR 与 TCP 端口的默认拒绝允许列表；在经签名的本地认证与 TS1 准入之后，它才调用 TCP 出口处理程序与真实 socket 连接器，没有 UDP 出口适配器或调用方处理程序。库选项 ServerHostOptions.H3 要求调用方处理程序与调用方拥有的 bearer 令牌存储。两种形式不能同时使用；配置 h3 也不能与 TLS 1.2 兼容模式或 ACME 组合，且没有 CLI 的 H3 开关。`serve` 与 `check-config` 会遵循该节，且每进程仅加载一次。边车使用经签名的活动令牌复查，没有 watchdog、自动重启或证书热重载，验证它的客户端需要显式信任根。配置 H3 下的静态或镜像 Cover 尚未单独演练。限制：两条通道默认关闭；配置 HTTP 通道仅处理 TCP 出口，没有 UDP 或 HTTP/3；它拒绝 TLS 1.2 兼容模式。两者同时启用时，普通 HTTP/3 请求得到 Cover 内容而不是 HTTP/2 通道；该通道仍仅支持 HTTP/2。两者都没有附带应用处理程序。宿主也没有 Identity、网关、TUN、管理监听器、通用配置热重载、操作系统服务、安装器或管理界面；`check-config` 不绑定监听器，也不联系 CA。测试包括回环测试；本地 Windows 10 因 Schannel 缺少 TLS 1.3 而跳过 TLS 1.3 测试。3c6db3d 的 CI 在 push 与 pull-request 两条工作流中全部五个任务均通过，包括 Ubuntu 为可选通道运行的真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试，以及编译后的 CLI 子进程端到端测试；Ubuntu HTTP/3 客户端集成任务运行了真实 Go 辅助程序与边缘，以及编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试。两项隐私闸门也通过。默认 H3 组合使用合成探针；可选的真实 Go 边车与需显式启用的 Pebble ACME 测试不在 CI 中，也不是生产鉴定。

**TsubasaSharp.V1.ClientHost** — 有界 V1.Cli 使用的库宿主切片；它本身不是可执行文件。它把已校验的 ClientConfig 映射为计划，要求调用方通过显式解析器提供密钥，并按节点注入载体工厂与安全闸门，随后驱动真正的 TS1 会话运行时、Policy 评估和回环 Entry 服务器。它仅针对数字 IPv4/IPv6 TCP 目标处理 SOCKS5 CONNECT 或 HTTP/1.1 CONNECT，并在已连接且被选中的出口上打开 TS1 可靠字节流。流建立后它发送 V1.Exit 的严格数字 TCP 请求并等待两字节状态应答；只有 Success 才把流交回 Entry，非成功或格式错误的应答会重置流，没有旧版出口回退。限制：自定义 DNS/Fake-IP、TUN、系统代理与局域网共享会被拒绝而不是被忽略；不支持 DNS 查询、UDP、HTTP/3、TUN、系统代理或局域网共享；没有附带载体、直连回退或路由发现；有界 V1.Cli 组合了它，回环端到端测试还会把它与 ServerHost 的可选 HTTP/2 通道组合。集成测试使用仅用于测试的载体注入，不是生产传输验证。

**[TsubasaSharp.V1.ClientHost.Http2](../../src/TsubasaSharp.V1.ClientHost.Http2/README.md)** — 现有 ClientHost 与 HTTP/2 通道载体的显式组合辅助库。它为每个计划节点恰好绑定一个自有 HTTPS 的 `HttpLaneCarrierFactory` 与一个显式认证闸门，要求每个节点存在匹配的活凭据实例，并校验 HTTPS 端点与服务器名称断言。它拒绝 h2c、调用方提供的客户端与回退传输选项。限制：组合不做网络 I/O，也不构成载体资格；每个闸门只在连接尝试前复查凭据是否存在及是否到期，不会终止已建立的连接。

**[TsubasaSharp.V1.H3Client](../../src/TsubasaSharp.V1.H3Client/README.md)** — 通过基于 quic-go 构建的独立 Go 辅助程序，以标准 HTTP/3 Datagrams 承载的客户端 TS1 载体。它实现 ITs1CarrierFactory 与 ITs1CarrierConnection 接缝，使用 QUIC 版本 1、TLS 1.3、ALPN `h3`、RFC 9221/9297 数据报及扩展 CONNECT `:protocol ts1`。它要求运维提供的 PEM 信任根并校验主机名，拒绝回退到系统根、0-RTT、会话票据、不安全校验或明文，使用固定的保守数据包大小上限（默认 1,240 字节）而不是路径 MTU 发现；过大的发送会失败而不被截断。Bearer 通过私有 stdin 交给辅助程序；每次启动的 HMAC 认证本地 IPC，但不是操作系统身份边界。辅助程序可执行文件必须由运维构建并部署。限制：没有性能、抗检测或真实网络鉴定。CLI 仅在显式指定 `--carrier h3` 时选择此载体；HTTP/2 为默认，配置文件不能选择载体。
**[TsubasaSharp.V1.ClientHost.H3](../../src/TsubasaSharp.V1.ClientHost.H3/README.md)** — 显式组合辅助库，为 ClientHost 出口或宿主针对每个计划节点恰好绑定一个 H3ClientCarrierFactory 与一个绑定凭据的认证闸门。它要求运维提供的 PEM 信任根（不允许平台根或不安全回环模式），并在授权时检查凭据是否存在、是否已释放或到期。检查是时间点式的，不会中断已建立的通道；服务端策略负责准入与复查。绑定不做网络 I/O 或启动辅助程序。它接受显式节点 ServerName 作为 SNI 与校验目标；运维的信任根必须覆盖它。CLI 仅在显式指定 `--carrier h3` 时选择它；HTTP/2 仍为默认，配置文件不能选择载体。测试包括回环流、拒绝、数据报边界、辅助程序退出与超时；这些不是性能或生产鉴定。

**[TsubasaSharp.V1.Exit](../../src/TsubasaSharp.V1.Exit/README.md)** — 针对已准入 Ts1Session 的数字 TCP 与 UDP 出口服务。TCP 使用 ReliableBytes 及严格的版本 1 请求/状态协议。UdpExitService 只使用 UnreliableMessages：每条 TS1 不可靠消息对应一条 UdpExit 消息，每个 DATA 载荷是一个完整数据报；绝不回退至 ReliableBytes。两者都要求调用方提供授权器与连接器钩子，提供全部拒绝授权器，仅接受确切的数字 IPv4/IPv6 字面地址与端口，不做 DNS。UDP 默认把并发流限制为 64、每流待处理数据报为 16、载荷为 65,507 字节，并具有打开、授权、连接、空闲、生命周期与清理期限，以及有界丢弃计数。两者都不添加密码学；UDP 不添加确认或重传，也不包含 NAT、防火墙或计费。TcpExitService 与 UdpExitService 在启动前都构造好时可共用同一个 Ts1Session：各自声明 FlowKind，待处理流接受时原子校验类型，因此互不抢占；无人认领的其他类型仍会被拒绝。显式组合具备 UDP 能力的服务时，ClientHost 与 Entry 通过同一策略闸门把 SOCKS5 UDP ASSOCIATE 数据报经 UnreliableMessages 流分派到 UdpExitService，并在收到 Success 后才交付；TUN、DNS 与 Fake-IP 不在该数字 UDP 路径内。测试包括真实回环 TCP 与 IPv4/IPv6 UDP 回显、通过仅测试用进程内载体接缝的 SOCKS5 UDP 出口回环集成，以及共享会话按类型路由。

**[TsubasaSharp.V1.Exit.Hosting](../../src/TsubasaSharp.V1.Exit.Hosting/README.md)** — 处理程序适配器，通过 ServerHostOptions.HttpLane 使用的接口把已准入的 HTTP 通道会话接到 V1.Exit 的 TcpExitService。它要求调用方提供 ITcpExitAuthorizer 与 ITcpExitConnector；全部拒绝授权器是显式的安全默认值。每次调用获得一个单次使用的出口服务，取消跟随通道/会话生命周期。它自身不添加 DNS、UDP、NAT、防火墙、租户隔离或认证。

**[TsubasaSharp.V1.Cli](../../src/TsubasaSharp.V1.Cli/README.md)** — 有界前台客户端宿主 `tsubasa`，具有 `check-config`、`run` 与 `help`。`check-config` 校验严格的客户端配置，并在提供 `--check-secrets` 时组合所选真实客户端宿主进行校验，不打开监听器、不建立连接，也不启动辅助程序。`run` 仅针对数字 IPv4/IPv6 TCP 提供回环 SOCKS5 与 HTTP CONNECT，使用运维提供的环境变量或文件密钥、一条通往已配置默认池的终点路由，以及经所选真实载体（默认 HTTP/2）的已配置 TS1 出口。两个命令都接受可选的 `--trust-root <file>`，即严格 UTF-8 PEM 包，包含 1–64 个 `CERTIFICATE` 块、不超过 1 MiB；它为每个已配置节点替换平台信任，同时保留 HTTPS、TLS 1.3、证书有效期与主机名校验，默认载体仍要求 HTTP/2；无效输入会在密钥查找前失败关闭并输出脱敏诊断。HTTP/2 是默认载体。`--carrier h3` 显式选择通过 HTTP/3 Datagrams 承载的 Go 辅助程序，并要求同时提供 `--trust-root <file>` 与 `--h3-helper <绝对可执行文件路径>`；可选的 `--h3-server-name` 为每个节点设置 SNI 与证书主机名目标。H3 辅助程序不随 CLI 分发。解析凭据后，CLI 在启动辅助程序前从自身环境中清除已解析的密钥环境变量；凭据绝不会经由辅助程序参数、日志或文件传递。`check-config` 不会启动辅助程序；`run` 管理其生命周期。选择 H3 时不会回退到 HTTP/2。节点被视为健康，延迟未知。限制：没有健康探测、跨节点重试/监管器、DNS/域名或 UDP、TUN、系统代理、安装器、服务、ACME 命令或 GUI；它拒绝规则集密钥引用与存储密钥引用；对真实远端节点的一次运行尚未在本地执行。编译后的 CLI 子进程回环测试会运行实际可执行文件，针对真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口，覆盖使用环境凭据及信任根的 SOCKS5，以及使用仅所有者可访问文件凭据和信任根的 HTTP CONNECT，并验证监听前的 DNS 配置拒绝与令牌不泄露；TLS 路径在 Windows 10 上跳过。另有一项需显式启用的编译后 CLI HTTP/3 端到端测试，通过真实 Go 辅助程序与边缘，以 TLS 1.3/QUIC 和 TS1 连到回环 TCP 出口；Ubuntu CI 在 3c6db3d 运行了它。

**TsubasaSharp.V1.Desktop** 与 **TsubasaSharp.V1.Desktop.Core** — 部分 Avalonia 桌面外壳及其本地核心。它有七个导航视图（Dashboard、Network、Nodes、Policy、Insights、Tools、Settings），只有四个本地切片：严格的 workspace 配置校验/诊断与脱敏 JSON、只读本地 TS1 节点快照列表/详情、不持久化令牌的清单/配置导入预览，以及不带探针的诊断目录。其他视图为空状态。限制：没有运行时连接、TUN 或代理工作；已记录自动启动以及 XAML 无障碍资源与本地化诊断的静态自动检查，没有交互、视觉、键盘或屏幕阅读器验证；不是可打包产品。
**TsubasaSharp.V1.Relay** — 独立、宿主无关的转发核心，用于已认证的 TS1 `ReliableBytes` 流，基于显式编译的下一跳路由。每个跳解码固定的暂定 176 字节应用信封，解析显式本地路由，要求注入的对端认证与跳授权，并逐字节转发到唯一配置的下一跳会话或注入的终止处理程序。只接受 `ReliableBytes`；其他流类型在认证前重置。没有通配、默认兜底、隐式回退、DNS 或直接交付路径；失败只重置当前流并给出类型化结果。限制：仅限库，未接入宿主或 CLI；不提供传输、会话建立、TLS、身份签名创建或新密码学；信封是暂定/内部格式，不是 TS1 分帧或互操作承诺；中继跳之间不加密，每个跳都能看到载荷。测试为内存与合成。


**[TsubasaSharp.V1.SystemProxy.Host](../../src/TsubasaSharp.V1.SystemProxy.Host/README.md)** — 仅限库使用的 V1.Entry SystemProxyPlan 事务应用器。它接受一个确切数字回环端点及显式端口，只记录将更改的原始值，并且只在调用方对确切方案表示同意后通过显式调用应用、恢复或恢复性处理。Windows 编辑当前用户 Internet Settings 的注册表值；Linux 编辑 GNOME 用户级代理设置；macOS 编辑调用方选择的某个现有网络服务的 web、secure web 与 SOCKS 字段；子进程环境覆盖提供四个常规代理变量而不改变父进程。限制：没有监听器、宿主或 CLI 接线、自动启动、watchdog、服务、崩溃恢复、系统级或其他用户设置、WinHTTP、WPAD 或非空 PAC 处理、macOS 服务发现或网络认证。冲突或损坏的日志状态以及被更改或外来值会失败关闭；失败的恢复会报告其结果状态，而不是声称已恢复。测试使用注入的存储/执行器及合成回环数据，从未使用真实注册表、gsettings、networksetup 或代理设置；真实操作系统行为与宿主集成仍未验证。

**TsubasaSharp.V1.Gateway** — 部分服务器端网关构件。它接受待处理的入站 TS1 可靠 IP 包流（仅 TCP），校验 IPv4/IPv6 数据包，将其排入注入的数据包接收器，并把来自 TUN 的应答包送入所属流。它还提供已校验的监听器声明，以及仅限 Linux、带归属检查的 nftables 监听器防火墙方案与执行器。限制：适配器为单线程，调用方必须与所属会话串行化；没有完整路由/NAT 或 TCP 终止，没有 UDP/ICMP 流处理，也没有组合宿主接线；测试使用内存内 TS1 测试装置与假命令运行器，不使用真实套接字或权限。

**TsubasaSharp.KernelGateway** — Linux 专用内核转发后端库。能力探测与激活选择；私有路由、规则、防火墙状态与 sysctl 的规划；一个可打开 TUN 并通过日志与清理管理自有路由、规则和 nftables 产物的运行时。限制：没有记录在案的特权端到端验证；单元测试使用桩或注入的命令运行器。它未接入 V1.Gateway、V1.ClientHost 或受支持的宿主。

## 传输、入口与边缘

**[TsubasaSharp.V1.HttpLane](../../src/TsubasaSharp.V1.HttpLane/README.md)** — 服务端中间件与客户端，用于承载带长度前缀的 TS1 数据包与 bearer 令牌的一条 HTTP/2 通道。它默认强制 HTTPS 与 TLS 1.3，拒绝错误的方法或协议，以及同一连接上的第二条通道，并包含队列背压与半关闭语义。客户端传输安全区分可自我验证的 TLS 1.3 处理程序、调用方声明未知安全性和回环明文测试。服务端会在撤销、轮换、设备撤销或到期时强制关闭已建立通道：内置 Auth 存储对本地已提交失效发出通知，每条通道按 `TokenRevalidationInterval`（默认一秒；允许 50 毫秒至五分钟，且不晚于到期）轮询活动状态；自定义或跨进程变更在该间隔内收敛。HTTP/2 通道客户端只有在响应与本地请求体的帧序列都干净完成时才报告 `Completed`：有效响应帧之后，如果本地请求体尚未完成便遇到响应 EOF，则会报告 `TransportError`（`IOException`），而不是已完成的通道，因此某些 HTTP/2 栈用来表示服务端重置或强制失效的提前 EOF 不会被误判为优雅完成。双方都确实干净结束后，远端恶意或中止关闭带来的后续零字节 EOF 在本层不可区分，取决于 HTTP 栈是否报告重置。限制：没有连接池、重传、拥塞控制、自动重连或替换；宿主必须禁用 0-RTT。本地测试使用回环明文或 TLS 1.2 组合。3c6db3d 的 CI 在 push 与 pull-request 两条工作流中全部五个任务均通过，包括 Ubuntu 为可选 ServerHost 通道运行的有界真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试，以及编译后的 CLI 子进程端到端测试；Ubuntu HTTP/3 客户端集成任务运行了真实 Go 辅助程序与边缘，以及编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试。两项隐私闸门也通过。

**[TsubasaSharp.V1.HttpLane.Hosting](../../src/TsubasaSharp.V1.HttpLane.Hosting/README.md)** — 把 HTTP/2 通道接入 V1.Session 的适配器与会话托管：服务端通道准入（`HttpLaneSessionServer`）及用于 `T1TlsHttp2` 的 `HttpLaneCarrierFactory`。其自有 HTTPS 客户端要求 HTTP/2、TLS 1.3 与平台证书校验，并报告已认证、无 0-RTT 证据；由调用方提供的客户端或回环 h2c 不具备这些证据，会被生产闸门拒绝。功能测试通过内部仅测试用安全接缝使用真实回环 Kestrel HTTP/2 宿主，覆盖并发流、新通道重连、背压、1.5 MB 流排空，以及令已建立运行时会话失效的凭据撤销。ServerHost 可通过仅 TLS 1.3 的通道准入选择启用此适配器。其关闭原因映射把通道的 `Completed` 映射为 `PeerClose`，把 `TransportError` 映射为 `TransportFailure`，因此上述提前 EOF 情况到达运行时的是传输失败，而不是优雅的对端关闭。限制：本地 Windows 10 记录中跳过 TLS 1.3；3c6db3d 的 CI 在 push 与 pull-request 两条工作流中全部五个任务均通过，包括可选 ServerHost 通道的真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试，以及编译后的 CLI 子进程端到端测试；Ubuntu HTTP/3 客户端集成任务运行了真实 Go 辅助程序与边缘，以及编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试。两项隐私闸门也通过。没有连接池/丢包/公平性证明、长时间运行测试或生产鉴定。

**[TsubasaSharp.V1.H3Bridge](../../src/TsubasaSharp.V1.H3Bridge/README.md)** — 面向 Go HTTP/3 边缘的仅回环桥组件：h2c bearer introspection 服务器（`POST /introspect`）与带帧的回环 TCP 监听器（`OPEN`/`DATA`/`CLOSE`）。两段本地跳都使用 HMAC-SHA256 认证，密钥是边车与 .NET 模块共享的每次启动 256 位密钥；introspection 在发送 bearer 前使用经签名的 challenge/authenticate 交换，fabric 握手签发绑定已认证主体与令牌的一次性能力。范围限制：它是传输接缝，不是 TS1 握手或 V1.Session 载体。h2c introspection 与 fabric 虽有认证但仍是明文，该密钥不提供操作系统进程隔离，能力令牌仅存在于进程内，活动 TS1 通道不会逐数据报重新认证。桥还提供经签名的 revalidate 阶段：成功应答证明同一令牌仍有效而不签发新能力，.NET 端点不运行后台轮询器。可选的 ServerHostOptions.H3 组合通过真实 BearerTokenService 与调用方 bearer 令牌存储使用此桥。桥本身仍不包含指标、限流、客户端工厂或 V1.Session 载体。

**[TsubasaSharp.V1.Edge.H3](../../src/TsubasaSharp.V1.Edge.H3/README.md)**（Go）— 独立 Go 模块（Go 1.27.5），暴露一个 UDP 套接字，同时提供一个面向受控回环 HTTP/1.1 源的 HTTP/3 小型反向代理，以及一条通向仅回环 fabric IPC 连接的经认证 HTTP/3 数据报通道（`:protocol ts1`）。HTTP/3 设置声明数据报与扩展 CONNECT；服务端禁用 0-RTT 与会话票据。边车使用必需的每次启动 256 位 HMAC 密钥认证 h2c introspection 与 fabric 跳；它在发送 bearer 前验证服务端 challenge 证明，随后通过 HMAC 握手和绑定已内省主体与令牌的一次性能力认证 fabric。这些跳未加密。Bearer 准入与本地认证发生在通道打开时，没有逐数据报重认证。准入后，边缘只为该打开的主体/令牌组保留 bearer，并轮询经签名的 introspection 端点：每个已验证组一个工作器，默认每秒一次（可配置为 50 毫秒至五分钟），通过共享串行闸门具有三秒的组合交换期限。经签名的 inactive 结果或 401/403 会关闭该令牌组的全部通道；其他复查传输或协议故障会关闭所有活动组。复查不签发新能力。检测是轮询而非瞬时：调度或串行负载可能延迟，已准入的数据报仍可能到达。失效会在在途发送栅栏后停止新发送，每次 Fabric DATA 写入有三秒期限。边缘要求实现经签名 revalidate 阶段的桥：部署此边缘前先更新 .NET 桥。监听器可能在边缘写入 OPEN 并发送 HTTP 200 后拒绝会话准入；没有正向准入确认，因此收到 OPEN 并不证明已准入。状态：回环测试使用 quic-go 客户端与合成设置；一次已记录的本地集成检查使用仅测试用 .NET 桥与 Auth 宿主对接 quic-go，并覆盖开放通道的撤销、轮换与到期。这不是跨厂商测试或生产鉴定。它不在 .NET 解决方案中，但仓库 CI 运行其 Go 检查脚本。没有生产加固、性能或抗检测评估。通过 ServerHostOptions.H3 存在有界的选择启用组合：宿主在一个已配置 UDP 监听器上管理真实 Go 子进程，使用已接受的 TLS 1.3 证书快照与私有 Welcome/Static/Mirror 源，并把已准入通道交给现有 TS1 服务器会话运行时。此路径不由默认配置或 CLI 启用，不能与 TLS 1.2 模式或 ACME 组合，也没有 watchdog、自动重启或证书热重载。仍缺：此宿主组合的生产鉴定、通用证书自动化/重载、多源站、公共源站代理以及指标/追踪。

**[TsubasaSharp.V1.Entry](../../src/TsubasaSharp.V1.Entry/README.md)** — 本地代理前端库。它在一个监听器上接受 SOCKS5 CONNECT、UDP ASSOCIATE 与 HTTP/1.1 CONNECT，将其转为供注入 dispatcher 使用的类型化 Flow 请求，并应用严格解析与资源限制。默认仅回环；局域网需要显式启用、来源白名单与凭据校验器。其 SystemProxy 命名空间只计算方案，不执行也不回滚。限制：没有 DNS、出站拨号、TLS、真实伪装或公共监听器、策略、账户存储/界面或 CLI；它不应用系统代理。有界 ClientHost 使用其回环 TCP CONNECT 分派；显式组合具备 UDP 能力的服务时也使用 SOCKS5 UDP ASSOCIATE 的按目标分派。

**[TsubasaSharp.V1.Cover](../../src/TsubasaSharp.V1.Cover/README.md)** — HTTPS 监听器库，具有三种站点模式：内置欢迎站点、静态目录，以及一个已配置公共源站的只读镜像。默认 TLS 1.3 加 HTTP/1.1 与 HTTP/2；Cover 本身不启用 HTTP/3，而单独的可选 ServerHostOptions.H3 边车通过私有源使用 Cover 内容。证书来源包括带校验与热重载的手动 PEM/PFX、显式选择启用的开发自签名，或由 ServerHost 通过其提供 ACME 签发证书的证书源接缝。还包含单独的回环健康/状态监听器。其回环管理面在路由前校验 `Host` 与任何 `Origin` 是否匹配绑定回环权威；它仍是匿名纯 HTTP，不是认证。限制：Cover 本身是没有独立可执行文件、CLI 或配置 schema 的库；V1.ServerHost 是单独的有界使用方。Cover 本身不签发证书；ServerHost 把其 ACME 生命周期接到该接缝。测试使用合成证书与回环。TLS 1.2 仅在显式配置时允许，并被标为不符合抗检测资格；自签名路径也被如此标记。

## 数据、策略与命名

**[TsubasaSharp.V1.Dns](../../src/TsubasaSharp.V1.Dns/README.md)** — DNS 客户端/服务器工具包：基于 HTTP/1.1 的 DNS-over-HTTPS POST、DNS-over-TLS、显式 bootstrap、按池隔离缓存、Fake-IP 映射、回环 UDP/TCP 服务器与诊断接口。失败时不会回退到明文或其他池。限制：没有 DoH GET 或 HTTP/2、没有 DNSSEC 验证、没有 DNS-over-QUIC、没有操作系统解析器或 TUN 集成，也不是宿主；DoT 每次查询使用一条连接；缓存与租约在内存中。
**TsubasaSharp.V1.Dns.Host** — 仅限库的显式组合，把 DNS 工具包装入真实 UDP/TCP DNS 监听器。`DnsHost.Create` 只校验并构建，不绑定；`StartAsync` 一次性绑定（默认回环优先，UDP 开启、TCP 可选、允许端口 0）并返回实际端点或类型化错误；释放会停止监听器并清空内存缓存与 Fake-IP 租约。`GetStatus` 返回脱敏快照，不含会话标识或上游详情。可选 Fake-IP 要求显式会话、规则与前缀。宿主新增显式数字 UDP/TCP 上游类型：每次查询只用一个字面单播服务器，不升级协议，不重试或跨池故障转移；DoH/DoT 校验主机名，主机名需要显式 bootstrap 地址。各池缓存与计数器相互隔离。非回环绑定需要显式允许客户端列表，但该模式仅经过结构验证，尚未实测。限制：不更改操作系统解析器、hosts 文件、防火墙、路由或 TUN；没有入站加密 DNS 监听器、CLI、守护进程、重载、持久化、DNSSEC 验证、递归或区域托管。测试使用回环与合成输入。


**[TsubasaSharp.V1.SplitTun](../../src/TsubasaSharp.V1.SplitTun/README.md)** — 捕获规划（默认双栈、全隧道、显式分流），带强制保护排除项与 Fake-IP 覆盖检查；平台 TUN 后端接缝与事务日志状态机。限制：它是规划与事务核心，不是操作系统后端：它本身不创建 TUN 设备、不更改路由或 DNS、不检查数据包或执行策略，也没有宿主组合其方案。其内存日志存储不具崩溃持久性。

**[TsubasaSharp.V1.Tun](../../src/TsubasaSharp.V1.Tun/README.md)** — 操作系统 TUN 设备边界与 Linux 路由事务库。其 Linux `/dev/net/tun` 设备强制严格的每操作一个 IPv4/IPv6 数据包边界，并在写入前验证 IPv4 首部校验和。其 Linux 路由适配器应用 SplitTun 平台方案：只读碰撞检查；更改限于其自有链路设置、显式宿主地址、专用捕获表路由与策略规则；直接执行绝对 `ip` 路径，无 shell 或 `sudo`；幂等日志写入与拒绝已更改或外来资源的回滚/恢复。Windows 只有 Wintun 设备：以同一严格单包契约、独占读/写闸门、取消与释放封装官方 Wintun DLL，默认 `OpenExisting`，仅管理员可用的 `Create` 模式。未提供显式绝对 DLL 路径时，它只从`AppContext.BaseDirectory`（应用程序目录）加载 wintun.dll，绝不使用当前目录、PATH 或其他搜索路径；调用方必须保护该目录。这一查找保证只针对 wintun.dll 本身；传递依赖遵循操作系统加载器与 Wintun API-set 规则，该目录或显式路径需要可信写保护，且二进制签名尚未固定。显式绝对路径仍支持。它不设置适配器地址、路由、DNS、MTU 或防火墙策略，没有 Windows 路由事务后端；macOS 既无设备也无路由后端。限制：没有 DNS、Fake-IP、策略、守护进程、代理或远端转发，也未接入宿主数据路径。内存日志不具崩溃持久性；非持久链路会消失而策略规则可能保留，链路缺失不会被当作已回滚状态。部署需要持久存储、单一串行所有者与流量前的恢复性处理。已记录的 Windows Release V1.Tun 套件通过，两项选择启用的活测试跳过。普通测试使用注入的原生调用、脚本化 Wintun 失败与假 `ip` 运行器。另一项单独记录的本地 Windows Wintun 缺失适配器探针通过了 3/3，并且只尝试打开不存在的适配器，没有创建。Windows 适配器流量与 Linux 活内核往返仍未执行；另一次已记录的后续套件在不创建适配器的情况下覆盖了更严格的 DLL 加载规则。

**[TsubasaSharp.V1.Policy](../../src/TsubasaSharp.V1.Policy/README.md)** — 纯内存策略编译器与引擎：把规则、路由策略与出口池编译为不可变快照；三值匹配；失败关闭默认值；保护下限；动作 Direct、Block、Reject、Dns 与 Route；依据调用方提供的健康观测选择出口；模拟器与解释器。限制：没有网络、探测、DNS 分配、持久化、界面或一般性强制执行。有界 ClientHost 为其回环数字 TCP 流查询评估后的快照；其他宿主未接线。规则集通过目录接缝集成，由 V1.Policy.RuleSets 单独实现。

**[TsubasaSharp.V1.Policy.Entry](../../src/TsubasaSharp.V1.Policy.Entry/README.md)** — 仅限库、失败关闭的闸门：把真实 V1.Entry 流请求交给不可变且已编译的 Policy 快照。它只从请求字段推导 FlowFacts，用真实 Policy 评估器与内置 v20261227 规则集评估，在发布失败时原子地保留上一份有效快照，没有快照时失败关闭。只有符合条件的、基于规则的 Route 才会恰好一次委托给调用方 dispatcher；Block、Reject、Direct、DNS、未知事实与无效目标绝不委托。限制：未接入 ClientHost、CLI、TUN 或宿主级强制执行；dispatcher 事件不携带选中的出口，因此遵守返回的选择仍是调用方职责，且没有端到端出口执行得到证明。

**[TsubasaSharp.V1.Policy.RuleSets](../../src/TsubasaSharp.V1.Policy.RuleSets/README.md)** — Policy 规则集目录接缝与已编译 SRS v5 资产之间的内存适配器。它公开内嵌的 V1.RuleSets.Builtin 目录与调用方提供的资产，解析不可变目录，并显式报告不支持或不可用的资产。它不添加线协议、网络 I/O、订阅源、调度器或强制执行；未接入 ServerHost 或 ClientHost。

**[TsubasaSharp.V1.RuleSets](../../src/TsubasaSharp.V1.RuleSets/README.md)** — 本项目暂定规则集线格式的确定性进程内编译器与匹配器。严格解析限制、不可变编译匹配器、非回溯正则表达式、调用方提供的事实。限制：**未证明与其他生产方互操作**：仓库中没有完整公共线规范或样本，该配置档由本项目测试定义。此库不做网络 I/O、更新或编码；单独的 Builtin、Policy.RuleSets 与 RuleSets.Update 项目建立在其上。部分可选字段为暂定且默认被拒绝。

**[TsubasaSharp.V1.RuleSets.Builtin](../../src/TsubasaSharp.V1.RuleSets.Builtin/README.md)** — 内嵌数据包：固定规范 v5 包，含 16 个规则集，加载时经 `SrsV5.Load` 校验并编译。它不读取文件系统源 JSON，不做网络更新，也不签署或安排更新。资产只是数据，不建立外部线协议互操作性。

**[TsubasaSharp.V1.RuleSets.Update](../../src/TsubasaSharp.V1.RuleSets.Update/README.md)** — 数据型规则集更新库。它校验严格清单、全部 16 集哈希、大小、声明计数与编译形式，写入暂存包，原子切换状态，并保留上一份或内置包以供校验回退与手动回滚。传输仅限 HTTPS 与同源重定向，大小与重试有界，并可选择固定 P-256 ECDSA 签名。限制：不提供真实订阅源、域名、签名密钥或 PKI；没有固定密钥时，这只是仅 TLS 交付，不是发布者认证。没有后台定时器、守护进程、调度器或宿主集成；未接入 ClientHost 或 ServerHost，且每个包根目录要求单一写入者。

**[TsubasaSharp.V1.RuleSets.Tool](../../src/TsubasaSharp.V1.RuleSets.Tool/README.md)** — 无网络的两阶段命令行构建器。它校验固定的 JSON 源包快照，并输出本项目的规则集文件、清单与归属文件。只输出数据：不内嵌、不签名、不发布、不生成更新索引。原型状态：其源格式不是生产输入，法律审查尚未完成。

**[TsubasaSharp.V1.Nodes](../../src/TsubasaSharp.V1.Nodes/README.md)** — 严格的节点清单、凭据、配置与快照文档，带版本控制并拒绝未知字段。一次性、有界的订阅读取器、分享 URI，以及带校验和的本地快照存储。限制：没有调度器、运行时切换或宿主集成；快照只是存储，不会生效；凭据存储仅限进程本地。

## 安全、身份与诊断

**[TsubasaSharp.V1.Auth](../../src/TsubasaSharp.V1.Auth/README.md)** — ASP.NET Core 不透明 bearer 令牌生命周期库（签发、到期、轮换、按令牌/按设备撤销）：256 位令牌只存为 SHA-256 摘要，常量时间比较，统一空 401 应答，文件与内存存储，提交后失效通知，活动令牌查找，Cover 前门集成，HTTPS/TLS 1.3 传输守卫，以及可选仅回环管理 API。当 ServerHost 的配置或库 HTTP/2 通道启用时，Auth 负责 bearer 准入与活动通道复查。其 `BearerTokenService` 通过 H3Bridge 路径，为可选 H3 边车和调用方的令牌存储提供经签名的活动令牌检查。限制：没有 TLS 终止、证书或 ACME 处理、限流器、审计、OAuth/OIDC/DPoP/mTLS 或多宿主存储。宿主必须禁用 0-RTT。撤销立即影响新请求，并通过内置失效信号加有界轮询强制关闭活动的 .NET HTTP/2 通道；Go H3 边缘通过经签名的轮询单独复查开放通道；.NET 桥应答这些检查但不运行轮询器（参见[安全模型](security.md)）。

**TsubasaSharp.V1.Identity** — P-256 节点/成员密钥与从公钥推导的 ID、签名辅助、文件密钥存储、邀请令牌（静态存储仅为摘要）、已签名成员日志归约器与进程内分享授权账本。限制：不是账户系统；没有登录/注册、界面、网络传输或宿主集成。文件密钥存储保存未加密 PKCS#8，除非附加可选调用方提供的保护器；本仓库不附带保护器。成员与分享权限只覆盖本库控制操作，不覆盖操作系统或传输权限。

**[TsubasaSharp.V1.Diagnostics](../../src/TsubasaSharp.V1.Diagnostics/README.md)** — 诊断编排：25 个内置检查定义、证据分类（measured/cached/unavailable/unsupported → supported/not supported/indeterminate）、双语消息、报告生成、泄漏防护评估、修复预览与内存报告存储。限制：**不附带任何探针**，没有网络 I/O 或修复执行器。没有宿主提供探针时，结果不可用。泄漏防护评估器不是内核强制执行。脱敏是尽力的；导出需要用户显式确认。
**TsubasaSharp.V1.Diagnostics.Host** — 用于三种探针的显式宿主适配器。无参数的 `HostProbeRegistration.Create()` 只注册 `config.rules-snapshot`，校验内嵌内置 RuleSets 目录及公开元数据。提供选项时最多增加一个 `net.tcp-tls` 探针（一个显式主机名与端口，仅公共单播地址，真实证书校验的 TLS 握手，不发送应用数据）与一个 `net.local-proxy` 探针（一个显式回环端点，应答有界 SOCKS5 greeting 或 HTTP OPTIONS 请求）。25 项检查中的其余 22 项保持 `Unavailable`；不会自动运行，也不执行修复或系统更改。正向 TLS 1.3 探针测试在 Linux 上运行，在尚未验证正向握手的 Windows 测试宿主上跳过。它未接入其他宿主或 CLI。


**[TsubasaSharp.Acme](../../src/TsubasaSharp.Acme/README.md)** 与 **TsubasaSharp.Acme.Hosting** — 实验性 ACME v2 客户端，具有本地 P-256 密钥、JWS、全部三种挑战类型、完成/下载与续期记账；可选 Kestrel HTTP-01 与 TLS-ALPN-01 响应器、证书选择与重载辅助。状态在私有文件中；密钥未加密存储，仅依赖操作系统权限。ServerHost 通过显式 ACME 设置与类型化生命周期 API 组合此客户端：宿主拥有的持久订单/续期状态与租约、HTTP-01 与含跨宿主实例续接的手动 DNS-01、已配置的回环 TLS-ALPN-01 响应器、通过真实提供方适配器的 Cloudflare DNS-01、已存证书采用、后台续期，以及经 Cover 的证书重载/回滚。测试使用隔离模拟服务与本地 Pebble CA；Cloudflare DNS-01 针对伪造 HTTPS 提供方端点与本地模拟 DNS 运行，不使用真实凭据或实时 DNS。没有记录过公共 CA、实时 DNS 提供方、真实 Cloudflare API 或节点验证。限制：没有 ACME CLI 命令。租约是没有 TTL 或心跳的本地文件锁，状态目录中的密钥为明文并依赖操作系统权限。底层续期运行器没有内置定时器；ServerHost 拥有间隔/租约调度，其后台路径尚未经过端到端测试。TLS-ALPN-01 响应器选项限制并发握手（默认 32）、每来源连接（默认 4）与握手时间（默认 10 秒），对接受错误从 50 毫秒退避至 2 秒，并暴露不含对端身份的粗略指标。若证书准备期间监听器绑定后因失败、取消或暂停等待手动 DNS 而退出，该监听器会被释放，待处理的手动 DNS 状态仍可由后续启动继续。这些是资源边界，不是认证或生产加固。这尚未达到生产可用。

## 支撑库

这些共享库为 v1 模块提供构件或工具。它们不是独立产品，也不构成验证结果。

| 模块 | 当前作用 |
| --- | --- |
| `TsubasaSharp.Crypto` | 共享 AES-256-GCM 辅助与原生后端包装。 |
| `TsubasaSharp.Client.Net` | IP 数据包、流与数据包写入辅助，以及拦截模型。 |
| `TsubasaSharp.Dns` | DNS 线编解码器与共享模型（不同于 `V1.Dns`）。 |
| `TsubasaSharp.Firewall` | Linux nftables 洪水防护规则辅助。 |
| `TsubasaSharp.Qr` | 二维码渲染辅助。 |
| `TsubasaSharp.Rollout` | 发布清单签名/校验与渠道布局辅助；不是发布流水线。 |
| `TsubasaSharp.Socks5` | SOCKS5/HTTP 代理协议辅助。 |
| `TsubasaSharp.TcpStack` | TCP 连接终止辅助与统计。 |
| `TsubasaSharp.Tun` | 共享 TUN 设备抽象（不同于 v1 的 `V1.Tun` Linux 后端）。 |
| `TsubasaSharp.NetemBench`、`TsubasaSharp.UdpIoBench` | 网络仿真与 UDP 吞吐工具；不是生产吞吐证据。 | 3c6db3d 的 CI 已通过，涵盖 SOCKS5 UDP 出口集成与共享会话按流类型路由。


这些 CI 结果来自 3c6db3d。本次更新时 aeee1d5 的 CI 仍在运行，因此未宣称其成功。
