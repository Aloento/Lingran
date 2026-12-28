# Tsubasa-Sharp

[English](README.md) · **简体中文** · [文档索引](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp 是一个 v1 网络传输与路由基础项目。**它处于独立 v1 工作的基础阶段，不是已发布的 v1.0.0，不可安装或部署。** 仓库包含相互独立的库、局部原型、一个有界的前台客户端命令行、一个部分桌面外壳与若干开发宿主切片，不是完整端到端系统、产品客户端或安装器。

## 项目状态

当前开发线包括 TS1 协议核心、带版本的 V1.Config 契约，以及 Cover、Auth、ACME、Policy、RuleSets、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session 等模块。V1.Gateway 与 KernelGateway 提供局部网关构件。V1.HttpLane.Hosting 提供 HTTP/2 通道载体适配器与会话宿主；V1.Exit 定义严格的数字 TCP 与 UDP 出口协议；V1.ClientHost.Http2 是面向按节点 HTTP/2 通道载体的显式组合辅助库。V1.ServerHost 亦可选择启用托管的 Go HTTP/3 sidecar，把已准入通道送入现有 TS1 服务端会话运行时。V1.Exit.Hosting 把已准入的 HTTP 通道会话接入数字 TCP 出口服务；显式组合具备 UDP 能力的出口服务时，ClientHost 可把 SOCKS5 UDP ASSOCIATE 数据报经 TS1 UnreliableMessages 送到 UdpExitService；V1.Cli 提供有界的前台客户端命令行；部分 Avalonia 外壳 V1.Desktop（配合 V1.Desktop.Core）只提供本地配置、节点快照、导入预览与诊断目录切片。RuleSets.Builtin、Policy.RuleSets 与 RuleSets.Update 分别提供内置规则数据、策略适配器与纯数据更新。V1.Policy.Entry 是仅限库、失败关闭的入口策略门，把真实 V1.Entry 流请求映射为真实的 Policy 求值器与编译快照事实：只有符合条件的 Rule-based Route 才会委托下游一次，Direct、DNS、Block、Reject、未知事实与无效目标都不会委托。它尚未接入 ClientHost、CLI 或 TUN，且调用方必须履行其返回的出口选择，因为 dispatcher 接缝并不携带出口选择。V1.Tun 提供独立的原生 `/dev/net/tun` 设备与路由事务后端库，以及 Windows Wintun 设备封装（没有 Windows 路由后端）；它未接入宿主。V1.SystemProxy.Host 是仅限库的事务适配器，用于应用、恢复与回滚校验后的 V1.Entry SystemProxyPlan；它未接入宿主或命令行。 V1.H3Client 是仅限库的客户端 TS1 载体，通过单独构建的 Go 辅助程序以 HTTP/3 Datagrams 承载，要求运维提供的 PEM 信任根并校验主机名，禁用 0-RTT 与会话票据。CLI 仅在显式指定 `--carrier h3` 时选择它，并且必须同时提供运维构建的辅助程序路径与信任根文件；HTTP/2 仍为默认，配置文件不能选择载体。V1.ClientHost.H3 是其按节点的显式组合。 V1.Dns.Host 是仅限库的 DNS 宿主组合，提供回环优先的 UDP/TCP DNS 监听器、按池路由、缓存与可选加密上游；它不更改操作系统解析器。V1.Relay 是独立、显式配置的 TS1 `ReliableBytes` 下一跳转发核心，使用固定暂定内部路由信封、注入的身份认证与授权接缝以及有界背压与清理；它未接入宿主或 CLI，且每个中继跳都能看到明文载荷。V1.Diagnostics.Host 可为 25 项目录检查中的三项显式注册宿主探针（`config.rules-snapshot`，以及配置后的 `net.tcp-tls` 与 `net.local-proxy`）；其余 22 项仍无探针。

现有构件使用 V1.Config，可按有界切片组合，但尚未组成完整或可打包的宿主。可执行的 V1.ServerHost 默认提供 Kestrel HTTPS Cover；ServerConfig 中严格的可选 `httpLane` 可在同一监听器上增加一条经认证、仅 TLS 1.3 的 HTTP/2 TS1 通道，使用已有的 bearer 令牌存储目录和用于 TCP 出口的显式数字 CIDR/端口允许列表；该可执行文件还提供 token issue、list、revoke 与 rotate 命令。另一种方式是 .NET 调用方使用仅限库的 ServerHostOptions.HttpLane，提供自己的处理程序与调用方拥有的 bearer 令牌存储；配置通道与库通道不能同时使用。ServerHost 还可通过显式服务器设置与类型化宿主生命周期 API 管理选择启用的 ACME 证书，包括持久化的订单与续期状态、HTTP-01 与手动 DNS-01 流程、通过真实 provider 适配器实现的 Cloudflare DNS-01（测试使用伪造 HTTPS 与本地模拟 DNS）、通过已配置宿主监听器实现的 TLS-ALPN-01、已存证书采用、带失败退避的后台续期与 Cover 证书滚动。其测试使用隔离模拟服务与本地 Pebble CA，从未针对公共 CA、实时 DNS 或节点验证；ACME 没有命令行命令，续期租约是本地文件锁而非分布式锁，落盘的私钥依赖操作系统文件权限。只有调用方提供 TCP 出口授权器与连接器时，V1.Exit.Hosting 才会把已准入的会话接入 TcpExitService；现成的全部拒绝授权器不会形成开放中继。独立的 UdpExitService 只使用 TS1 不可靠消息，每条流消息承载一个完整数据报，不回退到可靠字节流，并要求调用方提供授权器与连接器。显式组合具备 UDP 能力的出口服务时，ClientHost 与 Entry 会把 SOCKS5 UDP ASSOCIATE 数据报经 UnreliableMessages 流分派到 UdpExitService，只有收到 `Success` 回复才交付；这仍是数字 UDP 路径，不含 TUN、DNS 或 Fake-IP。两条出口服务在启动前都构造好后可以共用一个 Ts1Session，因为各服务声明其流类型，待处理流接受时会原子地校验流类型。V1.ClientHost 仍是一个库，通过调用方注入的载体与安全闸门驱动 Policy、Entry 与 TS1 会话。V1.ClientHost.Http2 按已配置节点绑定一个 HTTP/2 通道载体与认证闸门。V1.Cli 可执行文件提供 `tsubasa check-config` 与前台 `tsubasa run`：只接受严格的客户端配置、运维提供的环境变量或文件凭据、指向配置 default pool 的唯一终止路由，以及回环 SOCKS5/HTTP CONNECT 数字 IP TCP 流。两条命令都接受可选的 `--trust-root <file>`：至多 1 MiB、含 1–64 个 CERTIFICATE 锚点的严格 UTF-8 PEM 包，它替换所有节点的平台根，但仍要求 HTTPS、HTTP/2、TLS 1.3、证书有效期与主机名校验；无效或不可读文件会在查找密钥前失败关闭。HTTP/2 是默认载体。`--carrier h3` 显式选择通过 HTTP/3 Datagrams 承载的独立 Go 辅助程序，并要求同时提供 `--trust-root <file>` 与 `--h3-helper <绝对可执行文件路径>`；可选的 `--h3-server-name` 为所有节点设置 SNI 与证书主机名目标。H3 辅助程序不随 CLI 分发。`check-config` 不会启动辅助程序；`--check-secrets` 会组合所选宿主进行校验而不建立连接，`run` 则管理辅助程序生命周期。解析凭据后，CLI 在启动辅助程序前从自身环境中清除已解析的密钥环境变量；凭据绝不会经由辅助程序参数、日志或文件传递。选择 H3 时不会回退到 HTTP/2。编译后的 CLI 子进程回环测试针对真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口，覆盖使用环境变量凭据的 SOCKS5、使用仅所有者可读文件凭据与该信任根的 HTTP CONNECT，以及监听前拒绝 DNS 配置。另有一项需显式启用的编译后 CLI HTTP/3 端到端测试，通过真实 Go 辅助程序与边缘，以 TLS 1.3/QUIC 和 TS1 连到回环 TCP 出口。它没有健康探测、域名或 UDP 支持，也不是安装器、服务或 GUI。V1.Desktop 这个 Avalonia 应用是部分本地外壳，提供配置校验、节点快照、导入预览与诊断目录等本地切片；它不承载运行时连接。静态自动化测试会检查 XAML 可访问性元数据与本地化诊断，但尚无交互键盘、屏幕阅读器、实际渲染对比度或视觉验证记录。V1.SystemProxy.Host 校验一个数字回环方案，并只记录它更改的原始值；其后端包括 Windows 当前用户 Internet 设置、GNOME 每用户设置、一个由调用方选择的 macOS 网络服务，以及仅作用于子进程的环境覆盖。只有显式 apply、restore 或 recover 调用才会执行这些操作。测试使用注入的存储与执行器，从不操作真实操作系统代理设置；宿主集成与真实系统行为仍未验证。V1.ServerHost 通过 ServerConfig 中严格可选的 `h3` 节或库选项 ServerHostOptions.H3 提供需显式启用的 HTTP/3 sidecar。它托管真实 Go 子进程，使用数字 UDP 端口（默认与所配置 HTTPS 监听器相同的端口），向其提供来自自身配置的已接受 TLS 1.3 证书快照（不申请新证书，也不联系节点）及提供 Welcome、Static 或 Mirror 的私有源，并把仅回环、经 HMAC 认证的 h2c introspection 与 fabric 通道接入 bearer 存储及现有 TS1 服务端会话运行时。配置形式要求已有的 bearer 令牌文件存储及规范数字 CIDR 与 TCP 端口的显式默认拒绝允许列表；只有在经签名的本地认证与 TS1 准入之后，它才调用带真实 socket 连接器的 TCP 出口处理程序，没有 UDP 出口适配器。库选项则要求调用方提供的处理程序与调用方拥有的 bearer 存储。两种形式不能同时使用；配置 h3 亦不能与 TLS 1.2 兼容模式或 ACME 组合，且没有 CLI 的 H3 开关。验证该端点的客户端需要显式信任根。宿主没有 watchdog、自动重启或证书热重载；配置 H3 下的静态或镜像 Cover 尚未单独演练。每次启动的 256 位 HMAC 密钥认证其回环链路，一次性能力令牌授权每条通道；两段链路都未加密，也不是操作系统进程隔离边界，因此这缓解而非消除本地信任风险。准入后，Go 边缘通过真实 bearer 服务对每个活动 subject/token 组执行经签名轮询复查（默认每秒一次；可配置为 50 毫秒至五分钟）：令牌特定的拒绝会关闭该组通道，其他 introspection 失败会关闭全部活动组。检测并非即时，没有逐数据报认证，已经准入的数据报仍可能到达。

尚未证明生产级 QUIC 或 TCP 吞吐、抗检测能力、六平台支持或可用性验收。3c6db3d 的 push 与 pull-request 两条工作流全部五个任务均通过；两项隐私闸门均成功。默认测试套件包括针对真实 TLS 1.3 HTTP/2 ServerHost 通道的有界回环测试、五项回环数字 TCP 出口组合、编译后 CLI HTTP/2 子进程检查，以及通过合成探针与现有 TS1 运行时组合的 ServerHost HTTP/3 sidecar 测试。Ubuntu HTTP/3 客户端集成任务还运行了真实 Go 辅助程序、Go 边缘与 .NET 回环 HTTP/3 客户端集成检查，以及编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试；H3Client 相关测试也已运行。可选的本地 Go sidecar 集成脚本和需显式启用的 Pebble ACME 测试不在 CI 中，本地 Windows 10 会跳过 TLS 1.3 测试。HTTP/2 通道客户端只有在响应与本地请求体的帧序列都干净完成时才报告 `Completed`：有效响应帧之后，如果本地请求体尚未完成便遇到响应 EOF，则会报告 `TransportError`（`IOException`），而不是已完成的通道，因此某些 HTTP/2 栈用来表示服务端重置或强制失效的提前 EOF 不会被误判为优雅完成。双方都确实干净结束后，远端恶意或中止关闭带来的后续零字节 EOF 在本层不可区分，取决于 HTTP 栈是否报告重置。最新已有已确认通过的 CI 结果的提交为 3c6db3d；aeee1d5 的 CI 当时仍在运行。这些开发检查不构成生产资格认定。有些模块仍是实验性，只经过回环或合成数据测试。详细边界见[项目状态](docs/zh-CN/status.md)。

v1 是全新设计：不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也没有兼容模式或迁移导入器。

## 文档

- [文档索引](docs/zh-CN/index.md)
- [架构](docs/zh-CN/architecture.md)
- [模块参考](docs/zh-CN/modules.md)
- [安全模型](docs/zh-CN/security.md)
- [项目状态](docs/zh-CN/status.md)
- [开发与测试](docs/zh-CN/development.md)

## 构建源码

需要由 `global.json` 固定的 .NET SDK（11.0.101）。`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 99 个项目：51 个源代码项目与 48 个测试项目，包括 v1 模块、有界宿主与桌面项目、共享支撑库及测试。在仓库根目录运行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`src/TsubasaSharp.V1.Edge.H3` 下独立的 Go HTTP/3 边缘不属于 .NET 解决方案。环境要求、Go 模块以及测试不能证明什么，见[开发与测试](docs/zh-CN/development.md)。

构建或测试此源码不会产生可安装产物或生产验证结果。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero 通用公共许可证第 3 版授权。参见 [LICENSE](LICENSE)、[第三方声明](THIRD-PARTY-NOTICES.md) 与[文档索引](docs/zh-CN/index.md)。 3c6db3d 的 CI 已通过，涵盖 SOCKS5 UDP 出口集成与共享会话按流类型路由。该结果早于 aeee1d5 的配置驱动 H3 改动；本次更新时 aeee1d5 的 CI 仍在运行，因此不宣称其成功。
