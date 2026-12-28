# Tsubasa-Sharp 文档

[English](../en/index.md) · **简体中文** · [项目 README](../../README.zh-CN.md)

> **开发状态。** Tsubasa-Sharp 处于独立 v1 实现的基础阶段。它**不是已发布的 v1.0.0**，也**没有可安装或可部署的产品**。仓库包含相互独立的库、局部原型、有界开发宿主切片与一个部分桌面外壳，尚无完整可运行宿主。

## 文档

- [项目状态](status.md) — 当前已有内容、仍属计划的能力，以及尚未证明的事项。
- [架构](architecture.md) — 计划中的端到端形态、当前模块边界、有界宿主切片与尚未接线的接缝。
- [模块参考](modules.md) — 当前各库、工具与原型的范围和限制。
- [安全模型](security.md) — 设计上的检查、边界与测试注意事项。
- [开发与测试](development.md) — 环境要求、构建与测试命令，以及测试不能证明什么。

## 项目现状

当前开发线包括 TS1 协议核心、带版本的 V1.Config 契约及独立的 v1 模块：Cover、Auth、ACME、Policy、RuleSets、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session，另有局部网关库 V1.Gateway 与 KernelGateway 以及共享支撑库。V1.HttpLane.Hosting 提供 HTTP/2 通道载体适配器与会话宿主；V1.Exit 为 TS1 可靠字节流及不可靠数据报定义严格的数字 TCP 与 UDP 出口协议；V1.ClientHost.Http2 显式组合按节点的 HTTP/2 通道载体。V1.ServerHost 亦可选择启用托管的 Go HTTP/3 sidecar，把已准入通道送入现有 TS1 服务端会话运行时。V1.Exit.Hosting 把已准入的 HTTP 通道会话接入数字 TCP 出口服务；V1.Cli 提供有界的前台客户端命令行；部分 Avalonia 外壳 V1.Desktop（配合 V1.Desktop.Core）只提供本地配置、节点快照、导入预览与诊断目录切片。RuleSets.Builtin、Policy.RuleSets 与 RuleSets.Update 提供内嵌规则数据、策略适配器与纯数据的规则集更新。V1.Policy.Entry 是仅限库、失败关闭的入口策略门，把真实 V1.Entry 流请求映射为真实的 Policy 求值器与编译快照事实：只有符合条件的 Rule-based Route 才会委托下游一次，Direct、DNS、Block、Reject、未知事实与无效目标都不会委托。它尚未接入 ClientHost、CLI 或 TUN，且调用方必须履行其返回的出口选择，因为 dispatcher 接缝并不携带出口选择。V1.Tun 提供独立的原生 `/dev/net/tun` 设备与路由事务后端库，以及 Windows Wintun 设备封装（没有 Windows 路由后端）。V1.SystemProxy.Host 是仅限库的方案应用器，通过显式 apply、restore 与 recover 调用工作，记录原始值并注入操作系统后端；它未接入宿主或 CLI。 V1.H3Client 是仅限库的客户端 TS1 载体，通过单独构建的 Go 辅助程序以 HTTP/3 Datagrams 承载，要求运维提供的 PEM 信任根并校验主机名，禁用 0-RTT 与会话票据。CLI 仅在显式指定 `--carrier h3` 时选择它，并且必须同时提供运维构建的辅助程序路径与信任根文件；HTTP/2 仍为默认，配置文件不能选择载体。V1.ClientHost.H3 是其按节点的显式组合。

现有构件使用 V1.Config，可按有界切片组合，但尚未组成完整或可打包的宿主。可执行的 V1.ServerHost 默认根据显式服务器配置提供 Kestrel HTTPS Cover。.NET 调用方可以通过库选项，在同一 HTTPS 监听器上显式启用一条经认证的 TS1 HTTP/2 通道，并提供调用方拥有的 Bearer 令牌仓库与处理器；该选项不属于 ServerConfig 或 ServerHost 命令行。ServerHost 还可通过类型化宿主生命周期 API 管理显式配置的 ACME 证书，包括持久化的订单与续期状态、HTTP-01 与手动 DNS-01 流程、通过真实 provider 适配器实现的 Cloudflare DNS-01（测试使用伪造 HTTPS 与本地模拟 DNS）、通过已配置宿主监听器实现的 TLS-ALPN-01、已存证书采用、带失败退避的后台续期与 Cover 证书滚动。其测试使用隔离模拟服务与本地 Pebble CA，未针对公共 CA、实时 DNS、节点或生产使用验证。ACME 没有命令行命令，续期租约是本地文件锁而非分布式锁，落盘的私钥依赖操作系统文件权限。只有调用方提供 TCP 出口授权器与连接器时，V1.Exit.Hosting 才会把已准入的会话接入 TcpExitService；现成的全部拒绝授权器不会形成开放中继。V1.ClientHost 库可使用调用方注入的载体工厂与安全闸门，为回环数字 TCP 代理流驱动 Policy、Entry 与 TS1 会话运行时。它使用严格的数字 TCP 出口请求协议，并可通过 V1.ClientHost.Http2 显式绑定 HTTP/2 通道。这些构件不是单一的完整宿主。V1.Cli 提供可执行的 `tsubasa check-config` 与前台 `tsubasa run` 命令：只接受严格的客户端配置、运维提供的环境变量或文件凭据、指向配置 default pool 的唯一终止路由，以及回环 SOCKS5/HTTP CONNECT 数字 IP TCP 流。两条命令都接受可选的 `--trust-root <file>`：至多 1 MiB、含 1–64 个 CERTIFICATE 锚点的严格 UTF-8 PEM 包，它替换所有节点的平台根，但仍要求 HTTPS、HTTP/2、TLS 1.3、证书有效期与主机名校验；无效或不可读文件会在查找密钥前失败关闭。HTTP/2 是默认载体。`--carrier h3` 显式选择通过 HTTP/3 Datagrams 承载的独立 Go 辅助程序，并要求同时提供 `--trust-root <file>` 与 `--h3-helper <绝对可执行文件路径>`；可选的 `--h3-server-name` 为所有节点设置 SNI 与证书主机名目标。H3 辅助程序不随 CLI 分发。`check-config` 不会启动辅助程序；`--check-secrets` 会组合所选宿主进行校验而不建立连接，`run` 则管理辅助程序生命周期。解析凭据后，CLI 在启动辅助程序前从自身环境中清除已解析的密钥环境变量；凭据绝不会经由辅助程序参数、日志或文件传递。选择 H3 时不会回退到 HTTP/2。编译后的 CLI 子进程回环测试针对真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口，覆盖使用环境变量凭据的 SOCKS5、使用仅所有者可读文件凭据与该信任根的 HTTP CONNECT，以及监听前拒绝 DNS 配置。另有一项需显式启用的编译后 CLI HTTP/3 端到端测试，通过真实 Go 辅助程序与边缘，以 TLS 1.3/QUIC 和 TS1 连到回环 TCP 出口。它没有健康探测、域名或 UDP 支持，也不是安装器、服务或 GUI。V1.Desktop 是一个部分 Avalonia 本地外壳，提供配置校验、节点快照、导入预览与诊断目录切片；它不承载运行时连接。静态自动化测试会检查 XAML 可访问性元数据与本地化诊断，但尚无交互键盘、屏幕阅读器、实际渲染对比度或视觉验证记录。V1.ServerHost 通过 ServerHostOptions.H3 提供单独且仅限库选项的 HTTP/3 sidecar：它托管真实的 Go 子进程，默认使用与已配置 HTTPS 监听器相同的数字 UDP 端口，向其提供已接受的 TLS 1.3 证书快照及仅提供 Welcome、Static 或 Mirror 的私有源，并把仅回环、经 HMAC 认证的 h2c introspection 与 fabric 通道接入调用方的 Bearer 令牌仓库及现有 TS1 服务端会话运行时。调用方提供的处理器通过通道载体适配器接收每条已准入的 Ts1Session。该 sidecar 不由 ServerConfig 或命令行启用，没有 watchdog、自动重启或证书热重载，也不能与 TLS 1.2 兼容模式或 ACME 组合。每次启动的 256 位 HMAC 密钥认证其回环链路，一次性能力令牌授权每条通道；两段链路都未加密，也不是操作系统进程隔离边界，因此这缓解而非消除本地信任风险。准入后，Go 边缘通过真实 Bearer 服务对每个活动 subject/token 组执行经签名轮询复查（默认每秒一次；可配置为 50 毫秒至五分钟）：令牌特定的拒绝会关闭该组通道，其他 introspection 失败会关闭全部活动组。检测并非即时，没有逐数据报认证，已经准入的数据报仍可能到达。V1.Tun 提供有界的 Linux `/dev/net/tun` 设备与路由事务后端，以及 Windows Wintun 设备封装，但它仍是独立库，未接入 ClientHost、ServerHost 或完整捕获路径；没有 Windows 路由后端或 macOS 后端，DNS/UDP 捕获集成、局域网共享与生产级载体验证仍然缺位或未经证明。V1.SystemProxy.Host 只通过显式调用应用校验后的数字回环 SystemProxyPlan 并记录变更；它未接入宿主或 CLI，测试使用注入的存储与执行器而非真实操作系统设置，也没有经过验证的真实 Windows、GNOME 或 macOS 行为。

没有安装器、移动客户端、受支持的产品 CLI、服务、受支持的管理控制台、发布包或受支持的部署方式。上述命令行宿主与桌面应用是有界开发切片，不是可打包或受支持的产品。计划中的能力均标注为计划；草案行为与未经验证的功能不会被写成已有功能。

尚无生产级 QUIC 或 TCP 吞吐结果，没有已证明的抗检测能力，没有经过验证的六平台支持，也没有完成的产品可用性验收。a133838 的 push 与 pull-request 两条工作流全部五个任务均通过；两项隐私闸门均成功。默认测试套件包括针对真实 TLS 1.3 HTTP/2 ServerHost 通道的有界回环测试、五项回环数字 TCP 出口组合、编译后 CLI HTTP/2 子进程检查，以及通过合成探针与现有 TS1 运行时组合的 ServerHost HTTP/3 sidecar 测试。Ubuntu HTTP/3 客户端集成任务运行了编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试，并报告 H3Client 测试 30 项通过、无跳过。可选的本地 Go sidecar 集成脚本和需显式启用的 Pebble ACME 测试不在 CI 中，本地 Windows 10 会跳过 TLS 1.3 测试。HTTP/2 通道客户端只有在响应与本地请求体的帧序列都干净完成时才报告 `Completed`：有效响应帧之后，如果本地请求体尚未完成便遇到响应 EOF，则会报告 `TransportError`（`IOException`），而不是已完成的通道，因此某些 HTTP/2 栈用来表示服务端重置或强制失效的提前 EOF 不会被误判为优雅完成。双方都确实干净结束后，远端恶意或中止关闭带来的后续零字节 EOF 在本层不可区分，取决于 HTTP 栈是否报告重置。本文覆盖的最新仓库提交为 a133838。这是局部开发证据，不是生产资格认定。

v1 是全新设计，不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也不包含兼容模式或迁移导入器。

要了解“已有”与“未有”的准确边界，请先读[项目状态](status.md)。
