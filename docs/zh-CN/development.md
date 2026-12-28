# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md)

> 本页说明如何构建源代码树并试用其有界开发宿主切片。这不是安装或部署指南：不存在可安装产品、完整受支持宿主或最终用户配置。

## 环境要求

- .NET SDK **11.0.101**，由 `global.json` 固定。解决方案目标为 `net11.0` 和 C# 15，启用可空引用类型，并把警告视为错误。
- Go **1.27.5**，用于 `src/TsubasaSharp.V1.Edge.H3` 下的独立 HTTP/3 边缘模块，以及 `src/TsubasaSharp.V1.H3Client.Helper` 下的 HTTP/3 客户端辅助程序。
- 平台专用模块需要相应的操作系统能力。完整的六平台支持矩阵尚未验证。

## 构建并运行测试

在仓库根目录执行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 99 个项目：51 个源代码项目和 48 个测试项目。解决方案包含 v1 库、有界宿主切片、部分桌面项目、共享支撑库及测试；不包含 Go 边缘。该边缘是独立 Go 模块；参见[其 README](../../src/TsubasaSharp.V1.Edge.H3/README.md) 及自身的构建与检查脚本。在该目录中执行：

```sh
./build.sh
./check.sh
```

同一目录下的可选跨语言回环检查使用 `./integration.sh`：它构建仅测试用的 `TsubasaSharp.V1.H3Bridge.IntegrationHost`，并运行带标签的 Go 测试，对真实 Kestrel introspection 与 .NET 监听器代码验证经签名的 introspection、已认证的 TS1 回显数据报与活动通道复查。它仅使用临时信任密钥、合成凭据与回环；参见[边缘 README](../../src/TsubasaSharp.V1.Edge.H3/README.md)。

同一目录下的另一个可选检查 `./integration-serverhost.sh` 通过回环驱动 ServerHost H3 组合（配置 h3 或 ServerHostOptions.H3）、真正的 Go HTTP/3 子进程和仅使用标准协议的 quic-go 客户端。它是一项本地检查，不属于 CI；参见[宿主 README](../../src/TsubasaSharp.V1.ServerHost/README.md)。

部分 ACME 测试是选择启用的，需要本地 ACME 测试服务器与挑战服务器；默认测试套件使用模拟实现。参见 [ACME README](../../src/TsubasaSharp.Acme/README.md)。不要把这类测试指向公共基础设施。

在较早的一次本地 Windows Release 快照中，.NET 解决方案运行通过，有部分跳过且没有失败。这是某一时点的开发观测，不是提交入库的测试日志、跨平台结论或生产证据。后来一次已记录的 Windows Release 运行中，V1.Tun 的普通测试通过并跳过了两项需显式启用的实时测试；本地 Windows Wintun 缺失适配器探针记录 3/3 通过，且未创建适配器。Go 边缘有独立的检查。V1.H3Bridge 项目在本地记录了 31 个通过测试；独立的 Go 边缘检查通过，可选的本地 .NET 到 quic-go 集成检查也通过了回显以及活动通道的撤销、轮换与过期场景。aeee1d5 的 push 工作流全部五个任务均通过，包括 Ubuntu `HTTP/3 client integration checks` 任务；两项隐私闸门运行也都通过。默认套件包含一项确定性的 HTTP/2 客户端完成回归测试：本地请求体尚未完成时，有效响应帧之后紧跟响应 EOF，应得到 `TransportError` 与 `IOException`，而不是 `Completed`。Ubuntu 任务运行了真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试和编译后的 CLI HTTP/2 子进程端到端测试。该 HTTP/3 客户端集成任务还运行了编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试；H3Client 相关测试也已运行。默认套件还运行了使用现有 TS1 运行时的合成探针 ServerHost HTTP/3 边车组合，Go 边缘检查也在 CI 中通过。依赖辅助程序的 V1.H3Client 集成事实同样需显式启用，并使用回环合成数据；未启用时跳过七项。可选的本地 Go sidecar 集成脚本和需显式启用的 Pebble ACME 测试不在 CI 中。这些是开发观测，不是生产证据。6a8889e 的本地 Windows Release 运行退出码为 0，跳过依赖环境的测试，无失败。

## 测试证明了什么——以及没有证明什么

测试套件是使用生成密钥与证书、合成数据以及回环或文档用地址的单元测试与回环测试。宿主测试覆盖有界切片：V1.ClientHost 用仅测试用载体与闸门驱动其真正的 TS1 运行时、Policy 与 Entry 回环路径，包括数字 TCP 出口请求/应答，以及使用回环及合成输入、通过调用方自有 DnsHost 进行的可选显式域名解析；V1.ClientHost.Http2 组合测试不做网络 I/O。V1.H3Client 单元测试覆盖载体与辅助程序协议；七项依赖辅助程序的回环集成事实需显式启用。V1.ServerHost 用生成的证书与回环监听器测试其 Kestrel Cover 切片、可选的已认证 HTTP/2 TS1 通道，以及使用现有 TS1 运行时的合成探针 ServerHost HTTP/3 边车组合；真实宿主 TLS 1.3 测试在已记录的 Windows 10 主机上被跳过，并在 Ubuntu CI 中运行。五条回环端到端测试以显式测试授权器与连接器组合 ClientHost、ServerHost 的可选 HTTP 通道、Exit.Hosting 与 TcpExitService；CLI 单元测试还使用合成及回环输入和测试注入的真实 ClientHost。编译后的 CLI HTTP/2 子进程回环测试驱动真正的命令连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据及显式信任根；回环 UDP DNS 服务器通过显式自定义 DNS 驱动域名 SOCKS5 与 HTTP CONNECT；另一项用例检查 Fake-IP 以及缺少 `--dns-trust-root` 的 DoH 上游会在监听前被拒绝，并检查令牌不外泄。Windows 10 上跳过 TLS 测试。ServerHost 已配置的 TCP/UDP 出口测试使用真正的组合处理程序、相互独立的允许列表与回环套接字；真实宿主 TLS 1.3 路径在本地 Windows 10 上跳过；CI 运行 52277680443 在 Ubuntu 与 Windows 上均通过命名的正向服务器 TCP/UDP 出口测试，其生命周期夹具仅用于测试。另行的一条需显式启用的编译后 CLI HTTP/3 端到端测试使用真正的 Go 辅助程序与边缘，经 TLS 1.3/QUIC 与 TS1 到回环 TCP 出口；Ubuntu CI 在 aeee1d5 运行了它。桌面外壳测试覆盖核心服务与视图模型，并静态检查 XAML 无障碍资源（焦点样式选择器、自动化名称/标签、实时区域、颜色数值与本地化诊断）；这些检查不验证布局、键盘导航、屏幕阅读器或实际渲染对比度。桌面外壳只记录了自动启动，没有交互、视觉或屏幕阅读器验证。V1.H3Bridge 测试使用真实回环 h2c Kestrel 端点、回环 TCP 对端与合成信任密钥；它们覆盖不签发能力令牌的经签名复查应答、被撤销、轮换、过期与未知令牌统一得到 401，以及证明域隔离。另一项已记录的跨语言检查让 Go 边缘与仅测试用的 .NET 桥接及 Auth 宿主通过回环组合，覆盖经签名的 introspection、已认证的 TS1 数据报与活动通道复查：撤销会关闭两条活动通道并以 401 拒绝新准入，轮换会关闭旧通道而新 bearer 可以打开并回显，过期会关闭通道并拒绝再次准入。V1.HttpLane.Hosting 通过内部证据接缝在实际回环 Kestrel 上使用 h2c；RuleSets.Update 使用带自签名测试证书与注入时间的回环 HTTPS feed；Builtin 与 Policy.RuleSets 编译并评估内嵌的 16 集目录。Gateway 与 KernelGateway 测试使用内存会话、注入的数据包接收器以及模拟或注入的命令运行器。V1.Tun 的普通测试使用脚本化原生调用、内存边界与模拟 `ip` 运行器；Windows 测试使用脚本化的 Wintun 失败场景以及不创建适配器的真实 DLL 缺失适配器探针。其需显式启用的 Linux 内核往返测试只有在一个隔离的用户与网络命名空间中明确启用才会运行；未演练 Windows 提升权限后的适配器创建、读写与删除。ServerHost H3 测试默认使用合成探针；上节所述的可选本地脚本使用真正的 Go 子进程与 quic-go 客户端。后续测试还覆盖配置后的 `ServerHost` HTTP 通道与令牌存储、`Dns.Host` 的回环监听/路由/缓存、`Relay` 的下一跳路由与失败关闭结果，以及 `Diagnostics.Host` 的探针注册。Ubuntu CI 命名的 `TcpTlsProbeTests` 通过了 `HostnameMismatch`、`UntrustedChain`、`ValidTrustedTls12` 与 `ValidTrustedTls13`；这些是有限测试，不是生产鉴定。有界合成测试还覆盖确定性的 PostAsync 取消归属，以及可选的域名解析。新增的诊断插桩记录上一次 TCP 分派异常与流状态以便诊断；它不改变应答映射或修复该故障。

这些测试不证明生产部署、公共 CA 签发、经生产验证的 TLS 1.3 载体、完整的端到端宿主或外部协议互操作。构建或测试成功不是发布。基准测试工具（`NetemBench` 与 `UdpIoBench`）只是工具，不是生产吞吐证据；也不存在六平台验证。

## 持续集成

GitHub Actions 工作流运行仓库检查。`.github/workflows/ci.yml` 运行隐私、文档链接与解决方案图检查；在 Windows 和 Ubuntu 上以 Release 构建并测试 `TsubasaSharp.slnx`；并在 Ubuntu 上运行 Go 边缘的 `./check.sh`。`.github/workflows/v1-privacy.yml` 运行隐私扫描器测试、已跟踪文件扫描及差异/提交检查。在 aeee1d5，push 工作流全部五个任务均成功，两项隐私闸门运行也都成功。稍后的 75469de 拉取请求工作流全部五个任务通过，但其 push 工作流有一项 Ubuntu ClientHostTcpExitTests 失败（Timeout 被映射为 SOCKS 应答 3 而不是 6）。这些任务覆盖仓库检查、两个构建/测试任务、HTTP/3 边车检查，以及 Ubuntu 的 `HTTP/3 client integration checks` 任务；该任务运行真正的 Go 辅助程序、Go 边缘与 .NET 回环 HTTP/3 客户端集成。Ubuntu 任务为可选 ServerHost 通道运行了有界真实宿主 TLS 1.3 HTTP/2 测试，运行全部五条回环数字 TCP 出口端到端测试及编译后的 CLI HTTP/2 子进程端到端测试，其中包含编译后的数字 UDP 中继与显式自定义 DNS 域名流。该 HTTP/3 客户端集成任务还运行了编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试。默认测试套件还包括合成探针 ServerHost HTTP/3 边车组合；Go 边缘检查通过。可选的本地 Go sidecar 集成脚本和需显式启用的 Pebble ACME 测试不在 CI 中。本地 Windows 10 因 Schannel 缺少 TLS 1.3 仍跳过这些测试；本地 Windows Wintun 缺失适配器探针记录 3/3 通过，且未创建适配器。这些是源码级检查，不是生产验收测试：不能证明吞吐、抗检测、六平台支持、可用性或互操作，也不产生可安装产物。Ubuntu 命名的 `TcpTlsProbeTests` 通过了 `HostnameMismatch`、`UntrustedChain`、`ValidTrustedTls12` 与 `ValidTrustedTls13`。

## 运行开发切片

不存在受支持的部署、服务、安装器或打包发布。可以在本地试用有界开发宿主、库、部分桌面外壳与仅测试用的集成宿主：

- **V1.ServerHost** 是可执行文件，提供 `serve --config <server.json>` 与 `check-config --config <server.json>` 命令。它加载严格校验的 ServerConfig，并为欢迎、静态或镜像站点运行 Kestrel HTTPS Cover 监听器。证书模式、所需的风险确认与密钥解析器选项见[其 README](../../src/TsubasaSharp.V1.ServerHost/README.md)。默认的 `serve` 与 `check-config` 路径仅有 Cover。严格可选的 `ServerConfig.httpLane` 可在同一监听器上增加一条经认证、仅限 TLS 1.3 的 HTTP/2 TS1 通道：路径、现有文件令牌存储目录、规范数字 CIDR 与 TCP 端口的显式允许列表在绑定前处理；允许判断先于 socket 连接器，宿主组合令牌存储、允许列表授权器、`TcpExitHttpLaneSessionHandler` 与 `SocketTcpExitConnector`，该通道仅处理 TCP 出口，拒绝 TLS 1.2 兼容模式，并在活动期间复查绑定凭据。`token issue`、`token list`、`token revoke`、`token rotate` 命令管理该存储：明文仅返回一次，存储只含摘要与元数据，撤销或轮换会使旧令牌与活动通道失效。仅限库的 `ServerHostOptions.HttpLane` 是另一种方式：调用方自行提供处理程序与 bearer 令牌存储，同样自动复查；配置通道与库通道不能合并。显式 ACME 设置与类型化生命周期 API 新增宿主管理的账户密钥导入、持久订单/续期状态与租约、已配置的回环 HTTP-01 与 TLS-ALPN-01 响应器、包括跨宿主实例续接的手动 DNS-01、通过提供方适配器的 Cloudflare DNS-01、已存证书采用、带退避的后台续期及经 Cover 的证书重载/回滚。这些路径仅用隔离模拟、本地 Pebble CA 及伪 HTTPS/本地模拟 DNS 测试过；未记录公共 CA、实时 DNS、真实提供方凭据或真实域名验证，也没有 ACME CLI 命令。需显式启用的 HTTP/3 边车可通过 ServerConfig 中严格可选的 `h3` 节或仅限库的 `ServerHostOptions.H3` 选择。两种路径均在一个配置的字面 IP UDP 监听器（默认与 TCP 相同数字端口）上启动托管的 Go HTTP/3 子进程，使用来自自身配置的已接受 TLS 1.3 证书快照、私有的回环 Welcome/Static/Mirror 源、已认证的 H3Bridge introspection/fabric 和现有 TS1 服务器会话运行时。配置 h3 要求已有的 bearer 令牌文件存储以及规范数字 CIDR 与 TCP 端口的默认拒绝允许列表；只有经签名的本地认证与 TS1 准入之后，它才调用 TCP 出口处理程序与真实 socket 连接器。库选项 ServerHostOptions.H3 要求调用方处理程序与调用方拥有的 bearer 存储。两种形式不能同时使用；配置 h3 也不能与 TLS 1.2 模式或 ACME 组合，且没有 CLI 的 H3 开关。`serve` 与 `check-config` 会遵循该节，且每进程仅加载一次；验证它的客户端需要显式信任根。宿主没有 watchdog、自动重启或证书热重载；配置 H3 下的静态或镜像 Cover 尚未单独演练。两条通道同时启用时，普通 HTTP/3 请求由 Cover 内容响应，而不是进入 HTTP/2 通道；后者仍仅支持 HTTP/2。Cover 自己的 Kestrel 监听器不启用 HTTP/3。宿主没有内置应用处理程序、Identity、网关、TUN、通用配置热重载、管理监听器或操作系统服务；`check-config` 不绑定监听器，也不联系 CA。
- **V1.ClientHost** 是供 V1.Cli 使用的库；本身不是可执行文件。.NET 调用方从校验后的 ClientConfig 构建计划，显式解析节点密钥，并提供按节点的载体工厂与准入闸门。随后它为 SOCKS5/HTTP CONNECT TCP 流驱动真正的 TS1 会话运行时、策略评估和回环 Entry 服务器。TCP CONNECT 默认仅数字目标；调用方可设置 ClientHostOptions.DomainResolver（例如基于自有 DnsHost 的 DnsHostDomainResolver），使 Policy 必须先允许域名，再由解析器通过 DnsHost.ResolveInProcessAsync 依次查询 A 与 AAAA，并在打开数字 TS1 出口流前对每个返回地址再次执行 Policy。失败即拒绝，不调用操作系统解析器或直连，Fake-IP 进程内解析被拒绝，UDP 域名仍被拒绝。CLI 仅在显式配置自定义 DNS 时接入该解析器。它发送 V1.Exit 的严格数字 TCP 请求，并等待两字节状态应答后才把流交给 Entry；非成功或畸形应答都会重置该流，不会回退到旧出口协议。基础库不自带生产载体工厂，本身也不提供 HTTP/3；ClientHost.Http2 与 ClientHost.H3 是独立的显式组合辅助程序。它不实现 TUN、系统代理或局域网共享；仅在显式组合具备 UDP 能力的出口服务时才分派 SOCKS5 UDP ASSOCIATE。
- **V1.ClientHost.Http2** 使用现有客户端宿主，为每个计划节点显式组合一个 HTTP/2 载体与认证闸门。它要求 HTTPS 端点以及每个节点都有匹配且仍有效的凭据，组合过程不做网络 I/O，也不是传输鉴定。
- **V1.H3Client** 通过单独构建、基于 quic-go 的 Go 辅助程序实现使用 HTTP/3 Datagrams 的客户端 TS1 载体，采用 QUIC v1、TLS 1.3、ALPN `h3`、RFC 9221/9297 数据报和扩展 CONNECT `:protocol ts1`。它要求 1–64 个运维提供的 PEM 信任根并校验主机名，拒绝系统根回退、不安全校验、0-RTT、会话票据和明文，使用固定保守报文上限（默认 1,240 字节）而不是路径 MTU 发现；过大的发送失败而不截断。Bearer 通过私有 stdin 传入；每次启动的 HMAC 认证本地 IPC，但不是操作系统边界。辅助程序由运维构建并部署。**V1.ClientHost.H3** 为每个计划节点显式绑定一个工厂与一个绑定凭据的闸门，绑定期间不做网络 I/O；闸门检查是时间点式的，不会终止已建立通道。CLI 仅在显式 `--carrier h3` 时选择该载体；默认是 HTTP/2，配置文件不能选择载体。其辅助程序集成测试需显式启用且仅用回环；未启用时跳过七项。
- **V1.Exit** 定义独立的 TCP 与 UDP 出口服务，二者都要求调用方提供授权器与连接器接缝并以全部拒绝为默认。TCP 服务在 TS1 可靠字节流上实现严格纯数字的请求/应答协议，不支持 DNS、域名、UDP、TUN 或 ICMP。单独的 UdpExitService 只服务 UnreliableMessages 流：每条传输消息恰为一条 UdpExit 消息，每个 DATA 载荷是一个完整 UDP 数据报，绝不拆分或拼接。两者使用环境中的操作系统路由；UDP 为每条流新建套接字。二者都不是可执行文件。启动前都构造好 TCP 与 UDP 出口服务时，它们可共用同一个 Ts1Session：各自声明流类型，接受待处理流时原子校验类型。**V1.Exit.Hosting** 为已准入的 ServerHost HTTP 通道会话提供处理程序适配器：每次调用创建一个单次使用的 TCP 出口服务，跟随通道取消，自身不增加 DNS、UDP、NAT、防火墙、租户隔离或认证。**V1.Exit.Hosting** 还提供组合处理程序，用于在同一已准入会话上同时运行单次使用的 TCP 与 UDP 出口服务，并分别使用独立的授权器与连接器。ClientHost 与 Entry 在显式组合具备 UDP 能力的服务时，用同一策略闸门并在创建套接字前授权，将 SOCKS5 UDP ASSOCIATE 接到 UdpExitService；已记录回环测试使用仅测试用的进程内 TS1 载体接缝，而非生产 TLS 或 HTTP/3。Ts1Session.PostAsync 的取消只可能在 actor 开始操作前生效；提交后，即使服务随后取消，调用方也会收到接受或拒绝的结果。
- **V1.Cli** 提供有界前台客户端宿主 `tsubasa`，含 `check-config`、`run` 与 `help`。`check-config` 校验严格的客户端配置，带 `--check-secrets` 时组合所选真实客户端宿主以做验证，不打开监听器、不连接也不启动辅助程序。`run` 为数字 IPv4/IPv6 TCP 目标提供回环 SOCKS5 与 HTTP CONNECT 及经 default pool 与所选 TS1 出口的显式数字 UDP SOCKS5 UDP ASSOCIATE，并且仅在配置将 `dns.mode` 显式设为 `custom` 且包含 pools 与默认池时，才为域名 TCP CONNECT 提供服务；此时它组合受限的进程内 DnsHost 及其解析器，不打开 DNS 监听器，也不在首个域名 CONNECT 前发出 DNS 查询。没有自定义 DNS 时，域名失败关闭；system DNS 模式也不会启用域名解析。它使用运维提供的环境变量或文件密钥，通过指向配置 default pool 的唯一终止路由与经真正所选载体（默认 HTTP/2）的已配置 TS1 出口工作。两条命令都接受可选的 `--trust-root <file>`：含 1–64 个 `CERTIFICATE` 块且不超过 1 MiB 的严格 UTF-8 PEM 包替换所有已配置节点的平台信任，同时保留 HTTPS、TLS 1.3、证书有效期与主机名校验；默认载体仍要求 HTTP/2。非证书块、私钥、格式错误或非 UTF-8 内容，以及不可读或过大的文件在查找密钥前以脱敏诊断失败关闭。两条命令还接受仅用于显式自定义 DNS 的可选 `--dns-trust-root <file>`：含 1–64 个 CERTIFICATE 块且不超过 1 MiB 的严格 UTF-8 PEM 包，独立于载体信任根；只要任一池有 DoH 或 DoT 上游就必须提供，且绝不隐式使用 DNS 的平台信任。Fake-IP 自定义 DNS 会在监听或查找密钥前被拒绝；主机名 DoH/DoT 因缺少已配置的 bootstrap 地址而被拒绝；字面 IP 的 DoH/DoT 通过检查，但没有已记录的真实加密交换。默认载体是 HTTP/2。`--carrier h3` 显式选择经 HTTP/3 Datagrams 的 Go 辅助程序，并要求同时提供 `--trust-root <file>` 与 `--h3-helper <绝对可执行文件路径>`；可选 `--h3-server-name` 为所有节点设置 SNI 与证书主机名目标。不随附 H3 辅助程序可执行文件。解析凭据后，CLI 会在启动辅助程序前从自身环境中清除已解析的密钥环境变量；凭据绝不进入辅助程序参数、日志或文件。`check-config` 不启动辅助程序；`run` 管理其生命周期。H3 不回退到 HTTP/2。UDP 数字转发与域名 DNS 分开：UDP 路径仅接受显式数字 IPv4/IPv6 目标，经 default pool 与所选 TS1 出口转发；即使启用自定义 DNS，UDP 域名也会被拒绝且不会发出 DNS 查询；数字 UDP/53 数据报遵循普通策略路由，并非 DNS 捷径。同一份已编译的 default pool 路由与保护策略用与 TCP 并列的真实 UDP 探测事实校验：回环、私有和受保护目标会被阻止，策略或出口拒绝后绝不回退为直连 I/O。关联、每流与数据报限制仍然适用；超大报文会被丢弃而不会截断，关闭关联会清理其流。节点按健康但延迟未知处理。它拒绝规则集与 Store 密钥引用，无健康探测、跨节点重试/监管器、UDP 域名目标、本地 DNS 服务器或监听器、Fake-IP、TUN、系统代理、安装器、服务、ACME 命令或 GUI。编译后的 CLI HTTP/2 子进程回环测试以真正的 `run` 命令连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据及信任根；回环 UDP DNS 服务器通过显式自定义 DNS 驱动域名 SOCKS5 与 HTTP CONNECT；另一项用例检查 Fake-IP 以及缺少 `--dns-trust-root` 的 DoH 上游会在监听前被拒绝，并检查令牌不外泄。Windows 10 上跳过 TLS 测试。另行的一条需显式启用的编译后 CLI HTTP/3 端到端测试使用真正的 Go 辅助程序与边缘，经 TLS 1.3/QUIC 与 TS1 到回环 TCP 出口；Ubuntu CI 在 aeee1d5 运行了它。CLI 的 H3 与域名解析器组合可编译，但没有端到端测试。本地未对真实远端节点执行 `run`；参见[其 README](../../src/TsubasaSharp.V1.Cli/README.md)。
- **V1.Desktop** 与 **V1.Desktop.Core** 是部分 Avalonia 桌面外壳及其本地核心。它们有七个导航视图（Dashboard、Network、Nodes、Policy、Insights、Tools、Settings），只有四个本地切片：严格的 workspace 配置校验/诊断及脱敏 JSON、只读本地 TS1 节点快照、不持久化令牌的 manifest/config 导入预览，以及不含探针的诊断目录。其余视图为空状态。无运行时连接、TUN 或代理工作。发布测试覆盖核心并静态检查 XAML 无障碍资源与本地化诊断；只记录了自动启动，没有交互、视觉、屏幕阅读器或键盘导航验证。它不是可打包产品。
- **V1.SystemProxy.Host** 是仅限库的事务应用器，处理已验证且携带一个带显式端口的数字回环端点的 V1.Entry SystemProxyPlan。在调用方已就精确方案取得同意后，它只记录将变更的原始值，再经显式调用应用、恢复或恢复事务。Windows 编辑当前用户 Internet Settings，Linux 编辑 GNOME 每用户设置，macOS 编辑一个调用方选定且已存在服务的 web、secure web 与 SOCKS 字段，子进程环境叠加只修改子进程变量。拒绝或外来/已变化的值、冲突及损坏日志都会失败关闭；失败的回滚报告其结果状态，而不是声称已恢复。限制：不启动监听器，未接入宿主或 CLI，无自动启动、watchdog、服务、自动崩溃恢复，不处理系统级或其他用户设置、WinHTTP、WPAD、非空 PAC、macOS 服务发现或网络认证。测试只使用注入的存储与执行器及合成回环数据，从未修改真实操作系统代理设置；宿主接入与真实操作系统验证仍未完成。
- **V1.Dns.Host** 是仅限库的 DNS 宿主组合：`DnsHost.Create` 校验但不绑定，`StartAsync` 绑定一次回环优先的 UDP 和/或 TCP 监听器并返回实际端点或类型化错误，`DisposeAsync` 停止监听器并清空缓存与 Fake-IP 租约。`GetStatus` 脱敏。可选数字 UDP/TCP 上游只向一个字面单播服务器发一个查询，不升级或重试；DoH/DoT 的主机名要求显式 bootstrap，失败返回 SERVFAIL，不跨池转移；Fake-IP 要求显式会话、规则与前缀。非回环绑定需要显式允许客户端（只结构验证）。它不更改操作系统解析器、hosts、防火墙、路由或 TUN，没有独立 CLI、守护进程、入站加密 DNS 监听器、重载、持久化、DNSSEC、递归或区域托管。它还提供无需绑定监听器的进程内解析接口 ResolveInProcessAsync；仅在 Created 或 Running 状态可用，并拒绝启用 Fake-IP 的宿主。CLI 仅在显式启用自定义 DNS 时组合这一进程内路径，不打开 Dns.Host 监听器。
- **V1.Relay** 是独立、宿主无关的 TS1 `ReliableBytes` 下一跳转发核心。每个跳解析严格暂定 176 字节路由信封，需要注入的对端认证与跳授权，并逐字节转发到唯一配置的下一跳或终止处理程序；缺少认证、未知路由、畸形信封、拒绝授权、缺少会话或下一跳失败都会以类型化结果重置当前流，没有通配、兜底、回退或直连。它仅限库、未接入宿主或 CLI，没有传输/TLS/会话建立/身份签名创建；每个中继跳都能看到明文载荷。测试为内存与合成。
- **V1.Diagnostics.Host** 是三种宿主探针的显式库适配器：无参数 `HostProbeRegistration.Create()` 只注册 `config.rules-snapshot`；提供选项时最多增加一个 `net.tcp-tls`（一个显式主机名与端口，仅公共单播，真实证书校验握手，不发送应用数据）和一个 `net.local-proxy`（一个显式回环端点，应答有界 SOCKS5 greeting 或 HTTP OPTIONS）。25 项中其余 22 项保持不可用，不自动运行也不修复。正向 TLS 1.3 探针测试在 Linux 上运行并在所有 Windows 测试宿主上跳过。未接入其他宿主或 CLI。

- **V1.Tun** 是面向操作系统 TUN 设备边界与 Linux 路由事务的库。其 Linux `/dev/net/tun` 设备强制严格的单 IPv4/IPv6 数据包边界，并在写入前校验 IPv4 首部校验和；其 Linux 路由适配器执行 SplitTun 平台计划，带所有权检查及回滚/恢复。Windows 仅提供 Wintun 设备包装，沿用同一单数据包契约、独占读/写闸门，默认 `OpenExisting` 并可选需提升权限的 `Create` 模式；它不配置 Windows 路由、地址、DNS、MTU 或防火墙策略，未提供显式绝对 DLL 路径时，只从`AppContext.BaseDirectory`（应用程序目录）加载 wintun.dll，绝不使用当前目录、PATH 或其他搜索路径，故调用方必须保护该目录；显式绝对路径仍受支持。macOS 没有原生后端。其普通套件使用脚本化原生调用、内存边界与模拟 `ip` 运行器；已记录的 Windows Release 运行通过并跳过两项需显式启用的实时测试。本地 Windows Wintun 缺失适配器探针记录 3/3 通过，且未创建适配器。Windows 提升权限后的适配器创建/读写与 Linux 真实内核往返未演练。后者需要隔离的 Linux 用户与网络命名空间，并可使用 `/dev/net/tun` 与 iproute2；切勿为运行它而削弱主机安全设置或暴露宿主网络。其限制（包括非持久的内存事务日志与未解决的链路缺失状态）见[其 README](../../src/TsubasaSharp.V1.Tun/README.md)。该库未接入 ClientHost、ServerHost 或 SplitTun 宿主路径。
- **V1.H3Bridge.IntegrationHost** 是可选跨语言检查使用的仅测试用宿主，不可部署。它为 `./integration.sh` 组合真实的 .NET 桥接与 Auth 监听器，使用临时回环信任密钥与合成凭据；它既不是生产宿主，也不是 V1.Session 组合。

Go 边缘单独构建，未接入 ClientHost。严格可选的 ServerConfig.h3 节或 ServerHostOptions.H3 是将其作为托管子进程与现有 TS1 服务器运行时一起运行的需显式启用组合；仅测试用的集成宿主为可选本地检查组合它，且不可部署。当前边界和缺失的验证见[项目状态](status.md)。

## 文档与贡献

- 文档以 `docs/en` 与 `docs/zh-CN` 下的成对集合维护，主题与链接相互对应。请在同一变更中保持两种语言一致。
- 文档、测试与夹具中只能使用回环或文档用地址、示例域名和合成凭据。不要贡献真实节点地址、域名、凭据或个人路径。
- `python scripts/v1/privacy-scan.py --tracked` 检查已跟踪文件中的常见敏感内容。它是一项自动检查，不是保证。

## 许可证

Tsubasa-Sharp 采用 AGPL-3.0-only 许可证。参见 [LICENSE](../../LICENSE) 与[第三方声明](../../THIRD-PARTY-NOTICES.md)。Go 边缘有独立的声明与 SBOM。


已记录的 CI 证据：a0a3197 的 push 工作流（运行 52285754451）和 pull-request 工作流（运行 52285765380）全部五个任务均通过；两项隐私闸门也成功（运行 52285754504 与 52285765518）。Ubuntu 拉取请求任务记录了以下命名用例通过：编译后的 CLI 经真实 TLS 1.3 HTTP/2 出口中继数字 IPv4/IPv6 UDP 及最大数据报、即使配置自定义 DNS 也拒绝 UDP 域名且不发出 DNS 查询、受保护 UDP 目标失败关闭且无绕过或授权、以及通过自定义 DNS 解析 SOCKS5 与 HTTP CONNECT 域名。此前，bcaa6a4 的 push 与 pull-request 工作流全部五个任务均通过（运行 52284923972 与 52284930603），两项隐私闸门也成功（运行 52284923946 与 52284930613）。ClientHost 的 TCP 出口状态头与中继路径现在检测上游 EOF 时仅统计从出口实际读到的应答字节，因此对端 FIN 之后送达的有效状态不再被误判为截断状态；这是通过仅测试用载体控制投递顺序的确定性回归覆盖的结果，并非对先前间歇性故障的自然复现。本次更新时不宣称之后提交的 CI 结果。这些有界回环结果不是生产鉴定。
