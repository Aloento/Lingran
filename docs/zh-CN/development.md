# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md)

> 本页说明如何构建源代码树并试用其有界开发宿主切片。这不是安装或部署指南：不存在可安装产品、完整受支持宿主或最终用户配置。

## 环境要求

- .NET SDK **11.0.101**，由 `global.json` 固定。解决方案目标为 `net11.0` 和 C# 15，启用可空引用类型，并把警告视为错误。
- Go **1.27.5**，只用于 `src/TsubasaSharp.V1.Edge.H3` 下的独立 HTTP/3 边缘模块。
- 平台专用模块需要相应的操作系统能力。完整的六平台支持矩阵尚未验证。

## 构建并运行测试

在仓库根目录执行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 85 个项目：44 个源代码项目和 41 个测试项目。解决方案包含 v1 库、有界宿主切片、部分桌面项目、共享支撑库及测试；不包含 Go 边缘。该边缘是独立 Go 模块；参见[其 README](../../src/TsubasaSharp.V1.Edge.H3/README.md) 及自身的构建与检查脚本。在该目录中执行：

```sh
./build.sh
./check.sh
```

同一目录下的可选跨语言回环检查使用 `./integration.sh`：它构建仅测试用的 `TsubasaSharp.V1.H3Bridge.IntegrationHost`，并运行带标签的 Go 测试，对真实 Kestrel introspection 与 .NET 监听器代码验证经签名的 introspection、已认证的 TS1 回显数据报与活动通道复查。它仅使用临时信任密钥、合成凭据与回环；参见[边缘 README](../../src/TsubasaSharp.V1.Edge.H3/README.md)。

部分 ACME 测试是选择启用的，需要本地 ACME 测试服务器与挑战服务器；默认测试套件使用模拟实现。参见 [ACME README](../../src/TsubasaSharp.Acme/README.md)。不要把这类测试指向公共基础设施。

在较早的 `a16bbc5` 快照上，一次本地 Windows Release 的 .NET 解决方案测试运行记录了 **3,262 个通过、12 个跳过、0 个失败**。这是某一时点的开发观测，不是提交入库的测试日志、跨平台结论或生产证据。之后的 V1.Tun 普通测试项目记录了 **90 个通过、1 个跳过**（需显式启用的 Linux 真实内核测试）；它不包含在 3,262 个测试的快照中。Go 边缘有独立的检查。V1.H3Bridge 项目在本地记录了 31 个通过测试；独立的 Go 边缘检查通过，可选的本地 .NET 到 quic-go 集成检查也通过了回显以及活动通道的撤销、轮换与过期场景。CI 在 597a14f 的 Windows 与 Ubuntu 所有工作流任务均已通过；两项隐私闸门运行也都通过。Ubuntu 任务运行了真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试和全部三项编译后的 CLI 子进程端到端测试。这些是开发观测，不是生产证据；不声称当前全解决方案的本地测试总数。

## 测试证明了什么——以及没有证明什么

测试套件是使用生成密钥与证书、合成数据以及回环或文档用地址的单元测试与回环测试。宿主测试覆盖有界切片：V1.ClientHost 用仅测试用载体与闸门驱动其真正的 TS1 运行时、Policy 与 Entry 回环路径，包括数字 TCP 出口请求/应答；V1.ClientHost.Http2 组合测试不做网络 I/O。V1.ServerHost 用生成的证书与回环监听器测试其 Kestrel Cover 切片，以及可选的已认证 HTTP/2 TS1 通道；真实宿主 TLS 1.3 测试在已记录的 Windows 10 主机上被跳过，并在 Ubuntu CI 中运行。五条回环端到端测试以显式测试授权器与连接器组合 ClientHost、ServerHost 的可选 HTTP 通道、Exit.Hosting 与 TcpExitService；CLI 单元测试还使用合成及回环输入和测试注入的真实 ClientHost。三项编译后的 CLI 子进程回环测试驱动真正的命令连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据及显式信任根，并检查监听前拒绝 DNS 配置且合成的令牌不会泄露；Windows 10 上跳过 TLS 测试。桌面外壳测试覆盖核心服务与视图模型，并静态检查 XAML 无障碍资源（焦点样式选择器、自动化名称/标签、实时区域、颜色数值与本地化诊断）；这些检查不验证布局、键盘导航、屏幕阅读器或实际渲染对比度。桌面外壳只记录了自动启动，没有交互、视觉或屏幕阅读器验证。V1.H3Bridge 测试使用真实回环 h2c Kestrel 端点、回环 TCP 对端与合成信任密钥；它们覆盖不签发能力令牌的经签名复查应答、被撤销、轮换、过期与未知令牌统一得到 401，以及证明域隔离。另一项已记录的跨语言检查让 Go 边缘与仅测试用的 .NET 桥接及 Auth 宿主通过回环组合，覆盖经签名的 introspection、已认证的 TS1 数据报与活动通道复查：撤销会关闭两条活动通道并以 401 拒绝新准入，轮换会关闭旧通道而新 bearer 可以打开并回显，过期会关闭通道并拒绝再次准入。V1.HttpLane.Hosting 通过内部证据接缝在实际回环 Kestrel 上使用 h2c；RuleSets.Update 使用带自签名测试证书与注入时间的回环 HTTPS feed；Builtin 与 Policy.RuleSets 编译并评估内嵌的 16 集目录。Gateway 与 KernelGateway 测试使用内存会话、注入的数据包接收器以及模拟或注入的命令运行器。V1.Tun 的普通测试使用脚本化原生调用与模拟 `ip` 运行器；其需显式启用的 Linux 内核往返测试只有在一个隔离的用户与网络命名空间中明确启用才会运行。

这些测试不证明生产部署、公共 CA 签发、经生产验证的 TLS 1.3 载体、完整的端到端宿主或外部协议互操作。构建或测试成功不是发布。基准测试工具（`NetemBench` 与 `UdpIoBench`）只是工具，不是生产吞吐证据；也不存在六平台验证。

## 持续集成

GitHub Actions 工作流运行仓库检查。`.github/workflows/ci.yml` 运行隐私、文档链接与解决方案图检查；在 Windows 和 Ubuntu 上以 Release 构建并测试 `TsubasaSharp.slnx`；并在 Ubuntu 上运行 Go 边缘的 `./check.sh`。`.github/workflows/v1-privacy.yml` 运行隐私扫描器测试、已跟踪文件扫描及差异/提交检查。CI 在 597a14f 的 Windows 与 Ubuntu 所有工作流任务均已通过；两项隐私闸门运行也都通过。这些任务覆盖仓库检查、两个构建/测试任务与 HTTP/3 边车检查。Ubuntu 任务为可选 ServerHost 通道运行了有界真实宿主 TLS 1.3 HTTP/2 测试，运行全部五条回环数字 TCP 出口端到端测试及全部三项编译后的 CLI 子进程端到端测试。本地 Windows 10 因 Schannel 缺少 TLS 1.3 仍跳过这些测试。这些是源码级检查，不是生产验收测试：不能证明吞吐、抗检测、六平台支持、可用性或互操作，也不产生可安装产物。

## 运行开发切片

不存在受支持的部署、服务、安装器或打包发布。可以在本地试用有界开发宿主、库、部分桌面外壳与仅测试用的集成宿主：

- **V1.ServerHost** 是可执行文件，提供 `serve --config <server.json>` 与 `check-config --config <server.json>` 命令。它加载严格校验的 ServerConfig，并为欢迎、静态或镜像站点运行 Kestrel HTTPS Cover 监听器。证书模式、所需的风险确认与密钥解析器选项见[其 README](../../src/TsubasaSharp.V1.ServerHost/README.md)。默认的 `serve` 与 `check-config` 路径仅有 Cover。通过仅限库使用的 `ServerHostOptions.HttpLane`，.NET 调用方可以在同一监听器上增加经认证、仅限 TLS 1.3 的 HTTP/2 TS1 通道，并提供由调用方提供的处理程序与调用方拥有的 bearer 令牌存储；该选项不在 ServerConfig 或 CLI 中，通道绑定的凭据会在活动期间定期复查。显式 ACME 设置与类型化生命周期 API 新增宿主管理的账户密钥导入、持久状态与租约、HTTP-01 与手动 DNS-01 处理、已存证书采用、续期检查及经 Cover 的证书重载/回滚；没有 ACME CLI 命令，仅用模拟 CA 与本地 Pebble CA 测试过，Cloudflare DNS-01/TLS-ALPN-01 宿主接线尚未测试。宿主没有内置应用处理程序、Identity、网关、TUN、通用配置热重载、管理监听器或操作系统服务；`check-config` 不绑定监听器，也不联系 CA。
- **V1.ClientHost** 是供 V1.Cli 使用的库；本身不是可执行文件。.NET 调用方从校验后的 ClientConfig 构建计划，显式解析节点密钥，并提供按节点的载体工厂与准入闸门。随后它为仅限数字目标的 SOCKS5/HTTP CONNECT TCP 流驱动真正的 TS1 会话运行时、策略评估和回环 Entry 服务器。它发送 V1.Exit 的严格数字 TCP 请求，并等待两字节状态应答后才把流交给 Entry；非成功或畸形应答都会重置该流，不会回退到旧出口协议。它不自带生产载体工厂，也不实现 DNS、UDP、TUN、系统代理、局域网共享或 HTTP/3。
- **V1.ClientHost.Http2** 使用现有客户端宿主，为每个计划节点显式组合一个 HTTP/2 载体与认证闸门。它要求 HTTPS 端点以及每个节点都有匹配且仍有效的凭据，组合过程不做网络 I/O，也不是传输鉴定。
- **V1.Exit** 定义承载于 TS1 可靠字节流之上的严格纯数字 TCP 出口请求/应答协议。其服务需要调用方提供的授权器与连接器接缝，以全部拒绝授权器为显式安全默认值，不支持 DNS、域名、UDP、TUN 或 ICMP。它不是可执行文件。**V1.Exit.Hosting** 为已准入的 ServerHost HTTP 通道会话提供处理程序适配器：每次调用创建单次使用的出口服务，跟随通道取消，自身不增加 DNS、UDP、NAT、防火墙、租户隔离或认证。
- **V1.Cli** 提供有界前台客户端宿主 `tsubasa`，含 `check-config`、`run` 与 `help`。`check-config` 校验严格的客户端配置，带 `--check-secrets` 时组合真正的 HTTP/2 客户端组合而不打开监听器。`run` 使用运维提供的环境变量或文件密钥，通过指向配置 default pool 的唯一终止路由与经真正 HTTP/2 客户端的 TS1 出口，仅为数字 IPv4/IPv6 TCP 提供回环 SOCKS5 与 HTTP CONNECT。两条命令都接受可选的 `--trust-root <file>`：含 1–64 个 `CERTIFICATE` 块且不超过 1 MiB 的严格 UTF-8 PEM 包替换所有已配置节点的平台信任，同时保留 HTTPS、HTTP/2、TLS 1.3、证书有效期与主机名校验；非证书块、私钥、格式错误或非 UTF-8 内容，以及不可读或过大的文件在查找密钥前以脱敏诊断失败关闭。节点按健康但延迟未知处理。它拒绝规则集与 Store 密钥引用，无健康探测、跨节点重试/监管器、DNS/域名或 UDP、TUN、系统代理、安装器、服务、ACME 命令或 GUI。编译后的 CLI 子进程回环测试以真正的 `run` 命令连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口：SOCKS5 使用环境变量凭据，HTTP CONNECT 使用仅所有者可读文件凭据及信任根，并检查监听前拒绝 DNS 配置且合成的令牌不会泄露；Windows 10 上跳过 TLS 测试。本地未对真实远端节点执行 `run`；参见[其 README](../../src/TsubasaSharp.V1.Cli/README.md)。
- **V1.Desktop** 与 **V1.Desktop.Core** 是部分 Avalonia 桌面外壳及其本地核心。它们有七个导航视图（Dashboard、Network、Nodes、Policy、Insights、Tools、Settings），只有四个本地切片：严格的 workspace 配置校验/诊断及脱敏 JSON、只读本地 TS1 节点快照、不持久化令牌的 manifest/config 导入预览，以及不含探针的诊断目录。其余视图为空状态。无运行时连接、TUN 或代理工作。发布测试覆盖核心并静态检查 XAML 无障碍资源与本地化诊断；只记录了自动启动，没有交互、视觉、屏幕阅读器或键盘导航验证。它不是可打包产品。
- **V1.Tun** 是面向 `/dev/net/tun` 边界与 SplitTun 路由事务的仅限 Linux 的库。其普通测试套件使用脚本化原生调用与模拟 `ip` 运行器；已记录的 Windows 运行通过 90 个测试，并跳过 1 个需显式启用的真实内核往返测试。该测试需要隔离的 Linux 用户与网络命名空间，并可使用 `/dev/net/tun` 与 iproute2；切勿为运行它而削弱主机安全设置或暴露宿主网络。其限制（包括非持久的内存事务日志与未解决的链路缺失状态）见[其 README](../../src/TsubasaSharp.V1.Tun/README.md)。该库未接入 ClientHost 或 ServerHost。
- **V1.H3Bridge.IntegrationHost** 是可选跨语言检查使用的仅测试用宿主，不可部署。它为 `./integration.sh` 组合真实的 .NET 桥接与 Auth 监听器，使用临时回环信任密钥与合成凭据；它既不是生产宿主，也不是 V1.Session 组合。

Go 边缘单独构建，未接入 ServerHost 或 ClientHost 切片；只有仅测试用的集成宿主为可选回环检查将其组合起来。当前边界和缺失的验证见[项目状态](status.md)。

## 文档与贡献

- 文档以 `docs/en` 与 `docs/zh-CN` 下的成对集合维护，主题与链接相互对应。请在同一变更中保持两种语言一致。
- 文档、测试与夹具中只能使用回环或文档用地址、示例域名和合成凭据。不要贡献真实节点地址、域名、凭据或个人路径。
- `python scripts/v1/privacy-scan.py --tracked` 检查已跟踪文件中的常见敏感内容。它是一项自动检查，不是保证。

## 许可证

Tsubasa-Sharp 采用 AGPL-3.0-only 许可证。参见 [LICENSE](../../LICENSE) 与[第三方声明](../../THIRD-PARTY-NOTICES.md)。Go 边缘有独立的声明与 SBOM。
