# 项目状态

**简体中文** | [English](../en/status.md) · [文档索引](index.md)

> **基础与有界集成切片仍在进行 — 尚未发布，也不可安装。**
>
本树是独立 v1 重写的进行中成果，不是已发布的 v1.0.0。它已有有界开发宿主（服务器、客户端库与 CLI）、部分桌面外壳与仅测试用集成宿主，但没有完整的端到端产品、软件包、安装器、服务或受支持部署。尚未验证任何生产声明——吞吐、抗检测、六平台支持或可用性。

## 概览

| 项目 | 状态 |
| --- | --- |
| v1.0.0 发布 | 无 |
| 可安装或可交付产物 | 无 |
| 完整端到端宿主 | 无 |
| 有界开发宿主切片 | ServerHost 可执行文件：默认仅 Kestrel HTTPS Cover，另有仅限库选项启用的已认证 HTTP/2 TS1 通道与托管 Go HTTP/3 边车，二者分别需要调用方处理程序与调用方拥有的 bearer 存储；并有显式 ACME 生命周期 API。ClientHost 库：配置驱动的回环数字 TCP CONNECT，由调用方注入密钥、载体与闸门，并支持独立的数字 TCP 与 UDP 出口服务。V1.Cli：带可选 `--trust-root <file>` 信任包的 `tsubasa check-config` 与 `run` 有界前台客户端宿主。V1.Desktop：部分本地 Avalonia 外壳。V1.Exit.Hosting：把已准入通道会话交给 TcpExitService 的处理程序适配器。 |
| 生产级载体 | 无；HTTP/2 通道适配器以及可选 ServerHost HTTP/2 与 HTTP/3 路径有有界测试，但未达到生产鉴定 |
| 生产验证 | 未完成 |
| 当前阶段 | 独立重写基础；有界开发集成切片 |

## 本树中的内容

.NET 解决方案包含 48 个源代码项目和 45 个测试项目（共 93 个）；Go HTTP/3 边缘是独立模块。本树已从孤立库发展为若干有意限制范围的集成切片，但不包含完整的产品宿主。

| 领域 | 本树已有 | 缺失或尚未验证 |
| --- | --- | --- |
| TS1 与会话 | TS1 协议核心；带安全证据与切换规则的载体无关会话运行时；V1.HttpLane.Hosting HTTP/2 通道适配器与载体工厂；V1.Exit 严格数字 TCP 与经认证的 UDP 出口协议（两种服务相互独立，不能在同一会话共用）；V1.ClientHost.Http2 按节点显式组合 HTTP/2；V1.H3Client 经独立 Go 辅助程序提供基于 QUIC v1/TLS 1.3 HTTP/3 Datagrams 的客户端 TS1 载体，要求运维提供的 PEM 信任根并校验主机名，V1.ClientHost.H3 按节点显式组合该载体及其凭据闸门 | 独立的 UdpExitService 未接入 ClientHost、UDP ASSOCIATE、Entry、TUN、DNS 或 Fake-IP，且 TcpExitService 与 UdpExitService 不能共用同一会话。V1.Session 未注册 HTTP/3 载体工厂；可选 ServerHost H3 路径包装 ITs1CarrierConnection 并直接使用现有 TS1 服务器会话，H3Client 是显式组合：CLI 仅在 `--carrier h3` 时选择它，HTTP/2 是默认且配置文件不能选择载体，H3Bridge 不是 Session 载体。无拥塞控制；无完整的用户态可靠传输；无生产级 QUIC 或 TCP 吞吐；无经过生产验证的 TLS 1.3 载体 |
| HTTP 通道 | HTTP/2 通道库、接入会话且自动复查活动通道凭据的 HTTP/2 宿主适配器；带经签名 bearer introspection 与活动通道复查的 Go HTTP/3 边缘、.NET 回环桥接与仅限库的 ServerHostOptions.H3 边车 | V1.Session 未注册 HTTP/3 载体工厂；可选 ServerHost H3 路径包装 ITs1CarrierConnection，并直接使用现有 TS1 服务器会话，H3Bridge 不是 Session 载体。Go 边缘在通道开启时认证 bearer；活动通道按已核验的 subject/令牌组分派一个 worker，通过经签名的轮询复查（默认每秒一次；可配置为 50 毫秒至五分钟）。令牌特定的拒绝会关闭该组的所有通道，其他 introspection 传输或协议失败会关闭全部活动组；没有逐数据报认证，轮询与共享的 introspection 闸门可能延迟检测，已经准入的数据报仍可能到达。回环 HMAC 链路仍未加密，没有操作系统进程隔离，也没有肯定的准入确认。可选的 ServerHost H3 组合启动真正的 Go 子进程，默认使用合成探针；可选的真实 Go 集成脚本不在 CI 中。HTTP/2 通道客户端只有在响应与本地请求体的帧序列都干净完成时才报告 `Completed`：有效响应帧之后，如果本地请求体尚未完成便遇到响应 EOF，则会报告 `TransportError`（`IOException`），而不是已完成的通道，因此某些 HTTP/2 栈用来表示服务端重置或强制失效的提前 EOF 不会被误判为优雅完成。双方都确实干净结束后，远端恶意或中止关闭带来的后续零字节 EOF 在本层不可区分，取决于 HTTP 栈是否报告重置。无生产 QUIC 载体；无跨厂商或负载验证；本地 HTTP/2 通道运行时测试使用 h2c/TLS 1.2；在 a133838 的一个已通过 Ubuntu CI 任务中，有界真实宿主 TLS 1.3 HTTP/2 测试、五条回环数字 TCP 出口端到端测试与编译后的 CLI HTTP/2 子进程端到端测试均已运行。Ubuntu 还运行了编译后的 CLI HTTP/3 回环端到端测试和全部 30 项 H3Client 测试，无跳过。无生产鉴定 |
| 边缘与前门 | Cover HTTPS 监听器库（欢迎、静态、镜像），带回环管理 Host/Origin 校验；带 `serve` 和 `check-config` 的 V1.ServerHost 可执行文件、仅限库选项启用的已认证 HTTP/2 TS1 通道与托管 Go HTTP/3 边车，以及宿主拥有的 ACME 生命周期；Auth 令牌生命周期与 HTTP/2 活动通道凭据自动失效 | 不使用库选项时 ServerHost 只暴露 Cover。ACME 证书准备因失败、取消或暂停等待手动 DNS 而退出时，会释放已绑定的挑战监听器，并使待处理的手动 DNS 状态可由后续启动继续。H3 与 HttpLane 同时启用时，普通 HTTP/3 请求由 Cover 内容响应，而不是进入 HTTP/2 通道；后者仍仅支持 HTTP/2。宿主 ACME 生命周期支持已配置的回环 HTTP-01 与 TLS-ALPN-01 响应器、手动 DNS-01 与通过其提供方适配器的 Cloudflare DNS-01、已存证书采用、带失败退避的后台续期及 Cover 证书重载/回滚；测试使用隔离模拟服务、本地 Pebble CA 及伪 HTTPS/本地模拟 DNS，没有公共 CA、实时 DNS、实时提供方凭据或真实域名验证。ACME 没有 CLI 命令。没有网关或 TUN 接线，Identity 未接入，也未记录宿主级限速。Cover 自己的 Kestrel 监听器未启用 HTTP/3；独立的可选边车提供有界 H3 路径。本地 Windows 10 因 Schannel 缺少 TLS 1.3 而跳过 TLS 1.3 测试 |
| 配置 | 第 1 版服务器/客户端配置契约；严格解析与校验；确定性与脱敏序列化；类型化密钥引用；纯本地数据路径规划；ServerHost 与 ClientHost 中的有界加载器 | 契约库自身不做文件、密钥、证书、网络或执行操作；无完整宿主或热重载；不支持的设置会被拒绝 |
| 开发宿主 | ServerHost：带证书策略、密钥解析器接缝、预检、仅限库选项启用的已认证 HTTP/2 TS1 通道与托管 Go HTTP/3 边车（含凭据自动复查）的 Kestrel HTTPS Cover 可执行切片，并有显式、宿主拥有的 ACME 生命周期 API。ClientHost：库形态，支持 ClientConfig 规划、显式密钥、注入的按节点工厂与准入闸门、真正的 TS1 运行时、Policy 评估、Entry 回环 SOCKS5/HTTP CONNECT 及数字 TCP 出口请求/应答；V1.ClientHost.Http2 提供可选的按节点显式 HTTP/2 组合；V1.ClientHost.H3 为 H3Client 载体及凭据闸门提供同样的按节点显式组合。V1.Exit.Hosting 把已准入通道会话适配到 TcpExitService。V1.Cli 是带 `check-config` 与 `run` 以及可选 `--trust-root <file>` 显式信任包的有界前台客户端宿主；V1.Desktop 与 V1.Desktop.Core 提供部分、仅本地的 Avalonia 外壳。 | 基础 ClientHost 库没有可执行文件或自带载体，其有界路径仅支持数字 IPv4/IPv6 TCP CONNECT；无 DNS、UDP、TUN、系统代理或局域网共享，也无直连回退；ClientHost.Http2 与 ClientHost.H3 是显式组合辅助程序。CLI 的可选 `--trust-root` 用 1–64 个 PEM CERTIFICATE 锚点（不超过 1 MiB）替换所有节点的平台信任，仍强制 HTTPS、TLS 1.3、证书有效期与主机名校验；默认载体仍要求 HTTP/2。无效文件会在查找密钥前失败关闭。HTTP/2 是默认；`--carrier h3` 显式选择经 HTTP/3 Datagrams 的 Go 辅助程序，并要求同时提供 `--trust-root <file>` 与 `--h3-helper <绝对可执行文件路径>`；可选 `--h3-server-name` 为所有节点设置 SNI 与证书主机名目标。辅助程序不随附。解析凭据后，CLI 会在启动辅助程序前从自身环境中清除已解析的密钥环境变量；凭据绝不出现在辅助程序参数、日志或文件中。`check-config` 不启动辅助程序，`run` 管理其生命周期。H3 不回退到 HTTP/2。它只为回环数字 TCP 提供单条终止路由，无健康探测、重试/监管器或服务，本地未对真实远端节点执行 `run`。三项编译后的 CLI HTTP/2 子进程回环测试驱动真正的命令连接真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口，覆盖使用环境变量凭据的 SOCKS5、使用仅所有者可读文件凭据及信任根的 HTTP CONNECT，以及监听前拒绝 DNS 配置；Windows 10 上跳过 TLS 测试。另有需显式启用的一条编译后 CLI HTTP/3 端到端测试，使用真正的 Go 辅助程序与边缘，经 TLS 1.3/QUIC 与 TS1 到回环 TCP 出口；Ubuntu CI 在 a133838 运行了它。桌面外壳只有四个本地切片，无运行时连接，也无交互或视觉验证。ServerHost 没有内置应用处理程序。回环端到端测试以显式测试授权器和连接器组合 ClientHost → ServerHost 可选通道 → Exit.Hosting → TcpExitService。不存在完整可打包宿主。在 a133838，push 与 pull-request 工作流的全部五个任务均通过，包括 Ubuntu 上的有界 TLS 1.3 HTTP/2 测试、全部五条回环数字 TCP 出口端到端测试、编译后的 CLI HTTP/2 子进程测试，以及 Ubuntu HTTP/3 客户端集成任务；该任务运行真正的 Go 辅助程序、Go 边缘与 .NET 回环集成和编译后的 CLI HTTP/3 端到端测试，30 项 H3Client 测试通过、无跳过。两项隐私闸门也通过。可选的本地 Go sidecar 集成脚本和需显式启用的 Pebble ACME 测试不在 CI 中。本地 Windows 10 仍跳过 TLS 1.3 测试；无生产鉴定。 |
| 系统代理应用 | V1.SystemProxy.Host 是仅限库使用的 V1.Entry SystemProxyPlan 校验后事务应用器：只记录将更改的原始值，要求一个带显式端口的数字回环端点，并且只在调用方对确切方案表示同意后通过显式调用应用、恢复或恢复性处理。后端覆盖当前用户 Windows Internet Settings、GNOME 用户级设置、调用方选择的某个现有 macOS 服务，或子进程环境覆盖。 | 没有监听器、宿主或 CLI 接线、自动启动、watchdog、服务或崩溃恢复；冲突或损坏状态以及被更改或外来值会失败关闭，失败的恢复会报告结果状态。测试从未更改真实 Windows 注册表、gsettings、networksetup 或代理设置；只使用注入的存储/执行器及合成回环数据。真实操作系统行为与宿主集成仍未验证。 |
| 网关组件 | 局部 TS1 可靠 IP 包网关适配器；监听器声明与 Linux nftables 监听器防火墙方案/执行器；带产物日志的 Linux 内核网关 TUN、路由与防火墙辅助 | 未接入宿主或有界 HTTP/2 路径；无完整路由/NAT 或 TCP 终止；无已记录的特权端到端验证；无完整网关 |
| 策略与规则 | 内存内 Policy 引擎与编译快照；Policy.RuleSets 适配器；内嵌的 16 集 Builtin 目录；带严格 v5 清单、全 16 集校验、原子切换、回退、回滚及可选固定 ECDSA 的 RuleSets.Update | Policy.Entry 是仅限库、失败关闭的入口策略门，把真实 V1.Entry 请求交给带原子 last-good 快照的 Policy 求值器；只有符合条件的 Rule-based Route 才会委托一次。ClientHost 仅为其有界数字 TCP 流查询策略；Policy.Entry 未接入 ClientHost、CLI、TUN 或宿主路径；内置目录与更新服务未接入两个宿主；无真实 feed、签名密钥或 PKI，也无后台调度器；规则集线格式未证明互操作；无一般性策略执行 |
| DNS | DoH POST、DoT、缓存、Fake-IP、回环服务器 | 无宿主、操作系统解析器集成、DNSSEC 或 DNS-over-QUIC；ClientHost 不执行 DNS 查询 |
| 本地入口与捕获 | 被 ClientHost 以回环 TCP 模式使用的 Entry 代理前端库；SplitTun 捕获规划器与事务契约；独立的 V1.Tun Linux `/dev/net/tun` 设备与路由事务后端，以及 Windows Wintun TUN 设备库；独立的局部 Gateway/KernelGateway 构件 | V1.Tun 未接入宿主。Linux 是唯一的路由事务后端；Windows 只提供带严格单包读写的 TUN 设备包装，不提供路由、地址、DNS、MTU 或防火墙配置；macOS 没有原生 TUN 后端。已记录的 Windows Release V1.Tun 套件通过，两项需显式启用的真实路径测试被跳过；普通测试使用脚本化原生调用与内存边界。另一次已记录的本地 Windows Wintun 适配器缺失探针通过 3/3，它只检查适配器缺失，不创建适配器。Windows 创建/写入/删除路径与需显式启用的 Linux 内核往返均未运行。无完整路由/DNS、系统代理或数据包路径；ClientHost 拒绝 UDP、局域网共享和域名目标 |
| 节点与身份 | 节点文档、订阅读取器、快照存储、分享 URI；P-256 身份、邀请、成员日志、分享授权台账 | 无调度器或运行时切换；无账户、登录或传输；无界面；未接入宿主 |
| 诊断 | 编排、25 个检查定义、证据规则、报告 | 不附带探针；无修复或执行；无宿主探针集成 |
| 支撑库 | 密码学、编解码、二维码与基准测试工具 | 它们不构成产品 |

## 尚未证明的内容

- **无生产级 QUIC 或 TCP 吞吐结果。** 基准测试工具不是结果，这里也未提交验收基准数据。已记录的开发运行与当前 CI 结果只是所列切片的有界验证，不是生产证据。
- **TLS 1.3 证据是有界的，不是生产鉴定。** a133838 的 push 与 pull-request 工作流全部五个任务均通过；两项隐私闸门均通过。Ubuntu 任务为可选 ServerHost 通道运行了有界真实宿主 TLS 1.3 HTTP/2 测试，运行了全部五条回环端到端数字 TCP 出口测试（ClientHost → ServerHost 通道 → Exit.Hosting → TcpExitService）以及编译后的 CLI HTTP/2 子进程端到端测试。其 HTTP/3 客户端集成任务运行真正的 Go 辅助程序、Go 边缘与 .NET 回环检查以及编译后的 CLI → Go 辅助程序 → Go 边缘 → TLS 1.3/QUIC HTTP/3 → TS1 → TCP 出口回环测试；30 项 H3Client 测试通过、无跳过。CLI 覆盖使用环境变量凭据的 SOCKS5、使用仅所有者可读文件凭据与显式信任根的 HTTP CONNECT，以及监听前拒绝 DNS 配置。默认测试套件还包括使用现有 TS1 运行时的合成探针 ServerHost HTTP/3 边车组合。另有一项确定性回归：有效响应帧之后，本地请求体尚未完成便遇到响应 EOF 时，客户端报告 `TransportError` 与 `IOException`，而不是 `Completed`。可选的本地 Go sidecar 集成脚本和需显式启用的 Pebble ACME 测试不在 CI 中。本地 Windows 10 因 Schannel 缺少 TLS 1.3 而跳过这些测试，许多适配器测试也使用 h2c 或 TLS 1.2。H3Client 测试通过其 Go 辅助程序在回环上运行；七项依赖辅助程序的集成事实在本地默认被跳过，而 Ubuntu CI 在 a133838 运行了全部 30 项且无跳过。不声明性能或真实网络鉴定。端到端测试只使用显式测试授权器与连接器、合成凭据和回环，因此结果不是生产鉴定。另一项已记录的本地集成检查让 Go 边缘与仅测试用的 .NET 桥接及 Auth 宿主通过回环运行，覆盖活动通道的撤销、轮换与过期；它只使用合成数据。
- **无生产级端到端宿主验证。** 回环端到端测试以显式测试授权器与连接器组合客户端库、可选 ServerHost HTTP 通道、Exit.Hosting 与 TcpExitService；CLI 默认使用真正的 HTTP/2 客户端组合，仅在显式选项下使用真正的 HTTP/3 辅助程序路径；编译后的 CLI HTTP/3 测试使用回环，本地未对真实远端节点执行 `run`。ServerHost 没有内置应用处理程序。尚无特权 TUN、路由或防火墙路径的端到端测试。V1.Tun 已记录的普通测试使用注入的原生与命令边界，不是端到端运行。V1.SystemProxy.Host 测试使用注入的存储与执行器以及合成回环数据，从未使用真实操作系统代理设置。
- **无抗检测声明。** 显式启用的 TLS 1.2 与自签名路径被标记为不符合资格；尚未验证任何抗检测方案。
- **无六平台验证。** 部分测试与平台相关；不存在六平台矩阵或独立支持结论。
- **无可用性验收。** 尚未完成产品级可用性研究或用户测试。
- **无独立安全审计。** 范围与限制见[安全模型](security.md)。

## 已规划但尚未接线

- 跨 HTTPS 前门、Auth、TS1 会话、策略、网关/内核网络及操作系统集成的完整组合宿主；当前有界切片与回环测试不是完整的产品宿主；
- 经过生产验证的载体路径与端到端证据：对可选 Go HTTP/3 sidecar 路径与 HTTP/2 TLS 1.3 路径的进一步验证。CI 中记录了有界真实宿主 TLS 1.3 HTTP/2 测试，但没有生产鉴定，也没有连接池、丢包、公平性或长时间运行证据，且 V1.Session 未接入 HTTP/3 载体工厂；
- 围绕 V1.Tun 与局部网关代码完成操作系统集成：组合 TUN 捕获路径、可持久恢复的生产监管器、端到端 DNS/路由/防火墙更改，以及 V1.SystemProxy.Host 库及其回滚的宿主接线与真实操作系统验证；
- 宿主中的规则集目录与更新集成，包括调度；自动更新目前是纯数据库，没有真实 feed 或 PKI；
- 宿主侧诊断探针与修复，以及超出有界 ClientHost TCP 路径之外的传输的策略执行；
- 通过公共 CA 在实时 DNS 上签发 ACME 证书，并使用实时提供方凭据与真实域名验证；尽管配置上支持 HTTP-01、手动 DNS-01、TLS-ALPN-01 与 Cloudflare DNS-01，宿主 ACME 生命周期只使用模拟 CA、本地 Pebble 与伪 HTTPS/本地模拟 DNS 测试，且 ACME 没有 CLI 命令；
- 管理界面、打包、更新器、遥测与其他产品界面。

这些只是预期方向，没有交付日期承诺；上述各项均未端到端实现。独立的 V1.SystemProxy.Host 库不改变这一点：它未接入宿主或 CLI，只运行了注入边界的测试。

## 具体缺失

没有完整的用户态可靠 TCP 传输，没有拥塞控制或公平性实现，也没有达到生产资格的 QUIC 载体。TS1 可靠流核心与有界 HTTP/2 宿主适配器运行的是进程内或回环路径，而不是已交付的生产传输。V1.Tun 提供用于 Linux TUN 与路由事务的库以及 Windows Wintun TUN 设备库（没有 Windows 路由后端），V1.Gateway 与 KernelGateway 是局部的宿主侧构件。它们都没有接入组合的数据包路径，也没有记录在案的特权端到端验证。V1.H3Client 与 V1.ClientHost.H3 是显式库组合；CLI 仅在 `--carrier h3` 时选择 H3，HTTP/2 是默认，配置不能选择载体。V1.SystemProxy.Host 是独立的无宿主接线、也未经过真实操作系统验证的事务库。

## 兼容性

v1 是全新设计。对早期 Tsubasa-Sharp 服务器、配置档、配置、分享链接、API 或线格式，不存在兼容开关、回退路径、旧版模式或迁移导入器。本工作树不能作为早期部署的升级目标。

## 当前可以做什么

阅读源代码、运行开发测试并审阅安全模型，参见[开发与测试](development.md)。V1.ServerHost 的 `check-config` 与 `serve` 命令提供局部的、仅 Cover 的开发切片；可选 HTTP/2 TS1 通道与托管 HTTP/3 边车只通过库选项提供，宿主管理的 ACME 使用类型化 API。V1.Cli 为严格客户端配置、回环数字 TCP 与一条配置好的 default pool 路由提供有界 `tsubasa check-config` 与 `run` 路径；它接受可选 `--trust-root <file>`，并且仅在显式 `--carrier h3` 时选择 HTTP/3，需要 `--trust-root` 与 `--h3-helper`，还可选 `--h3-server-name`；桌面外壳只提供本地切片。V1.Exit 包含带强制调用方钩子的独立数字 TCP 与 UDP 出口服务；V1.H3Client 是带单独构建 Go 辅助程序的仅限库载体；CLI 仅在显式 `--carrier h3` 时选择它，HTTP/2 是默认；V1.SystemProxy.Host 是仅限库、显式调用的事务应用器。这些是开发切片，不是发布或受支持部署。
