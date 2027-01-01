# 模块地图

[English](../en/modules.md) | **简体中文** · [文档索引](index.md)

本页按职责列出主要项目。项目级 README 是工程说明；精选的用户指南说明如何运行系统。`src/` 中存在某个项目，不代表宿主已经接入它——请查看[状态与限制](status.md)。`src/` 下没有独立 README 的其他辅助项目包含工具、模型或研究代码。旧 TS1/HTTP 通道栈，未接入的 Firewall、Gateway、KernelGateway 与 Relay 项目，以及旧 Socks5 代理、Identity、Rollout、Qr 与 Nodes 分享/订阅项目及测试已在 v1 中移除；Linux 与 macOS 内核网关及 L3 客户端宿主现位于 `Lingran.L3.Hosts`，仅由 CLI 与 ServerHost 通过显式 `l3` opt-in 组合；Relay 未交付。

## 主程序与面向用户的项目

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **Lingran.Cli** | `lingran` 前台客户端：check-config、run、离线策略模拟、规则集初始化、系统代理 restore/recover、Linux 网络调优、帮助 | [README](../../src/Lingran.Cli/README.md) |
| **Lingran.ServerHost** | 出口/cover 服务器：serve、check-config、token issue/list/revoke/rotate | [README](../../src/Lingran.ServerHost/README.md) |
| **Lingran.Desktop** | Avalonia 开发者预览壳（已包含在未签名便携归档中；默认 LegacyV0 TCP，可显式启用 http3Exit/u2Look），带 Fluent 2 外观、共享命令栏、运行时活动日志（最近 200 条脱敏条目）、快照诊断、能力边界与经校验的运行时加载选项；第二轮新增手动高对比度主题、会话级减少动效、Refresh（F5）与每页单一标题/描述；已记录的本地检查：Desktop.Tests **98/98**、Release 构建 0 警告/0 错误，无头 Avalonia.Headless+Skia 1360×880 帧不是原生验收；CUA 原生窗口走查因审批超时受阻，原生验收待完成 | [README](../../src/Lingran.Desktop/README.md) |
| **Lingran.Desktop.Runtime** | 桌面预览共享的进程内运行时 | [README](../../src/Lingran.Desktop.Runtime/README.md) |

## 客户端、配置与策略

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **Lingran.Entry** | 回环 HTTP CONNECT、SOCKS5 CONNECT 与协商后的 UDP ASSOCIATE 监听器 | [README](../../src/Lingran.Entry/README.md) |
| **Lingran.ClientHost** | 组合入口、策略、自定义 DNS、出口与 TUN TCP 调度 | [README](../../src/Lingran.ClientHost/README.md) |
| **Lingran.Config** | 严格版本化 JSON 模型、密钥引用、校验与脱敏序列化 | [README](../../src/Lingran.Config/README.md) |
| **Lingran.Policy** | 内存编译器、规则求值、池、选择器与保护底线 | [README](../../src/Lingran.Policy/README.md) |
| **Lingran.Policy.RuleSets** | 把策略匹配接到已编译规则集与只读存储目录 | [README](../../src/Lingran.Policy.RuleSets/README.md) |
| **Lingran.Dns / Lingran.Dns.Host** | DNS 线协议客户端、上游、缓存与进程内宿主生命周期 | [Dns](../../src/Lingran.Dns/README.md) · [Dns.Host](../../src/Lingran.Dns.Host/README.md) |

## 传输、服务端与出口

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **Lingran.QuicStreams** | LegacyV0、显式启用的 QUIC-FEC/1 与 http3Exit 配置、QUIC-STREAM/1 客户端/服务端、可选 UDP DATAGRAM；FEC 流适配器与 CLI/ServerHost 覆盖项（不含 Desktop）；内置 MsQuic 绑定池化接收段并为每条流复用一个发送操作槽（本地分配审计；不声明速度优势） | [README](../../src/Lingran.QuicStreams/README.md) |
| **Lingran.StreamCore** | 洁净室 C# StreamCore wire v2 引擎：GF(256)/Cauchy FEC 块、自适应速率/校验控制、按节拍的发送/接收器与全双工会话，并在自有连接的 Linux UDP 套接字可用 `sendmmsg`/`recvmmsg` 时提供可选 Linux batch I/O（`ProtocolConfig.EnableLinuxBatchIo` 默认 true）。通过 Security/Carrier/Client 项目用于显式启用的 StreamCoreV1 载体；有界 FEC 块复用（每会话最多 32 个发送块/8 个接收块）与可选同步发送快路径把回环托管分配从 3.293 降至 0.215–0.244 GB/GiB，但不声明吞吐/CPU 优势。主代码树还新增显式启用的 `RateControlMode {Fate, Brutal, Bbr}` 与 `BrutalRateMbps`（取代 `FixedRateMbps`）以及每会话有界出站队列；本地弱网/raw-wire 结果仅为回环/引擎观测，未做 Linux 完整产品栈重跑，也不声明 A1 或公网性能/抗检测结果。 | [README](../../src/Lingran.StreamCore/README.md) |
| **Lingran.StreamCore.Carrier** | 单套接字共享 UDP 载波，含 endpoint+SessionId 解复用、有界的每会话数据报传输与握手处理器适配；已接入 ServerHost 的 StreamCoreV1 监听器。 | — |
| **Lingran.StreamCore.Security** | 仅 TLS 1.3 的 `ts1-streamcore/1` SslStream 安全层，带显式信任根/EKU/主机名校验与 TLS 内 TS1Q bearer 准入；已接入 ServerHost 与 StreamCoreV1 客户端组合器。 | [README](../../src/Lingran.StreamCore.Security/README.md) |
| **Lingran.StreamCore.Client** | 仅客户端、显式启用的 StreamCoreV1 组合器：严格信任根、TLS 1.3 + ALPN `ts1-streamcore/1` + TLS 内 TS1Q，每条被代理 TCP 流对应一个已连接 UDP 套接字与一条 StreamCore 会话；仅由 CLI/ClientHost 在 `quicStream.profile: streamCoreV1` 时组合，不接入 Desktop。 | — |
| **Lingran.TlsTcp / Lingran.TlsTcp.Portable / Lingran.TlsPortable** | 显式启用的 T1/TLS-TCP 载体（真实 TCP + TLS 1.3 多路复用、10 字节帧与 credit-windowed 出口流、LegacyV0 可选的 UDP→TCP 回退）以及面向 Windows 10 Schannel 等缺少原生 TLS 1.3 平台的纯 C# TLS 1.3 流后端；仅 CLI/ServerHost，默认关闭、未接入 Desktop。已记录证据：25 项 fake-transport 聚焦测试、便携 TLS/回退测试与 Windows 无整形回环产品烟测（357.156 Mbps，不是门槛结果）；尚无整形 T1 Linux 运行。 | [TlsPortable](../../src/Lingran.TlsPortable/README.md) |
| **Lingran.FastTcp** | 实验性仅 C# 类 TCP 引擎/模拟器与 `Lingran.FastTcp.Experiment` 工具；未被产品宿主引用，不是产品配置档案，没有回退接线或默认变更。已记录 66 项 Release 套件、确定性瓶颈模拟、TLS 1.2 回环 shim 与负向对照、WinDivert 供给/预检，以及在两台隔离测试主机上的 C# Linux TUN 透明 TCP 接管（标准 curl HTTP/1.1 探测与并发真实 TCP 基准）；Windows 真实抓包在本非提权工作站被阻塞（Win32 错误 5）。当前原型不是产品默认，T1 仍是当前首选候选。T2 可以管理员/系统服务权限并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口（除非另行获批，不编写新的 C/内核驱动）；TUN 实验台是原始 TCP 加回环 HTTP/1.1 后端，不含 TLS/认证/封面，受损网络、竞争公平性、与 T1/VLESS 并排、稳定性与抗检测证据尚未测量。 | [FastTCP 实验](fasttcp-experiment.md) |
| **Lingran.UdpCarrier** | 实验性独立 LUC/1 UDP 载体原型，带模拟器、本地内核回环工具与 `sim`/`loopback`/`policy` CLI；没有产品项目引用它，它也不是产品配置档案。已记录的本地验证：36 项测试通过；托管批量 I/O 缓存把回环分配从约 361 降至 15.7–20.3 MB/GB，而 AEAD 中位吞吐未提升，[LUC/1 公平测量预案](luc1-fair-measurement.md)尚未执行。证据仅为虚拟时间模型与无损伤本机回环；没有真实网络/A1/Hysteria2 对比，没有前向保密，不声明吞吐或抗检测优势。 | [README](../../src/Lingran.UdpCarrier/README.md) |
| **Lingran.QuicFec** | GF(2^8) 系统 Cauchy Reed-Solomon 编解码、编码 DATAGRAM 发送/接收、FEC 控制帧、丢包估计器与接收信用，供 QUIC-FEC/1 流适配器使用；已接入 CLI 与 ServerHost，未接入 Desktop。`Lingran.QuicFec.Bench` 仅是开发用基准辅助；不声明性能优势。 | — |
| **Lingran.MsQuic / Lingran.MsQuic.Hosting** | 原生运行时加载、证书校验、宿主辅助与 bearer 准入协议 | [MsQuic](../../src/Lingran.MsQuic/README.md) · [MsQuic.Hosting](../../src/Lingran.MsQuic.Hosting/README.md) |
| **Lingran.QuicLook** | 为显式 `http3Exit` + `lookProfile: u2Look` 提供的受管、仅客户端 U2 外观栈；无静默回退；仅 CUBIC。M4 加固与基准测试已合入；大流量下比原生 MsQuic 慢约 2 倍；不声明速度优势或最终抗检测资格（u2Look 抗检测评估尚未通过）。 | — |
| **Lingran.QuicLook.Probe** | QuicLook 外观/传输切片的开发用命令行探测与抓包/校验辅助；不是面向用户的宿主 | — |
| **Lingran.Cover** | HTTPS cover 站点（welcome、static、mirror）与证书加载/校验 | [README](../../src/Lingran.Cover/README.md) |
| **Lingran.Auth** | bearer 令牌生命周期与仅摘要存储 | [README](../../src/Lingran.Auth/README.md) |
| **Lingran.Exit** | 数值 TCP/UDP 出口编解码、授权器/连接器契约与套接字连接器 | [README](../../src/Lingran.Exit/README.md) |
| **Lingran.L3** | QUIC-L3/1 协议核心：控制/数据编解码、IPv4/IPv6 校验、租约、重组、信用限制与内存 TUN 测试接缝；在 Android 客户端中由 `Mobile.Core` 封装，并由显式 opt-in L3 宿主路径组合 | [README](../../src/Lingran.L3/README.md) |
| **Lingran.L3.Quic** | MsQuic QUIC-L3/1 客户端/服务端会话，含 TLS 1.3、TS1Q 准入、DATAGRAM、租约与控制；由 `Mobile.Core` 的 `L3QuicTunClient` 封装（尚未在 Android 上做运行时验证）。`RequestedMtu` 是客户端上限：服务端拒绝高于自身配置 `mtu` 的请求（`0x1204`），否则精确按请求值 OFFER；客户端在 `beforeConfirm` 前拒绝过大的 OFFER（已记录的本地修复） | [README](../../src/Lingran.L3.Quic/README.md) |
| **Lingran.L3.Hosts** | `L3TunHost`、Linux/Windows/macOS 客户端路由/地址平台、Linux/macOS 14+ 内核网关后端与 Windows WinDivert Model R2 网关后端；仅由显式 `l3` opt-in 组合（macOS 网关为双栈，并针对 XNU 的 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退，真实门禁运行 52879994546 通过，macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M；Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过，含干净 `StopAsync` 回滚；macOS 客户端后端仅有真实 utun 地址/路由门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；WinDivert 由操作者提供，不是 WFP 内核 NAT；不增加签名） | [README](../../src/Lingran.L3.Hosts/README.md) |

## 移动客户端基础

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **Lingran.Mobile.Core** | 平台无关移动契约、共享客户端 v1 配置加载、感知捕获的 TUN 计划、基于 `L3QuicClientSession` 的真实 `L3QuicTunClient` 适配器、基于 fd 的 POSIX TUN 设备、重连策略与 `VpnServiceController` 生命周期 | [README](../../src/Lingran.Mobile.Core/README.md) |
| **Lingran.Mobile.Android** | Avalonia.Android 外壳、应用私有 `files/l3` 配置运行时、VPN 授权 `MainActivity`、带重连的前台 `LingranVpnService` 与感知捕获的 `AndroidTunBinder`；构建已验证的客户端，Android 运行时未验证；配置缺失/无效或原生预检失败时失败关闭 | [README](../../src/Lingran.Mobile.Android/README.md) |
| **Lingran.Mobile.Core.Tests** | 移动核心的 110 个托管测试与 4 个原生门控主机回环测试（共 114 个；已记录的本地 Windows 移动修复移植运行：110 通过、4 原生门控跳过） | — |

## 规则集

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **Lingran.RuleSets** | 确定性规则集编译器与匹配器 | [README](../../src/Lingran.RuleSets/README.md) |
| **Lingran.RuleSets.Builtin** | 内嵌的 16 规则集规范目录 | [README](../../src/Lingran.RuleSets.Builtin/README.md) |
| **Lingran.RuleSets.Update** | 清单校验、分阶段更新、回退与回滚 | [README](../../src/Lingran.RuleSets.Update/README.md) |
| **Lingran.RuleSets.Feed** | 宿主驱动的 GitHub 发布/来源读取器；无定时器或守护进程 | [README](../../src/Lingran.RuleSets.Feed/README.md) |
| **Lingran.RuleSets.Tool** | 离线原型规则集数据构建工具 | [README](../../src/Lingran.RuleSets.Tool/README.md) |

## 平台集成与支持库

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **Lingran.Tun.Host / Lingran.Tun / Lingran.SplitTun** | 显式 Windows TUN 前台宿主、Wintun 包装、路由后端、分流捕获/保护规划与日志 | [Tun.Host](../../src/Lingran.Tun.Host/README.md) · [Tun](../../src/Lingran.Tun/README.md) · [SplitTun](../../src/Lingran.SplitTun/README.md) |
| **Lingran.SystemProxy.Host / Lingran.SystemTuning** | 系统代理事务辅助；Linux TCP 自动调优命令 | [SystemProxy.Host](../../src/Lingran.SystemProxy.Host/README.md) · [SystemTuning](../../src/Lingran.SystemTuning/README.md) |
| **Lingran.Diagnostics / Lingran.Diagnostics.Host** | 诊断目录、脱敏报告与宿主适配器 | [Diagnostics](../../src/Lingran.Diagnostics/README.md) · [Diagnostics.Host](../../src/Lingran.Diagnostics.Host/README.md) |
| **Lingran.Acme** | 由 ServerHost 的显式宿主自持生命周期组合的 ACME 库；没有专用 ACME CLI 管理 | [README](../../src/Lingran.Acme/README.md) |
| **Lingran.Nodes** | 节点清单、凭据、本地快照与 Desktop 导入模型；仅库 | [README](../../src/Lingran.Nodes/README.md) |
| **Lingran.Policy.Entry** | 面向入口的策略门；未接入 ClientHost | [README](../../src/Lingran.Policy.Entry/README.md) |

## 解决方案与验证

| 路径 | 用途 |
| :--- | :--- |
| `Lingran.slnx` | 含 108 个项目（56 个源码、52 个测试）的桌面解决方案；与移动解决方案合计 115 个项目（61 个源码、54 个测试） |
| `Lingran.Mobile.slnx` | 含 7 个项目（5 个源码、2 个测试）的移动解决方案：`Mobile.Core`、`Mobile.Android`、`Mobile.iOS`、`Mobile.iOS.Core`、`Mobile.iOS.Tunnel`、`Mobile.Core.Tests` 与 `Mobile.iOS.Tests`；应用项目分别需要 Android 或 iOS 工作负载 |
| `Lingran.Core.slnf` | 与树检查保持同步的核心源码/测试筛选器 |
| `packaging/release/` | v1.0.0 跨平台便携归档构建器（CLI/ServerHost/Desktop）、移动预览打包、发布索引与 smoke 测试；[README](../../packaging/release/README.md) |
| `tests/Lingran.FairBench/` | C# 实验性公平测量工具（产品栈/thin-QUIC/Hysteria2/Xray VLESS-REALITY/T1/tcp-netem/原始 StreamCore runner）；第二阶段本地 Windows 交叉对照在无损时接近持平、1% 正向丢包时崩溃，`tcp-netem` 仅有单元测试，没有性能硬门通过；[README](../../tests/Lingran.FairBench/README.md) |
| `eng/anti-detect-c1/` | 离线/工程性 C1 抗检测评估 harness；已记录的本地套件 85 项测试 OK（3 项跳过），含重试工件隔离与采集前计划结构校验修复；没有抓包、批准、模型或 R1/R2 运行，不构成门禁结果；[README](../../eng/anti-detect-c1/README.md) |
| `packaging/windows-x64/` | 随 Windows 归档打包的 PowerShell `smoke.ps1` 源码；[README](../../packaging/windows-x64/README.md) |
| `scripts/ci/` | 项目树与文档检查、MsQuic 清单/暂存与 macOS dylib 构建脚本 |
| `scripts/v1/` | 隐私扫描与验收探测脚本 |
| `tests/` | 单元、回环与端到端测试套件；原生门控用例需要固定 MsQuic 运行时 |

## 相关页面

[架构](architecture.md) · [开发与测试](development.md) · [状态与限制](status.md) · [安全与信任](security.md)

---

[English](../en/modules.md) | **简体中文** · [文档索引](index.md)
