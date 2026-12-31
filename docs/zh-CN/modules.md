# 模块地图

[English](../en/modules.md) | **简体中文** · [文档索引](index.md)

本页按职责列出主要项目。项目级 README 是工程说明；精选的用户指南说明如何运行系统。`src/` 中存在某个项目，不代表宿主已经接入它——请查看[状态与限制](status.md)。`src/` 下没有独立 README 的其他辅助项目包含工具、模型或研究代码。旧 TS1/HTTP 通道栈，未接入的 Firewall、Gateway、KernelGateway 与 Relay 项目，以及旧 Socks5 代理、Identity、Rollout、Qr 与 Nodes 分享/订阅项目及测试已在 v1 中移除；Linux 与 macOS 内核网关及 L3 客户端宿主现位于 `TsubasaSharp.L3.Hosts`，仅由 CLI 与 ServerHost 通过显式 `l3` opt-in 组合；Relay 未交付。

## 主程序与面向用户的项目

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Cli** | `tsubasa` 前台客户端：check-config、run、离线策略模拟、规则集初始化、系统代理 restore/recover、Linux 网络调优、帮助 | [README](../../src/TsubasaSharp.Cli/README.md) |
| **TsubasaSharp.ServerHost** | 出口/cover 服务器：serve、check-config、token issue/list/revoke/rotate | [README](../../src/TsubasaSharp.ServerHost/README.md) |
| **TsubasaSharp.Desktop** | Avalonia 开发者预览壳（已包含在未签名便携归档中；默认 LegacyV0 TCP，可显式启用 http3Exit/u2Look） | [README](../../src/TsubasaSharp.Desktop/README.md) |
| **TsubasaSharp.Desktop.Runtime** | 桌面预览共享的进程内运行时 | [README](../../src/TsubasaSharp.Desktop.Runtime/README.md) |

## 客户端、配置与策略

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Entry** | 回环 HTTP CONNECT、SOCKS5 CONNECT 与协商后的 UDP ASSOCIATE 监听器 | [README](../../src/TsubasaSharp.Entry/README.md) |
| **TsubasaSharp.ClientHost** | 组合入口、策略、自定义 DNS、出口与 TUN TCP 调度 | [README](../../src/TsubasaSharp.ClientHost/README.md) |
| **TsubasaSharp.Config** | 严格版本化 JSON 模型、密钥引用、校验与脱敏序列化 | [README](../../src/TsubasaSharp.Config/README.md) |
| **TsubasaSharp.Policy** | 内存编译器、规则求值、池、选择器与保护底线 | [README](../../src/TsubasaSharp.Policy/README.md) |
| **TsubasaSharp.Policy.RuleSets** | 把策略匹配接到已编译规则集与只读存储目录 | [README](../../src/TsubasaSharp.Policy.RuleSets/README.md) |
| **TsubasaSharp.Dns / TsubasaSharp.Dns.Host** | DNS 线协议客户端、上游、缓存与进程内宿主生命周期 | [Dns](../../src/TsubasaSharp.Dns/README.md) · [Dns.Host](../../src/TsubasaSharp.Dns.Host/README.md) |

## 传输、服务端与出口

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **TsubasaSharp.QuicStreams** | LegacyV0、显式启用的 QUIC-FEC/1 与 http3Exit 配置、QUIC-STREAM/1 客户端/服务端、可选 UDP DATAGRAM；FEC 流适配器与 CLI/ServerHost 覆盖项（不含 Desktop） | [README](../../src/TsubasaSharp.QuicStreams/README.md) |
| **TsubasaSharp.QuicFec** | GF(2^8) 系统 Cauchy Reed-Solomon 编解码、编码 DATAGRAM 发送/接收、FEC 控制帧、丢包估计器与接收信用，供 QUIC-FEC/1 流适配器使用；已接入 CLI 与 ServerHost，未接入 Desktop。`TsubasaSharp.QuicFec.Bench` 仅是开发用基准辅助；不声明性能优势。 | — |
| **TsubasaSharp.MsQuic / TsubasaSharp.MsQuic.Hosting** | 原生运行时加载、证书校验、宿主辅助与 bearer 准入协议 | [MsQuic](../../src/TsubasaSharp.MsQuic/README.md) · [MsQuic.Hosting](../../src/TsubasaSharp.MsQuic.Hosting/README.md) |
| **TsubasaSharp.QuicLook** | 为显式 `http3Exit` + `lookProfile: u2Look` 提供的受管、仅客户端 U2 外观栈；无静默回退；仅 CUBIC。M4 加固与基准测试已合入；大流量下比原生 MsQuic 慢约 2 倍；不声明速度优势或最终抗检测资格（u2Look 抗检测评估尚未通过）。 | — |
| **TsubasaSharp.QuicLook.Probe** | QuicLook 外观/传输切片的开发用命令行探测与抓包/校验辅助；不是面向用户的宿主 | — |
| **TsubasaSharp.Cover** | HTTPS cover 站点（welcome、static、mirror）与证书加载/校验 | [README](../../src/TsubasaSharp.Cover/README.md) |
| **TsubasaSharp.Auth** | bearer 令牌生命周期与仅摘要存储 | [README](../../src/TsubasaSharp.Auth/README.md) |
| **TsubasaSharp.Exit** | 数值 TCP/UDP 出口编解码、授权器/连接器契约与套接字连接器 | [README](../../src/TsubasaSharp.Exit/README.md) |
| **TsubasaSharp.L3** | QUIC-L3/1 协议核心：控制/数据编解码、IPv4/IPv6 校验、租约、重组、信用限制与内存 TUN 测试接缝；在 Android 客户端中由 `Mobile.Core` 封装，并由显式 opt-in L3 宿主路径组合 | [README](../../src/TsubasaSharp.L3/README.md) |
| **TsubasaSharp.L3.Quic** | MsQuic QUIC-L3/1 客户端/服务端会话，含 TLS 1.3、TS1Q 准入、DATAGRAM、租约与控制；由 `Mobile.Core` 的 `L3QuicTunClient` 封装（尚未在 Android 上做运行时验证） | [README](../../src/TsubasaSharp.L3.Quic/README.md) |
| **TsubasaSharp.L3.Hosts** | `L3TunHost`、Linux/Windows/macOS 客户端路由/地址平台、Linux/macOS 14+ 内核网关后端与 Windows WinDivert Model R2 网关后端；仅由显式 `l3` opt-in 组合（macOS 网关为双栈，并针对 XNU 的 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退，真实门禁运行 52879994546 通过，macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M；Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过，含干净 `StopAsync` 回滚；macOS 客户端后端仅有真实 utun 地址/路由门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；WinDivert 由操作者提供，不是 WFP 内核 NAT；不增加签名） | [README](../../src/TsubasaSharp.L3.Hosts/README.md) |

## 移动客户端基础

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Mobile.Core** | 平台无关移动契约、共享客户端 v1 配置加载、感知捕获的 TUN 计划、基于 `L3QuicClientSession` 的真实 `L3QuicTunClient` 适配器、基于 fd 的 POSIX TUN 设备、重连策略与 `VpnServiceController` 生命周期 | [README](../../src/TsubasaSharp.Mobile.Core/README.md) |
| **TsubasaSharp.Mobile.Android** | Avalonia.Android 外壳、应用私有 `files/l3` 配置运行时、VPN 授权 `MainActivity`、带重连的前台 `TsubasaVpnService` 与感知捕获的 `AndroidTunBinder`；构建已验证的客户端，Android 运行时未验证；配置缺失/无效或原生预检失败时失败关闭 | [README](../../src/TsubasaSharp.Mobile.Android/README.md) |
| **TsubasaSharp.Mobile.Core.Tests** | 移动核心的 106 个托管测试与 4 个原生门控主机回环测试（共 110 个） | — |

## 规则集

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **TsubasaSharp.RuleSets** | 确定性规则集编译器与匹配器 | [README](../../src/TsubasaSharp.RuleSets/README.md) |
| **TsubasaSharp.RuleSets.Builtin** | 内嵌的 16 规则集规范目录 | [README](../../src/TsubasaSharp.RuleSets.Builtin/README.md) |
| **TsubasaSharp.RuleSets.Update** | 清单校验、分阶段更新、回退与回滚 | [README](../../src/TsubasaSharp.RuleSets.Update/README.md) |
| **TsubasaSharp.RuleSets.Feed** | 宿主驱动的 GitHub 发布/来源读取器；无定时器或守护进程 | [README](../../src/TsubasaSharp.RuleSets.Feed/README.md) |
| **TsubasaSharp.RuleSets.Tool** | 离线原型规则集数据构建工具 | [README](../../src/TsubasaSharp.RuleSets.Tool/README.md) |

## 平台集成与支持库

| 项目 | 职责 | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Tun.Host / TsubasaSharp.Tun / TsubasaSharp.SplitTun** | 显式 Windows TUN 前台宿主、Wintun 包装、路由后端、分流捕获/保护规划与日志 | [Tun.Host](../../src/TsubasaSharp.Tun.Host/README.md) · [Tun](../../src/TsubasaSharp.Tun/README.md) · [SplitTun](../../src/TsubasaSharp.SplitTun/README.md) |
| **TsubasaSharp.SystemProxy.Host / TsubasaSharp.SystemTuning** | 系统代理事务辅助；Linux TCP 自动调优命令 | [SystemProxy.Host](../../src/TsubasaSharp.SystemProxy.Host/README.md) · [SystemTuning](../../src/TsubasaSharp.SystemTuning/README.md) |
| **TsubasaSharp.Diagnostics / TsubasaSharp.Diagnostics.Host** | 诊断目录、脱敏报告与宿主适配器 | [Diagnostics](../../src/TsubasaSharp.Diagnostics/README.md) · [Diagnostics.Host](../../src/TsubasaSharp.Diagnostics.Host/README.md) |
| **TsubasaSharp.Acme** | 由 ServerHost 的显式宿主自持生命周期组合的 ACME 库；没有专用 ACME CLI 管理 | [README](../../src/TsubasaSharp.Acme/README.md) |
| **TsubasaSharp.Nodes** | 节点清单、凭据、本地快照与 Desktop 导入模型；仅库 | [README](../../src/TsubasaSharp.Nodes/README.md) |
| **TsubasaSharp.Policy.Entry** | 面向入口的策略门；未接入 ClientHost | [README](../../src/TsubasaSharp.Policy.Entry/README.md) |

## 解决方案与验证

| 路径 | 用途 |
| :--- | :--- |
| `TsubasaSharp.slnx` | 含 87 个项目（47 个源码、40 个测试）的桌面解决方案 |
| `TsubasaSharp.Mobile.slnx` | 含 7 个项目（5 个源码、2 个测试）的移动解决方案：`Mobile.Core`、`Mobile.Android`、`Mobile.iOS`、`Mobile.iOS.Core`、`Mobile.iOS.Tunnel`、`Mobile.Core.Tests` 与 `Mobile.iOS.Tests`；应用项目分别需要 Android 或 iOS 工作负载 |
| `TsubasaSharp.Core.slnf` | 与树检查保持同步的核心源码/测试筛选器 |
| `packaging/release/` | v1.0.0 跨平台便携归档构建器（CLI/ServerHost/Desktop）、移动预览打包、发布索引与 smoke 测试；[README](../../packaging/release/README.md) |
| `packaging/windows-x64/` | 随 Windows 归档打包的 PowerShell `smoke.ps1` 源码；[README](../../packaging/windows-x64/README.md) |
| `scripts/ci/` | 项目树与文档检查、MsQuic 清单/暂存与 macOS dylib 构建脚本 |
| `scripts/v1/` | 隐私扫描与验收探测脚本 |
| `tests/` | 单元、回环与端到端测试套件；原生门控用例需要固定 MsQuic 运行时 |

## 相关页面

[架构](architecture.md) · [开发与测试](development.md) · [状态与限制](status.md) · [安全与信任](security.md)

---

[English](../en/modules.md) | **简体中文** · [文档索引](index.md)
