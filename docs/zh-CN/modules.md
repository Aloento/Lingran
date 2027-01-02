# 模块地图

**简体中文** | [English](../en/modules.md) · [文档索引](index.md)

本页按职责映射当前 main `e5dfbe80` 中的项目。项目存在于 `src/` 不代表宿主已接入；请查[状态与限制](status.md)。主解决方案有 **105 个项目（54 源码、51 测试）**，移动解决方案有 **7 个项目（5 源码、2 测试）**，合计 **112 个项目（59 源码、53 测试）**。载体收敛 `bc0d059e` 已移除 `Lingran.UdpCarrier`、`Lingran.QuicFec`、`Lingran.QuicFec.Bench` 及其测试，以及 LegacyV0/thin-QUIC/LUC/FEC 代码与测试；当前数据平面是带 T1/TLS-TCP 回退的 StreamCoreV1（默认 UDP），另有显式 `http3Exit` cover 与原始 IP L3。raw FastTCP 已通过 ClientHost/CLI/Desktop/ServerHost 作为显式 opt-in 接入（`fastTcpRaw`；raw-only，或配 `fastTcpFallback=true` 与独立端口的三级），默认关闭且未过门；`lossyWan` 是进一步的两端 opt-in。

## 宿主与面向用户的项目

| 项目 | 职责 |
| :--- | :--- |
| **Lingran.Cli** | `lingran` 前台客户端：check-config、run、离线策略模拟、规则集初始化、系统代理恢复/修复、Linux 网络调优、help。 |
| **Lingran.ServerHost** | 出口/cover 服务端宿主：serve、check-config、令牌签发/列表/撤销/轮换、可选服务命令。 |
| **Lingran.Desktop** | Avalonia 开发者预览；Fluent 2 外壳、命令栏、运行时活动日志、诊断、能力边界、加载选项、高对比度、减少动效、Refresh；记录 Desktop.Tests 98/98、Release 构建 0 警告/0 错误；无头帧不是原生验收；CUA 走查受阻，原生验收待完成。 |
| **Lingran.Desktop.Runtime** | 共享进程内运行时：真实 StreamCoreV1 + T1 回退组合器、直接 `tlsTcpV1`、显式 `http3Exit` 与可选 `u2Look`。 |
| **Lingran.Desktop.Core** | Desktop 模型、能力诊断与展示契约。 |

## 客户端、配置与策略

| 项目 | 职责 |
| :--- | :--- |
| **Lingran.Entry** | 回环 HTTP CONNECT 与 SOCKS5 CONNECT；当前配置下 UDP ASSOCIATE 失败关闭。 |
| **Lingran.ClientHost** | 组合入口、策略、自定义 DNS、出口与 TUN TCP 分派；正确等待并发故障切换。 |
| **Lingran.Config** | 严格版本化 JSON 模型、密钥引用、校验与脱敏序列化。默认 profile `streamCoreV1`、`tcpFallback` true、`tlsTcpFlowWindowBytes` 4 MiB；已移除的 LUC/FEC/LegacyV0 字段被拒绝。 |
| **Lingran.Policy / Policy.RuleSets** | 内存规则编译/评估、池、选择器、保护底线与规则集目录集成。 |
| **Lingran.RuleSets / Builtin / Feed / Update / Tool** | 确定性规则集编译器/匹配器、内嵌 16 集目录 `v20261227`、GitHub HTTPS+摘要订阅、暂存更新与离线工具。 |
| **Lingran.Dns / Lingran.Dns.Host** | DNS 线客户端、UDP/TCP/DoH/DoT 上游、缓存与进程内宿主生命周期。 |
| **Lingran.Nodes** | 节点清单、凭据、本地快照与 Desktop 导入模型；仅库。 |
| **Lingran.Policy.Entry** | 面向入口的策略门；未接入 ClientHost。 |
| **Lingran.Diagnostics / Diagnostics.Host** | 诊断目录、脱敏报告与宿主适配器。 |

## 传输、服务器与出口

| 项目 | 职责 |
| :--- | :--- |
| **Lingran.StreamCore** | 自研 C# StreamCoreV1 线协议 v2/v3 引擎：GF(256)/Cauchy FEC 块、自适应速率/校验控制、paced 发送/接收、全双工会话、出站队列与 Linux 批量 I/O 钩子。wire v3（`EnableWireV3`，默认 true）协商带 8 字节派生会话标签的 27 字节紧凑头；`SymbolBytes` 默认 1412，共享批量接收（`EnableSharedBatchReceive`）默认开启。RateControlMode `{Fate, Brutal, Bbr}` 与 BrutalRateMbps，默认 Fate。本地分支实验不是门槛结果。 |
| **Lingran.StreamCore.Carrier** | 单一共享 UDP 监听器，按端点+SessionId 解复用，限界每会话数据报传输、握手适配器与 Linux `recvmmsg`/`sendmmsg` 快路径（可选 GSO/GRO）；接入 ServerHost/ClientHost。已连接引擎的 A1 offload smoke 已触发计数；共享监听器 offload 端到端仍未验证。 |
| **Lingran.StreamCore.Security** | 仅 TLS 1.3 的 `ts1-streamcore/1` 安全层，显式信任根/EKU/主机名校验与 TLS 内 TS1Q bearer 准入；后端 auto/platform/portable。 |
| **Lingran.StreamCore.Client** | 客户端 StreamCoreV1 组合器与 `StreamCoreTcpFallbackClientHostComposer`：每代理 TCP 流一个已连接 UDP 套接字或同端口 T1；就绪探测、有界恢复/退避、熔断器、不迁移已有流；已接入 Desktop。 |
| **Lingran.TlsTcp / TlsTcp.Portable / TlsPortable** | 唯一 TCP 回退与直接 `tlsTcpV1` 载体：真实 TCP + TLS 1.3 多路复用、10 字节帧、credit 窗口流（默认 4 MiB）、半关闭、内核 TCP 拥塞控制。`TlsPortable` 是纯 C# 仅 TLS 1.3 流后端。已接入 CLI、ServerHost 与 Desktop Runtime。 |
| **Lingran.TunnelCore** | T1 与计划中的 T2 共用的载体无关可靠流隧道核心：10 字节帧、credit 窗口流复用、半关闭、注入 TLS/TS1Q 准入的 `TunnelClientSession`/`TunnelSessionServer` 与 TcpExit 粘合。不拥有可靠性、FEC、pacing 或拥塞控制；FastTCP 仅通过显式 opt-in 的 raw 载体接入，不是默认。 |
| **Lingran.FastTcp.Raw / FastTcp.Appearance / StreamCore.Client（raw）** | 显式 opt-in 的 raw 包 FastTCP 载体：外观/bootstrap 前门、真实 Kestrel cover 回退、TLS 1.3+TS1Q+TcpExit、Linux TUN 或操作者提供的 WinDivert 抓包，以及有序三级组合（`fastTcpFallback=true`）。默认关闭且未过门。 |
| **Lingran.FastTcp / Lingran.FastTcp.Experiment** | 仅 C# 的类 TCP 引擎/模拟器与实验工具。Linux TUN 接管/端口过滤证据；Windows 真实抓包在非提权主机受阻；损伤公平性资格尚未建立。显式 opt-in 的 raw 载体见 `Lingran.FastTcp.Raw`/`Appearance` 行；旧引擎不是产品级或默认。 |
| **Lingran.MsQuic / Lingran.MsQuic.Hosting / Lingran.QuicStreams** | MsQuic 原生加载、证书校验、宿主辅助、cover/L3 集成与显式 `http3Exit` 处理；不再保留默认 QUIC-STREAM/1/FEC 载体。 |
| **Lingran.QuicLook / QuicLook.Probe** | 显式 `http3Exit` 的仅客户端托管 `u2Look`；仅 CUBIC、无静默回退，大流量回环比原生 MsQuic 慢约 2 倍；抗检测未通过；开发探针辅助。 |
| **Lingran.Cover / Lingran.Auth / Lingran.Acme / Acme.Hosting** | HTTPS cover 站点（welcome/static/mirror）、bearer 令牌生命周期与摘要存储、可选宿主自管 ACME 生命周期（公共 CA/真实 DNS 未资格验证）。 |
| **Lingran.Exit** | 数值 TCP 出口编解码、授权/连接器契约与套接字连接器；当前产品配置只使用 TCP 出口。 |
| **Lingran.L3 / L3.Quic / L3.Hosts** | 确定性 QUIC-L3/1 核心、MsQuic TLS 1.3/TS1Q/DATAGRAM/租约/控制会话、TUN 客户端路由/地址平台、Linux/macOS 内核网关与 Windows WinDivert Model R2 网关。仅显式 `l3` 启用。 |
| **Lingran.Client.Net / Lingran.TcpStack / Lingran.Tun.Primitives** | 平台/实验代码使用的客户端网络辅助、TCP 栈原语与 TUN 原语；库级，不是额外载体。 |

## 移动客户端基础

| 项目 | 职责 |
| :--- | :--- |
| **Lingran.Mobile.Core** | 平台中性移动契约、共享 client-v1 配置加载器、捕获感知 TUN 计划、基于 `L3QuicClientSession` 的真实 `L3QuicTunClient`、fd-backed POSIX TUN、重连策略与 VPN 生命周期。 |
| **Lingran.Mobile.Android** | Avalonia.Android 外壳、应用私有 `files/l3` 配置、VPN 同意 `MainActivity`、带限界重连的前台 `LingranVpnService`、捕获感知绑定器；构建已验证，设备运行时未验证。 |
| **Lingran.Mobile.iOS / iOS.Core / iOS.Tunnel** | Avalonia.iOS 外壳、`NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 App Group 配置包隧道扩展；仅未签名模拟器构建。 |
| **移动测试** | `Lingran.Mobile.Core.Tests`（已记录本地运行 110 个托管测试、4 个原生门控跳过）与 `Lingran.Mobile.iOS.Tests`（记录 58/58）。 |

## 平台集成与支持库

| 项目 | 职责 |
| :--- | :--- |
| **Lingran.Tun.Host / Tun / SplitTun** | 显式 Windows TUN 前台宿主、Wintun 包装、路由后端、split 捕获/保护计划与日志；Windows 应用旁暂存 `wintun.dll` 0.14.1。 |
| **Lingran.SystemProxy.Host / SystemTuning** | 系统代理事务辅助；Linux TCP 自动调优命令。 |
| **Lingran.NetemBench / UdpIoBench** | netem 与 UDP I/O 基准辅助；研究工具。 |
| **Lingran.Entry / Client.Net / TcpStack / Tun.Primitives** | 宿主/实验共享的入口、网络与传输原语。 |
| **Lingran.FairBench（tests）** | C# 公平性工具，含产品栈、Hysteria2、Xray VLESS/REALITY、T1、tcp-netem 与 raw StreamCore runner；main `6cfde9c5`/`6b957a94` 新增通用 runner 适配器、runner-owned shaping 元数据（拒绝双重整形）、T2 schema 模板（不可运行）与 Linux x64 基线模板（schema 已测，未执行；FairBench 测试 20/20 通过）；正在加入 Tsubasa v314.72 官方黑盒 runner；Tsubasa relay-only 与完整栈表保持分开，完整栈待完成。无 T2 或性能门槛通过。 |

## 解决方案与验证

| 路径 | 用途 |
| :--- | :--- |
| `Lingran.slnx` | 主解决方案：105 个项目（54 源码、51 测试）。 |
| `Lingran.Mobile.slnx` | 移动解决方案：7 个项目（5 源码、2 测试）。 |
| `Lingran.Core.slnf` | 与代码树检查保持同步的核心源码/测试筛选器。 |
| `packaging/release/` | v1.0.0 便携归档构建器（CLI/ServerHost/Desktop）、移动预览打包器、发布索引与 smoke 测试。默认模板显式保持 `quicStream.profile: streamCoreV1` + `tcpFallback: true`，且不含 `fastTcpRaw` 块。 |
| `tests/Lingran.FairBench/` | 实验性公平性工具；T1/Xray 命名空间证据；通用 T2 适配器/schema、runner-owned shaping 元数据与 Linux x64 模板记录 20/20 测试；没有 T2 可执行切片、没有完整栈结果，也没有性能门槛通过。 |
| `eng/anti-detect-c1/` | 抗检测 C1 工具；r4 分支的低规格档与 StreamCoreV1+T1 驱动是非门禁准备；不存在抓包/批准/模型/红队/判决。 |
| `scripts/ci/`、`scripts/v1/` | 代码树/文档/隐私检查、MsQuic manifest/暂存、验收探针。文档工作不改这些脚本。 |
| `tmp/v1.0.0-run/` | 被忽略的本地报告；较早报告/冻结包已在磁盘耗尽重建中丢失，不属于仓库。 |

## 相关页面

[架构](architecture.md) · [开发与测试](development.md) · [状态与限制](status.md) · [安全与信任](security.md)

---

**简体中文** | [English](../en/modules.md) · [文档索引](index.md)
