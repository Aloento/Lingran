# 泠然（Lingran）

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **名称由来：** 中文名“泠然”出自《庄子·逍遥游》：“夫列子御风而行，泠然善也。”意为轻妙、清爽、御风而行。

**一个轻量的 QUIC 代理：承载 TCP，并可选用 UDP；配套一个小巧、失败关闭的出口服务器。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md)

> [!IMPORTANT]
> **v1.0.0 是打包候选，尚未正式发布。** CI 会构建 Windows x64、Linux x64/arm64 与 macOS x64/arm64 的未签名便携归档，以及分别标注的 Android 调试签名预览和未签名 iOS 模拟器预览。目前没有带标签的 GitHub Release、签名安装器/MSI/DEB/RPM/PKG、已交付或经资格验证的通用系统服务或生产资格验证；macOS 提供未签名、显式启用的 L3 LaunchDaemon 辅助功能（`ServerHost service`），其受控真实 root ServerHost launchd 生命周期门禁已在 CI `53011403330` 通过（见 [QUIC-L3/1 宿主](docs/zh-CN/l3-host.md#macos-launchdaemon-服务辅助命令)）。可选的 C# ServerHost `service` 命令（systemd、launchd 与 Windows SCM）见 `service/README.md`，不会自动安装，真实服务管理器运行时也未经资格验证。默认载体家族是 QUIC-STREAM/1 家族（LegacyV0 与显式启用的 QUIC-FEC/1）。StreamCoreV1 是独立的显式启用 TCP 出口载体，已接入 ServerHost 与 CLI/ClientHost；T1/TLS-TCP 是独立的显式启用真实 TCP + TLS 1.3 回退载体（非默认、未接入 Desktop），由纯 C# 便携 TLS 1.3 流后端支撑；T2 FastTCP 是未接入产品的独立实验项目；T1 仍是当前首选候选，T2 评估可以管理员/系统服务权限并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口（除非另行获批，不编写新的 C/内核驱动）。QUIC-L3/1 原始 IP 隧道是独立的显式启用项；LUC/1 是独立的实验性 UDP 载体原型，无产品接入。C# FairBench 工具包含产品栈、Hysteria2、Xray VLESS/REALITY、T1、`tcp-netem` 与原始 StreamCore 运行，并正在加入 Tsubasa v314.72 Windows/Linux arm64 黑盒 runner（官方公开版本、PolyForm Noncommercial 1.0.0，仅放在仓库外被忽略的 tmp/ 下并校验官方 SHA-256），但性能与抗检测硬门未达到，A1 上 StreamCoreV1 产品栈验证仍待完成。Desktop 预览新增 Fluent 2 命令栏、运行时活动日志/诊断、能力列表、运行时加载选项、手动高对比度主题、会话级减少动效开关、Refresh 动作与无头 Skia 渲染测试；其原生窗口验收走查在委派环境中因 CUA 审批超时而受阻，仍待完成。证据与未完成项见[状态与限制](docs/zh-CN/status.md)；不声明 v1 已完成。

## 它是什么

Lingran 把回环 HTTP/SOCKS5 代理上被允许的流，经 QUIC v1 与 TLS 1.3 承载到出口服务器。应用使用标准本地代理；客户端通过策略与池选择出口；服务器在连接目标前检查 bearer 令牌与数值目标允许列表。默认配置是 **LegacyV0 QUIC-STREAM/1**，承载可靠的 TCP 出口。UDP DATAGRAM、TCP/UDP FEC、HTTP/3 cover、Windows TUN 与原始 IP L3 都需要显式启用。没有直连回退、开放中继或出口侧 DNS 解析。

## 功能

| 功能 | 状态 | 说明 |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP 出口** | 已接入；默认 | QUIC v1 + TLS 1.3、ALPN `ts1-quic-stream/1`、bearer 准入、每条客户端流承载一条 TCP 流、禁用 0-RTT。CLI、ServerHost 与 Desktop 预览均支持。 |
| **StreamCoreV1 载体** | 显式启用；默认关闭 | 在 ServerHost 与 CLI/ClientHost 组合中设置 `quicStream.profile: streamCoreV1`：一个共享 UDP 监听器加严格 demux，每条 TCP 流对应一条 TLS 1.3 + StreamCore 会话（ALPN `ts1-streamcore/1`，TS1Q 准入位于 TLS 内），随后复用现有 TcpExit 允许列表与连接器。无 mux、UDP 出口、DATAGRAM、QUIC-FEC/1、HTTP/3 cover 或回退。需要平台支持 TLS 1.3（Windows 10 Schannel 无法协商 TLS 1.3）。本地 Windows 10 验证覆盖 Config、ServerHost/CLI/ClientHost 组合测试，以及经仅测试用会话接缝、走真实 StreamCore cookie 握手与共享监听器 demux 的环回中继；真实 TLS 1.3 + TS1Q 环回测试按平台跳过，因此不声明客户端 `run` 经 TLS 的端到端已验证。已记录的本地优化验证（engine 60/60、carrier 41/41、blackbox 32/32、security 71 通过/13 跳过）包含有界 FEC 块复用与可选同步发送快路径，使回环托管分配降低 92.7–93.5%（3.293 降至 0.215–0.244 GB/GiB），但不声明吞吐/CPU 优势；无 A1/公网或抗检测结论，`EXPERIMENTS.md` 矩阵仅为计划。主代码树还新增显式启用的 `RateControlMode {Fate, Brutal, Bbr}` 与 `BrutalRateMbps`（取代固定速率原型属性 `FixedRateMbps`）以及每会话有界出站队列；本地弱网/raw-wire 结果仍是引擎/载体回环观测，不声明 A1、完整 TLS 产品栈或抗检测资格。 |
| **T1/TLS-TCP 载体与便携 TLS** | 显式启用；默认关闭；未接入 Desktop | `quicStream.profile: tlsTcpV1` 通过真实 TCP 与 TLS 1.3 多路复用承载 TCP 出口流（ALPN `ts1-tls-tcp/1`，TS1Q 准入位于 TLS 内）：10 字节大端帧（Open/OpenResult/Data/WindowUpdate/Fin/Reset）、64 KiB 最大数据载荷、credit-windowed 每流接收窗口（初始 1 MiB）、严格失败关闭与半关闭；可靠性与拥塞控制交给内核 TCP。LegacyV0 可显式启用 `tcpFallback=true`（默认 false）：QUIC 主用，仅在 UDP 不可用或失联时以有界指数退避恢复探测回退，已有流不迁移，服务端在同一宿主/数字端口提供 T1 监听，TCP 回退活跃时 UDP 出口失败关闭；客户端必须提供 PEM `--trust-root` 信任锚并严格校验服务器。纯 C# 的 `Lingran.TlsPortable` 后端为 Windows 10 Schannel 等平台提供仅 TLS 1.3 的流（无 0-RTT/PSK/ticket/会话恢复/客户端证书/CRL/OCSP/CT，显式信任根，强制精确 ALPN，吞吐低于原生 TLS 且 CPU 更高）。已记录：25 项 fake-transport T1 聚焦测试、后续便携 TLS/回退测试，以及 Windows 无整形回环产品烟测 357.156 Mbps 有效吞吐、p95 96.81 ms、CPU 50.67 s/GiB，8,388,608 字节载荷精确匹配；**不是门槛结果**，尚无整形 T1 运行。见 [TLS 1.3 流后端](src/Lingran.TlsPortable/README.md)。 |
| **T2 FastTCP 研究原型** | 独立实验项目；未接入产品 | 仅 C# 的用户态类 TCP 引擎/模拟器（`Lingran.FastTcp`）：IPv4/IPv6、校验和、被动打开、MSS/window-scale/SACK、有界乱序重组、RTO 退避、快速重传/NewReno 风格恢复、Reno/CUBIC，以及显式门控的 Unbounded 负向对照。已记录：29 项 Release 套件、确定性瓶颈模拟、使用 TLS 1.2 的回环 SslStream/curl shim 与负向对照；透明接管 OS TCP、真实网络、公平性、吞吐、尾延迟与稳定性仍未实测，Unbounded 使公平性崩溃。T2 可以管理员/系统服务权限运行，并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口（Windows WinDivert/Wintun/WFP、Linux TUN/tproxy/nftables、macOS Network Extension；WSL 仅测试环境；已有驱动需要许可证/供应链审核；除非另行获批，不编写新的 C/内核驱动）。**当前原型不是产品默认**；T1 仍是当前首选候选，T2 必须以真实提权/驱动透明接管与公平拥塞控制接受评估。见 [FastTCP 实验](docs/zh-CN/fasttcp-experiment.md)。 |
| **LUC/1 UDP 载体原型** | 实验性独立原型；无产品接入 | 仅 C# 的 `Lingran.UdpCarrier` 项目定义独立的 `luc/1` 线协议，不是 `quicStream.profile` 或产品载体；没有产品项目引用它。它提供模拟器、本地内核 UDP 回环工具与 `sim`/`loopback`/`policy` CLI。已记录的本地验证中 36 项测试通过，其托管批量 I/O 审计记录了更低的回环分配（约 361 降至 15.7–20.3 MB/GB），但 AEAD 中位吞吐没有提升；双语公平测量预案尚未执行。证据仍仅限于虚拟时间模型以及单 CPU 驱动线程、无损伤的本机回环；没有真实网络、A1 或 Hysteria2 对比，没有前向保密（各 epoch 派生自静态 PSK），也不声明吞吐或抗检测优势。见 [UdpCarrier README](src/Lingran.UdpCarrier/README.md)。 |
| **UDP DATAGRAM** | 两端显式启用；仅 LegacyV0 | 尽力而为：不保证排序、重传、去重、FEC、分片或可靠回退。需要客户端 `quicStream.enableDatagrams` 与服务端 `quicStream.udpExit.allow`。Desktop 不支持。Linux 高吞吐使用需要操作者设置 `net.core.rmem_max >= 32 MiB`。 |
| **QUIC-FEC/1 TCP 配置** | 两端显式启用；默认关闭；仅 CLI 与 ServerHost | 面向 TCP 出口的独立 ALPN `ts1-quic-fec/1`。基于 RFC 9221 DATAGRAM 的系统 Cauchy Reed-Solomon，并带可靠的、受 credit 限制的控制流。UDP CDF 未实现且失败关闭。见 [QUIC-FEC/1](docs/zh-CN/quic-fec.md)。 |
| **QUIC-UDP-FEC/1（M2）** | 实验性；两端显式启用；默认关闭；仅 CLI 与 ServerHost | 仅 UDP 的 ALPN `ts1-quic-udp-fec/1`。启用后默认为 `mode=both` 与 `maxOverheadRatio=1.25`：`tail` 重复符合条件的小数据报；`block`/`both` 增加有界自适应 Cauchy 校验与按桶计费的接收内存账本。完整 k=64 块在字节精确设计点上可在 0%–40% 丢包范围内达到 0.002 残差目标（这是二项分布设计计算，不是实测保证）；部分块与估计误差下仍为尽力而为。尚无重传或每 flow 报告；不声明 benchmark 结论。见 [QUIC-UDP-FEC/1](docs/zh-CN/quic-udp-fec.md)。 |
| **HTTP/3 cover 配置** | 两端显式启用 | `http3Exit` 共享公共 cover 端口：TCP 提供 HTTP/1.1+HTTP/2，UDP 提供 HTTP/3。仅 TCP 出口；无 WebTransport、0-RTT、HTTP/3 数据报或 HTTP/2 回退。不声明生产加固或抗检测资格。 |
| **QuicLook U2 客户端外观** | 仅客户端在 `http3Exit` 上显式启用 | `lookProfile: u2Look` 可用于 CLI 与 Desktop；服务端与认证不变。仅 CUBIC；拒绝相互冲突的窗口/缓冲/DATAGRAM 调优。测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍；不声明速度优势或抗检测资格，且抗检测评估尚未通过。 |
| **QUIC-L3/1 原始 IP 宿主** | CLI 与 ServerHost 中的显式启用项 | 使用 ALPN `ts1-quic-l3/1` 的 IPv4/IPv6 TUN 隧道，带动态租约与内核处理的转发/NAT/ICMP。客户端路由后端支持 Linux、Windows 与 macOS；服务端提供 Linux 与 macOS 14+ 内核网关及 Windows WinDivert Model R2 网关（操作者提供 WinDivert 2.2.2；不是 WFP 内核 NAT；LGPL/发布批准待完成）。Windows 客户端平台将限域入站 ICMPv4 type 3 / ICMPv6 type 1 防火墙允许规则纳入自有隧道适配器与租约的持久化日志事务（应用时校验、回滚/恢复时移除并校验不存在），按规则 Name/Description/精确后缀校验自有规则身份，并在非紧凑 split 模式下于某地址族缺少非 Wintun 默认路由时不安装非中继受保护 bypass 路由（中继端点仍失败关闭）。在 compact full-tunnel 模式下，它以一条 `0.0.0.0/0` 与一条 `::/0` Wintun NetMgmt 捕获路由落实计划，在默认路由之前安装显式受保护非 TUN bypass 路由（复用已有并经校验的覆盖，或在无物理默认路径时使用 on-link bypass 路径；中继仍失败关闭），下调/限制 TUN metric 以确保胜出（否则失败关闭），并校验路由回读与无残留回滚。聚焦测试现为 74/74，合并后代码树的 `L3.Hosts.Tests` 本地 334/334 通过，构建 0 警告/0 错误。tip `ca387695`/`7082db93` 的管理员 CI（68 项聚焦测试）验证了防火墙规则所有权、加固身份回读与无默认路径 split 行为；在 tip `c1cf6380` 上，管理员 CI 运行 `53023443714` 的 split-dualstack 与 compact full-tunnel 两个 WSL2 E2E 作业均通过（每个作业 Windows E2E 1/1、Linux GatewayRole 1/1、74 项聚焦测试；full-tunnel 应用耗时 4048 ms，在 10 s 预留内，恢复基线 Wintun metric 5 与 `AutomaticMetric=Enabled`，产品自有防火墙规则与 full-tunnel 路由移除并校验）。但仍不管理 WFP、DNS 接管、OS 级 kill switch、安装器/服务打包或服务端/任意主机的 ICMP 防火墙预置；compact full-tunnel 证明仅限 Windows 客户端 → WSL2 Linux 内核网关与被捕获目的地黑洞。macOS 单宿主路由化客户端+网关仍受单一 XNU FIB 阻塞；Windows 客户端到 Windows 服务端同拓扑与 macOS full-tunnel 仍未证明。主线还为符合条件的过大完整 TUN 数据包新增有界的、面向发送方的下行 IPv4 Fragmentation Needed / IPv6 Packet Too Big 合成（每租约令牌桶与有界队列；TCP/UDP-only 策略仅放行精确 PMTU 错误），并记录 main `0a98108c` 在 A1 Ubuntu 26.04 aarch64 上的管理员 standard/PMTU E2E 通过（两个脚本以 0 退出、gateway/client 1/1、计数器递增、回滚/清理干净）。限制：网关 TUN MTU 仍为服务端配置值；A1 运行不证明目标套接字 EMSGSIZE 处理、宿主机路由 PMTU 降低或 TCP/UDP-only nft `related` 隔离；Windows/macOS 特权 L3 路径未由这些 Linux 运行重新验证；Windows 客户端到 Windows 服务端同拓扑与 macOS full-tunnel 仍未证明。见 [QUIC-L3/1 宿主](docs/zh-CN/l3-host.md)。 |
| **Windows TUN** | 显式启用的前台 CLI 切片 | 仅数值 IPv4 TCP。需要 `tun` 配置段加 `run --tun-adapter ... --tun-state-dir ...`、Wintun 0.14.1 与提升权限。自动化测试使用注入替身；未验证真实 Wintun 或路由变更。它不是 L3 客户端后端。 |
| **回环代理入口与自定义 DNS** | 已接入 | HTTP CONNECT 与 SOCKS5 CONNECT；仅当协商了 DATAGRAM 才提供 SOCKS5 UDP ASSOCIATE。仅限回环；拒绝局域网共享。进程内 DNS 上游支持 UDP、TCP、DoH 与 DoT；加密 DNS 需要 `--dns-trust-root`；主机名形式的 DoH/DoT 当前失败关闭，请使用 IP 字面量。 |
| **策略与规则集** | 已接入 | 有序首个匹配、池、保护底线、无直连回退。内嵌目录 `v20261227` 含 16 个规则集；订阅使用 GitHub HTTPS 与摘要，没有离线发布者签名。更新在下次启动生效。 |
| **Desktop 预览（Fluent 2）** | 开发者预览；已随包，原生验收待完成 | 共享命令栏（Connect/Retry、Disconnect、Cancel 及忙碌进度）、标题栏状态胶囊、Tools 运行时快照/有界活动日志（最近 200 条脱敏条目，最新在前）/快照诊断/能力边界，以及 Settings 运行时加载选项（信任根、DNS 信任根、密钥文件根、规则集存储）与校验和运行时错误转发。第二轮新增手动应用内高对比度主题（不是自动检测 Windows 高对比度；文本/角色/焦点配对按 7:1 校验）、默认关闭的会话级减少动效开关（不持久化；不更改 OS 或 FluentTheme 动画）、Refresh 动作（F5）以及每页单一标题/描述。默认 LegacyV0 TCP，可显式启用 `http3Exit`/`u2Look`；T1/TLS-TCP、T2 FastTCP、StreamCoreV1 与 QUIC-FEC/1 未接入 Desktop；无 TUN、系统代理、Fake-IP、局域网共享、DATAGRAM、持久化或流量/延迟测量。已记录的本地检查：Release 下 Desktop.Tests **98 通过/0 失败/0 跳过**，Desktop Release 构建 0 警告/0 错误；无头 Avalonia.Headless + Skia 1360×880 帧覆盖多个主题/页面（不是真实窗口、DPI/字体缩放、多显示器、IME 或屏幕阅读器证据）。CUA 原生窗口走查在委派环境中因审批超时/应用审批不可用而受阻；原生验收清单仍待完成，较早的无头渲染/原生走查不能作为新界面的证据。 |
| **平台与打包** | 在 Windows、Linux、macOS 上构建/发布 | 固定 MsQuic 2.6.5 OpenSSL 产物覆盖 win-x64/win-arm64/linux-x64/linux-arm64/osx-arm64/osx-x64。CI 有 9 个任务定义，展开为 17 个任务，包括 Windows/Ubuntu/macOS 原生腿、ARM64 交叉构建、五个桌面 RID 的打包、移动预览与汇总发布索引。不提供安装器、签名软件包或通用系统服务；macOS 仅提供未签名、显式启用的 L3 LaunchDaemon 辅助功能。 |
| **Android 客户端基础** | 构建已验证；Android 运行时未验证 | 调试签名预览 APK 从应用私有 `files/l3` 加载配置到共享 L3 QUIC 客户端与感知捕获的 VPN 服务；已记录的本地移动修复移植中共享 Mobile.Core 为 110 个托管测试通过/4 个原生门控跳过。未验证设备/模拟器运行、设备端原生库加载、VPN 授权、DNS 代理、Keystore 凭据存储或发布签名。见 [Android 客户端](docs/zh-CN/android-client.md)。 |
| **iOS 客户端基础** | 未签名模拟器构建；设备运行时未验证 | Avalonia 外壳配合基于 `NEPacketTunnelFlow` 的真实 `NEPacketTunnelProvider` 与 App Group 配置加载；已记录的本地 Windows 移动修复移植中 58/58 个托管测试通过；静态链接固定 MsQuic/OpenSSL 归档。没有设备/模拟器运行时、签名、provisioning 或配置 UI。见 [iOS 客户端](docs/zh-CN/ios-client.md)。 |

## 快速开始

完整步骤见[快速开始：服务端与客户端](docs/zh-CN/quick-start.md)。简要流程：

1. 获取 [v1.0.0 便携归档或从源码构建](docs/zh-CN/install.md)，校验 `SHA256SUMS`，并运行 `python smoke.py`。
2. 在服务器上把 `ca.pem`、`server.pem` 与 `server-key.pem` 放入 `pki/`，并让证书与私钥仅属主可访问。
3. 复制 `config/server.example.json` 为 `server.json`；替换 `edge.example.com`，把模板中的相对路径替换为绝对路径（配置校验器要求绝对路径），并按需调整 `allow`。用绝对 `--store` 签发令牌，然后带 `--allow-external-certificate-files` 运行 `check-config` 与 `serve`。
4. 复制 `config/client.example.json` 为 `client.json`；设置服务器域名，导出 `LINGRAN_EDGE_A_TOKEN`，用 `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem` 校验，再运行 `lingran run --config client.json --trust-root pki/ca.pem`，把应用指向 `127.0.0.1:7890`。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图与模式选择 |
| [安装与运行时要求](docs/zh-CN/install.md) | 便携归档、源码构建、MsQuic 运行时、权限与平台状态 |
| [快速开始](docs/zh-CN/quick-start.md) | 从 TLS 文件与令牌签发到首次代理请求 |
| [服务器配置](docs/zh-CN/server.md) | 证书、cover 模式、监听器、允许列表、QUIC 配置与令牌 |
| [客户端配置](docs/zh-CN/client.md) | 代理、节点、池、策略、自定义 DNS、调优、系统代理与 TUN |
| [协议与模式](docs/zh-CN/protocols.md) | 一览 TCP、UDP、TCP/UDP FEC、HTTP/3 cover 与原始 IP L3 |
| [CLI 参考](docs/zh-CN/cli.md) | `lingran` 与 `ServerHost` 的命令、参数、默认值与退出码 |
| [QUIC-FEC/1 TCP 配置](docs/zh-CN/quic-fec.md) | 编码丢包恢复的线格式、credit、校验与限制 |
| [QUIC-UDP-FEC/1 配置](docs/zh-CN/quic-udp-fec.md) | 仅 UDP 的 tail 重复与自适应 block 校验、线格式、内存上限与 M2 限制 |
| [QUIC-L3/1 宿主显式启用](docs/zh-CN/l3-host.md) | 原始 IP TUN 隧道：配置、平台支持、证据与缺口 |
| [Windows TUN 显式启用](docs/zh-CN/windows-tun.md) | 旧版前台 IPv4 TCP 捕获：要求、日志、清理与缺口 |
| [安全与信任](docs/zh-CN/security.md) | 信任边界、密钥、限制与非目标 |
| [故障排查](docs/zh-CN/troubleshooting.md) | 配置、证书、传输、UDP、DNS、TUN、L3 与策略错误的修复 |
| [状态与限制](docs/zh-CN/status.md) | 哪些已接入、显式启用、未验证或未交付 |
| [开发与测试](docs/zh-CN/development.md) | 构建、原生测试、仓库检查、打包与贡献规则 |
| [架构](docs/zh-CN/architecture.md) · [模块地图](docs/zh-CN/modules.md) | 组件如何组合，以及它们位于何处 |
| [Android 客户端基础](docs/zh-CN/android-client.md) · [iOS 客户端基础](docs/zh-CN/ios-client.md) | 移动预览的配置与剩余缺口 |

## 构建与验证

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

截至 2027-01-01，本代码树包含两个解决方案共 **115 个项目**：`Lingran.slnx` 有 108 个（56 个源码、52 个测试），`Lingran.Mobile.slnx` 有 7 个移动项目（5 个源码、2 个测试），合计 61 个源码、54 个测试。`check-v1-tree.py` 校验项目/代码树边界并拒绝已移除的旧项目引用；`check-docs.py` 校验 **23 对双语文档页面**的链接、锚点、引用定义、围栏代码块、表格形态与中英文结构对齐，并自带检查器自测。带日期的测试与 CI 快照见[状态与限制](docs/zh-CN/status.md)，QUIC-FEC/1 内核与回环验证证据汇总见 [QUIC-FEC/1](docs/zh-CN/quic-fec.md)。`origin/main` 最后记录的托管全绿 CI 是**提交 4c610085 的 run 52965820860**，早于旧项目移除以及之后的载体/优化工作。本文档代码树基于当前 main `0c9c17c0`，它在 `2beaf5b5` 之后合入了 T1/TLS-TCP 与便携 TLS 1.3、T2 FastTCP 实验原型（T1 仍为当前首选候选；T2 评估允许以管理员/系统服务权限及已有许可证兼容驱动/内核接口通过 C# P/Invoke 透明接管 OS TCP）、StreamCore Fate/Brutal/BBR 速率控制与有界出站队列、FairBench 第二阶段（产品 runner、Hysteria2/thin-QUIC 交叉对照、Xray VLESS/REALITY 与 T1 runner、C# `tcp-netem`）、L3 下行 PMTU 合成与 A1 管理员 standard/PMTU E2E 通过、Desktop UI 第二轮、LegacyV0 默认 BBR 以及 QuicLook/http3Exit 加固。这些是交付提交记录，本次文档工作未重跑：`0c9c17c0` 的本地全量 Release 构建记录为 0 警告、0 错误，但不为当前 main 声明完整测试套件、托管 CI 或原生 MsQuic 快照。性能、公平性与抗检测硬门未达到；A1 上 StreamCoreV1 产品栈验证待完成；Windows/macOS 特权 L3 路径未由 Linux A1 运行重新验证；移动运行时与 Desktop 原生窗口验收仍未验证（CUA 走查在委派环境中因审批超时/审批不可用而受阻）。先前的 `tmp/v1.0.0-run` 报告与冻结包已在本地磁盘耗尽的重新构建中丢失，本检出中不存在；历史数字不是当前 main 的实测。在本 docs worktree 上，仓库检查（115 个项目、23 对双语文档、17 项检查器自测、隐私扫描 0 条发现）、manifest 检查与打包单元测试 16/16 已通过；较早一波本地 win-x64 归档从 `b9d79597` 基线构建并完整 smoke 通过；没有嵌入 `0c9c17c0` 的归档，本次也未重建。确切命令与限制见状态页。

构建要求、固定 SDK、暂存原生运行时与原生门控测试命令见[开发与测试](docs/zh-CN/development.md)。v1.0.0 便携发布流水线位于 [packaging/release](packaging/release/README.md)：为 Windows x64、Linux x64/arm64 与 macOS x64/arm64 构建 CLI、ServerHost 与 Desktop 预览的确定性归档，打包 CI 产出的带明确标注 Android 调试签名预览与未签名 iOS 模拟器预览，在对应原生运行器上验证，并汇总校验和/SBOM 来源。`packaging/windows-x64/` 仅保留随 Windows 归档打包的 PowerShell smoke 脚本；归档构建器为 `packaging/release/build.py`。这些是未签名便携归档，不是安装器、签名软件包，也不是带标签的 GitHub Release；`service/README.md` 中说明可选的 C# ServerHost `service` 命令，不会自动安装，其真实服务管理器安装与运行时也未经资格验证。

## 许可

Lingran 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
