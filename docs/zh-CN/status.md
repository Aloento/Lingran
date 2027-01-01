# 状态与限制

**简体中文** | [English](../en/status.md) · [文档索引](index.md)

> [!IMPORTANT]
> 本页描述载体收敛（`bc0d059e`）、Linux UDP 批处理/GSO-GRO 快路径更新（`7d09261f`、`22b3286b`）及 FairBench 通用 T2 runner 适配器/Linux x64 基线（`6cfde9c5`）、runner-owned shaping 元数据（`6b957a94`）后的当前 main `6b957a94`（2027-01-01）。v1.0.0 是打包候选，尚未正式发布。没有带标签的 GitHub Release、签名安装器/MSI/DEB/RPM/PKG、经资格验证的通用系统服务或生产资格验证。唯一默认 UDP 载体是 **StreamCoreV1**（`quicStream.profile` 默认 `streamCoreV1`），唯一 TCP 回退是 **T1/TLS-TCP**（`quicStream.tcpFallback` 默认 `true`），也可用 `tlsTcpV1` 直接选择。LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0 与 thin-QUIC 已从配置与产品移除，其旧配置页面仅作为退役记录保留，不是可用配置。`http3Exit` 仍是显式启用的 TCP 出口 cover。最终目标是共享一个隧道核心的三级：**StreamCoreV1（UDP）→ FastTCP（fake-TCP）→ T1（内核 TCP + TLS 1.3）**。只有传输语义所必需的机制分叉，每个载体保留唯一容量权威，不允许上层绕过拥塞控制另铺恒定速率泵。当前代码仍为两级；T1 是当前首选路径，T2 FastTCP 仍是未接入产品的实验，必须通过同场淘汰线后才升级。不声明任何性能、公平性或抗检测门槛通过。“已记录”证据来自所列提交或分支，本次文档工作**没有重跑**；磁盘耗尽后的重建使较早 worktree、`tmp/v1.0.0-run` 报告与冻结包丢失，这些历史产物不可用，也不是当前 main 的实测。

## 状态用语

| 用语 | 含义 |
| :--- | :--- |
| **已接入** | 已按文档路径组合进可运行宿主，但仍是开发级。 |
| **显式启用** | 默认关闭；只在具名配置字段或 CLI 参数启用并经过自身校验。 |
| **仅 schema/库** | 代码或 schema 存在，但没有文档化的 CLI/宿主使用它交付。 |
| **未验证** | 本代码树中的证据未覆盖；不能当作生产保证或门槛通过。 |
| **未交付** | 有意缺失；请求失败关闭或能力不存在。 |

## 能力地图

| 能力 | 状态 | 证据与边界 |
| :--- | :--- | :--- |
| **StreamCoreV1 + T1 回退** | 已接入；CLI、ServerHost 与 Desktop 运行时默认 | 一个共享 UDP 监听器严格按远端端点/会话 ID 解复用；每条 TCP 出口流一条 TLS 1.3 + TS1Q（TLS 内）会话（ALPN `ts1-streamcore/1`）与一个 StreamCore 会话，随后复用带允许列表的 TcpExit 连接器。先做真实 UDP 就绪探测；UDP 不可用/失联时以有界退避与熔断器把**新流**切换到同一绑定 IP 与数值端口的 T1 TLS 监听器。已有流不迁移、不重放。`tcpFallback=false` 禁用回退；省略或 null 默认 `true`；T1 需要调用方提供信任根。`TlsTcpFlowWindowBytes` 默认 4 MiB。真实回退与双监听器测试见 main 提交 `e54e2a35` 与 `1159bf3f`。Main `7d09261f` 新增 Linux 共享 UDP 批处理快路径与可选 GSO/GRO offload；记录的聚焦结果为 `Lingran.StreamCore.Tests` 95 通过、`Lingran.StreamCore.Carrier.Tests` 53 通过、StreamCore CLI 测试 8 通过、`Lingran.ServerHost.Tests` 206 通过。2027-01-01 在 A1 Linux 上，已连接引擎的 `sendmmsg`/`recvmmsg` + 可选 `UDP_SEGMENT`/`UDP_GRO` 路径在 16/64 Mbps 短回环样本中运行，`BatchGsoSendmsgCalls`/`BatchGroDatagrams` > 0 且负载精确；共享监听器 offload 端到端、完整安静窗口矩阵与性能资格仍未验证。StreamCore r3 产品栈工作是进行中的分支实验：最新 A1 对比报告全线落后 Hysteria2（Brutal A 64.86 对 87.48、wire/app 1.166、endpoint CPU 173 对 97）；这里不声明门槛结果或速度优势。详情见 [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md)。后台恢复探测只影响新流。回退路径上没有当前配置承载 UDP 出口，因此 UDP ASSOCIATE 保持失败关闭。 |
| **T1/TLS-TCP 载体与便携 TLS** | 已接入；回退与直接 `tlsTcpV1` | 真实 TCP + TLS 1.3（ALPN `ts1-tls-tcp/1`，TS1Q 位于 TLS 内）、10 字节大端帧、最大 64 KiB 数据载荷、按流 credit 窗口（默认 4 MiB）、严格失败关闭与半关闭；内核 TCP 负责可靠性与拥塞控制。纯 C# `Lingran.TlsPortable` 后端为便携/Desktop 路径提供仅 TLS 1.3 流（显式信任根、强制精确 ALPN；无 0-RTT/PSK/ticket/恢复/客户端证书/CRL/OCSP/CT）。已记录 T1 证据：本地 Windows 便携 TLS 的 SOCKS5 端到端 42/42 与 Config 344/344；A1 Ubuntu 26.04 aarch64 的 TlsTcp 42/42。在 A1 上，T1 对 Xray-core v26.12.31 VLESS/REALITY 有 24/24 有效且字节/SHA 精确的运行（3 次重复、seed 1-3、交替顺序、32+8 MiB、100 Mbps 链路、1 MiB netem 队列）：20 ms/0% 中位有效吞吐 74.41 对 73.79 Mbps，120 ms/0% 74.78 对 73.73，120 ms/1% 57.11 对 62.93，20 ms/1% 73.61 对 73.32；T1 CPU 是 Xray 的 1.3–2.2 倍，且 T1 在整形丢包格落后。这是命名空间/回环公平性证据，不是广域网或门槛通过。A1 上经真实 SOCKS5、T1 mux、ServerHost 与 TCP echo 的无整形进程内回环记录单流 1176.4 Mbps（15.50 CPU-s/GiB，p95 99.3 ms）、四流 1311.9 Mbps（15.34 CPU-s/GiB，p95 125.4 ms），字节精确；不是整形、完整产品、广域网或抗检测证据。见 [TLS 1.3 与 T1/TLS-TCP](tls-tcp.md)。 |
| **HTTP/3 cover 与 u2Look** | 已接入；显式启用 | 两端 `http3Exit` 共享公共 cover 监听器/端口：TCP 提供 HTTP/1.1+HTTP/2，UDP 提供 HTTP/3；仅 TCP 出口，无 WebTransport、0-RTT、HTTP/3 数据报或 HTTP/2 回退。仅客户端的 `lookProfile: u2Look` 选择托管 QuicLook 栈且仅对 `http3Exit` 有效；已记录的回环大流量吞吐仍比原生 MsQuic 慢约 2 倍，不声明速度优势或抗检测资格。 |
| **QUIC-L3/1 原始 IP 宿主** | 已接入；显式启用 | `Lingran.L3` 确定性核心、`L3.Quic` 严格 TLS 1.3 MsQuic TS1Q/DATAGRAM/租约/控制，以及 `L3.Hosts` 的 Linux/Windows/macOS 客户端路由后端、Linux/macOS 内核网关与 Windows WinDivert Model R2 网关。CLI 与 ServerHost 只在配置 `l3` 且带 `--l3 --l3-state-dir` 时组合它。较早记录的门禁覆盖 Linux netns、macOS 部分网关与特权 utun、Windows Wintun 地址/路由及 Windows 客户端经 WSL2 Linux 网关的端到端；这些是交付记录，不是当前 main 重跑。2027-01-01 未修改的 `pmtu` 场景在通用 Linux x86_64 服务器 Ubuntu 24.04.5（内核 6.8.0-155-generic、.NET 11.0.101、固定 MsQuic 2.6.5 x64）于 main `d882324f` 退出 0：GatewayRole 1/1（33 s）、ClientRole 1/1（30 s）、TargetProbeRole 1/1（26 s）；IPv4 target-probe 发送 60 字节，观测 `emsgsize`/`mtu=1280` 并恢复 `small_sent`；IPv6 观测 `receive_emsgsize(1280)`、`emsgsize(1280)` 与 `small_sent`；网关 PMTU/目标 ICMP 计数、清理与客户端回滚均通过。证据报告位于 `tmp/v1.0.0-run/reports/l3-real-pmtu-test-20270101/`（已忽略；更早证据目录在磁盘重建中丢失）。TCP/UDP-only nftables `related` 隔离仍未证明；Windows/macOS 特权 L3 路径未由本 Linux 运行重验；Windows 到 Windows 网关拓扑与 macOS full-tunnel 仍未证明。Windows WinDivert 网关不是 WFP 内核 NAT；WinDivert 2.2.2 官方打包/许可集成是后续单独任务，因此这里不声明已打包驱动。见 [L3 宿主](l3-host.md)。 |
| **回环代理入口** | 已接入 | 回环 HTTP CONNECT 与 SOCKS5 CONNECT。仅当直连出口实际声明 UDP 才接受 SOCKS5 UDP ASSOCIATE；当前 StreamCoreV1、T1 与 http3Exit 出口都不声明 UDP，因此 UDP 失败关闭。拒绝局域网共享。 |
| **自定义 DNS** | 已接入 CLI 进程内路径 | 上游支持 UDP、TCP、DoH 与 DoT；加密 DNS 需要 `--dns-trust-root`；每个地址都会重新经过策略评估。主机名形式的 DoH/DoT 上游因 CLI 无 bootstrap 字段而失败关闭（`bootstrap_required`），请使用 IP 字面量。无 OS 解析器回退或 DNS 监听器。Fake-IP 仅 schema，被 CLI 拒绝。 |
| **策略与规则集** | 已接入 | 有序首个匹配、内置保护底线、失败关闭默认与无直连回退。内嵌目录 `v20261227` 含 16 个规则集、GitHub HTTPS + 摘要订阅；没有离线发布者签名或固定签名密钥。采用的更新在下次启动生效，无热重载。 |
| **Windows TUN 前台切片** | 已接入；显式前台 CLI | 仅数值 IPv4 TCP；需要 `run --tun-adapter ... --tun-state-dir ...`、Wintun 0.14.1 与提升权限。所有自动化测试使用注入替身；未验证真实 Wintun、路由变更、远程节点 TUN 或服务自动恢复。它不是 L3 客户端后端。 |
| **系统代理与 Linux 网络调优** | 已接入；显式启用 | 系统代理事务需要客户端 `systemProxy.enabled: true`、每次运行同意与应用数据目录参数，并提供恢复/修复命令；未验证真实 OS 代理变更。Linux 调优需要 root、`--consent`，只把 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值改到至多 32 MiB，从不改 `net.core.*`，仅有假文件系统测试且不自动恢复。 |
| **Desktop 预览** | 开发者预览；已随包；原生验收待完成 | 基于 `Desktop.Runtime` 的 Avalonia 外壳；已接入真实 StreamCoreV1 + T1 回退组合器（`tcpFallback=false` 时仅 StreamCore）、直接 `tlsTcpV1` 与显式 `http3Exit`（可选 `u2Look`）。不提供 TUN、系统代理、Fake-IP、局域网共享、UDP 入口、持久化或流量/延迟测量。Fluent 2 UI 包含命令栏/状态胶囊、Tools 运行时快照、最近 200 条脱敏活动日志、诊断、能力边界、Settings 加载选项、手动高对比度主题、会话级减少动效、Refresh（F5）与无头 Skia 帧。已记录本地检查：Release 下 Desktop.Tests 98 通过/0 失败/0 跳过，Desktop Release 构建 0 警告/0 错误；帧覆盖多个主题/页面，但不是真实窗口、DPI/字体缩放、多显示器、IME 或屏幕阅读器证据。CUA 原生窗口走查在委派环境中因审批超时/审批不可用受阻，仍待完成。 |
| **T2 FastTCP 研究原型** | 独立实验；未接入产品 | `Lingran.FastTcp` 是仅 C# 的用户态类 TCP 引擎/模拟器，含 Reno/CUBIC 与门控的 Unbounded 负向对照。已记录 66 项 Release 套件、确定性模拟与在两台隔离 netns 主机上的 Linux TUN 接管（原始 TCP 与 curl HTTP/1.1 探针、端口过滤负向对照）；Windows 真实抓包在非提权工作站上仍受阻（Win32 error 5）。没有产品载体/安全/cover 集成、真实损伤公平性或吞吐/尾延迟资格。T2 可使用管理员/系统服务权限，并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口（WinDivert/Wintun、TUN/tproxy/nftables、macOS Network Extension；WSL 仅测试环境）；除非另行获批，不编写新的 C/内核驱动或 eBPF/XDP 程序。WinDivert 2.2.2 为 LGPLv3/GPLv2，在补全声明/源码获取义务后可随包分发。T1 仍是当前首选路径；T2 不是产品默认。见 [FastTCP 实验](fasttcp-experiment.md)。 |
| **抗检测 C1 门禁** | 未通过 | 较早的回环测试固定了 T1 主动探针拒绝（明文 HTTP、仅 TLS 1.2、错误 ALPN、畸形 TS1Q 对错误 bearer、重放、bearer 复用）与 StreamCoreV1 畸形/外部 UDP 处理并保留有效便携 TLS 1.3 + TS1Q 会话：记录 TlsTcp 47/47、StreamCore.Security 90/90、StreamCoreServerHostTests 15/15。这些是本地回环断言，不是 C1 抓包。r4 测试框架新增显式 `low-spec` 资源档（2 vCPU、至少 1 GiB MemAvailable、启动时 10 GiB 磁盘）并明确它**不是**原始 C1 主机规格，另加 StreamCoreV1+T1 对端驱动，但不存在经负责人批准的正式门禁抓包、红队、模型或判决；产物绝不能被报告为原始 C1 或优势。重定向到 cover 路径的主动探针与路由化真实主机抓包仍未证明；此前冻结的 Tsubasa 样本/哈希在磁盘重建后作废。不声明 C1/H1-H6/ARM64/优势。 |
| **Tsubasa 与 FairBench 对比** | 证据不完整；不是门禁 | Main `6cfde9c5` 新增 FairBench 通用 runner 适配器与 Linux x64 基线 runner 模板；`6b957a94` 新增 runner-owned shaping 元数据（`shaping`）、拒绝双重整形并更新 T2 模板；记录 `Lingran.FairBench.Tests` **20/20** 通过。T2 Linux x64/Windows amd64 runner JSON 仍是带 `REPLACE_WITH_` 占位符的 schema 模板（Linux 声明 runner-owned tc-netem 元数据，Windows 默认无整形），不是可运行 runner：不存在 T2 吞吐、切换、回落或门禁结果，Linux x64 模板也尚未在 Linux x64 主机执行（A1 是 arm64）。占位 SOCKS5 的 scratch 运行只验证适配器/元数据机制，不是 FastTCP 或真实整形。FairBench 同时正在加入 Tsubasa v314.72 Windows/Linux arm64 黑盒 runner。官方公开发行的资产只能在仓库外被忽略的 `tmp/` 中使用并校验官方 SHA-256；PolyForm Noncommercial 1.0.0 禁止把其源码/二进制打进仓库、构建、夹具或发布物。已记录的 Tsubasa Windows relay-only 表必须与完整栈 TUN 表分开：relay-only 是不同拓扑/开销的参考，完整栈 runner 尚未产出结果。当前 StreamCoreV1 没有同栈 Tsubasa 结果，没有 T1 优势结论，也没有 C1 或性能门禁通过。 |
| **平台、打包与服务** | 未签名便携归档；发布门禁未满足 | 固定 MsQuic 2.6.5 OpenSSL 产物覆盖 win-x64、win-arm64、linux-x64、linux-arm64、osx-arm64 与 osx-x64。CI 工作流有九个任务定义，展开为十七个任务，包含检查/打包单测、Windows/Ubuntu/macOS 原生腿、ARM64 交叉构建、Android/iOS 预览、五个桌面打包任务与 release-index 汇总。归档是带校验和、CycloneDX SBOM、许可声明与原生 smoke 的确定性便携 ZIP/tar.gz；Android 是调试签名预览，iOS 是未签名模拟器专用。不交付带标签的 GitHub Release、Authenticode/公证/Apple/Google 签名、MSI/DEB/RPM/PKG 安装器、自动更新或经资格验证的通用系统服务。可选的 C# ServerHost 服务命令与 macOS 未签名显式启用 L3 LaunchDaemon 辅助功能有文档，但除已记录门禁外未做运行时资格验证；最后一次记录的全绿托管 CI 早于当前 main，不是对 `d882324f` 的声明。见 [packaging/release](../../packaging/release/README.md)。 |
| **Android 客户端基础** | 构建已验证；设备运行时未验证 | 调试签名预览 APK 从应用私有 `files/l3` 加载配置到共享 L3 QUIC 客户端与感知捕获的 VPN 服务。记录 Mobile.Core 110 个托管测试通过 / 4 个原生门控跳过；未验证设备/模拟器运行、设备端原生库加载、VPN 授权、DNS 代理、Keystore 存储或发布签名。见 [Android 客户端](android-client.md)。 |
| **iOS 客户端基础** | 未签名模拟器构建；设备运行时未验证 | Avalonia 外壳配合真实 `NEPacketTunnelProvider`/`NEPacketTunnelFlow` 与 App Group 配置；记录 58/58 个托管测试与未签名模拟器 `.appex` 静态检查。没有设备/模拟器运行时、签名、provisioning 或配置 UI。见 [iOS 客户端](ios-client.md)。 |

## 本代码树实测

以下是本次文档工作在自己的 worktree 上运行的仓库检查，不是产品测试套件或网络结果：

- `check-v1-tree.py`：**110 个项目**（主解决方案 103 = 53 源码 + 50 测试；移动 7 = 5 源码 + 2 测试），没有已移除旧项目引用。`check-docs.py`：**26 对页面**，链接/锚点有效且双语结构一致。检查器自测：17 项通过。
- `privacy-scan.py --tracked`：最终文档树 **0 条发现**（具体计数记录在最终交付消息中；这不是对历史被忽略 tmp 文件的隐私审计）。
- 打包单元测试 **16/16 通过**（`python -m unittest discover -s packaging/release -p 'test_*.py' -v`）；`stage-msquic.py --check-manifest` 接受固定 MsQuic 2.6.5 manifest。这些检查打包代码/输入，不是新的归档构建。
- 本次文档工作没有为 `6b957a94` 构建或 smoke 新的 win-x64 归档。较早归档是在旧提交上构建的，其报告/冻结包属于历史，不能资格认定当前 main。较早的 `tmp/v1.0.0-run` 报告、worktree 与冻结包在磁盘耗尽时丢失；本检出中没有任何东西可以被引作那些丢失证据。
- 交付提交上的聚焦产品构建/测试（T1、L3、StreamCore、Desktop、移动）在能力表和链接页面中标记为**已记录**。本次未重跑，未运行全量测试套件，也未运行托管 CI。

## v1.0.0 尚未满足的发布门禁

- 没有签名、带标签或已发布的 v1.0.0 GitHub Release；没有签名安装器/MSI/DEB/RPM/PKG、公证或更新通道。
- 没有从当前 main `6b957a94` 构建并 smoke 的归档；本次只重跑了打包代码检查。release-index 与全部五个平台归档未在本次重验。
- 法律/合规签署未完成：WinDivert 2.2.2 声明/源码获取集成待办，移动预览声明与第三方许可义务需要复核，且没有发布负责人批准。
- 性能、公平性与抗检测门禁未满足：最新 A1 StreamCoreV1 产品栈对比全线落后 Hysteria2（Brutal A 64.86 对 87.48、wire/app 1.166、endpoint CPU 173 对 97），GSO/GRO 生效只是短回环正确性样本；T1 在丢包格落后于 Xray，且只有回环/命名空间证据；没有 Tsubasa 同栈结果；C1 未通过；没有受控损伤公平性结论。
- StreamCoreV1 在 A1 上的完整产品 TLS/SOCKS5 证据、Windows/macOS 特权 L3 重验、TCP/UDP-only nft `related` 隔离、真实 Windows T2 抓包/损伤与打包驱动验证仍待完成。
- Desktop 真实窗口原生验收、移动设备/模拟器运行时与签名移动交付仍未验证；没有 OS 级 kill switch、Fake-IP、经核验的系统代理或通用 OS 服务资格。
- 证据留存未达到发布级：磁盘耗尽重建毁掉了较早报告/冻结归档，当前分支证据部分是本地的或被忽略的。最终候选需要冻结提交上的不可变、按哈希寻址的证据。

详细证据与剩余工作见 [TLS 1.3 与 T1/TLS-TCP](tls-tcp.md)、[FastTCP 实验](fasttcp-experiment.md)、[L3 宿主](l3-host.md) 与 [packaging/release](../../packaging/release/README.md)。