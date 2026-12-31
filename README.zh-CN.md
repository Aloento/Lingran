# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**一个轻量的 QUIC 代理：承载 TCP，并可选用 UDP；配套一个小巧、失败关闭的出口服务器。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md)

> [!IMPORTANT]
> **v1.0.0 打包候选，尚未发布。** 版本元数据已为 1.0.0，CI 会构建 Windows x64、Linux x64/arm64 与 macOS x64/arm64 的可复现便携归档（CLI、ServerHost 与 Desktop 预览），以及分别标注的 Android 调试签名预览和未签名 iOS 模拟器预览产物。目前仍没有带标签的 GitHub Release、签名安装器/MSI/DEB/RPM/PKG 或生产资格验证；`service/` 中附带可选的未签名 ServerHost 服务辅助文件，不会自动安装，也未经运行时资格验证。QUIC-STREAM/1 家族（LegacyV0 与显式启用的 QUIC-FEC/1 TCP 配置）是 CLI 与 ServerHost 的默认载体家族。QUIC-L3/1 宿主路径是独立的显式启用项：CLI 与 ServerHost 只在配置 `l3` 并提供 `--l3 --l3-state-dir` 时组合它，客户端路由/地址后端支持 Linux、Windows 与 macOS，服务端提供 Linux 与 macOS 14+ 内核网关，以及 Windows WinDivert Model R2 网关（需操作者提供 WinDivert 2.2.2；不是 WFP 内核 NAT；LGPL/发布批准仍待完成）；macOS 网关实现双栈后端，并针对 XNU 丢弃内核 IPv4 Fragmentation Needed 的问题增加范围受控的有界 C# 回退（真实 macOS 门禁运行 52879994546 通过；见 L3.Hosts README）；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞。Linux 客户端 TUN -> QUIC -> 内核网关 -> 目标端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过，含干净的 `StopAsync` 回滚。Windows 与 macOS 客户端后端分别通过真实 Wintun 与真实 utun 地址/路由事务门禁。Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP/TCP/ICMP echo 与转换差错、策略拒绝、回滚；测试限域 IPv6 默认路径 fixture 与防火墙规则已校验移除），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）通过真实双栈宿主路径门禁（WSL2 Linux 客户端；相同协议覆盖、策略拒绝、回滚）。历史单宿主运行（CI `52821799186`，评审 tip `e16aff657`）保留为部分 UDP4 转发加注入回程证据。Windows 客户端 -> Windows WinDivert 服务端同拓扑与 Windows/macOS full-tunnel 仍未证明。不声明生产资格或完整 L3 客户端支持。Android 客户端基础是构建已验证的客户端（从应用私有 `files/l3` 加载共享客户端 v1 配置，接入真实 `L3QuicTunClient`/`L3QuicClientSession`，带感知捕获的 `VpnService`/TUN 路径与有界运行时故障重连），但尚未在 Android 上做运行时验证：不声明设备或模拟器运行；配置必须在应用外置入（配置缺失/无效或原生运行时预检失败时失败关闭），且目前没有 DNS 代理、Keystore 凭据存储、发布签名、许可声明打包或设备 CI。iOS 客户端基础也已存在于代码树中：它从 App Group 容器加载共享客户端 v1 配置、信任根与仅属主可读的密钥文件到真实 `L3QuicTunClient`/`L3QuicClientSession`，驱动生产 `NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 `NEPacketTunnelProvider`，并静态链接 CI 构建的固定 MsQuic/OpenSSL 归档；其未签名模拟器应用与内嵌 `.appex` 在 CI 构建，55 个托管测试通过。它尚未在 Apple 设备或模拟器上运行，未签名也未配置 provisioning，配置必须在应用外手工置入；配置缺失或无效时失败关闭。精确边界见[状态与限制](docs/zh-CN/status.md)。精确边界见[状态与限制](docs/zh-CN/status.md)。

## 它是什么

Tsubasa-Sharp 把回环 HTTP/SOCKS5 代理上被允许的流，经 QUIC v1 与 TLS 1.3 承载到出口服务器。应用使用标准本地代理；客户端通过策略与池选择出口；服务器在连接目标前检查 bearer 令牌与数值目标允许列表。默认配置是 **LegacyV0 QUIC-STREAM/1**，承载可靠 TCP 出口。

可选功能都需要显式启用：LegacyV0 上尽力而为的 UDP DATAGRAM；面向 TCP 出口的编码 FEC/丢包恢复配置（QUIC-FEC/1）；面向尽力而为 UDP 数据报的实验性仅 UDP FEC 配置（QUIC-UDP-FEC/1 M2，支持 tail 重复与自适应 block 校验）；仅承载 TCP 出口的 HTTP/3 cover 配置（可选仅客户端的 `u2Look` 外观栈）；以及仅承载数值 IPv4 TCP 的前台 Windows TUN 模式。没有直连回退、开放中继或出口侧 DNS 解析。

## 功能

| 功能 | 状态 | 说明 |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP 出口** | 已接入；默认 | QUIC v1 + TLS 1.3、ALPN `ts1-quic-stream/1`、bearer 准入、每条客户端流承载一条 TCP 流、禁用 0-RTT。CLI、ServerHost 与桌面预览均支持。 |
| **QUIC-FEC/1 TCP 丢包恢复** | 两端显式启用；默认关闭；已接入 CLI 与 ServerHost（未接入 Desktop） | 独立 ALPN `ts1-quic-fec/1`，沿用相同的 QUIC v1/TLS 1.3 bearer 准入；仅支持 TCP 流。基于 RFC 9221 DATAGRAM 的系统 Cauchy Reed-Solomon 与可靠控制流，并带接收端 credit。UDP FEC 未实现且失败关闭。见 [QUIC-FEC/1](docs/zh-CN/quic-fec.md)。 |
| **QUIC-UDP-FEC/1（M2）** | 实验性；两端显式启用；默认关闭；已接入 CLI 与 ServerHost（未接入 Desktop） | 独立仅 UDP ALPN `ts1-quic-udp-fec/1`，沿用相同严格 QUIC v1/TLS 1.3 bearer 准入与 RFC 9221 DATAGRAM。`tail` 对符合条件的小数据报做 k=1、r=1 重复；`block`/`both` 增加按时间或块关闭限制的系统 GF(256) Cauchy 校验、自适应冗余，以及有界的每 flow 与共享连接内存账本，不重传。丢包估计为连接级粗糙统计；`UDP_FEC_REPORT`/每 flow 报告与 HARQ 保留未实现。不声明 benchmark 结论。见 [QUIC-UDP-FEC/1](docs/zh-CN/quic-udp-fec.md)。 |
| **UDP DATAGRAM** | 两端显式启用 | 仅 LegacyV0。尽力而为，不保证排序、重传、去重、FEC、分片，也没有可靠回退。桌面中关闭；`http3Exit` 拒绝。Linux 高吞吐使用需要操作者设置 `net.core.rmem_max >= 32 MiB`；产品绝不修改 `net.core.*`。 |
| **HTTP/3 cover 配置** | 两端显式启用 | `http3Exit` 共享一个公共 cover 监听器/端口：TCP 提供 HTTP/1.1+HTTP/2，UDP 提供 HTTP/3。仅 TCP 出口；无 WebTransport、0-RTT 或 HTTP/3 数据报。不声明生产/抗检测资格。 |
| **QuicLook U2 客户端外观（M4）** | 仅客户端显式启用，依赖 `http3Exit` | `lookProfile: u2Look` 在 CLI 与桌面中选择受管的 U2 外观栈；服务端与认证不变。拒绝相互冲突的窗口/缓冲/BBR/DATAGRAM 调优；仅 CUBIC。M4 加固与基准测试已合入；测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍，不声明速度优势或最终抗检测资格（u2Look 的抗检测评估尚未通过）。 |
| **Windows TUN** | 显式启用的前台 CLI 切片 | 仅数值 IPv4 TCP；复用同一策略与选中出口。所有自动化测试都使用注入替身；未验证真实 Wintun 或真实路由变更。没有系统服务或崩溃自动恢复。 |
| **平台与原生运行时** | Windows、Linux 与 macOS 源码构建/发布 | 固定 MsQuic 2.6.5 OpenSSL 产物覆盖 win-x64、win-arm64、linux-x64、linux-arm64、osx-arm64 与 osx-x64。CI 在 Windows x64、Ubuntu 24.04 x64 及 macOS 15 arm64/Intel 上运行原生门控测试；ARM64 产物只交叉构建。工作流有 9 个任务定义，展开后共 17 个任务：仓库检查（含打包单元测试）、三个 `build-test` leg、两个 `macos-native` leg、两个 ARM64 `cross-build` leg、`android-build`（原生供给、托管/原生门控测试、Release APK 检查与带调试签名的 Android 预览归档；无设备或模拟器）、`ios-native-build`（固定静态归档）、`ios-build`（55 个托管测试、未签名模拟器应用与扩展校验、未签名模拟器预览归档；无设备/模拟器运行时、签名或 provisioning）、`packaging`（Windows x64、Linux x64/arm64 与 macOS x64/arm64 便携归档，带原生平台 smoke、校验和、SBOM 与上传）与 `release-index`（校验并汇总全部七个归档的清单与校验和）。 |
| **回环代理入口** | 已接入 | HTTP CONNECT 与 SOCKS5 CONNECT；只有协商了 DATAGRAM 才提供 SOCKS5 UDP ASSOCIATE。仅限回环；局域网共享被拒绝。 |
| **自定义 DNS** | 按需启用的进程内路径 | UDP、TCP、DoH 与 DoT 上游。加密 DNS 需要 `--dns-trust-root`；当前主机名形式的 DoH/DoT 上游会失败关闭——请使用 IP 字面量。每个解析地址都会重新求值。不回退操作系统解析器；CLI 拒绝 Fake-IP。 |
| **策略与规则集** | 已接入 | 有序首个匹配、池、保护底线、无直连回退。内嵌目录 `v20261227`，含 16 个规则集；订阅使用 GitHub HTTPS + 摘要（没有离线发布者签名）。更新在下次启动生效。 |
| **平台辅助功能** | 显式启用 | 事务化系统代理命令与 Linux `network-tuning`（root + `--consent`；只改 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值，绝不碰 `net.core.*`）。尚未验证真实操作系统代理变更或实时调优。 |
| **QUIC-L3/1 宿主（M1/M2 宿主切片，显式启用）** | 已接入 CLI 与 ServerHost（需 `l3` 配置与 `--l3 --l3-state-dir`）；客户端路由后端支持 Linux/Windows/macOS；服务端内核网关支持 Linux/macOS 14+，另有 Windows WinDivert Model R2 网关（需操作者提供 WinDivert；不是 WFP 内核 NAT；LGPL/发布批准待完成） | `TsubasaSharp.L3` 提供 QUIC-L3/1 核心，`TsubasaSharp.L3.Quic` 提供基于 MsQuic 的客户端/服务端会话。`TsubasaSharp.L3.Hosts` 增加 `L3TunHost`、Linux/Windows/macOS 客户端路由/地址平台，以及网关后端：Linux 双栈并记录真实 netns 门禁，且在评审 tip `0b99e044` 于 2026-12-30 通过客户端+网关全链端到端门禁（真实客户端 TUN + `L3TunHost` + QUIC -> 内核网关 -> TCP/UDP/ICMP 目标，干净 `StopAsync` 回滚，客户端 journal `RolledBack`、265 条记录）；macOS 14+ 为双栈网关，并针对 XNU 的内核 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退（真实 macOS 门禁运行 52879994546）；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞；Windows WinDivert Model R2 有管理员权限下的包级 NAT44/NAT66 与内核 PMTU 门禁（运行 `52770565834`），以及与 WSL2 Linux 客户端的真实双栈宿主路径门禁（运行 `52957182717`，tip `10541758`，工作流 `.github/workflows/l3-win-windivert-wsl-e2e.yml`：真实 UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错、UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错、策略拒绝、客户端/网关回滚）。Windows Wintun 与 macOS utun 客户端后端通过了地址/路由门禁；Windows 客户端经 WSL2 Linux 内核网关通过双栈 IPv4+IPv6 套接字级端到端（运行 `52966391122`，tip `afe19e14`，默认协议超时：UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错、UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错、策略拒绝、黑洞保留与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则）。评审 tip `e16aff657` 上较早的单宿主运行 `52821799186` 保留为历史部分证据（真实 UDP4 套接字经客户端 Wintun、QUIC、服务端 TUN、WinDivert NAT44 与原始对端的转发，以及注入回程）。Windows 客户端 -> Windows WinDivert 服务端同拓扑、Windows/macOS full-tunnel 路由仍未证明；macOS 路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞（实时服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过）；Windows 客户端平台仍不管理 firewall/WFP（安装器/服务前提）。 CLI 与 ServerHost 只在显式配置 `l3` 时组合该路径；Desktop 尚未接入。Android 使用自己的移动 L3 客户端路径，且在 Android 上仍未做运行时验证。不声明 OS 级 kill switch、DNS/代理接管、签名、安装器/服务管理器或 Relay 交付。 |
| **Android 客户端基础** | 构建已验证的客户端；Android 运行时未验证 | 源码构建的 APK/AAB 通过已记录的直接 Release 构建、签名、16 KB 对齐、清单、托管运行时与原生库固定值检查；head `e7e0beae` 上的 CI run `52746219529` 全部 11 个作业通过（含 `android-build` `163251690655`），隐私门禁 run `52746219637` 也成功。共享移动核心有 106 个托管单元测试与 4 个原生门控主机回环测试（未启用原生门控时 106 通过/4 跳过；启用时 110 通过/0 跳过）。从应用私有 `files/l3/{client.json,trust-roots.pem,secrets/<name>}` 加载共享客户端 v1 配置，并安装真实 `L3QuicTunClient`/`L3QuicClientSession`，带感知捕获的 TUN 路由与有界运行时故障重连；配置缺失/无效或原生预检失败时失败关闭。一旦安装客户端，在应用进程重启前不会重新加载配置。尚未在设备或模拟器上启动；没有 Android 原生 `libmsquic.so` 加载、设备上 TLS/TS1Q 握手、VPN 授权/TUN 读写或自排除的运行证据。没有配置下发界面/Android Keystore 存储、DNS 代理、发布签名、打包许可声明、POST_NOTIFICATIONS 运行时请求或设备 CI；没有 OpenWrt 应用。见 [Android 客户端基础](docs/zh-CN/android-client.md)。 |
| **iOS 客户端基础** | 静态链接固定 MsQuic 的未签名模拟器构建；设备运行时未验证 | Avalonia.iOS 外壳、生产 `NETunnelProviderManager` 控制器，以及基于 `NEPacketTunnelFlow` 的真实 `NEPacketTunnelProvider` 扩展；App Group 的 L3 配置/信任根/密钥加载接入共享 `L3QuicTunClient`/`L3QuicClientSession`；支持完整或分流捕获；**55 个托管测试通过**。CI run `52771984168`（代码提交 `9db1e6a4`）**成功**，全部 12 个展开任务通过：构建并按清单校验固定的 `ios-arm64`/`iossimulator-arm64` 静态 MsQuic/OpenSSL 归档，链接模拟器 appex，并验证 bundle id、扩展点、principal class、架构与静态链接符号——见[状态与限制](docs/zh-CN/status.md)。尚无设备/模拟器运行时、签名、provisioning 或配置 UI。见 [iOS 客户端基础](docs/zh-CN/ios-client.md)。 |

## 快速开始

完整步骤见[快速开始：服务端与客户端](docs/zh-CN/quick-start.md)。简要流程：

1. [下载适用于当前平台的 v1.0.0 便携归档，或发布自包含二进制文件](docs/zh-CN/install.md)，并配上固定版本的 MsQuic 2.6.5 OpenSSL 运行时；随后校验 `SHA256SUMS` 并运行 `python smoke.py`。
2. 准备服务器主机名的证书与私钥，以及签发它的信任根；保持文件仅所有者可访问。
3. 编写 `server.json`，用 `TsubasaSharp.ServerHost token issue` 签发 bearer 令牌，经 `check-config` 校验后 `serve`。
4. 编写 `client.json`，用 `tsubasa check-config --check-secrets --trust-root ca.pem` 校验，再 `tsubasa run --trust-root ca.pem`，把应用指向 `127.0.0.1:7890`。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图与路径选择 |
| [安装与运行时要求](docs/zh-CN/install.md) | 便携归档、源码发布、MsQuic 暂存、权限与平台状态 |
| [快速开始](docs/zh-CN/quick-start.md) | 从 TLS 文件与令牌签发到首次代理请求 |
| [Android 客户端基础](docs/zh-CN/android-client.md) | 构建已验证的 Android 客户端、共享 L3 配置、VPN 生命周期与 Android 剩余缺口 |
| [iOS 客户端基础](docs/zh-CN/ios-client.md) | 静态链接固定 MsQuic 的未签名模拟器构建、NetworkExtension 数据包隧道 provider、Apple/设备缺口 |
| [服务端配置](docs/zh-CN/server.md) | 证书、cover 模式、监听器、允许列表、配置与令牌 |
| [客户端配置](docs/zh-CN/client.md) | 代理、节点、池、策略、自定义 DNS、调优与命令 |
| [协议与功能](docs/zh-CN/protocols.md) | QUIC-STREAM/1 家族、QUIC-FEC/1、UDP DATAGRAM、HTTP/3 cover、TUN 与平台辅助 |
| [QUIC-FEC/1 TCP 配置](docs/zh-CN/quic-fec.md) | 编码丢包恢复的线格式、credit、校验与限制 |
| [QUIC-UDP-FEC/1 配置](docs/zh-CN/quic-udp-fec.md) | 仅 UDP 的 tail 重复与自适应 block Cauchy 校验、线格式、内存上限、丢包采样、配置与 M2 限制 |
| [安全与信任](docs/zh-CN/security.md) | 信任边界、密钥、限制与非目标 |
| [故障排查](docs/zh-CN/troubleshooting.md) | 错误代码、证书、传输、UDP、DNS、TUN 与策略问题 |
| [Windows TUN 显式启用](docs/zh-CN/windows-tun.md) | 要求、捕获/保护、日志、清理与缺口 |
| [状态与限制](docs/zh-CN/status.md) | 哪些已接入、显式启用、未验证或未交付 |
| [开发与测试](docs/zh-CN/development.md) | 构建、原生测试、仓库检查、打包与贡献规则 |
| [架构](docs/zh-CN/architecture.md) · [模块地图](docs/zh-CN/modules.md) | 组件如何组合，以及它们位于何处 |

## 构建与验证

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
python scripts/ci/check-docs.py
```

截至 2026-12-30，本代码树（iOS L3 切片，已合并 main `ced5a8bb`，其后合并 main `267e82ba`）包含两个解决方案共 **102 个项目**：`TsubasaSharp.slnx` 有 95 个（51 个源码、44 个测试），`TsubasaSharp.Mobile.slnx` 有 7 个移动项目（5 个源码、2 个测试）；`check-docs.py` 校验 17 对双语文档。`TsubasaSharp.Mobile.iOS.Tests` 记录 **55 个测试：55 通过、0 跳过、0 失败**。该快照中的工作流有 8 个任务定义，展开后共 12 个任务。CI 运行 `52771984168`（代码提交 `9db1e6a4`，已合并 main `ced5a8bb`）**成功**，全部 12 个展开任务通过，包括按清单校验的 iOS 静态归档、55/55 iOS 托管测试，以及含静态符号的未签名模拟器应用/内嵌 `.appex` 验证。main `ced5a8bb` 也在运行 `52767598576` 中全部 11 个任务通过（`ios-native-build` 之前的七任务工作流）；更早的 main `650bcc98` 在运行 `52740443952` 中全部 11 个任务通过，且同一 SHA 的 `v1 privacy gate` 运行 `52740443994`、CodeQL 运行 `52740493779`、macOS 客户端 utun 门禁运行 `52740444092` 与 L3 macOS 网关运行 `52740443989` 均成功。该 run 之后，分支合并了后续 main `267e82ba`（有界 HARQ 反馈修复，不涉及 iOS 代码）并更新文档；最终 tip 的检查另行运行。主分支 `adbc72cc` 最近的完整套件快照（在 Linux 网关与 QUIC-FEC/1 合并前）在 42 个程序集记录了 **3,832 个测试：3,699 通过、133 跳过、0 失败**，单独的 `TsubasaSharp.Mobile.Core.Tests` 记录 **66 个测试：64 通过、2 跳过、0 失败**。日期快照与 CI 矩阵见[状态与限制](docs/zh-CN/status.md)；QUIC-FEC/1 内核与回环验证证据汇总见 [QUIC-FEC/1](docs/zh-CN/quic-fec.md)。

构建要求、固定 SDK、暂存原生运行时与原生门控测试命令见[开发与测试](docs/zh-CN/development.md)。v1.0.0 便携发布流水线位于 [packaging/release](packaging/release/README.md)：为 Windows x64、Linux x64/arm64 与 macOS x64/arm64 构建 CLI、ServerHost 与 Desktop 预览的确定性归档，打包 CI 产出的带明确标注 Android 调试签名预览与未签名 iOS 模拟器预览，在对应原生运行器上验证，并汇总校验和/SBOM 来源。`packaging/windows-x64/` 脚本保留为兼容入口。这些是未签名便携归档，不是安装器、签名软件包，也不是带标签的 GitHub Release；`service/` 下可选的 ServerHost 服务辅助文件不会自动安装。

## 许可

Tsubasa-Sharp 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
