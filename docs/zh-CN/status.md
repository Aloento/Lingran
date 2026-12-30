# 状态与限制

[English](../en/status.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> 本文档描述当前源码树。撰写时**没有带标签的 v1.0.0 发布、安装器、MSI/软件包、系统服务或生产资格验证**。项目是从源码构建的预发布版本。QUIC-STREAM/1 家族（LegacyV0、显式启用的 http3Exit HTTP/3 cover 配置与显式启用的 QUIC-FEC/1 TCP 配置）仍是 CLI 与 ServerHost 的默认载体家族；QUIC-L3/1 宿主路径是独立的显式启用项，已接入 CLI 与 ServerHost，服务端提供 Linux/macOS 14+ 内核网关（macOS 网关是显式的局部 IPv4-only 切片，评审修复已合并，仍不接受为 M2-M），客户端路由后端支持 Linux、Windows 与 macOS。Windows Wintun 与 macOS utun 后端有真实地址/路由事务门禁，但两者都不是 `L3TunHost` + QUIC 的真实隧道流量运行；full-tunnel 与 IPv6 绕过路由仅有计划/伪系统覆盖。Windows 服务端网关未交付；不声明 L3 宿主栈的真实客户端 OS TUN/路由流量全链运行，macOS IPv6/M2-M 服务端网关证据仍未证明。macOS 客户端集成不增加签名，也不接管 DNS。Android 客户端基础也作为构建已验证的客户端存在于代码树中：从应用私有 `files/l3` 加载共享客户端 v1 配置，将真实 `L3QuicTunClient`/`L3QuicClientSession` 适配器接入带感知捕获的 `VpnService` TUN 路径并支持有界运行时故障重连，但尚未在 Android 上做运行时验证。配置缺失/无效或原生预检失败时失败关闭；一旦安装了有效客户端，在应用进程重启前不会重新加载配置。iOS 客户端基础也已存在于代码树中（55 个托管测试）：把 App Group 的共享客户端 v1 配置、信任根与仅属主可读的密钥文件加载到真实 `L3QuicTunClient`/`L3QuicClientSession`，驱动生产 `NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 `NEPacketTunnelProvider`，并静态链接 CI 构建的固定 MsQuic/OpenSSL 归档；其未签名模拟器应用与内嵌 `.appex` 在 CI 构建。尚未在 Apple 设备或模拟器上运行，未签名也未配置 provisioning，且没有配置导入 UI；配置缺失或无效时失败关闭。不承诺兼容旧载体。见 [QUIC-L3/1 宿主显式启用](l3-host.md)。

## 状态用语

| 用语 | 含义 |
| :--- | :--- |
| **已接入** | 沿文档路径组合进可运行宿主，但仍属开发阶段。 |
| **显式启用** | 默认关闭；只由具名配置字段或 CLI 参数启用，并有各自的校验。 |
| **仅 schema/库** | 代码或 schema 存在，但没有文档化的 CLI/宿主将其用于交付。 |
| **未验证** | 当前代码树没有证据证明已实际运行；不要把它当作生产保证。 |
| **未交付** | 有意不提供；请求会失败关闭，或功能根本不存在。 |

## 能力地图

| 能力 | 状态 | 证据与边界 |
| :--- | :--- | :--- |
| **LegacyV0 QUIC-STREAM/1 TCP 出口** | 已接入 CLI、ServerHost 与桌面预览 | QUIC v1 + TLS 1.3、ALPN `ts1-quic-stream/1`、bearer 准入、数值允许列表、无直连回退。原生测试是受环境门控的回环测试。CI 在 Windows x64、Ubuntu 24.04 x64 与 macOS 15 arm64/Intel 上运行原生门控组；macOS 原生任务完整运行 `QuicStreams.Tests` 与 `CLI.Tests` 项目，以及选中的 ServerHost 原生组（4 项测试），并断言选中的测试无跳过。ARM64 只交叉构建、不执行原生测试。不声明远程节点、有损网络或生产资格验证。 |
| **UDP DATAGRAM 出口** | 已接入，两端显式启用（CLI + ServerHost） | 仅 LegacyV0；客户端 `quicStream.enableDatagrams: true`，服务端 `quicStream.udpExit.allow`。独立 UDP 允许列表。尽力而为，不提供排序、重传、去重、FEC、分片或可靠回退。桌面中关闭；`http3Exit` 拒绝。QUIC-FEC/1 是独立的仅 TCP 配置，不会为 UDP 出口增加 FEC。 |
| **QUIC-FEC/1 TCP 配置** | 已接入，两端显式启用（CLI + ServerHost；未接入 Desktop） | 独立 ALPN `ts1-quic-fec/1`，默认关闭；仅 TCP 出口。每条成功的 TCP 流保留一条可靠 QUIC 控制流，并用 RFC 9221 DATAGRAM 承载载荷/修复符号，采用 GF(2^8) 上的系统 Cauchy Reed-Solomon 编码。客户端设置 `quicStream.enableDatagrams: true`；两端都设置 `quicStream.fec.enabled: true`，启用 FEC 的服务端会自行对该监听器开启 DATAGRAM。`tcpFec` 必须保持 true；`udpFec` 与 UDP CDF 未实现并失败关闭。可选的仅客户端 `allowPlainFallback` 只在发送 bearer 前因 ALPN `0x178` 被拒时回退到普通 v1。不声明吞吐或抗检测优势，也没有封存的 A1 基准。见 [QUIC-FEC/1](quic-fec.md)。 |
| **HTTP/3 cover 配置** | 已接入，两端显式启用（CLI + ServerHost + Desktop） | 在匹配的公共 cover 监听器/端口上设置 `profile: http3Exit`；仅 TCP 出口；无 WebTransport、0-RTT 或 HTTP/3 数据报；不声明生产/抗检测资格。ServerHost 使用 Kestrel 传输默认值；CLI/桌面客户端默认使用平台 MsQuic，仅客户端的 `lookProfile: u2Look` 选择受管的 QuicLook 栈（M4 加固与基准测试已合入；CLI 与桌面）。测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍；不声明速度优势或最终抗检测资格，u2Look 的抗检测评估尚未通过。H3 ServerHost 与 Cover 原生测试组只在 Windows/Ubuntu x64 原生 CI 任务上运行。 |
| **回环代理入口** | 已接入 | 回环上的 HTTP CONNECT 与 SOCKS5 CONNECT。只有协商了 DATAGRAM 才声明 SOCKS5 UDP ASSOCIATE，否则 UDP 失败关闭。局域网共享被拒绝。 |
| **自定义 DNS** | 已接入 CLI 进程内路径；默认 `system` 模式 | UDP、TCP、DoH 与 DoT 上游；加密 DNS 需要 `--dns-trust-root`；每个解析出的地址都会重新经过策略求值。基于主机名的 DoH/DoT 上游失败关闭（`bootstrap_required`），因为 CLI schema 没有 bootstrap 字段；请使用 IP 字面量。不回退操作系统解析器，不提供 DNS 监听器。Fake-IP 仅存在于 schema，CLI 会拒绝。 |
| **策略、池与规则集** | 已接入客户端与 CLI | 有序首个匹配、内置保护底线、默认失败关闭、无直连回退。内嵌目录发布 `v20261227`，含 16 个规则集；支持离线初始化、只读存储选项，以及 GitHub HTTPS + 摘要订阅。采纳的订阅更新在下次启动生效，不支持热重载；没有离线发布者签名或固定签名密钥。 |
| **Windows TUN** | 已作为显式前台 CLI 切片接入 | 仅数值 IPv4 TCP；需要 `run --tun-adapter ... --tun-state-dir ...`、Wintun 0.14.1、提升权限，以及 `includeIpv6: false` 的 IPv4 split/full 配置。拒绝自定义 DNS、系统代理与规则集存储。所有自动化 TUN 测试都使用注入替身；未验证真实 Wintun、路由变更、系统捕获或远程节点 TUN 会话。没有系统服务或崩溃自动恢复。 |
| **系统代理事务** | 已接入，显式 CLI 命令 | 客户端 `systemProxy.enabled: true` 加按次同意与 app-data 参数；提供 restore/recover 命令。尚未验证真实操作系统代理变更。 |
| **Linux 网络调优** | 已接入，显式管理员 CLI | 需要 root 与 `--consent`；只修改 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值（至多 32 MiB）；绝不碰 `net.core.*`；无自动恢复；只使用虚拟文件系统测试。 |
| **桌面** | 开发者预览，未打包 | 共享 `Desktop.Runtime` 的 Avalonia 壳；默认 LegacyV0/TCP，可显式设置 `quicStream.profile: http3Exit`（可选 `lookProfile: u2Look`），DATAGRAM 关闭；QUIC-FEC/1 未接入 Desktop；无 TUN、系统代理、Fake-IP、局域网共享或持久化。从源码运行。 |
| **原生运行时与平台** | Windows x64 参考包；Linux x64 与 macOS arm64/x64 源码构建/发布；ARM64 只交叉构建 | 固定 MsQuic 2.6.5 OpenSSL 产物覆盖 win-x64、win-arm64、linux-x64、linux-arm64、osx-arm64 与 osx-x64，另有源码构建的 Android 共享库与 iOS 静态归档（由 CI 构建，绝不提交）。macOS dylib 是自构建的固定发布资产，部署目标为 macOS 13。CI 覆盖 Windows x64、Ubuntu 24.04 x64 与 macOS 15 arm64/Intel 原生组；H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。工作流有 8 个任务定义，展开矩阵后共 12 个任务：`checks`、`build-test`（Windows x64、Ubuntu 24.04 x64、macOS 纯托管）、`macos-native`（osx-arm64、osx-x64）、`cross-build`（win-arm64、linux-arm64）、在 `ubuntu-24.04` 上运行的 `android-build`（Android workload/SDK/JDK、固定 Android MsQuic 源码构建与原生门控测试、移动核心托管测试、Android 应用项目 APK 构建，以及签名/16 KB 对齐/badging/固定原生库与托管运行时条目检查；不包含设备、模拟器或 Android 原生运行时加载），在 `xcode-27` 上运行的 `ios-native-build`（从固定源码构建 iOS 真机与模拟器 arm64 的固定 MsQuic/OpenSSL 静态归档，按清单校验并上传；不包含设备运行时），同样在 `xcode-27` 上运行的 `ios-build`（iOS workload、55 个 iOS 托管测试、含内嵌数据包隧道 `.appex` 且静态链接所下载固定 MsQuic 归档的未签名模拟器应用，以及 bundle id/扩展点/principal class/架构/符号检查；不包含设备或模拟器运行时、签名或 provisioning），以及在 `windows-latest` 上运行的 `packaging-windows-x64`（固定 MsQuic 2.6.5 NuGet 包、Windows x64 CLI+ServerHost 参考包构建、完整 `smoke.ps1`、清单/旁文件校验，以及保留 14 天的 ZIP/旁文件/清单/SBOM 产物上传；不是签名发布、安装器、Desktop 包，也不验证 TUN 或系统服务）。见[安装](install.md)、[开发与测试](development.md)与 [iOS 客户端基础](ios-client.md)。 |
| **ACME 生命周期** | ServerHost 中显式接入；未经公共 CA 资格验证 | 配置 `certificate.kind: acme` 及显式同意设置后，ServerHost 组合宿主自持的 ACME 生命周期。公共 CA 签发与实时 DNS 验证尚未经过资格验证；没有专用的 ACME CLI 管理命令。文档中的实用方式是用自行取得的证书配合 `manualPem`/`manualPfx`；`selfSigned` 是临时证书且风险高。 |
| **QUIC-L3/1 宿主** | 显式启用接入：客户端路由后端支持 Linux/Windows/macOS；服务端内核网关为 Linux/macOS 14+（macOS 为显式局部 IPv4-only 切片，评审修复已合并，未接受为 M2-M） | `TsubasaSharp.L3` 是确定性核心；`L3.Quic` 增加含 TS1Q 准入、DATAGRAM、租约与控制的严格 TLS 1.3 MsQuic 会话；`L3.Hosts` 增加 `L3TunHost`、Linux/Windows/macOS 客户端路由/地址平台及 Linux/macOS 内核网关后端。CLI 与 ServerHost 只在配置 `l3` 并提供 `--l3 --l3-state-dir` 时组合它们。Linux netns 门禁于 2026-12-30 在 A1 Ubuntu aarch64 宿主上通过（记录在其 README 中）；局部 macOS 网关门禁在评审证据运行 `52708919781` 中通过（89/89 单元测试与 3/3 真实内核 IPv4 测试），并在 main `650bcc98` 的运行 `52740443989` 中再次通过。Windows Wintun 后端通过了管理员权限下的真实 Wintun 地址/路由事务门禁（`L3.Hosts` 131/131）。macOS 客户端后端在评审 tip `8aceea46` 通过了特权真实 utun 地址/路由门禁（157/157 非特权测试 + 3/3 特权测试，CI 运行 `52734662828`；隐私运行 `52734662893`），并在 main `650bcc98` 的运行 `52740444092` 中再次通过（157/157 + 3/3）。两个客户端门禁都不是 `L3TunHost` + QUIC 的真实流量运行；Windows/macOS 的 full-tunnel 路由与 IPv6 绕过路由仅有计划/伪系统覆盖，不触碰 DNS/OS 代理设置，macOS 不增加签名。Windows 服务端网关未交付；L3 宿主的真实客户端 OS TUN/路由流量运行与 macOS IPv6/M2-M 服务端网关验证仍未证明。Android 客户端基础在 `Mobile.Core`/`Mobile.Android` 中拥有自己的移动 L3 路径（共享客户端 v1 配置加载、基于 `L3QuicClientSession` 的 `L3QuicTunClient`、感知捕获的 `VpnService`/POSIX fd TUN、有界重连），而不是宿主 `L3TunHost` 路径；它已通过构建验证但尚未在 Android 上做运行时验证，配置缺失/无效或原生预检失败时失败关闭。见 [QUIC-L3/1 宿主显式启用](l3-host.md)。 |
| **网关、Relay 与转发运行时** | 旧项目已移除；如上所述 L3 宿主网关按显式启用的路径接入 | 旧 Gateway、KernelGateway、Firewall 与 Relay 项目及测试已移除。新的 `TsubasaSharp.L3.Hosts` Linux/macOS 内核网关仅通过显式 `l3` 启用提供；Relay 与 Windows 服务端网关未交付。 |
| **安装器、发布与服务** | 未交付 | 没有带标签的 v1.0.0 发布、安装器、软件包或系统服务。Windows x64 参考包仅作为打包切片存在。 |
| **Android 客户端基础** | 设备运行时未验证（构建已验证的客户端） | 源码构建的 APK/AAB 可构建并通过已记录的直接 Release 构建、签名、16 KB 对齐、清单、托管运行时与原生库固定值检查；共享移动核心有 106 个托管单元测试与 4 个主机侧原生门控回环测试（托管 106 通过/4 跳过；原生门控 110 通过/0 跳过）。head `e7e0beae` 上的 CI run `52746219529` 全部 11 个作业通过，包括 `android-build` 作业 `163251690655`（419 个 APK 条目、两个 `libmsquic.so` 固定值均匹配）；隐私门禁 run `52746219637` 成功。应用从应用私有 `files/l3`（`client.json`、`trust-roots.pem`、可选 `secrets/<name>`）加载共享客户端 v1 配置，在 2.6.5 OpenSSL 运行时门禁通过后安装真实 `L3QuicTunClient`/`L3QuicClientSession`，应用完整/拆分捕获路由与有界运行时故障重连；配置缺失/无效时失败关闭，已安装客户端在应用进程重启前不会重新加载。尚未在设备或模拟器上启动；Android 原生 `libmsquic.so` 加载、设备上握手、VPN 授权、`Builder.establish()`、TUN 读写与自排除仍未验证。没有配置下发界面/Keystore 存储、DNS 代理、发布签名、打包许可声明或设备 CI；没有 OpenWrt 应用。见 [Android 客户端基础](android-client.md)。 |
| **iOS 客户端基础** | 设备或模拟器运行时未验证（仅静态链接固定 MsQuic 的未签名模拟器构建） | Avalonia.iOS 外壳、生产 `NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 NetworkExtension 数据包隧道扩展（`com.apple.networkextension.packet-tunnel`）。共享严格客户端配置、信任根 PEM 与仅属主可读的节点凭据文件从 App Group 容器加载为真实 `L3QuicOptions`/`L3QuicTunClient`（`L3QuicClientSession`）；捕获支持完整模式（IPv4 必需、IPv6 始终捕获、默认路由、失败关闭 DNS 占位）或显式分流 CIDR（系统 DNS，IPv6 路由要求 OFFER 包含 IPv6）。**55 个托管测试通过。** CI run `52756280980`（xcode-27，Xcode 27.3，代码提交 `6ed0acf1`）构建并按清单校验固定的 `ios-arm64`/`iossimulator-arm64` 静态 MsQuic/OpenSSL 归档，链接模拟器 `.appex`，并验证 bundle id、扩展点、principal class、架构与静态链接符号；该 run 整体仅因无关桌面 `QuicLook` 任务失败，而 `checks`、`ios-native-build` 与 `ios-build` 均成功。尚无设备/模拟器运行时、签名/provisioning、App Group 容器运行或配置导入 UI。见 [iOS 客户端基础](ios-client.md)。 |
| **macOS 原生运行时** | 通过源码构建与固定 dylib 接入 | macOS arm64/x64 宿主使用固定的 MsQuic 2.6.5 dylib 运行 LegacyV0 QUIC-STREAM/1；CI 覆盖 QuicStreams、CLI 与选中的 ServerHost 原生组。不提供 macOS 应用包或安装器；H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。 |
| **局域网共享与 Fake-IP** | CLI 不支持 | `lanShare.enabled` 被拒绝；`fakeIp` 仅存在于 schema，并被 `cli.dns_fakeip_unsupported` 拒绝。 |

## 当前代码树的验证快照

以下数字将当前仓库检查与最近一次可用的本地完整套件快照合并列出。该快照日期为 2026-12-30，位于合并 main `79bdb9de` 后的 l3-host 代码树（`v1/agent/l3-host`），早于之后合入的 Windows L3 客户端、QuicLook M4、iOS 基础与测试同步修复：Windows x64 Debug、原生门控（暂存 MsQuic 2.6.5 DLL），并以串行方式（`-m:1`）运行，因为本工作站的全并行尝试遇到了不相关的负载敏感偶发失败。不声明当前已合并的 102 项目 tip 有完整套件运行；CI 结果另行列出，且只在核实后记录。

- 当前合并代码树的仓库检查：`check-v1-tree.py` 报告 **102 个项目**（`TsubasaSharp.slnx` 中 95 个：51 个源码、44 个测试；`TsubasaSharp.Mobile.slnx` 中 7 个：5 个源码、2 个测试），且无已移除的旧项目引用；`check-docs.py` 报告 **17 对双语文档**且链接可解析；`privacy-scan.py --tracked` 报告 0 条发现。
- 合并后 l3-host 代码树上的本地 Windows x64 Debug 原生门控测试（`TSUBASHARP_MSQUIC_INTEGRATION=1`、`-p:MsQuicNativeDll=<path>`、`-m:1`）：构建 0 警告、0 错误；44 个程序集共 **4,076 个测试：4,064 通过、12 跳过、0 失败**。代表性套件：Config 328/328、CLI 134 通过/0 跳过（含 `CliL3Tests` 13/13 与原生 `CliL3EndToEndTests` 2/2）、L3.Hosts 95/95、L3.Quic 46/46、QuicStreams 102/102、QuicFec 72/72、ServerHost 146 通过/1 跳过（含原生 `ServerHostL3Tests` 12/12）、Desktop.Tests 84/84。同一代码树的全并行运行遇到了不相关的负载敏感偶发失败（ACME ALPN 握手超时、DNS 宿主 DoH UDP 超时、诊断 TLS 探测超时、ServerHost 固定端口绑定，以及已知的 L3 QUIC smoke 握手超时）；受影响测试在单独/定向重跑中通过，串行全量运行全绿。12 个跳过项是平台/环境门控的非 L3 检查；跳过不等于通过。`TsubasaSharp.Mobile.Core.Tests` 在 main `adbc72cc` 的快照为 **66 个测试：64 通过、2 跳过、0 失败**（历史）；当前移动 L3 接线提交 `e7e0beae` 在 CI run `52746219529` 中记录 **106 托管通过/4 跳过** 与 **110 原生门控通过/0 跳过**；不声明在 Android 设备或模拟器上运行过。
- CI 任务证据：main `650bcc984185c096c7aa13b6ab430ce8b5b54ba1` 在当时的七任务工作流中运行 `52740443952`（2026-12-30）全部 **11 个任务**通过：仓库检查、Android 构建与 APK 检查、iOS 模拟器构建与托管测试、Windows x64 参考包、Windows/Ubuntu 原生 build-test leg、两个 macOS 原生 leg（`osx-arm64`、`osx-x64`）、macOS 纯托管 build-test 与两个 ARM64 交叉构建。`osx-x64` 日志记录完整 `QuicStreams.Tests` 104/104 通过、`CLI.Tests` 134/134 通过、选中的 ServerHost 原生组 4/4 通过，且无跳过；此前在 `fb2a1bd` 上失败的 2 项 FEC 批量回显测试在该次运行中通过。`android-build` 覆盖固定 Android 原生供给、托管与原生门控移动测试、直接 Android 项目 Release 构建及 APK 检查（无设备或模拟器）；`ios-build` 覆盖托管测试与未签名模拟器构建（无签名/设备）；iOS L3 切片新增 `ios-native-build`，使工作流变为 8 个任务定义、展开后 12 个任务（分支证据见下）。同一 main SHA：`v1 privacy gate` 运行 `52740443994` 成功，CodeQL 运行 `52740493779` 成功，macOS 客户端 utun 门禁运行 `52740444092` 成功（157/157 非特权 `L3.Hosts` 测试与 3/3 特权 `MacOsL3ClientIntegrationTests` 标记均通过），L3 macOS 网关工作流运行 `52740443989`（`macos-gateway`）成功。更早的运行仅为历史：main `5f545cd0` 的运行 `52691154403` 在 FEC/平台合并前 9 个任务全部通过；`fb2a1bd` 的运行 `52694720319` 10 个任务中通过 9 个，`osx-x64` 有 2 项 FEC 测试失败；`e4ee22e6` 的 CI 已取消；`3b614d6c` 的运行 `52734972263` 通过 10/11，Ubuntu 有 1 项 QuicLook M4 测试失败。不对这些更早运行声明整次全绿。
- 打包任务证据：在当前 main `650bcc98` 的运行 `52740443952` 中，`packaging-windows-x64` 任务（`Windows x64 reference package`，job `163232311379`）全部步骤通过：下载并校验固定 MsQuic 2.6.5 NuGet 包、构建参考包、完整回环 smoke、校验清单来源与 ZIP 旁文件，并上传参考包。更早的分支证据 `516f0fc4`（运行 `52689522326`）也通过了打包任务，但整次运行失败于一个不相关的 macOS 纯托管测试，因此当时只有任务级证据。
- FEC 评审证据，评审时的 tip 为 `7a688e67`（合并前快照，不是合并后代码树的运行）：目标构建 0 警告/0 错误；`QuicStreams.Tests` 98/98 连续 3/3 次通过；`QuicFec.Tests` 67/67；`QuicFecControlQueueTests` 4/4；`Config.Tests` 314/314；`QuicLook.Tests` 58/58。评审指出一个过滤后的 10 次慢消费者压力批次中出现过罕见的负载敏感失败，属于遗留测试稳定性跟进项。不由此推导任何性能或抗检测结论。
- Linux 网关真实内核门禁：`TsubasaSharp.L3.Hosts` README 记录 `Real_linux_netns_gateway_handles_l3_icmp_nat_policy_mss_conntrack_and_recovery` 在 2026-12-30 于 A1（Ubuntu aarch64 内核 7.0.0-1013-oracle，4 核，iproute2 6.19.0，nftables 1.1.6）通过（1 通过、0 失败、约 7 秒），覆盖真实 TUN、nftables、conntrack、NAT44/NAT66、MSS 钳制、回滚与恢复。该后端门禁未在 Windows 工作站上运行。已合并的 L3 宿主路径现已把后端接入 CLI 与 ServerHost，并增加局部 IPv4-only 的 macOS 网关与 Linux/Windows/macOS 客户端路由后端；Windows 后端的证据是管理员权限下的真实 Wintun 地址/路由事务门禁（`L3.Hosts` 131/131），不是真实 L3 客户端数据路径运行。
- macOS 客户端真实 utun 门禁：评审 tip `8aceea46`（合并为 `d666f6e5`）的 CI 运行 `52734662828`（job `163212601790`）通过 **157/157** 非特权 `L3.Hosts` 测试与 **3/3** 特权 `MacOsL3ClientIntegrationTests`，覆盖双栈非默认捕获前缀、内核报告的 utun 回读、现有路由冲突失败关闭、部分应用失败补偿与带日志回滚；独立的 `v1 privacy gate` 运行 `52734662893` 成功。该门禁在当前 main `650bcc98` 的运行 `52740444092`（job `163232047944`）中再次通过（157/157 非特权测试；3/3 特权标记 `production-apply-rollback`、`collision-fail-closed`、`partial-failure-compensation` 均完成），同一 SHA 的 `v1 privacy gate` 运行 `52740443994` 成功。它是地址/路由事务门禁，不是 `L3TunHost` + QUIC 的真实流量运行；full-tunnel/IPv6 绕过路由规划仍为伪系统覆盖，macOS 网关仍为局部 IPv4-only，且不增加签名或 DNS 接管。合并切片的证据与缺口见 [QUIC-L3/1 宿主显式启用](l3-host.md)。
- 当前代码树补充（2026-12-30，iOS L3 切片合并 main `ced5a8bb`）：仓库检查报告 **102 个项目**（56 个源码、46 个测试：`TsubasaSharp.slnx` 95 个中 51 个源码/44 个测试，`TsubasaSharp.Mobile.slnx` 7 个中 5 个源码/2 个测试）与 **17 对双语文档**；隐私扫描 0 条发现。`TsubasaSharp.Mobile.iOS.Tests` 记录 **55 个测试：55 通过、0 跳过、0 失败**。CI 运行 `52756280980`（代码提交 `6ed0acf1`，第 2 次尝试）的 `checks`（job `163295686005`）、`ios-native-build`（job `163295638606`；重新构建并按清单校验两个固定 arm64 归档）与 `ios-build`（job `163295639691`；55/55 测试，静态链接模拟器归档的未签名模拟器应用及内嵌 `.appex`，0 错误、12 条既有 RuleSets.Tool 警告，bundle/扩展/架构/符号检查）均成功；整个 run 标记失败仅因两个无关的桌面 `TsubasaSharp.QuicLook.Tests` 任务失败。合并后的 tip 文档解决提交的 CI 尚待运行。不声明合并后的 102 项目代码树已有完整本地套件快照；本补充不重跑也不改变上方较早的本地快照。
- 移动 L3 接线 CI 证据（2026-12-30，分支 `v1/agent/mobile-l3`，head `e7e0beae`，在仅文档评审修复中合并 main `bc160df9`）：CI run `52746219529` 以 **11/11 个作业**完成成功，包括 `Android build and APK checks (native MsQuic 2.6.5)` 作业 `163251690655`：两个 ABI 的 Linux 固定源码构建匹配 manifest 固定值（16 KB LOAD 对齐，仅导出 `MsQuicClose`/`MsQuicOpenVersion`），托管移动测试 **106 通过/0 失败/4 跳过**，原生门控真实 L3 回环测试 **110 通过/0 失败/0 跳过**，直接 Android 项目 Release 构建 **0 警告/0 错误**，APK v2+v3 调试签名、`zipalign -c -P 16 4` 退出码 0、badging minSdk 26/targetSdk 37 与 **419 个条目**（两个 `libmsquic.so` 固定值匹配且无未固定的 libssl/libcrypto）。同一 SHA 的 `v1 privacy gate` run `52746219637` 成功（tracked 扫描 0 发现）。目前仍没有 Android 设备/模拟器作业；评审修复 tip 由本地守卫与 Release 构建验证，推送后会触发新的 CI 运行。见 [Android 客户端基础](android-client.md)。
- 历史 CI：平台 M1 的最终运行 `52659208154`（清理前代码树）全部八个任务成功，包括两个 macOS 原生任务（每个架构 195/195 项测试：QuicStreams 72 + CLI 119 + 选中的 ServerHost 原生组 4，且这些组均无跳过）、Windows/Ubuntu 原生任务（清理前套件共 3,802 项：3,790 通过、12 跳过）、macOS 纯托管任务，以及两个 ARM64 交叉构建任务。H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。该次运行早于清理、L3 M1 与之后的 QuicLook/Android 切片，因此仅为历史证据，不是当前代码树的 CI 结果。更早的 main `7f16fe6b` 本地原生门控快照（同样早于 QuicLook 与 Android）记录 41 个程序集共 3,766 个测试：3,754 通过、12 跳过、0 失败（QuicStreams 72/72、CLI 119/119、Config 310/310、L3 68/68、L3.Quic 42/42、ServerHost 133 通过/1 跳过、Tun.Host 17/17）；不声明当前代码树已完成完整原生门控运行。

## 如何重新核对本页

请在所用修订上运行以下检查：

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

原生门控测试配置与 CI 覆盖见[开发与测试](development.md)。威胁边界与已知限制见[安全与信任](security.md)。

## 相关页面

[协议与功能](protocols.md) · [快速开始](quick-start.md) · [故障排查](troubleshooting.md) · [文档索引](index.md)

---

[English](../en/status.md) | **简体中文** · [文档索引](index.md)
