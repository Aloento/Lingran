# 状态与限制

[English](../en/status.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> 本文档描述当前源码树。撰写时**没有带标签的 v1.0.0 发布、安装器、MSI/软件包、系统服务或生产资格验证**。项目是从源码构建的预发布版本。QUIC-STREAM/1 是唯一接入 CLI 与 ServerHost 的载体；QUIC-L3/1 核心与回环会话库（M1）已在代码树中，但尚未接入这些宿主或 Windows TUN。不承诺兼容旧载体。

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
| **LegacyV0 QUIC-STREAM/1 TCP 出口** | 已接入 CLI、ServerHost 与桌面预览 | QUIC v1 + TLS 1.3、ALPN `ts1-quic-stream/1`、bearer 准入、数值允许列表、无直连回退。原生测试是受环境门控的回环测试。CI 在 Windows x64、Ubuntu 24.04 x64 与 macOS 15 arm64/Intel 上运行原生门控组；macOS 原生任务选择 QuicStreams 73 项、CLI 119 项与 ServerHost 原生组 4 项（每个架构 196 项测试）。ARM64 只交叉构建、不执行原生测试。不声明远程节点、有损网络或生产资格验证。 |
| **UDP DATAGRAM 出口** | 已接入，两端显式启用（CLI + ServerHost） | 仅 LegacyV0；客户端 `quicStream.enableDatagrams: true`，服务端 `quicStream.udpExit.allow`。独立 UDP 允许列表。尽力而为，不提供排序、重传、去重、FEC、分片或可靠回退。桌面中关闭；`http3Exit` 拒绝。 |
| **HTTP/3 cover 配置** | 已接入，两端显式启用（CLI + ServerHost + Desktop） | 在匹配的公共 cover 监听器/端口上设置 `profile: http3Exit`；客户端可选 `lookProfile: u2Look` 选择受管 QUIC 外观栈；仅 TCP 出口；无 WebTransport、0-RTT 或 HTTP/3 数据报；不声明生产/抗检测资格；使用 Kestrel 传输默认值。H3 ServerHost 与 Cover 原生测试组只在 Windows/Ubuntu x64 原生 CI 任务上运行。 |
| **回环代理入口** | 已接入 | 回环上的 HTTP CONNECT 与 SOCKS5 CONNECT。只有协商了 DATAGRAM 才声明 SOCKS5 UDP ASSOCIATE，否则 UDP 失败关闭。局域网共享被拒绝。 |
| **自定义 DNS** | 已接入 CLI 进程内路径；默认 `system` 模式 | UDP、TCP、DoH 与 DoT 上游；加密 DNS 需要 `--dns-trust-root`；每个解析出的地址都会重新经过策略求值。基于主机名的 DoH/DoT 上游失败关闭（`bootstrap_required`），因为 CLI schema 没有 bootstrap 字段；请使用 IP 字面量。不回退操作系统解析器，不提供 DNS 监听器。Fake-IP 仅存在于 schema，CLI 会拒绝。 |
| **策略、池与规则集** | 已接入客户端与 CLI | 有序首个匹配、内置保护底线、默认失败关闭、无直连回退。内嵌目录发布 `v20261227`，含 16 个规则集；支持离线初始化、只读存储选项，以及 GitHub HTTPS + 摘要订阅。采纳的订阅更新在下次启动生效，不支持热重载；没有离线发布者签名或固定签名密钥。 |
| **Windows TUN** | 已作为显式前台 CLI 切片接入 | 仅数值 IPv4 TCP；需要 `run --tun-adapter ... --tun-state-dir ...`、Wintun 0.14.1、提升权限，以及 `includeIpv6: false` 的 IPv4 split/full 配置。拒绝自定义 DNS、系统代理与规则集存储。所有自动化 TUN 测试都使用注入替身；未验证真实 Wintun、路由变更、系统捕获或远程节点 TUN 会话。没有系统服务或崩溃自动恢复。 |
| **系统代理事务** | 已接入，显式 CLI 命令 | 客户端 `systemProxy.enabled: true` 加按次同意与 app-data 参数；提供 restore/recover 命令。尚未验证真实操作系统代理变更。 |
| **Linux 网络调优** | 已接入，显式管理员 CLI | 需要 root 与 `--consent`；只修改 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值（至多 32 MiB）；绝不碰 `net.core.*`；无自动恢复；只使用虚拟文件系统测试。 |
| **桌面** | 开发者预览，未打包 | 共享 `Desktop.Runtime` 的 Avalonia 壳；默认 LegacyV0/TCP，可显式设置 `quicStream.profile: http3Exit`（可选 `lookProfile: u2Look`），DATAGRAM 关闭；无 TUN、系统代理、Fake-IP、局域网共享或持久化。从源码运行。 |
| **原生运行时与平台** | Windows x64 参考包；Linux x64 与 macOS arm64/x64 源码构建/发布；ARM64 只交叉构建 | 固定 MsQuic 2.6.5 OpenSSL 产物覆盖 win-x64、win-arm64、linux-x64、linux-arm64、osx-arm64 与 osx-x64。macOS dylib 是自构建的固定发布资产，部署目标为 macOS 13。CI 覆盖 Windows x64、Ubuntu 24.04 x64 与 macOS 15 arm64/Intel 原生组；H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。见[安装](install.md)与[开发与测试](development.md)。 |
| **ACME 生命周期** | ServerHost 中显式接入；未经公共 CA 资格验证 | 配置 `certificate.kind: acme` 及显式同意设置后，ServerHost 组合宿主自持的 ACME 生命周期。公共 CA 签发与实时 DNS 验证尚未经过资格验证；没有专用的 ACME CLI 管理命令。文档中的实用方式是用自行取得的证书配合 `manualPem`/`manualPfx`；`selfSigned` 是临时证书且风险高。 |
| **QUIC-L3/1 库（M1）** | 代码树中的库与回环会话切片；尚未接入 | `TsubasaSharp.L3` 提供确定性 QUIC-L3/1 核心（控制/数据编解码、IPv4/IPv6 校验、租约管理、重组、信用桶）；`TsubasaSharp.L3.Quic` 增加严格 TLS 1.3 的 MsQuic 回环客户端/服务端会话，含 TS1Q 准入、QUIC DATAGRAM、租约与内存 TUN 接缝。CLI、ServerHost 与 Windows TUN 均未暴露或接入它们；不交付操作系统 TUN、路由/NAT/防火墙/转发运行时、真实客户端宿主或可部署网关。 |
| **网关、Relay 与转发运行时** | 未交付 | 旧 Gateway、KernelGateway、Firewall 与 Relay 项目及测试已移除；不交付网关、转发或 Relay 运行时或适配器。 |
| **安装器、发布与服务** | 未交付 | 没有带标签的 v1.0.0 发布、安装器、软件包或系统服务。Windows x64 参考包仅作为打包切片存在。 |
| **移动应用** | 未交付 | 没有 Android、iOS 或 OpenWrt 应用或原生软件包。 |
| **macOS 原生运行时** | 通过源码构建与固定 dylib 接入 | macOS arm64/x64 宿主使用固定的 MsQuic 2.6.5 dylib 运行 LegacyV0 QUIC-STREAM/1；CI 覆盖 QuicStreams、CLI 与选中的 ServerHost 原生组。不提供 macOS 应用包或安装器；H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。 |
| **局域网共享与 Fake-IP** | CLI 不支持 | `lanShare.enabled` 被拒绝；`fakeIp` 仅存在于 schema，并被 `cli.dns_fakeip_unsupported` 拒绝。 |

## 当前代码树的验证快照

以下数字是 2026-12-30 在合并后的代码树（main `2b98d46a`，含 L3 M1 库、平台 M1、QuicLook M3 与 v1 用户文档）上的日期快照；后续提交会改变数量。

- 仓库检查：`check-v1-tree.py` 报告 **90 个项目**（48 个源码、42 个测试），且无已移除的旧项目引用；`check-docs.py` 报告 **13 对双语文档**且链接可解析；`privacy-scan.py --tracked` 报告 0 条发现。
- 合并后代码树的本地 Windows x64 Release 测试：使用暂存 MsQuic 2.6.5 OpenSSL 的全解决方案原生门控运行（`TSUBASHARP_MSQUIC_INTEGRATION=1`）记录 42 个程序集、**3,830 个测试；并行运行报告 3,816 通过、12 跳过、2 个负载敏感失败**。两个失败测试项目单独重跑均通过（Diagnostics.Host 118 通过/1 跳过，共 119；L3.Quic 42/42），即套件为 3,818 通过、12 跳过，且没有在隔离重跑中复现失败。主要分组：QuicStreams 73/73、CLI 119/119、Config 312/312、L3 68/68、L3.Quic 42/42、ServerHost 133 通过/1 跳过、Tun.Host 17/17、新增的 QuicLook 58/58。此前 L3 合并前的清理后未门控运行记录 39 个程序集共 3,656 个测试：3,564 通过、92 跳过、0 失败。
- CI：平台 M1 的最终运行 `52659208154`（清理前的代码树）全部八个任务成功，包括两个 macOS 原生任务（每个架构 195/195 项测试：QuicStreams 72 + CLI 119 + 选中的 ServerHost 原生组 4，且这些组均无跳过）、Windows/Ubuntu 原生任务（清理前套件共 3,802 项：3,790 通过、12 跳过）、macOS 纯托管任务，以及两个 ARM64 交叉构建任务。在当前主分支 `2b98d46a` 上，运行 `52681570491` 的仓库检查、Windows x64 原生、macOS 纯托管与两个交叉构建任务成功，但 Ubuntu 24.04 原生任务在 `L3QuicReviewRegressionTests.Server_per_session_tun_byte_budget_drops_excess_and_releases_after_drain` 与 `L3QuicLifecycleTests.Repeated_connect_traffic_close_cycles_leave_no_active_sessions_or_leases` 失败；该全套件 CI 失败尚未解决。工作流还定义了在 `windows-latest` 上运行的 `packaging-windows-x64` 任务（固定 MsQuic 2.6.5 NuGet 包、`build.ps1`、完整 `smoke.ps1`、清单/旁文件校验，以及包含 ZIP、旁文件、清单与 SBOM 的工作流产物），它属于参考切片，不是签名发布、安装器、Desktop 包，也不验证 TUN 或系统服务。H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。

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
