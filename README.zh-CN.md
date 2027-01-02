# 泠然（Lingran）

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **名称由来：** 中文名“泠然”出自《庄子·逍遥游》：“夫列子御风而行，泠然善也。”意为轻妙、清爽、御风而行。

**一个轻量的 C# TCP 代理，配套小巧、失败关闭的出口服务器。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md)

> [!IMPORTANT]
> **v1.0.0 是打包候选，尚未正式发布。** CI 会构建 Windows x64、Linux x64/arm64 与 macOS x64/arm64 的未签名便携归档，以及分别标注的 Android 调试签名预览和未签名 iOS 模拟器预览。目前没有带标签的 GitHub Release、签名安装器、经资格验证的通用系统服务或生产资格验证。收敛后的数据平面只有唯一默认 UDP 载体 **StreamCoreV1**，以及唯一 TCP 回退 **T1/TLS-TCP**（`quicStream.tcpFallback` 默认 `true`）。已移除的 LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0 与 thin-QUIC 配置不再是可选项。`http3Exit` 仍是显式启用的 TCP 出口 cover 配置。QUIC-L3/1 原始 IP 隧道是独立的显式启用项（见 [L3 宿主](docs/zh-CN/l3-host.md)）。最终目标是共享一个隧道核心的三级回落 **StreamCoreV1（UDP）→ FastTCP（fake-TCP）→ T1（内核 TCP + TLS 1.3）**。当前 main `e5dfbe80` 已将该链作为显式 opt-in 接入（`fastTcpFallback=true` 加 raw FastTCP 独立端口），并加入 T1 opt-in auto-high 与 raw FastTCP `lossyWan`；默认配置仍是 StreamCoreV1 → T1 两级路径，FastTCP 保持 opt-in 且未过门，必须通过同场淘汰线后才升级为默认。性能、公平性与抗检测硬门**尚未达到**；证据与未解决缺口见[状态与限制](docs/zh-CN/status.md)。

## 它是什么

Lingran 把回环 HTTP/SOCKS5 代理上被允许的 TCP 流承载到出口服务器。应用使用标准本地代理；客户端通过策略与池选择出口；服务器在连接目标前检查 bearer 令牌与数值目标允许列表。稳态默认是经 TLS 1.3 的 StreamCoreV1 over UDP，并在 UDP 不可用或失败时使用同端口 T1/TLS-TCP 回退。没有直连回退、开放中继、出口侧 DNS 解析，当前配置也不提供 UDP 出口。

目标三级载体共享同一隧道核心：会话/流生命周期、TS1Q 准入、TcpExit 策略、连接选择、有界故障切换/退避与回切、指标/日志、分帧、缓冲池、少拷贝交接和调度；只有传输语义所必需的机制分叉：UDP 专用 FEC/HARQ、批量 I/O 与 pacing；FastTCP 专用线协议、重传、窗口缩放、SACK/RACK/TLP 与公平拥塞控制；T1 专用内核 TCP/TLS 记录处理与内核拥塞控制。**每个载体保留唯一容量权威；不允许上层绕过拥塞控制另铺恒定速率泵。** 见[架构](docs/zh-CN/architecture.md)。

## 功能

| 功能 | 状态 | 说明 |
| :--- | :--- | :--- |
| **StreamCoreV1 + T1 回退** | 已接入；CLI、ServerHost 与 Desktop 运行时默认 | `quicStream.profile` 默认 `streamCoreV1`。一个共享 UDP 监听器按流解复用 TLS 1.3 + TS1Q 会话（ALPN `ts1-streamcore/1`），并复用带允许列表的 TCP 出口连接器。默认协商 wire v3：双方都宣告后，数据报改用带 8 字节派生会话标签的 27 字节紧凑头；`SymbolBytes` 默认 1412，共享批量接收默认开启。使用前先做真实 UDP 就绪探测；UDP 启动、握手或传输失败/失联时，以有界退避与熔断器把**新流**切换到同一绑定 IP 与数值端口的 T1 TLS 监听器。已有流不迁移或重放，打开失败不重放，回退路径上 UDP 出口失败关闭。见[协议](docs/zh-CN/protocols.md)与 [TLS 1.3 与 T1](docs/zh-CN/tls-tcp.md)。 |
| **Linux UDP 批处理与 offload 快路径** | 已接入；GSO/GRO 可选（默认关闭） | 共享 UDP 监听器与自有已连接 socket 使用 Linux `recvmmsg`/`sendmmsg`；`--streamcore-udp-offload` 显式启用 `UDP_SEGMENT` GSO/`UDP_GRO`，失败时回退托管路径。A1 16/64 Mbps 短回环样本触发非零 GSO/GRO 计数且字节精确；共享监听器 offload 端到端与完整安静窗口矩阵仍未验证。已记录的 A1 样本与后续分支候选都不是门槛结果；当前 main 不声明速度或公平性通过。见 [StreamCoreV1 Linux UDP offload](docs/zh-CN/streamcore-linux-udp-offload.md)。 |
| **T1/TLS-TCP 载体与便携 TLS** | 已接入；回退与显式直选（`tlsTcpV1`） | 真实 TCP + TLS 1.3 多路复用（ALPN `ts1-tls-tcp/1`）：10 字节帧、最大 64 KiB 数据帧、按流 credit 窗口（默认 4 MiB）、半关闭与内核 TCP 拥塞控制。`tlsTcpV1` 直接选择 T1；`tcpFallback=false` 禁用回退。`Lingran.TlsPortable` 是便携/Desktop 回退路径使用的纯 C# 仅 TLS 1.3 后端。已记录证据包括本地 Windows 便携 TLS 的 SOCKS5 端到端 42/42、Config 344/344、A1 TlsTcp 42/42、A1 T1 对 Xray 24/24 有效运行，以及无整形进程内回环单流 1176.4 Mbps / 四流 1311.9 Mbps；这些不是整形广域网或门槛通过。见 [TLS 1.3 与 T1](docs/zh-CN/tls-tcp.md)。 |
| **T2 FastTCP 载体** | 显式 opt-in 的 raw 产品路径（非默认、未过门）；旧引擎原型仍为实验 | 仅 C# 的用户态类 TCP 引擎/模拟器，外加显式 opt-in 接入的 raw 包 FastTCP 载体（`fastTcpRaw`：填写时 raw-only，或 `fastTcpFallback=true` 三级，接入客户端、CLI 与 Desktop；服务端 raw 监听使用真实 Kestrel cover/bootstrap 前门、TLS 1.3 + TS1Q + TcpExit、Linux TUN 或操作者提供的 WinDivert 抓包）。默认保持关闭且不改变打包：WinDivert 未 vendored、未打包、未进入任何 manifest/SBOM，分发前必须完成 LGPL-3.0-only 声明/源码获取义务。回环/单测覆盖 bootstrap 一次性 token、落 cover 与组合回退；真实 TUN/WinDivert 损伤吞吐、公平性与门槛证据尚未建立，因此 FastTCP 保持 opt-in。FairBench `6cfde9c5`/`6b957a94` 新增通用 runner 适配器、runner-owned shaping 元数据与 T2 schema 模板。见 [FastTCP 实验](docs/zh-CN/fasttcp-experiment.md)与 [bootstrap 接线](docs/zh-CN/fasttcp-bootstrap-wiring.md)。 |
| **HTTP/3 cover 配置** | 两端显式启用 | `http3Exit` 共享公共 cover 端口：TCP 提供 HTTP/1.1+HTTP/2，UDP 提供 HTTP/3。仅 TCP 出口；无 WebTransport、0-RTT、HTTP/3 数据报或 HTTP/2 回退。`lookProfile: u2Look` 是仅客户端用于 `http3Exit` 的外观选项；不声明速度或抗检测优势。见[协议](docs/zh-CN/protocols.md)。 |
| **QUIC-L3/1 原始 IP 宿主** | CLI 与 ServerHost 显式启用 | 使用 ALPN `ts1-quic-l3/1` 的 IPv4/IPv6 TUN 隧道；客户端支持 Linux、Windows 与 macOS；服务端支持 Linux/macOS 内核网关与 Windows WinDivert Model R2 网关。2027-01-01 未修改的 Linux PMTU 场景在通用 x86_64 主机上端到端通过，包含 IPv4/IPv6 target-probe EMSGSIZE 与清理；TCP/UDP-only nft 隔离、Windows 到 Windows 网关拓扑与 macOS full-tunnel 仍未证明。见 [L3 宿主](docs/zh-CN/l3-host.md)。 |
| **Windows TUN 前台切片** | 显式前台 CLI 切片 | 仅数值 IPv4 TCP；需要 `tun` 配置段加 `run --tun-adapter ... --tun-state-dir ...`、Wintun 0.14.1 与提升权限。测试使用注入替身；它不是 L3 客户端后端。见 [Windows TUN](docs/zh-CN/windows-tun.md)。 |
| **回环代理入口与自定义 DNS** | 已接入 | HTTP CONNECT 与 SOCKS5 CONNECT；仅当直连出口声明 UDP 时才接受 SOCKS5 UDP ASSOCIATE，当前所有配置均不提供。仅限回环；拒绝局域网共享。进程内 DNS 上游支持 UDP、TCP、DoH 与 DoT；加密 DNS 需要 `--dns-trust-root`，主机名形式的 DoH/DoT 失败关闭。见[客户端配置](docs/zh-CN/client.md)。 |
| **策略与规则集** | 已接入 | 有序首个匹配、池、保护底线与无直连回退。内嵌目录 `v20261227` 含 16 个规则集；订阅使用 GitHub HTTPS 与摘要，不使用离线发布者签名，更新在下次启动生效。见[客户端配置](docs/zh-CN/client.md)。 |
| **Desktop 预览（Fluent 2）** | 开发者预览；已随包；原生验收待完成 | Desktop 运行时已接入真实 StreamCoreV1 + T1 回退组合器、直接 `tlsTcpV1` 与显式 `http3Exit`（含 `u2Look`）。不提供 TUN、系统代理、Fake-IP、局域网共享、UDP 入口、持久化或流量/延迟测量。已记录本地检查：Release 下 Desktop.Tests 98 通过/0 失败/0 跳过，Release 构建 0 警告/0 错误，Avalonia.Headless + Skia 无头帧；真实窗口、DPI/字体缩放、多显示器、IME 与屏幕阅读器证据仍待完成，CUA 原生走查在委派环境中因审批超时受阻。见[开发与测试](docs/zh-CN/development.md)。 |
| **平台与打包** | 构建/发布工作流 | 固定 MsQuic 2.6.5 OpenSSL 目标覆盖五个桌面 RID 以及移动/交叉构建 pin；九个 CI 任务定义展开为十七个任务。CI 生成未签名便携归档与带标注的移动预览，并汇总校验和/SBOM 来源；不提供安装器、签名软件包或经资格验证的通用系统服务。见 [packaging/release](packaging/release/README.md) 与[开发与测试](docs/zh-CN/development.md)。 |
| **Android 客户端基础** | 构建已验证；运行时未验证 | 调试签名预览 APK 带共享 L3 QUIC 客户端与感知捕获的 VPN 服务；已记录 Mobile.Core 110 个托管测试通过 / 4 个原生门控跳过。未验证设备/模拟器运行、设备端原生库加载、VPN 授权、DNS 代理、Keystore 凭据存储或发布签名。见 [Android 客户端](docs/zh-CN/android-client.md)。 |
| **iOS 客户端基础** | 未签名模拟器构建；运行时未验证 | Avalonia 外壳配合真实 `NEPacketTunnelProvider`、`NEPacketTunnelFlow` 与 App Group 配置；已记录 58/58 个托管测试通过。没有设备/模拟器运行时、签名、provisioning 或配置 UI。见 [iOS 客户端](docs/zh-CN/ios-client.md)。 |

## 快速开始

完整步骤见[快速开始：服务端与客户端](docs/zh-CN/quick-start.md)。简要流程：

1. 获取 [v1.0.0 便携归档或从源码构建](docs/zh-CN/install.md)，校验 `SHA256SUMS`，并运行 `python smoke.py`。
2. 在服务端 `pki/` 准备 `ca.pem`、`server.pem` 与 `server-key.pem`；私钥仅属主可访问。
3. 把打包的服务端模板复制为 `server.json`，将 `@SERVER_ROOT@`、`edge.example.com` 等占位值替换为服务端本地值；创建允许列表项与 bearer 令牌存储，先运行 `check-config` 再运行 `serve`。
4. 把打包的客户端模板复制为 `client.json`；设置端点域名，导出令牌为 `LINGRAN_EDGE_A_TOKEN`，用 `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem` 校验，再运行 `lingran run --config client.json --trust-root pki/ca.pem`，并把应用指向 `127.0.0.1:7890`。StreamCoreV1 需要信任根，回退通过同一端点端口上的 TCP 进行。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图与模式选择 |
| [安装与运行时要求](docs/zh-CN/install.md) | 便携归档、源码构建、MsQuic 运行时、权限与平台状态 |
| [快速开始](docs/zh-CN/quick-start.md) | TLS 文件、令牌签发与首次代理请求 |
| [服务器配置](docs/zh-CN/server.md) | 证书、cover、监听器、允许列表、载体与令牌 |
| [客户端配置](docs/zh-CN/client.md) | 代理、节点、池、策略、自定义 DNS、调优与系统代理 |
| [协议与模式](docs/zh-CN/protocols.md) | 一览 StreamCoreV1、T1 回退、HTTP/3 cover 与 L3 |
| [CLI 参考](docs/zh-CN/cli.md) | `lingran` 与 `ServerHost` 的命令、参数、默认值与退出码 |
| [TLS 1.3 与 T1/TLS-TCP](docs/zh-CN/tls-tcp.md) | 便携 TLS、分帧、回退语义、实测证据与限制 |
| [FastTCP 实验](docs/zh-CN/fasttcp-experiment.md) | T2 研究边界、Linux TUN 运行、WinDivert 计划与缺口 |
| [QUIC-L3/1 宿主显式启用](docs/zh-CN/l3-host.md) | 原始 IP TUN 隧道：配置、平台支持、证据与缺口 |
| [Windows TUN 显式启用](docs/zh-CN/windows-tun.md) | 前台 IPv4 TCP 捕获：要求、日志、清理与缺口 |
| [安全与信任](docs/zh-CN/security.md) | 信任边界、密钥、限制与非目标 |
| [故障排查](docs/zh-CN/troubleshooting.md) | 配置、证书、传输、DNS、TUN、L3 与策略错误的修复 |
| [状态与限制](docs/zh-CN/status.md) | 哪些已接入、显式启用、未验证或未交付 |
| [发布说明：v1.0.0 候选版](docs/zh-CN/release-notes.md) | 候选范围、配置兼容性与已知限制 |
| [发布检查清单](docs/zh-CN/release-checklist.md) | 未关闭的 v1.0.0 门禁与打 tag/发布前的必要动作 |
| [抗检测 ci-small 档与运行手册](docs/zh-CN/anti-detect-ci-small.md) | ci-small 降档抗检测评估契约、预注册模板、人工角色与尚未执行的 Linux 运行手册（非原始 C1） |
| [开发与测试](docs/zh-CN/development.md) | 构建、原生测试、仓库检查、打包与贡献规则 |
| [架构](docs/zh-CN/architecture.md) | 组件如何组合，以及它们位于何处 |
| [模块地图](docs/zh-CN/modules.md) | 当前项目、接线与已移除模块 |
| [Android 客户端基础](docs/zh-CN/android-client.md) | 移动预览的配置与剩余缺口 |
| [iOS 客户端基础](docs/zh-CN/ios-client.md) | 移动预览的配置与剩余缺口 |

## 构建与验证

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

截至 2027-01-02，当前 main `e5dfbe80` 在两个解决方案中共含 **112 个项目**：`Lingran.slnx` 105 个（54 源码、51 测试），`Lingran.Mobile.slnx` 7 个（5 源码、2 测试），合计 59 源码、53 测试。`check-v1-tree.py` 校验代码树边界并拒绝已移除的旧项目；`check-docs.py` 校验 **33 对双语文档页面**、本地链接/锚点、引用定义、围栏代码块、表格形态与双语结构对齐，检查器自测单独运行。带日期的证据与诚实缺口见[状态与限制](docs/zh-CN/status.md)，候选范围与未关闭门禁见双语[发布说明](docs/zh-CN/release-notes.md)与[发布检查清单](docs/zh-CN/release-checklist.md)。本次 release-prep 重跑了仓库守卫与打包单测，但没有在 `e5dfbe80` 重跑完整构建/测试套件或托管 CI。先前只读审计记录了干净 `e5dfbe80` 上的本地 win-x64 归档构建与完整 smoke；release-prep 的模板/文档改动晚于该归档，因此仍需最终重建。较早提交的交付记录不是当前 main 的重测实测；2027-01-02 之前 `tmp/v1.0.0-run` 报告与冻结归档已在磁盘耗尽后的重建中丢失，`tmp/v1.0.0-run` 下较新的本地报告属于各分支证据，不是发布资格。性能、公平性与抗检测硬门仍未达到；main 默认数据面仍为两级（StreamCoreV1 → T1），显式 opt-in 的 FastTCP raw/三级接线已存在且默认不变；Windows/macOS 特权 L3 路径未由 Linux PMTU 运行重验；移动运行时与 Desktop 原生验收仍未验证。

构建要求、固定 SDK、暂存原生运行时与原生门控测试见[开发与测试](docs/zh-CN/development.md)。v1.0.0 便携流水线位于 [packaging/release](packaging/release/README.md)：为 Windows x64、Linux x64/arm64 与 macOS x64/arm64 构建 CLI、ServerHost 与 Desktop 预览的确定性归档，以及带标注的 Android 调试签名与未签名 iOS 模拟器预览，在原生运行器上验证并汇总校验和与 SBOM 来源。归档构建器是 `packaging/release/build.py`，`packaging/windows-x64/` 带 PowerShell smoke 脚本。这些仍是未签名便携归档，不是安装器、签名软件包或带标签的 GitHub Release。可选的 C# ServerHost `service` 命令见 `service/README.md`，不会自动安装，也未经运行时资格验证。

## 许可

Lingran 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
