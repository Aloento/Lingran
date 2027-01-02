# Lingran 文档

**简体中文** | [English](../en/index.md) · [README](../../README.md)

Lingran 是为高丢包、不稳定网络链路优化的全能 C# 代理与 TUN/VPN 客户端。单节点数据面是有序的三承载链——**基于 UDP 与 TLS 1.3 的 StreamCore、FastTCP raw 与 TLS-TCP**——每种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。FastTCP raw 使用 `lossyWan`，需要共享准入密钥与 raw 设备；缺少任一项时会警告并跳过，继续使用 StreamCore/TLS-TCP。CLI 与桌面端可通过全局或分流 TUN 捕获系统流量，Android 与 iOS 客户端以同一客户端组合运行全局隧道 VPN。服务器提供 HTTPS cover 站点、校验 bearer 令牌并执行数值允许列表；没有直连回退。

## 从这里开始

| 我想…… | 阅读 |
| :--- | :--- |
| 安装便携归档或从源码构建 | [安装与运行时要求](install.md) |
| 从零运行服务端与客户端 | [快速开始](quick-start.md) |
| 配置出口服务器、证书、令牌与服务管理 | [服务器配置](server.md) |
| 配置本地代理、节点、池、策略、DNS 与调优 | [客户端配置](client.md) |
| 了解桌面流量统计包含哪些内容 | [桌面流量统计](client.md) |
| 了解三种承载及各自的 TCP、UDP 与 ICMP 路径 | [协议与模式](protocols.md) |
| 查询命令、参数、默认值与退出码 | [CLI 参考](cli.md) |
| 在 Windows、Linux 或 macOS 上运行全局或分流 TUN | [TUN 与 VPN](tun.md) |
| 了解 Windows 特有的 Wintun、NetTCPIP 与防火墙行为 | [Windows TUN](windows-tun.md) |
| 保护密钥、令牌与信任 | [安全与信任](security.md) |
| 修复错误或被拒绝的连接 | [故障排查](troubleshooting.md) |
| 配置 Android VPN 客户端 | [Android 客户端](android-client.md) |
| 配置 iOS VPN 客户端 | [iOS 客户端](ios-client.md) |
| 查看 v1.0.0 范围与限制 | [发布说明](release-notes.md) |

## 选择模式

| 模式 | 适用场景 | 配置方式 |
| :--- | :--- | :--- |
| **StreamCore + FastTCP raw + TLS-TCP**（默认） | 需要默认单节点链承载 TCP、UDP 与 ICMPv4/ICMPv6 echo | 两端 `quicStream.profile: streamCore`（省略时默认），相同的 UDP/TCP 绑定 IP 与端口以及 cover 端口。raw 使用 `quicStream.port + 1`（端口 65535 需要显式 raw 端口）、`lossyWan`，两端设置 `LINGRAN_FASTTCP_ADMISSION_KEY`。两端提供带 CAP_NET_ADMIN/root 的 Linux TUN 接口，或 Windows 随包的 WinDivert 2.2.2 x64 DLL 与驱动并提升权限；否则 raw 警告并跳过，继续使用 StreamCore → TLS-TCP。[详情](protocols.md) |
| **TLS-TCP 直连** | 需要仅 TLS/TCP 的承载，同时仍承载 TCP、UDP 与 ICMP | 两端 `quicStream.profile: tlsTcp`；TLS 1.3 与 ALPN `h2`；内核 TCP 拥塞控制与显式信任根。Linux 上可用时优先原生 OpenSSL 3 与 kTLS；多载体自动调优仅在有效探测值存在时生效。UDP 关联在 TLS 流内使用有界 FIFO 消息流，ICMP echo 在单个流内串行传输，因此较慢，但只要 TCP 可用就能工作。[详情](protocols.md) |
| **FastTCP raw 调优或停用** | 需要显式 raw 端口、引导地址、协议配置或设备路径，或移除中间层 | 两端覆盖 `quicStream.fastTcpRaw`（raw 端口需匹配）；`fastTcpFallback: false` 跳过中间层，服务端 `fastTcpRaw.enabled: false` 关闭 raw 监听器。默认密钥变量为 `LINGRAN_FASTTCP_ADMISSION_KEY`。显式 `tcpFallback: false` 且未设置 `fastTcpFallback` 仍为显式 raw-only 模式。[详情](protocols.md) |
| **CLI/桌面端 TUN 全局或分流 VPN** | 需要通过同一组三承载捕获系统级或指定路由流量 | 把 `tun.mode` 设为 `full` 或 `split`（配合 CIDR `routes`）；CLI TUN 宿主自动启动，桌面端提供结构化 TUN 编辑器。全局模式捕获全部 IPv4，并在 `includeIpv6` 启用（默认开启）时捕获 IPv6；分流模式只捕获配置的 CIDR。Windows 需要 Wintun/WinDivert，Linux 需要内核 TUN，macOS 使用 utun，并按要求提升权限。[详情](tun.md) |
| **Android 或 iOS 全局隧道 VPN** | 需要在移动端捕获整机流量 | 在应用私有存储（Android）或 App Group 容器（iOS）中使用标准 `client.json`、`trust-roots.pem` 与 `secrets/`，并设置 `tun.mode: full`。移动端以相同的 ProxyTunClient 组合承载 TCP、UDP 与 ICMP，没有直连回退；`tun.mode: split` 会被拒绝。[详情](tun.md) |

## 参考与法律信息

- [发布说明](release-notes.md)——v1.0.0 范围、配置兼容性与已知限制。
- [根 README](../../README.md) · [许可证](../../LICENSE)
- [第三方声明](../legal/THIRD-PARTY-NOTICES.md)
- [MsQuic 第三方声明](../legal/MsQuic-THIRD-PARTY-NOTICES.md) 与 [MsQuic 托管声明](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md)
- [MsQuic 来源](../legal/msquic-PROVENANCE.md) 与 [本地运行时来源](../legal/native-PROVENANCE.md)

---

**简体中文** | [English](../en/index.md)
