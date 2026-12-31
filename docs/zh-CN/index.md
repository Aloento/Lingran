# Tsubasa-Sharp 文档

[English](../en/index.md) | **简体中文** · [README](../../README.zh-CN.md)

> [!NOTE]
> 本手册描述当前源码树。打包流水线现已生成未签名 v1.0.0 便携归档与分别标注的移动预览，但目前仍没有带标签/已发布的版本或签名安装器，也不会自动安装服务（`service/README.md` 中说明可选的 C# ServerHost `service` 命令，未经运行时资格验证），项目也尚未达到生产级验证。QUIC-STREAM/1 家族（LegacyV0 与显式启用的 QUIC-FEC/1 TCP 配置）仍是 CLI 与 ServerHost 的默认载体家族；QUIC-L3/1 是显式启用的原始 IP 宿主路径，服务端提供 Linux/macOS 14+ 内核网关（macOS 为双栈网关，并针对 XNU 的 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退，真实门禁运行 52879994546 通过，macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M）与 Windows WinDivert Model R2 网关（需操作者提供 WinDivert 2.2.2；不是 WFP 内核 NAT；LGPL/发布批准仍待完成），客户端路由后端支持 Linux、Windows 与 macOS。Linux 客户端全链端到端门禁含干净 `StopAsync` 回滚，已在评审 tip `0b99e044` 于 2026-12-30 通过。Windows/macOS 客户端后端有真实 Wintun/utun 地址/路由门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；这两个平台的 full-tunnel/IPv6 绕过路由仅有计划/伪系统覆盖。Android 客户端基础仅构建已验证，尚未在 Android 上做运行时验证：它从应用私有 `files/l3` 加载共享客户端 v1 配置，将真实 L3 QUIC 适配器接入带感知捕获的 `VpnService` TUN 路径并支持有界运行时故障重连，配置缺失/无效或原生预检失败时失败关闭。iOS 客户端基础也已存在于代码树中（55 个托管测试，未签名模拟器构建）：它把 App Group 的共享配置、信任根与仅属主可读的密钥文件加载到真实 `L3QuicTunClient`/`L3QuicClientSession`，驱动生产 `NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 `NEPacketTunnelProvider`，并链接 CI 构建的固定静态 MsQuic/OpenSSL 归档。它尚未在设备或模拟器上做运行时验证，未签名也未配置 provisioning，且没有配置导入 UI（配置缺失或无效时失败关闭）。精确的交付边界见[状态与限制](status.md)。

## Tsubasa-Sharp 是什么

Tsubasa-Sharp 是一个轻量代理：它把 TCP 连接（以及可选的 UDP 数据报）从本地代理端口经 QUIC 送到出口服务器。应用连接本机回环上的 SOCKS5 或 HTTP CONNECT 代理；客户端把每条被允许的流经 QUIC v1 + TLS 1.3 发往服务器；服务器检查 bearer 令牌和数值目标允许列表，再连接目标。

默认配置是 **LegacyV0 QUIC-STREAM/1**，承载 TCP 出口。以下功能需要显式启用：LegacyV0 上尽力而为的 UDP DATAGRAM、面向 TCP 出口的 QUIC-FEC/1 编码丢包恢复配置，以及仅承载 TCP 出口的 HTTP/3 cover 配置（后者还可选仅客户端的 `u2Look` 外观配置）。Windows TUN（仅承载数值 IPv4 TCP）与独立的 QUIC-L3/1 原始 IP 宿主模式也是显式启用的前台功能。默认客户端路径是回环代理，不是系统级 VPN。

## 从这里开始

| 我想… | 阅读 |
| :--- | :--- |
| 安装便携归档或从源码构建 | [安装与运行时要求](install.md) |
| 从零运行服务端和客户端 | [快速开始](quick-start.md) |
| 配置出口服务器、证书和令牌 | [服务端配置](server.md) |
| 配置本地代理、节点、策略和 DNS | [客户端配置](client.md) |
| 了解 QUIC-STREAM/1、QUIC-FEC/1、UDP DATAGRAM 和 HTTP/3 cover | [协议与功能](protocols.md) |
| 保护密钥、令牌和信任关系 | [安全与信任](security.md) |
| 排查错误或被拒绝的连接 | [故障排查](troubleshooting.md) |
| 通过 Windows TUN 捕获 IPv4 TCP | [Windows TUN 显式启用](windows-tun.md) |
| 运行显式启用的 QUIC-L3/1 IPv4/IPv6 宿主路径 | [QUIC-L3/1 宿主显式启用](l3-host.md) |
| 构建 Android 客户端基础 | [Android 客户端基础](android-client.md) |
| 构建 iOS 客户端基础 | [iOS 客户端基础](ios-client.md) |

## 选择一条路径

| 路径 | 适用场景 | 需要配置什么 |
| :--- | :--- | :--- |
| **LegacyV0 TCP**（默认） | 大多数需要可靠 TCP 代理的部署 | 服务端 cover 监听器加独立的 `quicStream` UDP 端口；客户端节点 endpoint 使用该 QUIC 端口 |
| **LegacyV0 TCP + UDP DATAGRAM** | 能容忍丢包的 UDP 应用 | 双方显式启用：客户端 `quicStream.enableDatagrams: true`，服务端 `quicStream.udpExit.allow` |
| **QUIC-FEC/1 TCP** | 丢包路径上需要编码恢复的 TCP 出口 | 双方设置 `quicStream.fec.enabled: true` 并匹配 FEC 限制；客户端还要设置 `quicStream.enableDatagrams: true`（启用 FEC 的服务端会自行开启 DATAGRAM）；见 [QUIC-FEC/1](quic-fec.md) |
| **QUIC-UDP-FEC/1（M2）** | 需要可选尾部/突发丢包保护的尽力而为 UDP 数据报 | 仅 UDP、实验性、默认关闭：服务端 `quicStream.udpFec.enabled: true`；客户端还需 `quicStream.enableDatagrams: true`；支持 `mode=tail`、`block`、`both` 与有界 Cauchy GF(256) 校验；见 [QUIC-UDP-FEC/1](quic-udp-fec.md) |
| **HTTP/3 cover**（`http3Exit`） | 位于支持 HTTP/3 的公共 cover 端点之后的 TCP 出口 | 双方设置 `quicStream.profile: http3Exit`；服务端 QUIC 端口与某个 cover 监听器一致 |
| **Windows TUN** | Windows 上的前台数值 IPv4 TCP 捕获 | `tun` 配置，加上显式 `run --tun-adapter ... --tun-state-dir ...` 参数与 Wintun |
| **QUIC-L3/1 宿主** | 显式启用的原始 IP TUN 隧道，内核转发；Linux/macOS 内核 NAT/ICMP，Windows WinDivert 引擎 NAT/ICMP 转换 | 双方加入 `l3`；客户端 `run --l3 --l3-state-dir <dir>`；服务端网关为 Linux/macOS 14+ 与 Windows WinDivert Model R2（macOS 为双栈并带范围受控的有界 C# IPv4 Fragmentation Needed 回退，真实门禁运行 52879994546，macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞；WinDivert 由操作者提供，不是 WFP 内核 NAT）；客户端路由后端支持 Linux/Windows/macOS（Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过，含干净 `StopAsync` 回滚）。Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP/TCP/ICMP echo 与转换差错、策略拒绝、回滚；测试限域 IPv6 默认路径 fixture 与防火墙规则已校验移除）；Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）通过真实双栈宿主路径门禁（WSL2 Linux 客户端）；Windows 客户端 -> Windows WinDivert 服务端同拓扑与 Windows/macOS full-tunnel 仍未证明。 |

## 项目地图

- [架构](architecture.md) —— 入口、策略、传输和出口如何组合。
- [模块地图](modules.md) —— 按职责列出的主要项目及其工程说明链接。
- [开发与测试](development.md) —— 构建、测试、打包与仓库检查。
- [QUIC-FEC/1 TCP 配置](quic-fec.md) —— 编码丢包恢复的线格式、接收 credit、校验与限制。
- [QUIC-UDP-FEC/1 配置](quic-udp-fec.md) —— 仅 UDP 的 tail 重复与自适应 block Cauchy 校验线格式、内存上限、丢包采样、配置与 M2 限制。
- [状态与限制](status.md) —— 哪些已接入、哪些按需启用、哪些未验证或未交付。
- [根 README](../../README.zh-CN.md) · [许可证](../../LICENSE) · [第三方声明](../../THIRD-PARTY-NOTICES.md)

---

[English](../en/index.md) | **简体中文**
