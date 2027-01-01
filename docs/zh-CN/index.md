# Lingran 文档

[English](../en/index.md) | **简体中文** · [README](../../README.zh-CN.md)

> [!NOTE]
> 本手册描述当前源码树。v1.0.0 归档是 CI 构建的未签名打包候选；没有带标签/已发布的版本、签名安装器或已交付或经资格验证的通用系统服务，项目也尚未达到生产级验证（macOS 提供未签名、显式启用的 L3 LaunchDaemon 辅助功能；见 [QUIC-L3/1 宿主显式启用](l3-host.md#macos-launchdaemon-服务辅助命令)）。可选的 C# ServerHost `service` 命令（systemd、launchd 与 Windows SCM）见 `service/README.md`，不会自动安装，也未经运行时资格验证。默认载体是 QUIC-STREAM/1 家族。QUIC-L3/1 原始 IP 隧道需要显式启用。移动产物均为预览。哪些已验证、哪些仍未完成，见[状态与限制](status.md)。不声明 v1 已完成。

## Lingran 是什么

Lingran 把 TCP 连接（以及可选的 UDP 数据报）从回环 SOCKS5 或 HTTP CONNECT 代理，经 QUIC v1 与 TLS 1.3 承载到出口服务器。服务器在连接前检查 bearer 令牌与数值目标允许列表。默认配置是 **LegacyV0 QUIC-STREAM/1**，承载可靠的 TCP 出口。UDP DATAGRAM、TCP 与 UDP FEC、HTTP/3 cover、Windows TUN 与原始 IP L3 都需要显式启用。

## 从这里开始

| 我想… | 阅读 |
| :--- | :--- |
| 安装便携归档或从源码构建 | [安装与运行时要求](install.md) |
| 从零运行服务端和客户端 | [快速开始](quick-start.md) |
| 配置出口服务器、证书和令牌 | [服务端配置](server.md) |
| 配置本地代理、节点、策略和 DNS | [客户端配置](client.md) |
| 选择 TCP、UDP、FEC、HTTP/3 或原始 IP L3 | [协议与模式](protocols.md) |
| 查询全部命令、参数、默认值与退出码 | [CLI 参考](cli.md) |
| 配置 QUIC-L3/1 原始 IP 宿主 | [QUIC-L3/1 宿主显式启用](l3-host.md) |
| 通过旧版 Windows TUN 捕获 IPv4 TCP | [Windows TUN 显式启用](windows-tun.md) |
| 了解编码恢复 | [QUIC-FEC/1 TCP](quic-fec.md) · [QUIC-UDP-FEC/1](quic-udp-fec.md) |
| 保护密钥、令牌和信任关系 | [安全与信任](security.md) |
| 排查错误或被拒绝的连接 | [故障排查](troubleshooting.md) |
| 查看已验证或仍缺失的能力 | [状态与限制](status.md) |
| 审计 thin-QUIC 原生互操作并规划公平 TCP 弱网验证 | [Thin-QUIC 原生审计与验证计划](thin-quic-native-audit.md) |
| 构建移动客户端基础 | [Android 客户端](android-client.md) · [iOS 客户端](ios-client.md) |
| 构建、测试或打包项目 | [开发与测试](development.md) |
| 规划 LUC/1 公平测量（尚无网络结果） | [LUC/1 公平测量预案](luc1-fair-measurement.md) |
| 查阅 T2 FastTCP 实验、模拟与负控（未接入产品） | [FastTCP 实验](fasttcp-experiment.md) |
| 审计本机 Hysteria2 UDP 对照并复现（未达硬门槛） | [本机 Windows 回环上的 Hysteria2 UDP 对照](hysteria2-udp-comparison.md) |
| UDP 不可用时使用显式 TCP 回退载体 | [T1/TLS-TCP 载体](tls-tcp.md) |

## 选择模式

| 模式 | 适用场景 | 需要配置什么 |
| :--- | :--- | :--- |
| **LegacyV0 TCP**（默认） | 需要配置最少的可靠 TCP 代理 | 服务端在 UDP 端口（例如 8443）提供 `quicStream`，并保留 HTTPS cover 监听器；客户端节点 endpoint 指向该 UDP 端口。 |
| **UDP DATAGRAM** | 应用需要尽力而为的 UDP，且能容忍丢包 | 仅 LegacyV0。客户端 `quicStream.enableDatagrams: true`；服务端 `quicStream.udpExit.allow`。 |
| **QUIC-FEC/1 TCP** | TCP 出口需要在丢包路径上进行编码恢复 | 两端设置 `quicStream.fec.enabled: true`；客户端还要 `enableDatagrams: true`。[细节](protocols.md#quic-fec1-tcp-显式启用) |
| **QUIC-UDP-FEC/1** | 尽力而为 UDP 需要可选的 tail 重复或有界 block 校验 | 实验性。服务端 `quicStream.udpFec.enabled: true` 加 `udpExit.allow`；客户端 `quicStream.udpFec.enabled: true` 加 `enableDatagrams: true`。[细节](protocols.md#quic-udp-fec1-显式启用) |
| **HTTP/3 cover** | 出口应共享支持 HTTP/3 的公共 cover 端口 | 两端设置 `quicStream.profile: http3Exit`；服务端 QUIC 端口必须与某个 cover 监听器一致。客户端可选 `lookProfile: u2Look`。 |
| **T1/TLS-TCP** | UDP 不可用或需要 TCP 出口可靠性；仅显式启用 | 两端 `quicStream.profile: tlsTcpV1`，或 `legacyV0` + `tcpFallback`；真实 TCP + TLS 1.3，仅 TCP 出口，无 DIRECT 回退。[细节](tls-tcp.md) |
| **QUIC-L3/1 原始 IP** | 需要 IPv4/IPv6 TUN 隧道，由内核处理转发、NAT 与 ICMP | 服务端使用 `l3` 段而不是 `quicStream`；客户端使用 `l3` 段并加 `run --l3 --l3-state-dir <dir>` 与 `--trust-root`。[细节](l3-host.md) |
| **Windows TUN**（旧版） | Windows 上需要前台数值 IPv4 TCP 捕获 | `tun` 段加 `run --tun-adapter ... --tun-state-dir ...`、Wintun 与提升权限。[细节](windows-tun.md) |

## 项目地图

- [架构](architecture.md) —— 入口、策略、传输与出口如何组合。
- [模块地图](modules.md) —— 按职责列出的主要项目及其工程说明链接。
- [开发与测试](development.md) —— 构建、测试、打包与仓库检查。
- [QUIC-FEC/1 TCP 配置](quic-fec.md) —— 编码丢包恢复的线格式、credit、校验与限制。
- [QUIC-UDP-FEC/1 配置](quic-udp-fec.md) —— 仅 UDP 的 tail 重复与自适应 block 校验、内存上限与 M2 限制。
- [状态与限制](status.md) —— 哪些已接入、显式启用、未验证或未交付。
- [根 README](../../README.zh-CN.md) · [许可证](../../LICENSE) · [第三方声明](../../THIRD-PARTY-NOTICES.md)

---

[English](../en/index.md) | **简体中文**
