# Lingran 文档

**简体中文** | [English](../en/index.md) · [README](../../README.zh-CN.md)

Lingran 是为高丢包、不稳定网络链路优化的全能 C# L3 代理。默认数据面是**基于 UDP 与 TLS 1.3 的 StreamCoreV1**，并在 UDP 不可用时为新流自动回退到同端口的 **T1/TLS-TCP**。**QUIC-L3/1** 提供显式的原始 IP TUN 隧道；其他传输与捕获模式均为显式 opt-in。服务器提供 HTTPS cover 站点，校验 bearer 令牌并执行数值允许列表。

## 从这里开始

| 我想…… | 阅读 |
| :--- | :--- |
| 安装便携归档或从源码构建 | [安装与运行时要求](install.md) |
| 从零运行服务端与客户端 | [快速开始](quick-start.md) |
| 配置出口服务器、证书、令牌与服务管理 | [服务器配置](server.md) |
| 配置本地代理、节点、池、策略、DNS 与调优 | [客户端配置](client.md) |
| 查看桌面流量统计包含哪些内容 | [桌面流量统计](client.md#桌面流量统计) |
| 选择 StreamCoreV1 + T1 回退、T1、FastTCP、HTTP/3 cover 或 L3 | [协议与模式](protocols.md) |
| 查询命令、参数、默认值与退出码 | [CLI 参考](cli.md) |
| 配置 QUIC-L3/1 原始 IP 宿主 | [QUIC-L3/1 宿主](l3-host.md) |
| 通过前台 Windows TUN 捕获 IPv4 TCP | [Windows TUN](windows-tun.md) |
| 保护密钥、令牌与信任 | [安全与信任](security.md) |
| 修复错误或被拒绝的连接 | [故障排查](troubleshooting.md) |
| 配置 Android L3 客户端 | [Android 客户端](android-client.md) |
| 配置 iOS L3 客户端 | [iOS 客户端](ios-client.md) |
| 查看 v1.0.0 范围与限制 | [发布说明](release-notes.md) |

## 选择模式

| 模式 | 适用场景 | 配置方式 |
| :--- | :--- | :--- |
| **StreamCoreV1 + T1 回退**（默认） | 需要 UDP 主传输，并在新流上自动回退到 TCP | 两端 `quicStream.profile: streamCoreV1`（省略时相同），同一 UDP/TCP 绑定 IP 与端口，提供信任根，且端口不与 HTTPS cover 监听器冲突。`tcpFallback` 默认 `true`。[详情](protocols.md#streamcorev1-与-t1-回退) |
| **仅 T1/TLS-TCP** | 需要纯 TCP 运行或明确排除 UDP 的诊断 | 两端 `quicStream.profile: tlsTcpV1`；仅 TCP 出口，内核 TCP 拥塞控制，需要信任根。[详情](protocols.md#tls-13-与-t1tls-tcp) |
| **HTTP/3 cover** | 出口需要共享公开的 HTTP/3 cover 端口 | 两端 `quicStream.profile: http3Exit`；服务端 `quicStream` 端口必须匹配某个 cover 监听器。可选客户端 `lookProfile: u2Look`；仅 TCP 出口。[详情](protocols.md#http3-cover-配置) |
| **FastTCP raw** | 需要 opt-in 的 raw 包载体，单独使用或作为中间层 | 客户端与服务端 `quicStream.fastTcpRaw`，服务端使用独立 raw 端口；`fastTcpFallback: true` 启用 StreamCore → FastTCP → TLS-TCP。需要 Linux TUN 或 WinDivert（Windows x64 归档已随包提供）。[详情](protocols.md#fasttcp-raw-载体) |
| **QUIC-L3/1 原始 IP** | 需要带转发、NAT 与 ICMP 的 IPv4/IPv6 TUN 隧道 | 服务端使用 `l3` 配置段替代 `quicStream`；客户端 `l3` 配置段加 `run --l3 --l3-state-dir <dir>` 与 `--trust-root`。[详情](l3-host.md) |
| **Windows TUN** | 需要在 Windows 前台捕获数值 IPv4 TCP | `tun` 配置段加 `run --tun-adapter ... --tun-state-dir ...`，Wintun 0.14.1（Windows x64 归档已随包提供）与提升权限。[详情](windows-tun.md) |

## 参考与法律信息

- [发布说明](release-notes.md) — v1.0.0 范围、配置兼容性与已知限制。
- [根 README](../../README.zh-CN.md) · [许可](../../LICENSE)
- [第三方声明](../legal/THIRD-PARTY-NOTICES.md)
- [MsQuic 第三方声明](../legal/MsQuic-THIRD-PARTY-NOTICES.md) 与 [MsQuic 托管声明](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md)
- [MsQuic 来源记录](../legal/msquic-PROVENANCE.md) 与[本地运行时来源记录](../legal/native-PROVENANCE.md)

---

**简体中文** | [English](../en/index.md)
