# Lingran 文档

**简体中文** | [English](../en/index.md) · [README](../../README.zh-CN.md)

Lingran 是为高丢包、不稳定网络链路优化的全能 C# L3 代理。默认单节点数据面是三级链：**基于 UDP 与 TLS 1.3 的 StreamCore → FastTCP raw → 为新流准备的 TLS-TCP 回退**。FastTCP raw 使用 `lossyWan`，需要共享准入密钥与 raw 设备；缺少任一项时会警告并跳过，StreamCore 与 TLS-TCP 继续工作。**QUIC-L3** 提供显式的原始 IP TUN 隧道；其他传输与捕获模式均为显式 opt-in。服务器提供 HTTPS cover 站点，校验 bearer 令牌并执行数值允许列表。

## 从这里开始

| 我想…… | 阅读 |
| :--- | :--- |
| 安装便携归档或从源码构建 | [安装与运行时要求](install.md) |
| 从零运行服务端与客户端 | [快速开始](quick-start.md) |
| 配置出口服务器、证书、令牌与服务管理 | [服务器配置](server.md) |
| 配置本地代理、节点、池、策略、DNS 与调优 | [客户端配置](client.md) |
| 查看桌面流量统计包含哪些内容 | [桌面流量统计](client.md#桌面流量统计) |
| 选择 StreamCore + FastTCP raw + TLS-TCP 回退、直接 TLS-TCP、HTTP/3 cover 或 QUIC-L3 | [协议与模式](protocols.md) |
| 查询命令、参数、默认值与退出码 | [CLI 参考](cli.md) |
| 配置 QUIC-L3 原始 IP 宿主 | [QUIC-L3 宿主](l3-host.md) |
| 通过前台 Windows TUN 捕获 IPv4 TCP | [Windows TUN](windows-tun.md) |
| 保护密钥、令牌与信任 | [安全与信任](security.md) |
| 修复错误或被拒绝的连接 | [故障排查](troubleshooting.md) |
| 配置 Android L3 客户端 | [Android 客户端](android-client.md) |
| 配置 iOS L3 客户端 | [iOS 客户端](ios-client.md) |
| 查看 v1.0.0 范围与限制 | [发布说明](release-notes.md) |

## 选择模式

| 模式 | 适用场景 | 配置方式 |
| :--- | :--- | :--- |
| **StreamCore + FastTCP raw + TLS-TCP 回退**（默认） | 需要默认单节点链：UDP 主路径、raw FastTCP 中间层与新流 TCP 回退 | 两端 `quicStream.profile: streamCore`（省略时相同）、相同的 UDP/TCP 绑定 IP 与端口及 cover 端口。三级链自动启用：raw 使用 `quicStream.port + 1`（端口 65535 需显式 raw 端口）、`lossyWan`，两端读取 `LINGRAN_FASTTCP_ADMISSION_KEY`。两端需提供 Linux TUN 与 CAP_NET_ADMIN/root，或 Windows 随包的 WinDivert 2.2.2 x64 DLL 与驱动及提升权限；否则 raw 会警告并跳过，StreamCore → TLS-TCP 继续工作。[详情](protocols.md#streamcorefasttcp-raw-与-tls-tcp-回退) |
| **仅 TLS-TCP** | 需要纯 TCP 运行或明确排除 UDP 的诊断 | 两端 `quicStream.profile: tlsTcp`；仅 TCP 出口，内核 TCP 拥塞控制，需要信任根。Linux 可用时优先原生 OpenSSL 3 与 kTLS；多载体自动调优仅在存在有效探测值时生效。[详情](protocols.md#tls-13-与-tls-tcp) |
| **HTTP/3 cover** | 出口需要共享公开的 HTTP/3 cover 端口 | 两端 `quicStream.profile: http3Exit`；服务端 `quicStream` 端口必须匹配某个 cover 监听器。可选客户端 `lookProfile: u2Look`；仅 TCP 出口。[详情](protocols.md#http3-cover-配置) |
| **FastTCP raw 自定义调优** | 需要显式 raw 端口、bootstrap 地址、协议配置或设备路径，或使用遗留 raw-only 模式 | 两端覆盖 `quicStream.fastTcpRaw`（raw 端口需一致）；`fastTcpFallback: false` 跳过中间层，服务端 `fastTcpRaw.enabled: false` 禁用 raw 监听器，raw 块配合 `tcpFallback: false` 且未设置 `fastTcpFallback` 则选择 raw-only。默认密钥变量为 `LINGRAN_FASTTCP_ADMISSION_KEY`。[详情](protocols.md#fasttcp-raw-载体) |
| **QUIC-L3 原始 IP** | 需要带转发、NAT 与 ICMP 的 IPv4/IPv6 TUN 隧道 | 服务端使用 `l3` 配置段替代 `quicStream`；客户端 `l3` 配置段加 `run --l3 --l3-state-dir <dir>` 与 `--trust-root`。[详情](l3-host.md) |
| **Windows TUN** | 需要在 Windows 前台捕获数值 IPv4 TCP | `tun` 配置段加 `run --tun-adapter ... --tun-state-dir ...`，Wintun 0.14.1（Windows x64 归档已随包提供）与提升权限。[详情](windows-tun.md) |

## 参考与法律信息

- [发布说明](release-notes.md) — v1.0.0 范围、配置兼容性与已知限制。
- [根 README](../../README.zh-CN.md) · [许可](../../LICENSE)
- [第三方声明](../legal/THIRD-PARTY-NOTICES.md)
- [MsQuic 第三方声明](../legal/MsQuic-THIRD-PARTY-NOTICES.md) 与 [MsQuic 托管声明](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md)
- [MsQuic 来源记录](../legal/msquic-PROVENANCE.md) 与[本地运行时来源记录](../legal/native-PROVENANCE.md)

---

**简体中文** | [English](../en/index.md)
