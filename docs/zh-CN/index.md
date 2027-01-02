# 泠然文档

**简体中文** | [English](../en/index.md) · [README](../../README.zh-CN.md)

> [!NOTE]
> 本手册描述当前 main `e5dfbe80`（2027-01-02）。v1.0.0 归档是未签名打包候选；没有带标签/已发布版本、签名安装器或经资格验证的通用系统服务，macOS 仅提供未签名、显式启用的 L3 LaunchDaemon 辅助功能（见 [L3 宿主](l3-host.md#macos-launchdaemon-服务辅助命令)）。当前配置为 `streamCoreV1`（默认 UDP 载体）、`tlsTcpV1`（直接 T1）和显式 `http3Exit` cover；已移除的 LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0 与 thin-QUIC 配置不再可选。raw FastTCP 是独立的显式 opt-in（`fastTcpRaw`；raw-only，或配 `fastTcpFallback=true` 与独立 raw 端口的三级），默认关闭且未过门。QUIC-L3/1 是另一项独立的显式启用项。移动产物是预览。已核实证据与未解决缺口见[状态与限制](status.md)。不声明 v1 已完成。

## 它是什么

Lingran 把 TCP 流从回环 HTTP CONNECT 或 SOCKS5 CONNECT 代理经策略/池层承载到出口服务器。服务器在连接前检查 bearer 令牌与数值目标允许列表。唯一默认数据平面是 **经 TLS 1.3 的 StreamCoreV1 over UDP**，并在 UDP 不可用或失联时默认启用同端口 **T1/TLS-TCP** 回退（`quicStream.tcpFallback` 默认 `true`）。T1 也可直接选择用于仅 TCP 运行。当前所有配置都不提供 UDP 出口，因此 SOCKS5 UDP ASSOCIATE 失败关闭；直连连接器的 UDP 支持仅存在于代码路径。HTTP/3 cover、Windows TUN 与原始 IP L3 均需显式启用。最终目标是共享一个隧道核心的三级 StreamCoreV1 → FastTCP → T1，每个载体保留唯一容量权威；默认仍是 StreamCoreV1 → T1 两级；当前 main 已接入显式 opt-in 第三级（`fastTcpFallback=true` 加 raw 独立端口；`lossyWan` 是进一步的两端 opt-in），FastTCP 默认关闭且未过门。

## 从这里开始

| 我想要… | 阅读 |
| :--- | :--- |
| 安装便携归档或从源码构建 | [安装与运行时要求](install.md) |
| 从零运行服务端与客户端 | [快速开始](quick-start.md) |
| 配置出口服务器、证书、载体与令牌 | [服务器配置](server.md) |
| 配置本地代理、节点、策略与 DNS | [客户端配置](client.md) |
| 选择 StreamCoreV1 + T1 回退、仅 T1、HTTP/3 cover 或 L3 | [协议与模式](protocols.md) |
| 查阅命令、参数、默认值与退出码 | [CLI 参考](cli.md) |
| 复核 T1 分帧、便携 TLS、回退语义与测量 | [TLS 1.3 与 T1/TLS-TCP](tls-tcp.md) |
| 配置 QUIC-L3/1 原始 IP 宿主 | [QUIC-L3/1 宿主显式启用](l3-host.md) |
| 通过前台 Windows TUN 捕获 IPv4 TCP | [Windows TUN 显式启用](windows-tun.md) |
| 保护密钥、令牌与信任 | [安全与信任](security.md) |
| 修复错误或被拒绝的连接 | [故障排查](troubleshooting.md) |
| 检查哪些已核实或缺失 | [状态与限制](status.md) |
| 复核 v1.0.0 候选范围、兼容性与限制 | [发布说明：v1.0.0 候选版](release-notes.md) |
| 检查未关闭的 v1.0.0 发布门禁与必要动作 | [发布检查清单](release-checklist.md) |
| 复核 ci-small 降档抗检测评估的预注册模板与运行手册（尚未执行，非原始 C1） | [抗检测 ci-small 档](anti-detect-ci-small.md) |
| 构建、测试或打包项目 | [开发与测试](development.md) |
| 复核 Linux 共享 UDP 批处理与可选 GSO/GRO offload 证据（非性能门禁） | [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md) |
| 复核 T2 FastTCP 研究与限制（显式 opt-in，非默认、未过门） | [FastTCP 实验](fasttcp-experiment.md) |
| 审计共享 StreamCore 上的 FastTcp v2 不可靠载体、公平速率策略、退出路径与公平弱网计划（无 gate-eligible 结论） | [FastTcp v2 共享核心载体](fasttcp-streamcore-v2.md) |
| 设计 StreamCoreV1 UDP、FastTCP 与 T1 的共享核心、固定三级回落与 1%/5% 丢包跟进（仅文档设计研究） | [传输研究：三级隧道、共享核心与丢包跟进](transport-research.md) |
| 构建移动基础 | [Android 客户端](android-client.md) · [iOS 客户端](ios-client.md) |
| 理解组件边界 | [架构](architecture.md) · [模块地图](modules.md) |

## 选择模式

| 模式 | 何时使用… | 配置什么 |
| :--- | :--- | :--- |
| **StreamCoreV1 + T1 回退**（默认） | 你想使用产品默认：UDP 主用，UDP 不可用或失联时回退 TCP | 两端 `quicStream.profile: streamCoreV1`（省略时也是默认）、相同的 UDP/TCP 绑定 IP 与数值端口、信任根，并与服务端 HTTPS cover 端口重叠。`tcpFallback` 默认 `true`。[详情](protocols.md#streamcorev1-与-t1-回退) |
| **仅 T1/TLS-TCP** | 你需要仅 TCP 运行，或不含 UDP 的显式诊断 | 两端 `quicStream.profile: tlsTcpV1`；仅 TCP 出口、内核 TCP 拥塞控制、必须提供信任根。[详情](tls-tcp.md#架构) |
| **HTTP/3 cover** | 出口应共享一个可公开访问的 HTTP/3 cover 端口 | 两端 `quicStream.profile: http3Exit`；服务端 QUIC 端口必须等于某个 cover 监听器。可选客户端 `lookProfile: u2Look`；仅 TCP 出口。[详情](protocols.md#http3-cover-配置) |
| **QUIC-L3/1 原始 IP** | 你需要带内核转发、NAT 与 ICMP 的 IPv4/IPv6 TUN 隧道 | 服务端使用 `l3` 配置段而不是 `quicStream`；客户端 `l3` 配置段加 `run --l3 --l3-state-dir <dir>` 与 `--trust-root`。[详情](l3-host.md) |
| **Windows TUN** | 你需要在 Windows 上前台捕获数值 IPv4 TCP | `tun` 配置段加 `run --tun-adapter ... --tun-state-dir ...`、Wintun 0.14.1 与提升权限。[详情](windows-tun.md) |

## 项目地图

- [架构](architecture.md) — 入口、策略、传输与出口如何衔接。
- [模块地图](modules.md) — 当前主解决方案与移动项目的职责、接线及已移除模块。
- [开发与测试](development.md) — 构建、测试、打包与仓库检查。
- [TLS 1.3 与 T1/TLS-TCP](tls-tcp.md) — 便携 TLS 后端、线格式分帧、回退与测量。
- [状态与限制](status.md) — 哪些已接入、显式启用、未验证或未交付。
- [发布说明](release-notes.md) 与[发布检查清单](release-checklist.md) — 候选范围、兼容性与未关闭的 v1.0.0 门禁。
- [根 README](../../README.zh-CN.md) · [许可](../../LICENSE) · [第三方声明](../../THIRD-PARTY-NOTICES.md)

## 法律与来源

- [MsQuic 第三方声明](../legal/MsQuic-THIRD-PARTY-NOTICES.md)与 [MsQuic 宿主声明](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md)。
- [MsQuic 来源](../legal/msquic-PROVENANCE.md)与[原生库来源](../legal/native-PROVENANCE.md)。

---

**简体中文** | [English](../en/index.md)
