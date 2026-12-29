# Tsubasa-Sharp 文档

[English](../en/index.md) | **简体中文** · [README](../../README.zh-CN.md)

> [!NOTE]
> **项目阶段：预发布基础。** 尚无 v1.0.0 发布、可安装包或完整宿主。v1 不承诺旧传输层兼容；TS1 会话/运行时与 HTTP-lane 传输层已退役。

## 概览

Tsubasa-Sharp 是一个净室实现的网络传输与路由基础。当前唯一接入的传输层是 **QUIC-STREAM/1**（`ts1-quic-stream/1`，基于原生 MsQuic 的 QUIC v1 + TLS 1.3）：在通过承载者准入后，每个客户端双向流承载一条可靠的 TCP 出口流。策略评估、回环代理入口、数值化 TCP 出口协议以及显式的连接器/授权器接缝由小型可检视的库构成。UDP 出口因缺少 thin DATAGRAM 传输而不可用，并按失败关闭处理。

## 从这里开始

| 你想了解… | 阅读 |
| :--- | :--- |
| 各组件如何拼合 | [架构](architecture.md) |
| 运行显式启用的 Windows TUN 宿主切片 | [Windows TUN 宿主切片](windows-tun.md) |
| 某项行为属于哪个项目 | [模块参考](modules.md) |
| 哪些已可用、哪些尚不可用 | [项目状态](status.md) |
| 信任边界与安全行为 | [安全模型](security.md) |
| 构建、测试与贡献 | [开发与测试](development.md) |
| 从外部看项目 | [README](../../README.zh-CN.md) |

## 一览

| 层次 | 当前已存在 |
| :--- | :--- |
| **QUIC-STREAM/1 传输层** | `TsubasaSharp.QuicStreams` 在 QUIC v1 + TLS 1.3 上以独立监听器与客户端出口运行 `ts1-quic-stream/1`。该配置禁用 0-RTT 与 DATAGRAM（v0），仅承载 TCP，并严格按调用方根证书校验证书。 |
| **客户端路径** | `Entry` 回环 SOCKS5/HTTP CONNECT → `ClientHost` 策略 + 注入的 `IClientHostDirectTcpExit`（经 `QuicStreamClientHostComposer` 使用 `QuicStreamExitSession`）→ 在 QUIC 流上发送 `TcpExitProtocol` 请求。域名 TCP 目标可选自定义 DNS；SOCKS5 UDP ASSOCIATE 被拒绝。 |
| **CLI** | `check-config`、`run`、离线 `simulate-policy`、`rule-sets-bootstrap`、系统代理 restore/recover、需显式管理员权限的 Linux `network-tuning` 与帮助。`run` 始终通过 `QuicStreamClientHostComposer.CreateHost` 组合 QUIC-STREAM/1；`run` 与 `check-config --check-secrets` 要求 `--trust-root`。显式按次启用的 Windows TUN 选项（`run --tun-adapter <name> --tun-state-dir <dir>`）经同一宿主承载数值 IPv4 TCP；普通 `run` 与 `check-config` 仍拒绝配置了 `tun` 的文档。 |
| **ServerHost** | HTTPS Cover 站点、bearer-token 生命周期、可选 QUIC-STREAM/1 监听器（通过 `quicStream`，真实 cover 宿主 + 独立监听器、可热重载的 cover 证书、清理）以及宿主自持 ACME 生命周期。未配置 `quicStream` 时仅提供 cover。 |
| **Desktop** | Fluent 2 浅色/深色 Avalonia 外壳，七个页面与共享进程内 `Desktop.Runtime`：严格配置校验、QUIC-STREAM/1 客户端会话、实时 thin 出口健康、编译后策略卡片与按需的配置派生诊断。尚未打包。 |
| **策略、规则集、DNS** | 编译后策略快照与选择器；确定性规则集编译器/存储/订阅；DNS 工具包，CLI 仅在进程内使用自定义 DNS。 |
| **平台集成** | 分流 TUN 规划/路由后端与显式启用的 Windows TUN 宿主切片（`TsubasaSharp.Tun.Host`，经 CLI 接入，仅注入测试覆盖）；事务化系统代理适配器；Linux `network-tuning`。TUN、系统代理与调优变更都需显式启用；真实 Wintun/OS 变更或系统 TUN 抓包尚未验证。 |
| **出口库** | 版本 1 数值化 TCP/UDP 线协议编解码、授权器/连接器契约与套接字连接器。TCP 经 QUIC-STREAM/1 接入；旧 TS1 出口服务已移除，UDP 能力待 thin DATAGRAM 尚不可用。 |
| **仅保留为模型/测试** | Relay 信封/拓扑/共享授权、Gateway L3 策略/流模型、MsQuic 统计快照与共享宿主辅助。旧运行时/适配器已移除。 |

## 如何理解状态用语

| 用语 | 含义 |
| :--- | :--- |
| **已实现的库切片** | 代码存在，并有隔离的单元或回环测试覆盖；可能尚未组合进宿主。 |
| **已接入** | 沿文档化路径组合进可运行的开发宿主——`tsubasa` CLI、`ServerHost` 或经其运行时启动的桌面外壳。仍属开发阶段。 |
| **显式启用** | 默认关闭；仅由具名配置字段或 CLI 选项启用，并有各自校验与失败路径。 |
| **未接入** | 独立库或构件，当前无宿主组合使用。 |
| **显式禁用或不支持** | 有意不提供。使用不可用选项会被拒绝，不存在回退协议或静默降级。 |
| **已验证** | 有具体证据支持，如自动化检查、回环测试或无头渲染。 |

## 相关文档

- [根 README](../../README.zh-CN.md) — 产品定位与快速导航
- [架构](architecture.md) — 平面、请求流与组合规则
- [模块参考](modules.md) — 按角色列出每个项目
- [安全模型](security.md) — 信任边界与验证局限
- [项目状态](status.md) — 能力矩阵与当前证据
- [开发与测试](development.md) — 构建、测试与贡献流程
- [许可证](../../LICENSE) 与 [第三方声明](../../THIRD-PARTY-NOTICES.md)

---

[English](../en/index.md) | **简体中文**