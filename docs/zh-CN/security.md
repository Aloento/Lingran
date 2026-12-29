# 安全模型

[English](../en/security.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> 本文描述设计意图与本仓库测试覆盖的边界，并非独立审计或生产安全声明。v1.0.0 尚未发布。

## 信任边界

| 边界 | 可信侧 | 假设与控制 |
| :--- | :--- | :--- |
| **本地应用 → 回环入口** | 用户自己的回环进程 | `Entry` 在回环上监听 SOCKS5/HTTP CONNECT，不是 LAN 共享代理。UDP ASSOCIATE 被拒绝。 |
| **客户端宿主 → 远程 QUIC-STREAM/1 出口** | 本地客户端配置与显式信任根 | 客户端以 TLS 1.3、ALPN `ts1-quic-stream/1`、SNI/主机名校验且无 0-RTT，按调用方提供的 PEM 锚严格验证服务端证书。信任根来自 `--trust-root`（CLI），绝不存入配置。无旧 ALPN 回退。 |
| **Bearer 准入** | token 存储与服务端配置 | 客户端流 0 承载 `TS1Q` bearer 帧与单字节回复。服务端在准入出口流前按存储校验 token；边界限制入站流数与每连接活动流数。 |
| **出口授权 → 目标** | 服务端配置允许规则与 OS 套接字 | 每条 TCP 流带数值化 `TcpExitProtocol` 打开头；服务端在通过 `SocketTcpExitConnector` 连接前按数值允许规则/端口授权目标。出口路径不做 DNS 解析。 |
| **配置 → 运行时** | 本地操作者 | 严格版本 1 JSON 拒绝未知/重复字段。校验模式、大小与跨字段约束；密钥/token 不存放在配置文档中。变更配置需重启。 |
| **远程认证数据** | 服务端 token 目录 | bearer token 原子存储；预发布阶段密钥静态未加密。生命周期包括签发/列出/吊销/轮换。 |
| **策略与 DNS** | 编译快照与显式信任 | 策略对不可变快照失败关闭评估。域名 TCP 目标按域名准入，再对每个解析的 A/AAAA 地址重新评估。自定义 DNS 使用显式信任根，绝不回退明文或 OS 解析器。正则超时失败关闭。 |
| **平台变更** | 操作者显式启用 | 系统代理 apply/restore 需每次运行 CLI 同意；`network-tuning` 需有效 root 的 Linux + `--consent`；TUN/系统代理后端以假实现测试，且未接入宿主。 |

## QUIC-STREAM/1 配置

- 载体：QUIC v1 over TLS 1.3，原生 MsQuic 2.6.5 OpenSSL 运行时由操作者放在应用本地，或经 `scripts/ci/stage-msquic.py` 从固定工件暂存（未入库）。
- ALPN：本配置仅 `ts1-quic-stream/1`。客户端绝不回退旧直连 TS1 ALPN；测试断言拒绝仅提供 `ts1-msquic-direct/1` 的服务端。
- **禁用特性：** 0-RTT 与 DATAGRAM（QUIC v0）。未实现 HTTP/3。不存在向其他载体的迁移。
- **流 0** 在任何出口流前完成 bearer 准入（`TS1Q` 帧、单字节回复）。后续客户端发起的双向流各承载恰好一条 `TcpExitProtocol` 流：数值打开头（IPv4 9 / IPv6 21 字节）、两字节 `[1, TcpExitStatus]` 回复，随后原始中继字节。
- **边界：** 默认 66 条服务端入站双向流，上限 258（`max(66, MaxConcurrentFlowsPerConnection + 2)`）、每连接 64 条活动流、流接收窗口 16 MiB 与连接接收窗口 64 MiB 且在 256 MiB 预算内、64 KiB 缓冲、5 s 头部超时、10 s 握手/准入/连接超时。支持的客户端调优：流窗口 16 MiB、缓冲 64 KiB、连接窗口 64 MiB、拥塞控制 `cubic`（默认）或 `bbr`。
- **证书处理：** 通过 `MsQuic.Hosting` 保留的 `MsQuicStrictCertificateValidator` 与宿主协议辅助严格校验；服务端监听器在每次新握手时选择 cover 宿主当前的证书快照，并可为新握手实时重载证书（已建立的连接保留其证书）。证书校验失败对该次尝试为终止错误。
- **UDP 不可用：** 配置禁用 DATAGRAM，因此无法承载 UDP 出口。SOCKS5 UDP ASSOCIATE 被拒绝；保留的 `UdpExitProtocol`/连接器/授权器接口仅为编译期接缝。这是有文档的失败关闭行为，待 thin DATAGRAM 传输实现。

## 客户端宿主保证

- 仅当策略允许目标**且**选中允许的出口时才准入流；否则不尝试出口连接。不存在直连回退。
- 出口健康由运行时出口派生；不健康出口对新流跳过，故障转移仅作用于新流，无流内重路由。
- 配置自定义 DNS 时，解析留在进程内（`DnsHost`），无 OS 解析器或明文回退；每个解析地址都经策略重新评估。
- 绑定错误、拒绝状态与健康检查失败映射为显式入口回复或失败状态，不会静默改走其他载体重试。

## 预发布局限

- 不声明独立安全审计、模糊测试活动、生产加固评审或侧信道评估。
- 原生 MsQuic 测试用例有环境门控，本次退役快照未重新运行；原 TS1/Session、HTTP-lane 与旧出口服务安全测试已随运行时移除。
- Desktop、ACME、Relay 与 Gateway 运行时未经生产级验证。ACME 无公共 CA 签发或实时 DNS 验证测试。Relay/Gateway 仅保留模型，无转发运行时。
- token 存储密钥静态未加密；生产级密钥存储与密钥轮换硬件不在范围内。
- 不对丢包网络、远程节点、Linux/ARM64 或生产吞吐/抗检测作声明。

## 相关文档

- [架构](architecture.md) — 组件与流程
- [项目状态](status.md) — 能力与已验证证据
- [模块参考](modules.md) — 按角色列出每个项目
- [开发与测试](development.md) — 构建与测试流程
- [文档索引](index.md) · [README](../../README.zh-CN.md)

---

[English](../en/security.md) | **简体中文**