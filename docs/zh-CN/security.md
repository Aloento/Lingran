# 安全模型

[English](../en/security.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> 本文描述设计意图与本仓库测试覆盖的边界，并非独立审计或生产安全声明。v1.0.0 尚未发布。

## 信任边界

| 边界 | 可信侧 | 假设与控制 |
| :--- | :--- | :--- |
| **本地应用 → 回环入口** | 用户自己的回环进程 | `Entry` 在回环上监听 SOCKS5/HTTP CONNECT，且仅当组合的直连出口协商 RFC 9221 DATAGRAM（客户端 `quicStream.enableDatagrams: true`，服务端 `quicStream.udpExit.allow`）时才声明 SOCKS5 UDP ASSOCIATE；否则拒绝/不可用。不是 LAN 共享代理。 |
| **客户端宿主 → 远程 QUIC-STREAM/1 出口** | 本地客户端配置与显式信任根 | 客户端以 TLS 1.3、ALPN `ts1-quic-stream/1`、SNI/主机名校验且无 0-RTT，按调用方提供的 PEM 锚严格验证服务端证书。信任根来自 `--trust-root`（CLI），绝不存入配置。无旧 ALPN 回退。UDP DATAGRAM 是显式启用项，未协商时以不可用失败关闭。 |
| **Bearer 准入** | token 存储与服务端配置 | 客户端流 0 承载 `TS1Q` bearer 帧与单字节回复。服务端在准入出口流前按存储校验 token；边界限制入站流数与每连接活动流数。 |
| **出口授权 → 目标** | 服务端配置允许规则与 OS 套接字 | 每条 TCP 流带数值化 `TcpExitProtocol` 打开头；服务端在通过 `SocketTcpExitConnector` 连接前按数值 TCP 允许规则/端口授权目标。可选 UDP 关联使用带 `0x02` 标签的控制打开与三字节 `UdpExitProtocol` 状态，并由同连接 DATAGRAM 承载 `u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`；服务端在使用 `SocketUdpExitConnector` 前按独立的 `udpExit.allow` 允许列表授权数值 UDP 目标。出口路径不做 DNS 解析。 |
| **配置 → 运行时** | 本地操作者 | 严格版本 1 JSON 拒绝未知/重复字段。校验模式、大小与跨字段约束；密钥/token 不存放在配置文档中。变更配置需重启。 |
| **远程认证数据** | 服务端 token 目录 | bearer token 原子存储；预发布阶段密钥静态未加密。生命周期包括签发/列出/吊销/轮换。 |
| **策略与 DNS** | 编译快照与显式信任 | 策略按匹配的 TCP 或 UDP 传输事实对不可变快照失败关闭评估。域名 TCP 与 UDP 目标按域名准入，再对每个解析的 A/AAAA 地址重新评估。自定义 DNS 使用显式信任根，绝不回退明文或 OS 解析器。正则超时失败关闭。 |
| **平台变更** | 操作者显式启用 | 系统代理 apply/restore 需每次运行 CLI 同意；`network-tuning` 需有效 root 的 Linux + `--consent` 且只操作 `net.ipv4.tcp_wmem`/`tcp_rmem`；`net.core.*` 属于操作者，产品绝不读取或写入。Windows TUN 切片要求 `run --tun-adapter` 与 `--tun-state-dir` 加有效 `tun` 配置，绝不隐式执行。其后端、设备与流打开回调以注入替身测试；真实 Wintun/路由变更尚未验证。 |

## QUIC-STREAM/1 配置

- 载体：QUIC v1 over TLS 1.3，原生 MsQuic 2.6.5 OpenSSL 运行时由操作者放在应用本地，或经 `scripts/ci/stage-msquic.py` 从固定工件暂存（未入库）。
- ALPN：LegacyV0 配置使用 `ts1-quic-stream/1`，显式启用的 `http3Exit` 配置使用 `h3`；两种配置彼此独立，不存在就地协商或相互回退。LegacyV0 客户端绝不回退旧直连 TS1 ALPN；测试断言拒绝仅提供 `ts1-msquic-direct/1` 的服务端。
- **配置与禁用特性：** `quicStream.profile` 默认 `legacyV0`，`http3Exit` 为显式启用。`http3Exit` 中，配置的公共 cover 监听器在同一地址/端口上以 TCP 提供 HTTP/1.1+HTTP/2、以 UDP 提供 HTTP/3，二者共享同一证书快照（实时重载作用于新的 TCP/UDP 握手；既有连接保留）。未认证或认证无效的 H3 请求原样进入 cover 管线；已认证 H3 POST 流沿用相同的 `TcpExitProtocol` 9/21 字节打开头与 `[1, TcpExitStatus]` 前缀。0-RTT 禁用；HTTP/3 DATAGRAM、WebTransport 与 `http3Exit` 的 UDP 出口均未实现（`udpExit` 与 `enableDatagrams` 在 `http3Exit` 下被拒绝）。RFC 9221 DATAGRAM 仅为 LegacyV0 可选 UDP 出口的显式启用项，默认关闭（客户端 `quicStream.enableDatagrams: false`；服务端省略 `quicStream.udpExit` 即关闭）。不存在向其他载体的迁移。
- **仅客户端 U2 指纹（`lookProfile: u2Look`）：** 仅可在客户端 `http3Exit` 配置上显式启用；默认 `http3Exit` 保持原生 MsQuic 客户端，`legacyV0` 不变。启用后客户端由 `TsubasaSharp.QuicLook` 实现 U2 TLS/QUIC 外观与 HTTP/3 帧，严格使用显式根证书校验 TLS 1.3，并在发送任何 bearer 前执行未认证 cover GET；不回退 MsQuic、TCP 或其他 ALPN。U2 传输参数中的流控值固定，此模式下拒绝所有客户端窗口/缓冲调优、DATAGRAM 与 BBR。H3 服务端配置模式与流语义不变；详见 ADR-0002。
- **流 0 与 TCP 流：** 流 0 在任何出口流前完成 bearer 准入（`TS1Q` 帧、单字节回复）。后续客户端发起的双向流承载一条不带标签的 `TcpExitProtocol` 流（数值打开头 IPv4 9 / IPv6 21 字节、两字节 `[1, TcpExitStatus]` 回复，随后原始中继字节），或以 `0x02` 开头后接 `UdpExitProtocol.EncodeOpen`（10/22 字节）的 UDP 控制流及三字节 `UdpExitProtocol` 状态。UDP 状态后的应用字节视为协议失败；可靠控制流仅用于观察 FIN、RESET 或 STOP_SENDING。
- **边界：** TCP 默认 66 条服务端入站双向流，上限 258（`max(66, MaxConcurrentFlowsPerConnection + 2)`）、每连接 64 条活动流、流接收窗口 16 MiB 与连接接收窗口 64 MiB 且在 256 MiB 预算内、64 KiB 缓冲、5 s 头部超时、10 s 握手/准入/连接超时。支持的客户端调优：流窗口 16 MiB、缓冲 64 KiB、连接窗口 64 MiB、拥塞控制 `cubic`（默认）或 `bbr`。UDP 默认/边界：最大载荷 `min(65507, MaxDatagramSendSize - 6)`，准入前至多 32 条入站数据报排队（接收后丢弃，绝不中继），每流 16 条待处理数据报（丢最旧），打开/认证 5 s、连接 10 s、空闲 60 s、最大生命周期 5 min、清理 5 s，TCP/UDP 共享流并发上限；格式错误打开沿用每连接三次阈值（`0x1003`）、打开超时 `0x2004`、出口套接字错误重置控制流 `0x2002`。
- **证书处理：** 通过 `MsQuic.Hosting` 保留的 `MsQuicStrictCertificateValidator` 与宿主协议辅助严格校验；服务端监听器在每次新握手时选择 cover 宿主当前的证书快照，并可为新握手实时重载证书（已建立的连接保留其证书）。证书校验失败对该次尝试为终止错误。
- **UDP DATAGRAM 出口（显式启用）：** 需双方协商 RFC 9221（`EnableDatagrams`、服务端 `udpExit.allow`）。数据报使用大端 `u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload`（6 字节头部），其中 `flow_id` 等于可靠控制流 id。无效、未知、已关闭、尚未成功建立或格式错误的数据报静默丢弃，不关闭连接；载荷永不分片。关联为尽力而为：无排序、重传、去重、FEC 或分片，且无可靠流回退；FIN/RESET/STOP_SENDING 关闭关联。未协商时客户端不打开控制流并以 `Unavailable` 失败关闭，服务端对 UDP 控制打开回复 `UdpExitStatus.InvalidRequest` + FIN。

## 客户端宿主保证

- 仅当策略允许目标**且**选中允许的出口时才准入流；否则不尝试出口连接。不存在直连回退。
- 出口健康由运行时出口派生；不健康出口对新流跳过，故障转移仅作用于新流，无流内重路由。
- 配置自定义 DNS 时，解析留在进程内（`DnsHost`），无 OS 解析器或明文回退；每个解析地址都经策略重新评估。
- 绑定错误、拒绝状态与健康检查失败映射为显式入口回复或失败状态，不会静默改走其他载体重试。

## 显式启用的 Windows TUN 切片

- TUN 抓取仅作用于显式 `run` 选项；普通 `run` 与 `check-config` 仍拒绝配置了 `tun` 的文档。该路径仅支持 IPv4 TCP：DNS 拦截禁用，UDP（含 53 端口）、ICMP、分片、IPv6 与受保护目标被丢弃，不存在域名解析或直连回退。
- 抓取规划保护实际已连接的中继端点、本地主机地址/广播、隧道 `/32`、环回/链路本地/组播/广播、平台保留前缀，以及显式抓取之外的私有默认网段。抓取会绕开这些排除项拆分；`full` 是显式 `0.0.0.0/0` 抓取并保留相同保护。
- TUN 选项会在启动前拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。状态目录持有独占锁和原子替换的持久化日志；损坏日志失败关闭。正常停止/取消会在适配器仍打开时回滚路由；回滚失败保留持久化日志并把宿主标为 `Faulted`。没有服务、看门狗或崩溃自动恢复；之后使用同一状态目录的显式启用运行会在适配器存在时尝试恢复。
- 不声明真实 Wintun 适配器、真实提权路由/MTU/地址变更、驱动安装、真实远程节点 TUN 会话或系统 TUN 抓包已验证。Windows 路由后端仍只有伪运行器测试加只读快照探针。

## 预发布局限

- 不声明独立安全审计、模糊测试活动、生产加固评审或侧信道评估。
- 原生 MsQuic 测试用例为环境门控的 Windows x64 回环测试；不构成远程节点、Linux、丢包网络或生产安全评估。原 TS1/Session、HTTP-lane 与旧出口服务安全测试已随运行时移除。
- Windows TUN 切片只有注入替身测试，不是生产 VPN 边界，也不证明真实机器上的系统级抓包或无泄漏 OS 路由。
- Desktop、ACME、Relay 与 Gateway 运行时未经生产级验证。ACME 无公共 CA 签发或实时 DNS 验证测试。Relay/Gateway 仅保留模型，无转发运行时。
- token 存储密钥静态未加密；生产级密钥存储与密钥轮换硬件不在范围内。
- 不对丢包网络、远程节点、Linux/ARM64 或生产吞吐/抗检测作声明。
- Linux 高吞吐 thin QUIC DATAGRAM 部署需要操作者设置 `net.core.rmem_max >= 32 MiB`；MsQuic 自行设置 `SO_RCVBUF`，本产品仅文档说明/警告，绝不修改 `net.core.*` sysctl。

## 相关文档

- [架构](architecture.md) — 组件与流程
- [项目状态](status.md) — 能力与已验证证据
- [模块参考](modules.md) — 按角色列出每个项目
- [开发与测试](development.md) — 构建与测试流程
- [文档索引](index.md) · [README](../../README.zh-CN.md)

---

[English](../en/security.md) | **简体中文**
