# 架构

[English](../en/architecture.md) | **简体中文** · [文档索引](index.md)

## 概览

Tsubasa-Sharp 将传输载体的宿主逻辑分离。v1 唯一接入的载体是 **QUIC-STREAM/1**（`ts1-quic-stream/1`）：基于原生 MsQuic 的专用 QUIC v1 + TLS 1.3 监听器与客户端出口，每个客户端双向流承载一条可靠的 TCP 出口流，并在双方显式启用时通过带 `0x02` 标签的可靠控制流与同连接数据报提供可选、尽力而为的 RFC 9221 DATAGRAM UDP 出口。策略、入口、DNS、配置、认证与平台库不依赖特定载体。旧 TS1 会话/运行时、HTTP-lane 栈（`HttpLane`、`HttpLane.Hosting`、`HttpLane.Bond`、`ClientHost.Http2`、`Exit.Hosting`）及其测试已移除；不存在旧载体开关或回退。

## 平面与项目

| 平面 | 项目 | 职责 |
| :--- | :--- | :--- |
| **入口与客户端宿主** | `Entry`、`ClientHost`、`QuicStreams` | `Entry` 终结回环 SOCKS5/HTTP CONNECT 与可选 SOCKS5 UDP ASSOCIATE。`ClientHost` 按匹配的 TCP/UDP 传输事实评估编译后策略、为域名目标执行显式自定义 DNS、跟踪实时出口健康并驱动注入的 `IClientHostDirectTcpExit` 与可选 `IClientHostDirectUdpExit`。`QuicStreams` 以 `ts1-quic-stream/1` 实现该直连 TCP 出口与可选 DATAGRAM UDP 出口并组合 thin 宿主（`QuicStreamClientHostComposer`）。 |
| **出口契约与连接器** | `Exit` | 版本 1 数值化 TCP/UDP 线协议（`TcpExitProtocol`、`UdpExitProtocol`）、授权器接口、连接器契约与套接字连接器（`SocketTcpExitConnector`、`SocketUdpExitConnector`）。 |
| **服务端与持久化** | `ServerHost`、`Cover`、`Auth`、`Acme`、`Acme.Hosting`、`QuicStreams` | `ServerHost` 运行 HTTPS cover 站点、bearer-token 生命周期、可选 ACME 生命周期以及可选的独立 QUIC-STREAM/1 监听器（`QuicStreamServerHost`）。标量状态以原子 JSON 文件持久化。 |
| **配置与身份数据** | `Config`、`Nodes` | 严格版本 1 配置解析/校验/写出（`quicStream`、基于 `exitAllowRule` 的 TCP `allow` 与可选独立 UDP `udpExit.allow` 列表、客户端 `enableDatagrams` 默认 `false`）及节点/凭据/快照模式模型。 |
| **策略、规则集、DNS** | `Policy`、`Policy.Data`、`RuleSets`、`RuleSets.Data`、`Dns.Protocol`、`Dns.Host`、`Dns.System` | 确定性策略评估、固定规则集包/编译器/存储/订阅、DNS 线协议与进程内解析。 |
| **平台** | `Platform`、`Platform.Windows`、`Platform.Linux`、`Platform.MacOS`、`SystemProxy.*`、`Tun.*`、`Tun.Host`、`SplitTun` | 平台抽象、TUN 规划器/路由后端、显式启用的 Windows TUN 前台宿主切片、事务化系统代理适配器与 Linux 系统调优。TUN 仅接入显式启用的 Windows CLI 选项；不声明真实 Wintun/OS 验证。 |
| **诊断与桌面** | `Diagnostics`、`Diagnostics.Host`、`Desktop.Runtime`、`Desktop` | 25 项诊断目录与适配器；Avalonia 外壳及其进程内运行时。运行时与 CLI 组合同一 `QuicStreamClientHostComposer`。 |
| **保留的模型** | `Relay`、`Gateway`、`MsQuic`、`MsQuic.Hosting` | Relay 信封/拓扑/标识符/共享授权；Gateway L3 策略/流模型；`MsQuicConnectionStatisticsSnapshot`；五个共享 MsQuic 宿主辅助。旧运行时/适配器已移除。 |

## 请求流程：CLI 与桌面到 TCP 出口

```
应用程序
  │  SOCKS5 CONNECT / HTTP CONNECT / 可选 SOCKS5 UDP ASSOCIATE（回环）
  ▼
Entry  ──►  ClientHost（策略规则/规则集、域名目标自定义 DNS、
                         实时出口健康、新流故障转移）
              │  注入 IClientHostDirectTcpExit（+ 可选 UDP 能力）
              ▼
         QuicStreams: QuicStreamExitSession
              │  QUIC v1 + TLS 1.3，ALPN ts1-quic-stream/1
              │  流 0：TS1Q bearer 帧 → 单字节回复
              │  TCP：无标签双向流，TcpExitProtocol 打开/状态 + 中继字节
              │  UDP（可选 RFC 9221）：带 0x02 标签的双向控制打开/状态
              │      + 同连接 DATAGRAM（flow_id | version=1 | kind=0x02 | payload）
              ▼
         ServerHost: QuicStreamServerHost
              │  独立 MsQuic 监听器，每次新握手取当前 cover 证书
              │  按 token 存储执行 bearer 准入
              ▼
         Exit: TcpExitProtocol 或 UdpExitProtocol、允许列表授权器、
               SocketTcpExitConnector 或 SocketUdpExitConnector
              ▼
          目标（数值 TCP 或 UDP）
```

关键性质：

- **每个 QUIC 流一条出口流。** 客户端流 0 在任何出口请求前完成 bearer 准入。服务端限制入站双向流与每连接并发流数。强制 TLS 1.3 且禁用 0-RTT。RFC 9221 DATAGRAM 为显式启用，双方未启用时保持关闭；UDP 控制流以 `0x02` 开头后接不变的 `UdpExitProtocol` 打开（10/22 字节）。
- **传输层中立契约。** `ClientHost` 面向 `IClientHostDirectTcpExit`（与可选 `IClientHostDirectUdpExit`）；thin 出口会话面向 `TcpExitProtocol` / `UdpExitProtocol`、`ITcpExitAuthorizer` / `IUdpExitAuthorizer` 与 `ITcpExitConnector` / `IUdpExitConnector`。CLI、服务端与 Desktop 只有一种载体组合。
- **先策略后连接。** 必须同时存在允许的目标规则与选中的出口。域名 TCP 与 UDP 目标按匹配的传输事实先按域名准入，再对每个解析出的 A/AAAA 地址重新评估后使用；无直连回退，选择自定义 DNS 时也不回退到 OS 解析器。
- **实时健康仅驱动新流。** 出口健康由运行时出口刷新；故障转移只作用于新流，不进行流内重路由。
- **UDP DATAGRAM 可选且失败关闭。** 仅当组合的直连出口协商 RFC 9221 DATAGRAM 时才提供 SOCKS5 UDP ASSOCIATE（需客户端 `quicStream.enableDatagrams: true`（默认 `false`）与服务端 `quicStream.udpExit.allow` 同时启用），否则拒绝/不可用。服务端使用独立 UDP 允许列表与 `SocketUdpExitConnector`；UDP 打开在可靠的 `0x02` 控制流上返回 `UdpExitProtocol` 状态值，载荷经同连接 DATAGRAM 传输，带 6 字节头部（大端 `u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`），且 `flow_id` 等于控制流 id。无效、未知、准入前或未建立流的数据报被丢弃；超过 `min(65507, MaxDatagramSendSize - 6)` 的载荷直接丢弃或拒绝，永不分片。该路径为尽力而为：无排序、重传、去重、分片、FEC 或可靠流回退。默认边界：准入前 32 条数据报（接收后丢弃）、每流 16 条待处理数据报、打开/认证 5 s、连接 10 s、空闲 60 s、最大生命周期 5 min、清理 5 s，并与 TCP 共享流并发上限。Linux 高吞吐部署需要操作者设置 `net.core.rmem_max >= 32 MiB`；MsQuic 自行设置 `SO_RCVBUF`，本产品绝不修改 sysctl。

## 显式启用的 Windows TUN 请求流程

应用程序经 Wintun 适配器发送 IPv4 TCP；适配器的 MTU、地址以及抓取/绕过路由作为带日志的 SplitTun 事务应用。`TunPipeline`（仅 IPv4，关闭 DNS 拦截与受保护目标转发）把获准的 TCP 报文交给 `VpnHoodTcpTerminator`，后者调用 `WindowsTunHostOptions.OpenTcpFlow`。CLI 把该回调接到 `ClientHost.DispatchTunTcpAsync`，因此每条流都由同一编译策略评估，并使用与 TCP 入口相同的已选中且健康、已连接的 QUIC-STREAM/1 出口。UDP（包括 UDP/53）、ICMP、分片、IPv6 与受保护目标被丢弃。本地地址、广播、中继端点以及显式抓取之外的私有默认网段保持绕过。正常停止/取消会在适配器仍打开时回滚事务；带独占锁的持久化日志支持启动恢复，并在回滚失败时保留日志。尚未测试真实 Wintun 或提权路由变更。

## 服务端组合

`ServerHost` 组合 `Cover`（Kestrel HTTPS）与 `Auth`，可选 `Acme.Hosting`。存在 `ServerConfig.quicStream` 时，`QuicStreamServerHost` 在 cover 服务旁启动**独立** MsQuic 监听器，共享 token 存储，并在每次新 QUIC 握手时选择 cover 宿主当前的证书快照。证书重载无需重启监听器即可作用于新的 QUIC 握手；已建立的连接保留其协商证书。它校验 `bind`/`port`/`tokenStoreDirectory`/`allow`，可选校验 `udpExit.allow`（启用 DATAGRAM 并映射到独立 UDP 授权器），执行流数、UDP 队列与接收窗口边界，并在停止时清理监听器与证书副本。`quicStream` 与 `--tls12-compatibility` 冲突。未配置 `quicStream` 时仅提供 cover 站点。旧 `httpLane` 配置分支与 HTTP-lane 托管分支已移除。

## 配置与存储

- `TsubasaSharp.Config` 解析严格版本 1 JSON：未知或重复字段失败。它拥有 `quicStream` 模型（含可选 `udpExit` 与客户端 `enableDatagrams`）与 thin 监听器共享的出口允许规则/端口校验；HTTP-lane 记录与分支已移除。
- `TsubasaSharp.Auth` 负责 bearer-token 签发、列出、吊销与轮换，原子存储在配置的 token 目录下。当前离线阶段密钥静态未加密。
- `TsubasaSharp.RuleSets` 拥有确定性编译器/匹配器、固定 16 集内置包、经校验的单写者存储与订阅调度器；更新在重启后生效。订阅依赖 GitHub HTTPS 与摘要，无离线发布者签名。
- `TsubasaSharp.Nodes` 保留 `Ts1Credential` 与快照模型等产品模式名称；它不是 P-256 账号系统，也不是旧载体依赖。

## 已移除的运行时与横切约束

- **已移除：** `TsubasaSharp.TS1` 与 `TsubasaSharp.Session`（含测试）、`HttpLane`、`HttpLane.Hosting`、`HttpLane.Bond`、`ClientHost.Http2`、`Exit.Hosting`、旧 MsQuic 载体/宿主 API（`MsQuicTs1Carrier`、`MsQuicTs1HybridPacketRouter`、datagram 辅助、旧 `MsQuicServerHost`、MsQuic.Hosting 宿主类）、`TcpExitService`、`UdpExitService`、`ExitFlowKindRegistry`、`ClientHostTcpFlow`、`ClientHostUdpFlow`、Relay 跳点/端点运行时（`RelayHopNode`、`RelayEndpoints`、`IRelayPeerAuthenticator`）以及 `GatewayL3Adapter`。
- **保留接缝：** `TcpExitProtocol`、`SocketTcpExitConnector`、`TcpExitContracts` 授权器/连接器接口（含 `IUdpExit*`）、`UdpExitProtocol`、Config `quicStream` 模型，以及五个共享 MsQuic 辅助（`MsQuicHostTimeouts`、`MsQuicHostRuntime`、`MsQuicHostBindingException`、`MsQuicStrictCertificateValidator`、`MsQuicHostProtocol`）。
- **Relay/Gateway 无运行时：** 仅保留信封、拓扑、标识符、共享授权与 L3 策略/流模型；无可运行的 relay 跳点或数据包转发网关。
- **平台功能均为显式启用：** Windows TUN 切片只能由 `run --tun-adapter <name> --tun-state-dir <dir>` 组合（见 [Windows TUN 宿主切片](windows-tun.md)）；默认 CLI/Desktop 路径仍拒绝 `tun`，且没有任何隐式 OS 状态变更。系统代理 apply/restore 与 Linux `network-tuning` 仍是独立的显式按次/管理员命令。

## 相关文档

- [模块参考](modules.md) — 按角色列出每个项目
- [项目状态](status.md) — 能力矩阵与证据
- [安全模型](security.md) — 信任边界与局限
- [开发与测试](development.md) — 构建与测试
- [文档索引](index.md) · [README](../../README.zh-CN.md)

---

[English](../en/architecture.md) | **简体中文**
