# 协议与功能

[English](../en/protocols.md) | **简体中文** · [文档索引](index.md)

Tsubasa-Sharp 在 QUIC-STREAM/1 家族中有三种显式配置：LegacyV0（默认）、QUIC-FEC/1（显式启用的仅 TCP 配置）与 http3Exit（显式启用的 HTTP/3 cover 配置）。它们之间从不协商、也不静默回退：客户端与服务端必须使用相同配置。唯一的回退是显式仅客户端 QUIC-FEC/1 选项 `fec.allowPlainFallback`，只在发送任何 bearer 字节前因服务端拒绝 FEC ALPN 时重试普通 v1。下表先给出交付边界，后续小节补充线路与策略细节。

| 能力 | 状态 | 默认启用？ | 关键条件 |
| :--- | :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP 出口** | 已接入 CLI 与 ServerHost | 是 | TLS 1.3、bearer 令牌、服务端数值允许列表 |
| **UDP DATAGRAM 出口** | 已接入 CLI 与 ServerHost | 否 | 仅 LegacyV0；双方显式启用；名称、上限与丢包行为见下文 |
| **QUIC-FEC/1 TCP 配置** | 已接入 CLI 与 ServerHost（未接入 Desktop） | 否 | 两端显式启用；ALPN `ts1-quic-fec/1`；仅 TCP 出口；客户端 `enableDatagrams: true`；UDP CDF 失败关闭 |
| **HTTP/3 cover 配置** | 已接入 CLI、ServerHost 与 Desktop | 否 | 双方设置 `http3Exit`；客户端可选 `lookProfile: u2Look`；仅 TCP 出口 |
| **Windows TUN** | 已作为显式前台 CLI 切片接入 | 否 | 仅数值 IPv4 TCP；仅注入替身测试，未验证真实 Wintun |
| **桌面壳** | 开发者预览，包含在未签名便携归档中 | 不适用 | 默认 LegacyV0 TCP；可显式启用 `http3Exit`（可选 `lookProfile: u2Look`） |

## QUIC-STREAM/1（LegacyV0 默认）

默认配置在原生 MsQuic 上运行 QUIC v1 + TLS 1.3，ALPN 为 `ts1-quic-stream/1`。客户端与服务器建立一条 QUIC 连接。0 号流进行 bearer 准入；准入后，每条客户端发起的双向流承载一条 TCP 出口流。没有服务器发起的流，也没有 LegacyV0 自身的回退或备用承载方式；单独的显式启用 QUIC-FEC/1 配置只有下文所述发送 bearer 前的显式 ALPN 重试。

| 方面 | 行为 |
| :--- | :--- |
| TLS | 仅 TLS 1.3。从不提供或接受 0-RTT。客户端使用 endpoint 主机名或 `serverName`，按提供的信任根校验证书。 |
| 准入 | 0 号流发送 `TS1Q` bearer 帧；服务器在准入出口流之前校验令牌存储。 |
| TCP 流 | 每条流使用一条客户端双向流。开放头 IPv4 为 9 字节、IPv6 为 21 字节，随后是 2 字节 `[1, TcpExitStatus]` 回复与原始中继字节。 |
| 授权 | 服务器在拨号前按 `quicStream.allow` 授权数值目标与端口。出口不做 DNS 解析。 |
| 超时 | 握手/认证 10 s；流开放头 5 s；出口连接 10 s。 |
| 流上限 | 服务端默认：4 个会话、每连接 64 条流、总计 64 条流。服务器宣告的入站双向流数量足以承载其每连接上限。 |
| 流控与拥塞 | 默认：16 MiB 流窗口、64 KiB 缓冲、64 MiB 连接窗口、256 MiB 预算、CUBIC 拥塞控制。服务端值可在[服务端限制](server.md#配置与调优)内配置；客户端窗口与缓冲可在[客户端限制](client.md#quic-stream1-设置)内配置。 |

普通 `run` 始终按配置组合这条 QUIC-STREAM/1 路径。没有协议选择器，也没有旧 TS1/HTTP 通道回退。

## QUIC-FEC/1 TCP 配置（显式启用）

QUIC-FEC/1 是 QUIC-STREAM/1 家族内使用独立 ALPN（`ts1-quic-fec/1`）的单独配置。它默认关闭，必须两端都启用：客户端设置 `quicStream.fec.enabled: true` 并同时设置 `quicStream.enableDatagrams: true`，服务端设置 `quicStream.fec.enabled: true`。启用 FEC 的服务端会自行对该监听器开启 DATAGRAM；服务端 schema 没有 `enableDatagrams` 字段。`tcpFec` 必须保持 `true`，`udpFec` 必须保持 `false`：UDP CDF 未实现并失败关闭。该配置只承载 TCP 出口。

每条被接受的 TCP 流保留一条可靠 QUIC 控制流用于准入与反馈，载荷和修复符号在 RFC 9221 DATAGRAM 帧中传输。编解码是 GF(2^8) 上的系统 Cauchy Reed-Solomon 码；接收窗口与每连接信用都有界，因此丢包可以让流等待而不会破坏字节。`quicStream.fec` 接受 [QUIC-FEC/1](quic-fec.md) 列出的调优字段。可选的仅客户端 `allowPlainFallback` 只在发送任何 bearer 字节前因服务端拒绝 FEC ALPN 时重试普通 v1；它不是静默降级。不声明吞吐或抗检测优势。

## UDP DATAGRAM 显式启用

UDP 是**仅限 LegacyV0** 的尽力而为扩展。双方都显式启用前它保持关闭：客户端设置 `quicStream.enableDatagrams: true`，服务端配置 `quicStream.udpExit.allow`。服务端 UDP 允许列表独立于 TCP 的 `allow` 列表。如果未协商成功，SOCKS5 UDP ASSOCIATE 不可用，客户端对 UDP 失败关闭；TCP 仍然可用。QUIC-FEC/1 不会为这条 UDP 路径增加 FEC，也不会启用 UDP 出口。

UDP 关联使用一条可靠的、带 `0x02` 标签的双向控制流，承载 `UdpExitProtocol` 打开头（IPv4 10 字节 / IPv6 22 字节）和 3 字节状态回复。数据在同一 QUIC 连接上以同级 RFC 9221 DATAGRAM 帧传输，带 6 字节头：大端 `u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload`。格式错误、未知、已关闭或尚未建立的流所对应的数据报会被丢弃。控制流上的 FIN 或 RESET 结束关联。

| 边界 | 值 |
| :--- | :--- |
| 最大载荷 | `min(65507, MaxDatagramSendSize - 6)` 字节；绝不分片。 |
| 准入前队列 | 32 个数据报；排空并丢弃，绝不转发。 |
| 每流待处理数据报 | 16 个；溢出时丢弃最旧的。 |
| 已连接 UDP 出口套接字接收缓冲 | 默认请求 4 MiB；可通过 `quicStream.udpExit.socketReceiveBufferBytes` 配置为 64 KiB 到 16 MiB。Linux 可能将请求翻倍并按 `net.core.rmem_max` 截断。 |
| 服务端 QUIC 数据报发送池 | 每个连接最多 2048 个原生槽位，缓冲为 2 KiB；产品路径仅对不超过 2048 字节的完整数据报使用发送池，更大的数据报走等待式路径，因此池内存保持有界（每连接约 4 MiB）。全部槽位占用时丢弃尽力而为的数据报，并短暂暂停排空该出口套接字。 |
| 超时 | 打开/认证 5 s；连接 10 s；空闲 60 s；最大流生命周期 5 min；清理 5 s。 |
| 并发 | 与连接共享 TCP/UDP 流上限。 |
| 投递 | 尽力而为：不保证排序、重传、去重、FEC、分片，也没有可靠流回退。 |

客户端片段：

```json
"quicStream": { "enableDatagrams": true }
```

服务端片段（位于 `quicStream` 内）：

```json
"udpExit": {
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [53] } ],
  "socketReceiveBufferBytes": 4194304
}
```

在 Linux 上，高吞吐 UDP DATAGRAM 部署需要操作者设置 `net.core.rmem_max >= 32 MiB`。MsQuic 会自行设置套接字接收缓冲；Tsubasa-Sharp 只记录这一要求，绝不修改 `net.core.*` sysctl。`network-tuning` 只管理 TCP 内存设置。

`socketReceiveBufferBytes` 只限制已连接 UDP 出口套接字请求的接收缓冲，绝不修改 TCP 套接字或内核 sysctl。服务端的 `QuicStreamServerStatistics` 快照还提供 `DatagramsReceived`、`DatagramIngressDropped`、`DatagramQueueDropped`、`DatagramPoolFullDropped`、`DatagramTooLargeDropped` 和 `DatagramExitDropped`，便于定位尽力而为数据报在何处被丢弃。

`http3Exit` 拒绝 `udpExit` 与 `enableDatagrams`。不支持 WebTransport 或 HTTP/3 数据报。

## HTTP/3 cover 配置

`http3Exit` 是两端共同显式启用的配置（`quicStream.profile: http3Exit`）。服务端必须让 `quicStream.bind` 与 `quicStream.port` 等于某个 `listeners` 条目。该公共 cover 监听器随后在同一地址和端口上用 TCP 提供 HTTP/1.1 与 HTTP/2、用 UDP 提供 HTTP/3。TCP 响应会宣告 `Alt-Svc: h3=":<port>"; ma=86400`。此配置没有独立的 QUIC 监听器。

cover 与 QUIC 端点共享证书快照。证书轮换对新握手生效；已建立的连接保留其协商过的证书。客户端使用显式信任根，校验配置的主机名，只协商 TLS 1.3 与 HTTP/3，不回退到 TCP、HTTP/1.1 或 HTTP/2。它先发送未认证的 cover GET 探测，再发送认证的隧道请求。

认证的出口请求是一个 HTTP/3 POST，必须带精确的请求头 `Content-Type: application/x-ts1-exit`、`x-tsubasa-exit: 1` 和 bearer 令牌。请求体同样以 `TcpExitProtocol` 开放头开始（IPv4 9 / IPv6 21 字节）。成功响应状态为 200、`Content-Type: application/octet-stream`、`Cache-Control: no-store`，响应体以 `[1, TcpExitStatus]` 开头，随后是原始中继字节。缺失或无效认证的请求会原样进入普通 cover 管线。

服务端结构：

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

客户端结构：

```json
"nodes": [
  {
    "id": "edge-a",
    "endpoint": "https://edge.example.com/",
    "credential": { "kind": "environment", "name": "TSUBASA_EDGE_A_TOKEN" }
  }
],
"quicStream": { "profile": "http3Exit" }
```

限制：仅 TCP 出口；拒绝 `udpExit` 与 `enableDatagrams`；拒绝 `--tls12-compatibility`；不支持 WebTransport、0-RTT 或 HTTP/3 数据报。使用 Kestrel 传输默认值，LegacyV0 的薄调优不会覆盖 HTTP/3 传输设置。不声明已完成生产加固或抗检测资格验证。原生 H3 ServerHost 与 Cover 测试组只在 Windows 与 Ubuntu x64 CI 上运行；macOS 原生任务运行[开发与测试](development.md)列出的 QUIC-STREAM/1 测试组。

客户端外观配置 `u2Look`（QuicLook M4）是叠加在 `http3Exit` 上的独立显式启用项，仅作用于客户端：在设置 `quicStream.profile: http3Exit` 的同时设置 `quicStream.lookProfile: u2Look`。默认或省略 `lookProfile` 时使用平台 MsQuic HTTP/3 栈；`u2Look` 为 CLI 与桌面选择 `TsubasaSharp.QuicLook` 中的受管 U2 外观栈。服务端 schema、cover/出口语义与隧道认证不变；服务端不解释 `lookProfile`。`u2Look` 要求 `http3Exit`，固定 U2 的接收窗口/流控值，只接受 CUBIC，并拒绝显式非默认的接收窗口/缓冲调优与 DATAGRAM；不会静默回退到平台栈。M4 加固与可行性基准测试已合入。测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍；不声明速度优势或最终抗检测资格，且 u2Look 的抗检测评估尚未通过。

## Windows TUN

Windows TUN 是 `run` 的显式前台模式，不是默认客户端功能。它只通过同一策略与选中出口承载数值 IPv4 TCP；IPv6、UDP（包括 DNS）、ICMP、分片和受保护目标会被丢弃或拒绝。它需要 Windows、Wintun 0.14.1、提升权限的终端、`tun` 配置，以及显式 `--tun-adapter` / `--tun-state-dir` 参数。普通 `run` 与 `check-config` 拒绝配置了 `tun` 的文档。所有自动化 TUN 测试都使用注入替身；未验证真实 Wintun 或真实路由变更。见 [Windows TUN 显式启用](windows-tun.md)。

## 桌面预览

`TsubasaSharp.Desktop` 是未签名的 Avalonia 开发者预览（也包含在便携归档中，归档 smoke 不启动 GUI），共享 `Desktop.Runtime`。它默认使用 `legacyV0`，仅支持 TCP 出口且 DATAGRAM 关闭；也可显式选择 `quicStream.profile: http3Exit`（可选客户端专用的 `lookProfile: u2Look`），仍仅支持 TCP 出口且 DATAGRAM 关闭。QUIC-FEC/1 未接入 Desktop。它不提供 TUN、系统代理控制、Fake-IP、局域网共享或持久化。可按归档内 README 从便携归档启动，或从源码运行：`dotnet run --project src/TsubasaSharp.Desktop`。

## 不包含的内容

不包含 WebTransport 与 OS 级 kill switch。旧 Gateway、KernelGateway、Firewall 与 Relay 项目及测试已移除；新的 Linux/macOS 14+ 内核网关与 Windows WinDivert Model R2 网关只能通过 [QUIC-L3/1 宿主显式启用](l3-host.md)所述显式 opt-in 使用；Relay 与 Phase 1 WFP/WinNAT Windows 切片未交付。

## QUIC-L3/1 显式启用

QUIC-L3/1 是独立的显式启用原始 IP 宿主路径，默认关闭；配置 `l3` 时客户端必须提供 `--l3 --l3-state-dir <dir>`，且绝不改变既有代理载体。它使用 TLS 1.3、ALPN `ts1-quic-l3/1`、TS1Q bearer 准入、带租约的 QUIC DATAGRAM 原始 IP 传输，以及内核处理的 IPv4/IPv6 转发；Linux/macOS 内核网关处理 NAT 与 ICMP/ICMPv6 差错，而 Windows WinDivert Model R2 网关在签名 WinDivert 驱动之上的有界 C# 引擎中转换 NAT/允许列表/状态以及内核发出的 ICMP 差错/PTB（不是 WFP 内核 NAT；不合成 ICMP 回复）。ServerHost 组合 Linux 或 macOS 14+ 内核网关，以及 Windows WinDivert Model R2 网关（WinDivert 由操作者提供 2.2.2；不是 WFP 内核 NAT；LGPL/发布批准仍待完成）；macOS 网关为双栈，并针对 XNU 的 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退（真实门禁运行 52879994546 通过；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞），不接受为 M2-M。客户端路由/地址后端支持 Linux、Windows 与 macOS。Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过（真实客户端 TUN + `L3TunHost` + QUIC -> 内核网关 -> TCP/UDP/ICMP 目标；干净 `StopAsync` 回滚，journal `RolledBack`、265 条记录）。Windows Wintun 后端已通过管理员权限下的真实 Wintun 地址/路由事务门禁，macOS 后端已通过特权真实 utun 地址/路由门禁（CI 运行 `52734662828`：157/157 非特权 + 3/3 特权测试；隐私运行 `52734662893`）。Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；macOS 不增加签名，DNS/代理设置从不被触碰。桌面未接入。配置与证据缺口见 [QUIC-L3/1 宿主显式启用](l3-host.md)。

## 平台辅助功能（显式启用）

### 系统代理

在客户端配置中设置 `systemProxy.enabled: true`，并按次传入同意参数：`--system-proxy-consent <windows|linux-gnome|macos>` 加 `--system-proxy-app-data <已存在的绝对目录>`。macOS 还需要 `--system-proxy-service <name>`。在 `systemProxy.enabled: false` 时传同意参数会被拒绝。正常退出会恢复原代理设置。如果运行被中断，日志会阻止新的启动，直到使用相同的同意与 app-data 参数运行 `tsubasa system-proxy-recover`；`system-proxy-restore` 执行显式恢复。变更从不隐式发生。当前代码树尚未验证真实操作系统代理变更。

### Linux 网络调优

仅限 Linux，且 `run` 与 `check-config` 从不调用：

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

`apply` 与 `restore` 需要有效 root 与 `--consent`。`apply` 最多只会提高 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 的最大值（至多 32 MiB），并保留最小值与默认值。它绝不读写 `net.core.*`。变更对当前 Linux 网络命名空间是主机全局的，影响所有 TCP 套接字，而不只是 Tsubasa-Sharp。`--persist` 安装 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`；日志位于 `/var/lib/tsubasa-sharp/tcp-autotune/journal.json`。没有自动恢复。测试只使用虚拟文件系统。

---

[English](../en/protocols.md) | **简体中文** · [文档索引](index.md)
