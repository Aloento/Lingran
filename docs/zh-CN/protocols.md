# 协议与模式

[English](../en/protocols.md) | **简体中文** · [文档索引](index.md)

Lingran 在 QUIC-STREAM/1 家族中提供三种显式配置档案——LegacyV0（默认）、QUIC-FEC/1（显式启用的 TCP 配置档案）和 http3Exit（显式启用的 HTTP/3 伪装配置档案）——另有独立的显式 StreamCoreV1 载体，以及两种显式启用的主机模式：旧版 Windows TUN 和原始 IP QUIC-L3/1。`src/Lingran.UdpCarrier` 下的实验性 LUC/1 UDP 载体是独立原型，不是产品配置档案，也未接入任何宿主。配置档案之间不协商，也没有静默回退：客户端和服务端必须使用同一配置档案。唯一的显式重试是仅客户端的 QUIC-FEC/1 `fec.allowPlainFallback`，它只在服务端于任何 bearer 字节之前拒绝 FEC ALPN 时重试普通 v1。本页是概览；完整参数见 [CLI 参考](cli.md)。

| 能力 | 本代码树中的状态 | 默认？ | 关键条件 |
| :--- | :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP 出口** | CLI 与 ServerHost 已接线 | 是 | TLS 1.3、bearer 令牌、服务端数字允许列表 |
| **UDP DATAGRAM 出口** | CLI 与 ServerHost 已接线 | 否 | 仅 LegacyV0；两端显式启用；尽力而为 |
| **QUIC-FEC/1 TCP 配置档案** | CLI 与 ServerHost 已接线；未接入 Desktop | 否 | 两端显式启用；ALPN `ts1-quic-fec/1`；仅 TCP |
| **QUIC-UDP-FEC/1 修复** | 实验性：CLI/ServerHost schema 与参数存在 | 否 | 仅 LegacyV0；UDP 显式启用；尚未资格验证 |
| **HTTP/3 伪装配置档案** | CLI、ServerHost 与 Desktop 已接线 | 否 | 两端 `http3Exit`；可选客户端 `u2Look`；仅 TCP |
| **StreamCoreV1 载体** | 在 ServerHost 与 CLI/ClientHost 组合中显式启用 | 否 | 两端 `profile: streamCoreV1`；TLS 1.3 + ALPN `ts1-streamcore/1` + TLS 内 TS1Q；仅 TCP 出口 |
| **LUC/1 UDP 载体原型** | 实验性独立原型；无产品接入 | 否 | 独立 `luc/1` 协议；不是 `quicStream.profile`；仅 C#；已记录 36 项测试；仅模拟器与本地回环；公平测量预案尚未执行 |
| **Windows TUN** | 显式前台 CLI 功能切片 | 否 | 仅数字 IPv4 TCP；仅注入替身测试 |
| **QUIC-L3/1 原始 IP** | 显式启用的 CLI/ServerHost 路径 | 否 | 取决于平台；见 [L3 主机显式启用](l3-host.md) |

## QUIC-STREAM/1（LegacyV0 默认）

默认配置档案在原生 MsQuic 上运行基于 TLS 1.3 的 QUIC v1，ALPN 为 `ts1-quic-stream/1`。客户端向服务端打开一条 QUIC 连接。流 0 承载 bearer 准入；准入后，每条客户端发起的双向流承载一条 TCP 出口流。没有服务端发起的流，也没有 LegacyV0 回退。

| 方面 | 行为 |
| :--- | :--- |
| TLS | 仅 TLS 1.3。绝不提供或接受 0-RTT。客户端使用端点主机或 `serverName` 按提供的信任根校验证书。 |
| 准入 | 流 0 发送 `TS1Q` bearer 帧；服务端在接纳出口流之前检查令牌存储。 |
| TCP 流 | 每条流使用一条客户端双向流。打开头 IPv4 为 9 字节、IPv6 为 21 字节，随后是 2 字节的 `[1, TcpExitStatus]` 回复和原始中继字节。 |
| 授权 | 服务端拨号前按 `quicStream.allow` 授权数字目的地和端口。出口不做 DNS 查询。 |
| 超时 | 握手/认证 10 秒；流打开头 5 秒；出口连接 10 秒。 |
| 流限制 | 服务端默认：4 个会话、每连接 64 条流、总共 64 条流。 |
| 流控 | 默认：16 MiB 流窗口、64 KiB 缓冲、64 MiB 连接窗口、256 MiB 预算，LegacyV0 使用 BBR（显式 `cubic` 可退出；`http3Exit` 与 `streamCoreV1` 默认 CUBIC）。服务端限制见[服务端配置](server.md#配置与调优)；客户端限制见[客户端配置](client.md#quic-stream1-设置)。 |

内置 MsQuic 绑定池化 4–64 KiB 接收段，并为每条流复用一个发送操作槽；已记录的本地 Windows 回环中，托管分配从约 2.1 GiB/GiB 回显载荷降至 49–111 MiB/GiB，而吞吐/CPU 差异仍在宿主噪声范围内。之后的 `speed-bbr-default` 只改变 LegacyV0 的拥塞控制默认（BBR，显式 CUBIC 可退出）；不改变线协议，也不声明远端或速度优势。

普通 `run` 把这条路径与配置档案组合起来。没有协议选择器，也没有旧版 TS1/HTTP-lane 回退。

## QUIC-FEC/1 TCP 显式启用

QUIC-FEC/1 是 QUIC-STREAM/1 家族内独立的 ALPN（`ts1-quic-fec/1`）和配置档案。它默认关闭，必须两端启用：客户端 `quicStream.fec.enabled: true` 加 `quicStream.enableDatagrams: true`，服务端 `quicStream.fec.enabled: true`。启用 FEC 的服务端会自行给监听器启用 DATAGRAM；服务端 schema 没有 `enableDatagrams` 字段。`tcpFec` 必须保持 `true`，`udpFec` 必须保持 `false`：UDP CDF 未实现并失败关闭。该配置档案只承载 TCP 出口。

每条被接受的 TCP 流保留可靠 QUIC 控制流用于准入和反馈，而载荷与修复符号通过 RFC 9221 DATAGRAM 帧传输。编解码器是 GF(2^8) 上的系统 Cauchy Reed-Solomon 码；接收窗口和每连接信用有界，使丢包可以暂停流而不损坏字节。调优字段见 [QUIC-FEC/1](quic-fec.md)。仅客户端可选的 `allowPlainFallback` 只在服务端于任何 bearer 字节之前拒绝 FEC ALPN 时重试普通 v1；这不是静默降级。不声明吞吐或反探测优势。

## UDP DATAGRAM 显式启用

UDP 是**仅 LegacyV0** 的尽力而为扩展。只有两端都显式启用时才开启：客户端设置 `quicStream.enableDatagrams: true`，服务端配置 `quicStream.udpExit.allow`。服务端 UDP 允许列表独立于 TCP 的 `allow` 列表。如果未协商，SOCKS5 UDP ASSOCIATE 不可用，客户端对 UDP 失败关闭；TCP 仍可用。QUIC-FEC/1 不为这条 UDP 路径增加 FEC，也不启用 UDP 出口。

UDP 关联使用可靠的、带 `0x02` 标记的双向控制流，承载 `UdpExitProtocol` 打开消息（IPv4 10 字节 / IPv6 22 字节）和 3 字节状态回复。数据作为同一 QUIC 连接上的兄弟 RFC 9221 DATAGRAM 帧传输，带 6 字节头：`u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload`（大端）。格式错误、未知、已关闭或尚未建立的数据报会被丢弃。控制流上的 FIN 或 RESET 结束关联。

| 上限 | 值 |
| :--- | :--- |
| 最大载荷 | `min(65507, MaxDatagramSendSize - 6)` 字节；载荷绝不分片。 |
| 准入前队列 | 32 个数据报；被排空并丢弃，绝不中继。 |
| 每流待处理数据报 | 16 个；溢出时丢弃最旧的。 |
| 已连接 UDP 出口套接字接收缓冲 | 默认请求 4 MiB；服务端 `quicStream.udpExit.socketReceiveBufferBytes` 允许 64 KiB 到 16 MiB。Linux 可能将请求加倍并受 `net.core.rmem_max` 限制。 |
| 服务端 QUIC 数据报发送池 | 每连接最多 2048 个原生槽位，缓冲 2 KiB；池满时丢弃尽力而为发送，服务端短暂暂停排空该出口套接字。 |
| 超时 | 打开/认证 5 秒；连接 10 秒；空闲 60 秒；最大流生命周期 5 分钟；清理 5 秒。 |
| 并发 | 与连接共享 TCP/UDP 流上限。 |
| 交付 | 尽力而为：无排序、重传、去重、FEC、分片或可靠流回退。 |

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

在 Linux 上，高吞吐 UDP DATAGRAM 部署需要操作者设置 `net.core.rmem_max >= 32 MiB`。MsQuic 会自行设置套接字接收缓冲；Lingran 只记录这一要求，绝不修改 `net.core.*` sysctl。`network-tuning` 只管理 TCP 内存设置。

`socketReceiveBufferBytes` 只限制已连接 UDP 出口套接字的请求接收缓冲；它绝不改变 TCP 套接字或内核 sysctl。服务端 `QuicStreamServerStatistics` 快照公开 `DatagramsReceived`、`DatagramIngressDropped`、`DatagramQueueDropped`、`DatagramPoolFullDropped`、`DatagramTooLargeDropped` 和 `DatagramExitDropped`，操作者可据此查看尽力而为数据报在何处被丢弃。

`http3Exit` 同时拒绝 `udpExit` 和 `enableDatagrams`。不支持 WebTransport 或 HTTP/3 数据报。

## QUIC-UDP-FEC/1 显式启用

QUIC-UDP-FEC/1 是 LegacyV0 UDP DATAGRAM 路径的实验性尽力而为修复扩展。它默认关闭，不能给 UDP 增加可靠性。服务端启用 `quicStream.udpFec.enabled: true`，并且必须继续为 UDP 目的地配置 `quicStream.udpExit.allow`。客户端设置 `quicStream.udpFec.enabled: true` 和 `quicStream.enableDatagrams: true`。服务端不需要监听器级的 `enableDatagrams` 字段，但 `udpExit.allow` 仍然控制每个 UDP 目的地。

客户端片段：

```json
"quicStream": {
  "enableDatagrams": true,
  "udpFec": { "enabled": true }
}
```

服务端片段（位于 `quicStream` 内）：

```json
"udpFec": { "enabled": true }
```

CLI 参数 `--quic-udp-fec-mode` 选择 `tail`（默认）、`block` 或 `both`。`udpFec` 与 `http3Exit` 以及 `fec.enabled` 一起会被拒绝。调优、范围和当前证据限制见 [QUIC-UDP-FEC/1](quic-udp-fec.md)。不声明速度优势或反探测优势。

## HTTP/3 伪装配置

`http3Exit` 是两端显式启用的配置档案（`quicStream.profile: http3Exit`）。服务端必须让 `quicStream.bind` 和 `quicStream.port` 与某个 `listeners` 条目一致。该公网伪装监听器随后在同一地址和端口上通过 TCP 提供 HTTP/1.1 与 HTTP/2，通过 UDP 提供 HTTP/3。TCP 响应通告 `Alt-Svc: h3=":<port>"; ma=86400`。此配置档案没有独立的 QUIC 监听器。

伪装端点和 QUIC 端点共享证书快照。证书轮换影响新握手；已建立连接保留其协商时的证书。客户端按显式信任根校验配置的服务器名称，只协商 TLS 1.3 和 HTTP/3，不会回退到 TCP、HTTP/1.1 或 HTTP/2。它先发送未认证的伪装 GET 探测，再发送认证隧道请求。

认证出口请求是 HTTP/3 POST，带精确请求头 `Content-Type: application/x-ts1-exit`、`x-lingran-exit: 1` 和 bearer 令牌。请求体以 `TcpExitProtocol` 打开头开始（IPv4 9 字节 / IPv6 21 字节）。成功响应状态为 200，带 `Content-Type: application/octet-stream`、`Cache-Control: no-store`，响应体以 `[1, TcpExitStatus]` 开始，后跟原始中继字节。缺失或无效认证的请求原样交给普通伪装流程。

服务端结构（同时在 `quicStream` 内设置 `profile: http3Exit`）：

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

客户端结构：

```json
"nodes": [
  {
    "id": "edge-a",
    "endpoint": "https://edge.example.com/",
    "credential": { "kind": "environment", "name": "LINGRAN_EDGE_A_TOKEN" }
  }
],
"quicStream": { "profile": "http3Exit" }
```

限制：仅 TCP 出口；`udpExit`、`enableDatagrams`、`fec` 和 `udpFec` 被拒绝；`--tls12-compatibility` 被拒绝；没有 WebTransport、0-RTT 或 HTTP/3 数据报。使用 Kestrel 传输默认值，LegacyV0 调优字段不会覆盖 HTTP/3 传输设置。不声明生产加固或反探测资格。原生 H3 ServerHost 与 Cover 测试组只在 Windows 和 Ubuntu x64 CI 运行；见[开发](development.md)。

客户端 look 配置档案 `u2Look` 是叠加在 `http3Exit` 上的独立、仅客户端显式选项：同时设置 `quicStream.lookProfile: u2Look` 和 `quicStream.profile: http3Exit`。默认或省略 `lookProfile` 使用平台 MsQuic HTTP/3 栈；`u2Look` 为 CLI 和 Desktop 选择 `Lingran.QuicLook` 中的受管 U2 look 栈。服务端 schema、伪装/出口语义和隧道认证不变。`u2Look` 要求 `http3Exit`，固定 U2 接收窗口、缓冲和流控值，只接受 CUBIC，并拒绝显式非默认接收窗口/缓冲调优与 DATAGRAM；不会静默回退到平台栈。自 2027-01-01 起，受管客户端丢弃伪造或不支持的长首部包（Retry、0-RTT 形态、Version Negotiation、未知版本、截断首部），不再因此断开连接；并按 RFC 9114 §5.2 对新建与在途请求执行 GOAWAY 流 ID 边界（更低 ID 继续，达到或超过则拒绝并重置）。这些行为仅由本地合成回环回归测试覆盖。大文件回环吞吐仍比原生 MsQuic 慢约 2 倍；不声明速度优势、H5/H6/C1 结果或最终反探测资格，u2Look 反探测评估尚未通过。

## StreamCoreV1 显式启用的载体

`streamCoreV1` 是独立的显式启用载体，在服务端与客户端均通过 `quicStream.profile: streamCoreV1` 选择；省略时保持 LegacyV0 QUIC-STREAM/1 不变。服务端运行一个共享 UDP 监听器（`quicStream.bind`/`port`，`maxConcurrentFlows` 至多 1–1024），由引擎按远端端点与会话 ID 严格解复用。每条获准的流对应一条 StreamCore 会话，由 TLS 1.3（ALPN `ts1-streamcore/1`）、位于 TLS 内的 TS1Q bearer 准入以及服务端伪装证书保护；解密后的流随后承载现有 TcpExit 打开头、数字允许列表检查和连接器。没有 mux：一条 TLS/StreamCore 会话承载一条被代理的 TCP 流。该配置档案拒绝 `udpExit`、非默认 `fec`/`udpFec`、DATAGRAM、HTTP/3 伪装共用监听、`lookProfile`、`--tls12-compatibility` 与 QUIC-FEC CLI 覆盖，且绝不回退到其他载体。客户端要求显式 `--trust-root` 锚点与严格的 `serverName`/HTTPS 端点校验。运行期 TLS 1.3 由平台提供；本地 Windows 10 验证覆盖配置、组合及经仅测试用会话接缝、基于真实 StreamCore cookie 握手与共享监听器 demux 的环回中继，而真实 TLS 1.3 + TS1Q 环回测试按平台跳过。优化分支上已记录的本地验证（本次未重跑）：engine 60/60、carrier 41/41、blackbox 32/32、security 71 通过/13 跳过；有界 FEC 块复用（每会话最多 32 个发送块与 8 个接收块）与可选同步发送快路径将 128 MiB 单向回环托管分配从 3.293 GB/GiB 降至 0.215–0.244 GB/GiB（降低 92.7–93.5%）；交替 A/B 吞吐/CPU 中位数与基线重叠，不声明吞吐或 CPU 优势；非 TLS 共享套接字引擎回环通过，而真实 TLS 1.3 + TS1Q 回环仍被跳过；本分支没有 Linux 重跑或 A1/WAN/Tsubasa/Hysteria2 结果，[StreamCore 实验计划](../../src/Lingran.StreamCore/EXPERIMENTS.md)尚未执行。不声明吞吐、A1、公网性能或抗检测优势。

## LUC/1 实验性 UDP 载体（未接入产品）

`src/Lingran.UdpCarrier` 是仅 C# 的独立实验性原型，定义独立的 `luc/1` 线协议；它不由 `quicStream.profile` 选择，不是 `TS1`/`ts1-*` 配置档案，也没有任何产品项目引用它。它提供模拟器、真实套接字回环工具和一个小型 CLI（`sim`、`loopback`、`policy`）。当前证据仅限于确定性虚拟时间模型，以及单 CPU 驱动线程、无损伤的本机内核 UDP 回环；没有真实网络、HTB/netem、A1 或 Hysteria2 对比，不声明性能或抗检测优势，也没有前向保密（所有密钥轮换 epoch 均派生自静态 PSK）。托管批量 I/O 现缓存发送/接收委托并跳过空轮询；已记录的本地回环分配从约 361 MB/GB 降至 15.7–20.3 MB/GB，而 AEAD 中位吞吐没有提升（因此不声明吞吐或 CPU 优势），双语 [LUC/1 公平测量预案](luc1-fair-measurement.md)仅为计划、尚未执行。见 [UdpCarrier README](../../src/Lingran.UdpCarrier/README.md)。

## Windows TUN

旧版 Windows TUN 是 `run` 的显式前台模式，不是默认客户端功能。它只通过与代理相同的策略和选中出口承载数字 IPv4 TCP；IPv6、UDP（含 DNS）、ICMP、分片和受保护目的地会被丢弃或拒绝。它需要 Windows、Wintun 0.14.1、提权终端、`tun` 配置，以及显式 `--tun-adapter` / `--tun-state-dir` 参数（可选 `--tun-create`、`--tun-wintun-dll`）。普通 `run` 和 `check-config` 会拒绝已配置的 `tun` 段。所有自动化 TUN 测试使用注入替身；没有验证真实 Wintun 或真实路由变更。它与下文的 QUIC-L3/1 路径相互独立。见 [Windows TUN 显式启用](windows-tun.md)。

## QUIC-L3/1 显式启用

QUIC-L3/1 是独立、显式启用的原始 IP 主机路径，默认关闭。配置 `l3` 的客户端必须带 `--l3 --l3-state-dir <dir>`，并且不会改变现有代理载体。它使用 TLS 1.3、ALPN `ts1-quic-l3/1`、TS1Q bearer 准入、带租约的 QUIC DATAGRAM 原始 IP 传输，以及内核处理的 IPv4/IPv6 转发。Linux 和 macOS 14+ 内核网关处理 NAT 与 ICMP/ICMPv6 错误。ServerHost 还组合 Windows WinDivert Model R2 网关：运行在签名 WinDivert 驱动之上的有界 C# 引擎（操作者提供 WinDivert 2.2.2；不是 WFP 内核 NAT；引擎自身不合成 ICMP；发布/LGPL 批准待定）。共享 QUIC-L3 服务端会对超租约 MTU 的下行包合成面向发送方的 IPv4 Fragmentation Needed / IPv6 Packet Too Big 信号并经网关 TUN 注入；只有该精确 related PMTU 错误会被 Linux nftables、macOS PF 与 WinDivert forward ICMP 错误策略放行，不会在仅 TCP/UDP 规则上放开其他 ICMP 错误。服务端 `l3` 与 `quicStream` 互斥，`--tls12-compatibility` 与 `l3` 一起会被拒绝。

Linux、Windows 和 macOS 都有客户端地址/路由后端。证据因平台而异：Linux 客户端全路径 E2E 门禁在已审查的提交 `0b99e044` 上于 2026-12-30 通过（真实 TUN + `L3TunHost` + QUIC + 内核网关 + TCP/UDP/ICMP 目标，包括干净的 `StopAsync` 回滚、journal `RolledBack` 和 265 条记录）；Windows Wintun 和 macOS utun 后端通过了真实地址/路由门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（提交 `afe19e14`）通过双栈 IPv4/IPv6 套接字级 E2E；Windows WinDivert 服务端网关在 CI `52957182717`（提交 `10541758`）通过配合 WSL2 Linux 客户端的真实双栈主机路径门禁。macOS 网关支持双栈，并针对 XNU 丢弃错误 BUG 实现了有界的 C# IPv4 Fragmentation Needed 回退（真实门禁运行 `52879994546`；macOS 服务端网关加 MsQuic 客户端会话原始数据包切片在运行 `52956904443` 通过）。在单台 macOS 主机上路由的 `L3TunHost` 客户端加网关 E2E 仍受单一 XNU FIB 阻塞，LaunchDaemon 打包/签名尚未验证。Windows 客户端到 Windows WinDivert 服务端同拓扑路径以及 Windows/macOS 全隧道路由仍未验证。已记录的本地 MTU 协商修复：服务端在请求 MTU 不高于自身配置 `mtu` 时精确按被接受的请求值 OFFER（更高请求以 `0x1204` 拒绝），客户端在 `beforeConfirm` 前拒绝过大的 OFFER；网关 TUN MTU 仍为服务端配置值，从服务端 TUN 读取的过大包仍被丢弃且不合成 PTB。完整配置与证据见 [QUIC-L3/1 主机显式启用](l3-host.md)。

## Desktop 预览

`Lingran.Desktop` 是未签名的 Avalonia 开发者预览（也包含在便携归档中，归档 smoke 不启动 GUI），与 `Desktop.Runtime` 共享运行时。它默认使用 `legacyV0`，仅 TCP 出口，DATAGRAM 禁用；也支持显式启用的 `quicStream.profile: http3Exit`（可选仅客户端 `lookProfile: u2Look`），仍然仅 TCP 出口且 DATAGRAM 禁用。QUIC-FEC/1 未接入 Desktop。它不提供 TUN、系统代理控制、Fake-IP、局域网共享、L3 或持久化。Fluent 2 修订新增共享命令栏、运行时活动日志（最近 200 条脱敏条目）、快照诊断、能力边界与经校验的运行时加载选项；已记录的本地检查为 Release 下 Desktop.Tests 95 项通过，Desktop Release 构建 0 警告/0 错误。CUA 原生窗口走查在委派环境中因审批超时/应用审批不可用而受阻，原生验收仍待完成，较早的渲染/走查不能作为这些界面的证据；UI 不测量流量或延迟。见 [Desktop README](../../src/Lingran.Desktop/README.md)。可从便携归档按 bundle README 启动，或在源码目录运行 `dotnet run --project src/Lingran.Desktop`。

## 系统代理

在客户端配置中设置 `systemProxy.enabled: true`，并按次传入同意参数：`--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <existing-absolute-directory>`。macOS 还需要 `--system-proxy-service <name>`。`systemProxy.enabled: false` 时提供同意参数会被拒绝。正常退出会恢复先前的代理设置。如果运行被中断，journal 会阻止新启动，直到使用相同同意和 app-data 参数运行 `lingran system-proxy-recover`；`lingran system-proxy-restore` 执行显式恢复。变更绝不会隐式发生。本代码树尚未验证真实操作系统代理变更。L3 与 `systemProxy.enabled` 冲突。

## Linux 网络调优

仅 Linux，绝不会由 `run` 或 `check-config` 自动调用：

```bash
lingran network-tuning status
sudo lingran network-tuning apply --consent [--persist]
sudo lingran network-tuning restore --consent
```

`apply` 和 `restore` 需要有效 root 和 `--consent`。`apply` 只能提高 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 的最大值，上限 32 MiB，并保留最小值和默认值。它绝不读写 `net.core.*`。该变更对当前 Linux 网络命名空间是主机全局的，影响所有 TCP 套接字，而不只是 Lingran。`--persist` 安装 `/etc/sysctl.d/90-lingran-tcp-autotune.conf`；journal 位于 `/var/lib/lingran/tcp-autotune/journal.json`。没有自动恢复。测试只使用假文件系统。

---

[English](../en/protocols.md) | **简体中文** · [文档索引](index.md)
