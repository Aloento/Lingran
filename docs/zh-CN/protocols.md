# 协议与模式

**简体中文** | [English](../en/protocols.md) · [文档索引](index.md)

> [!IMPORTANT]
> 当前 main `e5dfbe80`（2027-01-02）只有一个默认 UDP 载体 **StreamCoreV1** 和一个 TCP 回退 **T1/TLS-TCP**（`quicStream.tcpFallback` 默认 `true`）。`tlsTcpV1` 直接选择 T1，`http3Exit` 是显式启用的 cover。已移除的 LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0 与 thin-QUIC 配置不再被接受。最终目标是共享一个隧道核心的三级：StreamCoreV1（UDP）→ FastTCP（fake-TCP）→ T1（内核 TCP + TLS 1.3）；每个载体保留唯一容量权威，不允许上层绕过拥塞控制另铺恒定速率泵。默认配置仍为两级 StreamCoreV1 → T1；当前 main 增加显式 opt-in 的三级链（`fastTcpRaw` 配 `fastTcpFallback=true` 及独立 raw 端口；配 `tcpFallback=false` 可 raw-only），FastTCP 仍默认关闭、未通过同场淘汰线，不是合格的产品默认。对 raw 会话，`protocolProfile: lossyWan` 是进一步的两端 opt-in，使用共享 TunnelCore mux + AdaptiveFlowWindow；它与旧的直连 lossyWan 对端线协议不兼容。

## 一览

| 模式 / 配置 | ALPN | 传输 | 出口 | 状态 |
| :--- | :--- | :--- | :--- | :--- |
| **StreamCoreV1**（`streamCoreV1`，默认） | `ts1-streamcore/1` | UDP + TLS 1.3，每 TCP 流一个 StreamCore 会话 | 仅 TCP | 已接入；CLI、ServerHost 与 Desktop 运行时默认 UDP 载体 |
| **T1/TLS-TCP**（`tlsTcpV1` 或默认回退） | `ts1-tls-tcp/1` | 真实 TCP + TLS 1.3 多路复用 | 仅 TCP | 已接入；唯一回退与直接仅 TCP 选项 |
| **HTTP/3 cover**（`http3Exit`） | `h3` 与 cover 监听器 | UDP HTTP/3 加 TCP HTTP/1.1+HTTP/2 cover | 仅 TCP | 显式启用 |
| **QUIC-L3/1**（`l3` 配置段） | `ts1-quic-l3/1` | 经 TUN 的 QUIC DATAGRAM | IPv4/IPv6 原始 IP | CLI/ServerHost 显式启用 |

## StreamCoreV1 与 T1 回退

客户端与服务端的 `quicStream.profile` 默认 `streamCoreV1`；在 `streamCoreV1` 上省略或 null 的 `tcpFallback` 表示 `true`。服务端为 StreamCoreV1 绑定共享 UDP 监听器，并在启用回退时于**相同绑定 IP 与数值端口**绑定 T1 TLS 监听器。因此 TCP 与 UDP 共用该端口；公共 HTTPS cover 监听器仍需按[服务器配置](server.md)所述与端口重叠。

StreamCoreV1 使用强制 ALPN `ts1-streamcore/1` 的 TLS 1.3、位于 TLS 内的 TS1Q bearer 准入、严格远端端点/会话 ID 解复用、StreamCore cookie 握手以及每条 TCP 出口流一个 TLS/StreamCore 会话。出口随后应用既有数值允许列表与 TcpExit 连接器。TLS 后端可选 `auto`（默认）、`platform` 或 `portable`；只有 `streamCoreV1` 接受非 auto 设置。调用方必须提供 PEM 信任根，证书主机名校验严格。没有 0-RTT、DATAGRAM 出口、UDP 出口或流内 mux。

wire v3 默认协商（`ProtocolConfig.EnableWireV3 = true`）：会话先在 v2 帧中宣告 v3 能力，双方都宣告后发送方向切换到带 8 字节派生会话标签的 27 字节紧凑头；仅支持 v2 的对端继续使用 40 字节头。`ProtocolConfig.SymbolBytes` 默认 1412，共享批量接收（`EnableSharedBatchReceive`）默认开启。这些当前 main 默认值尚未由托管 CI 或门槛级 A1 运行资格认定。

客户端启动时执行真实 UDP 就绪探测。若 UDP 无法启动、握手失败或停止承载流量，有界指数恢复探测与熔断器会把 UDP 主用标记为不可用，并让**新流**走 T1。已有流不迁移、不重放；Open 失败不会在另一载体重试。后台探测只影响后续流；`tcpFallback: false` 禁用回退。T1 只接受 TCP 出口，因此回退期间 UDP ASSOCIATE 请求失败关闭。真实回退与双监听器行为由 main 的聚焦测试固定（`e54e2a35`，以及 failover 竞态修复 `1159bf3f`）。

StreamCoreV1 通过 `--streamcore-rate-control`（或配置）提供 `fate`（默认）、`brutal` 与 `bbr` 速率控制模式，`--streamcore-rate-mbps` 仅对 `brutal` 有效。Linux 构建在客户端自有 socket 与服务端共享监听器上提供共享 UDP `recvmmsg`/`sendmmsg` 快路径和可选 `UDP_SEGMENT`（GSO）/`UDP_GRO` offload（`--streamcore-udp-offload`，默认关闭）；非 Linux 或探测失败时回退托管路径。2027-01-01 A1 Linux 执行了已连接引擎路径，`BatchGsoSendmsgCalls`/`BatchGroDatagrams` 非零，16/64 Mbps 短回环样本精确；共享监听器 offload 端到端与完整安静窗口矩阵仍未验证。已记录的 A1 样本与之后分支级弱网候选都不是门槛结果；当前 main 不声明速度、公平性或抗检测通过。见 [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md)。

## TLS 1.3 流后端

`Lingran.TlsPortable` 是便携/Desktop T1 路径使用的纯 C# 仅 TLS 1.3 流后端。它支持 AES-GCM/ChaCha20-Poly1305，强制精确 ALPN，仅显式自定义根信任，不支持 0-RTT、PSK、ticket、会话恢复、客户端证书、CRL、OCSP 或 CT。服务端私钥必须可导出。其吞吐可能低于原生 TLS 且 CPU 更高；分帧、实测证据与限制见 [TLS 1.3 与 T1/TLS-TCP](tls-tcp.md)。

## HTTP/3 cover 配置

两端都必须设置 `quicStream.profile: http3Exit`，并与公共 cover 监听器/端口匹配。服务端在 TCP 提供 HTTP/1.1 与 HTTP/2，在 UDP 提供 HTTP/3；出口流仅 TCP。没有 WebTransport、0-RTT、HTTP/3 DATAGRAM 或 HTTP/2 回退。`http3Exit` 上的客户端可设 `lookProfile: u2Look` 选择托管 QuicLook 客户端外观；服务端认证与配置不变。u2Look 仅 CUBIC，并拒绝冲突的窗口/缓冲/数据报调优。它是外观选项，不是速度或抗检测资格，已记录的回环吞吐仍比原生 MsQuic 慢约 2 倍。

## QUIC-L3/1 原始 IP 隧道

QUIC-L3/1 独立于 `quicStream`：配置 `l3` 段并以 `--l3 --l3-state-dir` 运行。它使用 ALPN `ts1-quic-l3/1`、严格 TLS 1.3 MsQuic 会话、TS1Q 准入、动态租约、TUN 捕获与内核处理的转发/NAT/ICMP。客户端支持 Linux、Windows 与 macOS；网关支持 Linux、macOS 14+ 与 Windows（WinDivert Model R2）。网关为符合条件的过大完整 TUN 数据包合成有界的、面向发送方的 IPv4 Fragmentation Needed / IPv6 Packet Too Big，并在仅 TCP/UDP 策略中只放行精确 PMTU 错误。2027-01-01 的 Linux x86_64 PMTU 运行通过 IPv4/IPv6 target-probe EMSGSIZE、小包恢复与清理；TCP/UDP-only nft `related` 隔离、Windows 到 Windows 网关拓扑与 macOS full-tunnel 仍未证明。见 [L3 宿主](l3-host.md)。

## 已移除的配置

LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0 与 thin-QUIC 在 `bc0d059e` 中删除。未知或已移除的 `quicStream.profile` 字符串、旧 `legacyV0`、FEC/DATAGRAM/UDP 出口字段与旧 thin-QUIC 设置会使配置校验失败。`Lingran.QuicStreams` 与 MsQuic 仍保留在代码树中，用于显式启用的 HTTP/3 cover/u2Look 路径与 L3，而不是隐藏的默认 TCP 载体。不存在回退到已移除配置的路径；StreamCore 的内部恢复不是已移除的 QUIC-FEC/1 产品配置。

## 传输限制

- StreamCoreV1、T1 与 http3Exit 都只承载 TCP 出口；当前没有配置承载 UDP 出口流量。仅当直连出口声明 UDP 时才接受 SOCKS5 UDP ASSOCIATE，而当前都不声明，所以失败关闭。
- 无直连回退、开放中继、出口侧 DNS 解析、QUIC DATAGRAM 出口、0-RTT、HTTP/2 回退、WebTransport 或流量/速度测量。
- 不声明性能、公平性、抗检测或生产资格；见[状态与限制](status.md)。
