# 协议与模式

**简体中文** | [English](../en/protocols.md) · [文档索引](index.md)

Lingran 只有一个默认 UDP 载体 **StreamCore** 和一个 TCP 回退 **TLS-TCP**。`tlsTcp` 直接选择 TLS-TCP，`http3Exit` 启用 HTTP/3 cover 配置，`quicStream.fastTcpRaw` 启用 raw FastTCP 载体，`l3` 配置段启用原始 IP 的 QUIC-L3 隧道。默认配置中只有 StreamCore 与 TLS-TCP 生效。

## 一览

| 模式 / profile | ALPN | 传输 | 出口 | 可用性 |
| :--- | :--- | :--- | :--- | :--- |
| **StreamCore**（`streamCore`，默认） | `h3` | UDP + TLS 1.3，每个 TCP 流一个会话，每个 UDP 关联一个 TLS/StreamCore 准入控制会话 | TCP + 原生 UDP | 默认 UDP 载体；默认启用同端口 TLS-TCP 回退 |
| **TLS-TCP**（`tlsTcp` 或默认回退） | `h2` | 真实 TCP + TLS 1.3 多路复用 | 仅 TCP | 自动回退与直接纯 TCP 选项 |
| **HTTP/3 cover**（`http3Exit`） | `h3` 配合 cover 监听器 | UDP HTTP/3 加 TCP HTTP/1.1+HTTP/2 cover | 仅 TCP | 两端显式 opt-in |
| **FastTCP raw**（`quicStream.fastTcpRaw`） | raw FastTCP 载体内的 TLS 1.3 + admission | 基于 Linux TUN 或 WinDivert 的原始 IP 包，加 Kestrel bootstrap/cover | 仅 TCP | 显式 opt-in，默认关闭 |
| **QUIC-L3**（`l3` 配置段） | `h3` | 基于 TUN 的 QUIC DATAGRAM | IPv4/IPv6 原始 IP | CLI 与 ServerHost 显式 opt-in |

## StreamCore 与 TLS-TCP 回退

客户端与服务端的 `quicStream.profile` 默认都是 `streamCore`；在 `streamCore` 下省略或为 null 的 `tcpFallback` 表示 `true`。服务端为 StreamCore 绑定共享 UDP 监听器，并在启用回退时，在**同一绑定 IP 与数值端口**上启动 TLS-TCP 监听器。因此 TCP 与 UDP 共存于该端口；公开 HTTPS cover 监听器仍需使用自己的端口，详见[服务器配置](server.md)。

StreamCore 使用 TLS 1.3 与标准 ALPN `h3`，在 TLS 内执行 StreamCore bearer 准入，按远端端点与会话 ID 严格解复用，带 StreamCore cookie 握手，每个 TCP 出口流对应一个 TLS/StreamCore 会话。出口随后执行数值允许列表与 TcpExit 连接器。TLS 后端可选 `auto`（默认）、`platform` 或 `portable`；只有 `streamCore` 接受非 auto 设置。调用方必须提供 PEM 信任根，证书主机名校验严格。不支持 0-RTT、QUIC DATAGRAM 或 StreamCore 可靠流内多路复用。

**原生 UDP 出口。** 当 StreamCore 是活跃载体时提供 SOCKS5 UDP ASSOCIATE。关联建立与生命周期使用独立的 TLS 1.3 + StreamCore 准入认证控制会话；在该 TLS 会话内返回随机关联 ID 与两个独立的 AES-256-GCM 密钥。用户载荷作为不可靠、无序的原生数据报（魔数 `LRUD`）直接在共享 UDP 监听器上传输，每个数据包的认证头覆盖方向、关联 ID、计数与长度，并带 64 包重放窗口。出口仅在本地授权并创建上游 socket 后，才把客户端数据端点绑定到首个通过认证的数据报，随后将载荷转发到针对已授权数值目标的已连接 UDP socket。不增加重传、排序或队头阻塞。单个数据报最多携带 65468 字节载荷（线上 65507 字节）；不做 IP 分片，超出即丢弃。出口对 UDP 应用已配置的数值允许列表且从不解析域名；域名目标仅在客户端通过自定义 DNS 解析，SOCKS5 UDP 响应头保留原始域名。服务端限制包括单关联空闲超时、有界排队数据报、单关联包速率以及全局/单 IP 关联上限；认证失败从不绑定或转发。

默认协商 wire v3：会话先通过 v2 帧宣告 v3 能力，双方都宣告后发送方向切换到带 8 字节派生会话标签的 27 字节紧凑头；仅支持 v2 的对端保留 40 字节头。`ProtocolConfig.SymbolBytes` 默认 1412，共享批量接收（`EnableSharedBatchReceive`）默认启用。

启动时客户端会执行真实的 UDP 就绪探测。如果 UDP 无法启动、无法握手或停止承载流量，有界指数退避探测与熔断器会把 UDP 主路径标记为不可用，并让**新流**改走 TLS-TCP。已有流不迁移、不重放；Open 失败不会在另一载体上重试。后台探测只影响后续流，`tcpFallback: false` 可关闭回退。活跃载体从 StreamCore 切换走会关闭已有 UDP 关联，并在 StreamCore 恢复为活跃载体前于 TLS-TCP 上对 UDP ASSOCIATE 失败关闭。

StreamCore 通过 `--streamcore-rate-control`（或配置）提供 `fate`（默认）、`brutal` 与 `bbr` 三种速率控制，`--streamcore-rate-mbps` 仅对 `brutal` 有效。Linux 构建在共享 UDP 路径上使用 `recvmmsg`/`sendmmsg`，并可在客户端自有 socket 与服务端共享监听器上显式启用 `UDP_SEGMENT`（GSO）/`UDP_GRO` offload（`--streamcore-udp-offload`，默认关闭）；非 Linux 或探测失败时回退到托管路径。

## TLS 1.3 与 TLS-TCP

TLS-TCP 是在真实 TCP 连接上使用 TLS 1.3 的载体，强制使用标准 HTTPS ALPN `h2`，并在 TLS 内执行 StreamCore bearer 准入。它以 10 字节帧、最大 64 KiB 数据帧、按流信用窗口（默认 4 MiB）、半关闭支持与内核 TCP 拥塞控制来多路复用 TCP 出口流。`tlsTcp` 直接选择 TLS-TCP；`tcpFallback=false` 禁用自动回退监听器。

`Lingran.TlsPortable` 是在平台 TLS 1.3 不可用时便携与 Desktop 路径使用的纯 C# TLS 1.3 流后端。它支持 AES-GCM 与 ChaCha20-Poly1305，强制精确 ALPN，仅接受显式自定义信任根，不支持 0-RTT、PSK、ticket、会话恢复、客户端证书、CRL、OCSP 或 CT。服务端私钥必须可导出。它的吞吐可能低于原生 TLS，CPU 占用可能更高。

## HTTP/3 cover 配置

`quicStream.profile: http3Exit` 必须在两端同时设置，且必须匹配公开的 cover 监听器/端口。服务端在 TCP 上提供 HTTP/1.1 与 HTTP/2，在 UDP 上提供 HTTP/3；出口流仅支持 TCP。不支持 WebTransport、0-RTT、HTTP/3 DATAGRAM 或 HTTP/2 回退。使用 `http3Exit` 的客户端可设置 `lookProfile: u2Look` 以选择托管的 QuicLook 客户端栈；服务端鉴权与配置不变。u2Look 仅支持 CUBIC，并拒绝冲突的窗口/缓冲/数据报调优。它是外观选项，不是速度保证，且可能比原生 MsQuic 更慢。

## FastTCP raw 载体

Raw FastTCP 是 `quicStream.fastTcpRaw` 下的显式 opt-in，默认关闭。它不是 `quicStream.profile`。客户端需配置 `fastTcpRaw` 块，包含独立的 `serverPort` 与准入密钥环境变量；服务端使用 `--fasttcp-raw-port`（或 `fastTcpRaw.Port`）。在 `fastTcpFallback: true` 且启用 `tcpFallback` 时，新流使用三级链 StreamCore → FastTCP → TLS-TCP；`fastTcpFallback: false` 关闭中间层。未启用 `fastTcpFallback` 时，raw-only 模式要求 `tcpFallback: false`。

FastTCP 需要 Linux TUN 与 CAP_NET_ADMIN，或 Windows 上的 WinDivert 2.2.2 驱动（Windows x64 归档已随包提供，可用显式目录覆盖）。`protocolProfile: lossyWan`（服务端 `--fasttcp-raw-protocol-profile lossy-wan`）是进一步的两端 opt-in，选择 BBR 与弱网调优配置。

## QUIC-L3 原始 IP 隧道

QUIC-L3 独立于 `quicStream`：配置 `l3` 段并通过 `--l3 --l3-state-dir` 运行。它使用标准 ALPN `h3`、严格的 TLS 1.3 MsQuic 会话、StreamCore admission 准入、动态租约、TUN 捕获以及内核处理的转发/NAT/ICMP。客户端支持 Linux、Windows 与 macOS；网关支持 Linux、macOS 14+ 与 Windows（WinDivert Model R2）。见 [L3 宿主](l3-host.md)。

## ALPN 与主动探测

TLS-TCP（包括 StreamCore 回退）宣告并要求标准 HTTPS ALPN `h2`；UDP 上的 StreamCore 与 QUIC-L3 宣告并要求标准 HTTP/3 ALPN `h3`。服务端只接受这些值，因此仍提供旧项目专用 ALPN 的对端会在 TLS 握手阶段失败。标准 ALPN 并不等于完整伪装：StreamCore 与 TLS-TCP 仍使用独立端口而非公开 HTTPS cover 监听器，TLS 握手在 StreamCore bearer 准入之前完成，TCP 监听器不实现 HTTP/2，StreamCore 是承载 TLS 的 UDP 载体而非 QUIC，QUIC-L3 承载原始 IP 而非 HTTP/3 请求。针对这些独立端口的主动探测仍可区分该服务。

## 传输限制

- StreamCore 承载 TCP 出口与原生 UDP 数据报；TLS-TCP、http3Exit 与 FastTCP raw 仅支持 TCP 出口，并对 SOCKS5 UDP ASSOCIATE 失败关闭（从不经 TCP 承载 UDP）。QUIC-L3 在其独立显式模式中承载 IPv4/IPv6 原始 IP。
- 没有直连回退、开放中继、出口侧 DNS 解析、QUIC DATAGRAM 出口、0-RTT、HTTP/2 回退或 WebTransport。流量与速度计数仅覆盖经桌面运行时回环入口转发的 TCP 载荷（见[桌面流量统计](client.md#桌面流量统计)）；CLI、TUN、L3 与移动端宿主不报告这些计数。
- FastTCP raw、Windows TUN、Linux GSO/GRO 与 L3 需要显式配置，并在所述场景下需要提升权限；Windows x64 归档已随包提供所需的 Wintun 与 WinDivert 驱动，Linux 功能依赖操作系统能力。
