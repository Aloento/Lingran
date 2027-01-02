# 协议与模式

**简体中文** | [English](../en/protocols.md) · [文档索引](index.md)

Lingran 默认单节点配置使用三级链：基于 UDP 与 TLS 1.3 的 **StreamCore**、使用独立端口的 **FastTCP raw**，以及 **TLS-TCP** 回退。`tlsTcp` 直接选择 TLS-TCP，`http3Exit` 启用 HTTP/3 cover 配置，`l3` 配置段启用原始 IP 的 QUIC-L3 隧道。默认 `streamCore` 配置会为单个节点自动启用 FastTCP raw 中间层及下方两级；`fastTcpFallback: false` 跳过中间层，`tcpFallback: false` 禁用 TLS-TCP（raw-only 仍是显式遗留模式）。

> **v1 目标契约（2027-01-02 修订；当前实现尚未完全满足）：** v1 只保留 **StreamCore、FastTCP raw、TLS-TCP** 三个高速承载；每个承载都必须正确且高速地承载 **TCP、UDP 与 PING（IPv4/IPv6 ICMP）**，并复用现有 FEC/HARQ、公平拥塞控制、窗口、批处理与 L3/PMTU/TUN 能力，不接受慢速通道。所有客户端（Windows/Linux/macOS 的 CLI 与桌面、Android/iOS）都必须具备完整的 **TUN 全局 VPN** 模式，正确且高速转发 TCP/UDP/PING；三个承载 × 三种流量的全部组合都必须保持高抗检测性。**QUIC-L3 不再是独立第四数据承载**，其 L3 能力将并入三承载共享的统一 L3/TUN 层；**`http3Exit` 与 `u2Look` 也不属于 v1 产品出口/外观档，将从配置、CLI、UI、数据面与文档中移除**。只保留不承载隧道流量的真实 HTTPS/TLS cover 前门响应逻辑，作为三个高速承载共享的抗检测前门。本文下文中的“仅 TCP”“显式 opt-in”“平台限制”等只描述当前实现差距，不构成 v1 可接受终态。

## 一览

| 模式 / profile | ALPN | 传输 | 出口 | 可用性 |
| :--- | :--- | :--- | :--- | :--- |
| **StreamCore**（`streamCore`，默认） | `h3` | UDP + TLS 1.3，每个 TCP 流一个会话，每个 UDP 关联一个 TLS/StreamCore admission 控制会话 | TCP + 原生 UDP | 默认 UDP 主路径；单节点默认启用 FastTCP raw 中间层与同端口 TLS-TCP 回退 |
| **TLS-TCP**（`tlsTcp` 或默认回退） | `h2` | 真实 TCP + TLS 1.3 多路复用 | 仅 TCP | 自动回退与直接纯 TCP 选项；Linux 可用时优先原生 OpenSSL 3 与 kTLS |
| **HTTP/3 cover**（`http3Exit`） | `h3` 配合 cover 监听器 | UDP HTTP/3 加 TCP HTTP/1.1+HTTP/2 cover | 仅 TCP | 两端显式 opt-in |
| **FastTCP raw**（`quicStream.fastTcpRaw`） | raw FastTCP 载体内的 TLS 1.3 + StreamCore admission | 基于 Linux TUN 或 WinDivert 的原始 IP 包，加 Kestrel bootstrap/cover | 仅 TCP | 单个 StreamCore 节点的默认中间层，要求共享密钥与 raw 设备可用；否则警告并跳过 |
| **QUIC-L3**（`l3` 配置段） | `h3` | 基于 TUN 的 QUIC DATAGRAM | IPv4/IPv6 原始 IP | CLI 与 ServerHost 显式 opt-in |

## StreamCore、FastTCP raw 与 TLS-TCP 回退

客户端与服务端的 `quicStream.profile` 默认都是 `streamCore`；在 `streamCore` 下省略或为 null 的 `tcpFallback` 表示 `true`。服务端为 StreamCore 绑定共享 UDP 监听器，并在启用回退时，在**同一绑定 IP 与数值端口**上启动 TLS-TCP 监听器。因此 TCP 与 UDP 共存于该端口；公开 HTTPS cover 监听器仍需使用自己的端口，详见[服务器配置](server.md)。FastTCP raw 默认使用下一个 TCP 端口，见下文。

StreamCore 使用 TLS 1.3 与标准 ALPN `h3`，在 TLS 内执行 StreamCore 准入，按远端端点与会话 ID 严格解复用，带 StreamCore cookie 握手，每个 TCP 出口流对应一个 TLS/StreamCore 会话。出口随后执行数值允许列表与 TcpExit 连接器。TLS 后端可选 `auto`（默认）、`platform` 或 `portable`；只有 `streamCore` 接受非 auto 设置。调用方必须提供 PEM 信任根，证书主机名校验严格。不支持 0-RTT、QUIC DATAGRAM 或 StreamCore 可靠流内多路复用。

**原生 UDP 出口。** 当 StreamCore 是活跃载体时提供 SOCKS5 UDP ASSOCIATE。关联建立与生命周期使用独立的 TLS 1.3 + StreamCore 准入认证控制会话；在该 TLS 会话内返回随机关联 ID 与两个独立的 AES-256-GCM 密钥。用户载荷作为不可靠、无序的原生数据报（魔数 `LRUD`）直接在共享 UDP 监听器上传输，每个数据包的认证头覆盖方向、关联 ID、计数与长度，并带 64 包重放窗口。出口仅在本地授权并创建上游 socket 后，才把客户端数据端点绑定到首个通过认证的数据报，随后将载荷转发到针对已授权数值目标的已连接 UDP socket。不增加重传、排序或队头阻塞。单个数据报最多携带 65468 字节载荷（线上 65507 字节）；不做 IP 分片，超出即丢弃。出口对 UDP 应用已配置的数值允许列表且从不解析域名；域名目标仅在客户端通过自定义 DNS 解析，SOCKS5 UDP 响应头保留原始域名。服务端限制包括单关联空闲超时、有界排队数据报、单关联包速率以及全局/单 IP 关联上限；认证失败从不绑定或转发。

默认协商 wire v3：会话先通过 v2 帧宣告 v3 能力，双方都宣告后发送方向切换到带 8 字节派生会话标签的 27 字节紧凑头；仅支持 v2 的对端保留 40 字节头。`ProtocolConfig.SymbolBytes` 默认 1412，共享批量接收（`EnableSharedBatchReceive`）默认启用。

启动时客户端会执行真实的 UDP 就绪探测。如果 UDP 无法启动、无法握手或停止承载流量，有界指数退避探测与熔断器会把 UDP 主路径标记为不可用，并让**新流**改走 TLS-TCP。已有流不迁移、不重放；Open 失败不会在另一载体上重试。后台探测只影响后续流，`tcpFallback: false` 可关闭回退。活跃载体从 StreamCore 切换走会关闭已有 UDP 关联，并在 StreamCore 恢复为活跃载体前于 TLS-TCP 上对 UDP ASSOCIATE 失败关闭。

StreamCore 通过 `--streamcore-rate-control`（或配置）提供 `fate`（默认）、`brutal` 与 `bbr` 三种速率控制，`--streamcore-rate-mbps` 仅对 `brutal` 有效。Linux 构建在共享 UDP 路径上使用 `recvmmsg`/`sendmmsg`，并可在客户端自有 socket 与服务端共享监听器上显式启用 `UDP_SEGMENT`（GSO）/`UDP_GRO` offload（`--streamcore-udp-offload`，默认关闭）；非 Linux 或探测失败时回退到托管路径。

## TLS 1.3 与 TLS-TCP

TLS-TCP 是在真实 TCP 连接上使用 TLS 1.3 的载体，强制标准 HTTPS ALPN `h2`，并在 TLS 内执行 StreamCore 准入。它以 10 字节帧、最大 64 KiB 数据帧、按流信用窗口（默认 4 MiB）、半关闭支持与内核 TCP 拥塞控制来多路复用 TCP 出口流。`tlsTcp` 直接选择 TLS-TCP；`tcpFallback=false` 禁用自动回退监听器。Linux 上默认优先原生 OpenSSL 3 并请求 kTLS，原生 OpenSSL 不可用时回退；`LINGRAN_TLS_TCP_TLS_BACKEND=portable|platform|openssl|auto` 可覆盖选择，`LINGRAN_TLS_TCP_KTLS=0` 可关闭 kTLS。

TLS-TCP 多载体自动策略默认启用，但只在存在有效的正数 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 测量值时才生效：大于等于 300 Mbps 时选择 4 个载体（范围 2–6）、固定 24 MiB 窗口与最多 8 条流；更低的值保持 1 个自适应载体。没有有效探测值时保持单载体手动默认值，因此弱链路或未测量链路不会被推入固定高带宽调优。`LINGRAN_TLS_TCP_AUTO_HB=0` 禁用该策略，`LINGRAN_TLS_TCP_CARRIERS` 可显式设置载体数量。

`Lingran.TlsPortable` 是在平台 TLS 1.3 不可用时便携与 Desktop 路径使用的纯 C# TLS 1.3 流后端。它支持 AES-GCM 与 ChaCha20-Poly1305，强制精确 ALPN，仅接受显式自定义信任根，不支持 0-RTT、PSK、ticket、会话恢复、客户端证书、CRL、OCSP 或 CT。服务端私钥必须可导出。它的吞吐可能低于原生 TLS，CPU 占用可能更高。

## HTTP/3 cover 配置

`quicStream.profile: http3Exit` 必须在两端同时设置，且必须匹配公开的 cover 监听器/端口。服务端在 TCP 上提供 HTTP/1.1 与 HTTP/2，在 UDP 上提供 HTTP/3；出口流仅支持 TCP。不支持 WebTransport、0-RTT、HTTP/3 DATAGRAM 或 HTTP/2 回退。使用 `http3Exit` 的客户端可设置 `lookProfile: u2Look` 以选择托管的 QuicLook 客户端栈；服务端鉴权与配置不变。u2Look 仅支持 CUBIC，并拒绝冲突的窗口/缓冲/数据报调优。它是外观选项，不是速度保证，且可能比原生 MsQuic 更慢。

## FastTCP raw 载体

FastTCP raw 不是 `quicStream.profile`，而是默认单节点 `streamCore` 配置的中间层。单个节点且没有 `quicStream` 块（或 raw 字段省略）时，两端自动推导一致的默认值：

- **端口：** 三级链默认使用 `quicStream.port + 1`（例如 8443 → 8444）。该端口必须不同于 StreamCore/TLS-TCP 端口及任何 cover 监听器；服务端口为 65535 时必须显式设置 raw 端口。未设置 `serverPort` 的显式 raw-only 遗留配置继续使用节点端点端口。
- **密钥：** 两端在 `LINGRAN_FASTTCP_ADMISSION_KEY` 中设置同一个准入密钥（至少 16 字节，支持 base64、base64url 或 hex）。密钥绝不写入 JSON 或日志；`admissionKeyEnv` 可在两端分别覆盖变量名。
- **配置：** 两端默认 `protocolProfile: lossyWan`，选择 BBR、100 Mbps 初始 pacing 与已验证的弱网调优。显式 `default` 选择原始调优，且必须与对端一致。
- **客户端端点：** bootstrap 基础 URI 由节点端点的 authority 推导（`https://<host>:<endpoint port>/`），raw 服务器地址由端点主机或 IP 解析，本地源地址由到 raw 端口的路径探测得到。显式 `coverBaseUri`、`serverAddress`、`localAddress` 与 `serverPort` 可覆盖这些字段。
- **设备：** Linux 自动检测已有 TUN 接口，需要 CAP_NET_ADMIN 或 root；Windows 自动在应用旁发现随包的 WinDivert 2.2.2 x64 DLL 与驱动，也可显式设置 `winDivertDllPath` 与 `winDivertFilter`；Linux 可显式设置 `linuxTunInterface`。Windows x64 归档包含固定版本文件并在加载时校验。

服务端在 `streamCore` 下省略 `fastTcpRaw` 或未将 `enabled` 设为 false 时自动启用 raw 监听器，使用现有令牌存储与每次启动生成的临时授权在真实 cover 监听器上挂载 bootstrap 端点，并在 `bind` 上绑定独立的 raw TCP 端口。不需要分发 raw 密钥文件：两端只从配置的环境变量读取。`fastTcpRaw.enabled: false` 显式关闭；显式 `enabled: true` 与显式 raw CLI 参数保持严格，缺少前置条件时校验或启动失败。

QUIC-L3 独立于 `quicStream`：配置 `l3` 段并通过 `--l3 --l3-state-dir` 运行。它使用标准 ALPN `h3`、严格的 TLS 1.3 MsQuic 会话、StreamCore admission 准入、动态租约、TUN 捕获以及内核处理的转发/NAT/ICMP。客户端支持 Linux、Windows 与 macOS；网关支持 Linux、macOS 14+ 与 Windows（WinDivert Model R2）。见 [L3 宿主](l3-host.md)。

## ALPN 与主动探测

TLS-TCP（包括 StreamCore 回退）宣告并要求标准 HTTPS ALPN `h2`；UDP 上的 StreamCore 与 QUIC-L3 宣告并要求标准 HTTP/3 ALPN `h3`。服务端只接受这些值，因此仍提供旧项目专用 ALPN 的对端会在 TLS 握手阶段失败。标准 ALPN 并不等于完整伪装：StreamCore 与 TLS-TCP 仍使用独立端口而非公开 HTTPS cover 监听器，TLS 握手在 StreamCore bearer 准入之前完成，TCP 监听器不实现 HTTP/2，StreamCore 是承载 TLS 的 UDP 载体而非 QUIC，QUIC-L3 承载原始 IP 而非 HTTP/3 请求。针对这些独立端口的主动探测仍可区分该服务。

## 传输限制

- StreamCore 承载 TCP 出口与原生 UDP 数据报；TLS-TCP、http3Exit 与 FastTCP raw 仅支持 TCP 出口，并对 SOCKS5 UDP ASSOCIATE 失败关闭（从不经 TCP 承载 UDP）。QUIC-L3 在其独立显式模式中承载 IPv4/IPv6 原始 IP。
- 没有直连回退、开放中继、出口侧 DNS 解析、QUIC DATAGRAM 出口、0-RTT、HTTP/2 回退或 WebTransport。流量与速度计数仅覆盖经桌面运行时回环入口转发的 TCP 载荷（见[桌面流量统计](client.md#桌面流量统计)）；CLI、TUN、L3 与移动端宿主不报告这些计数。
- FastTCP raw 与 `lossyWan` 是默认单节点三级链的一部分；Windows TUN、Linux GSO/GRO、直接 TLS-TCP、L3 与 HTTP/3 cover 需要显式配置。raw 监听器需要 Linux TUN 加 CAP_NET_ADMIN/root，或 Windows 上随包的 WinDivert 供应（或显式路径）；不可用时默认三级链记录清晰警告并降级到下方层级。
