# 协议与模式

**简体中文** | [English](../en/protocols.md) · [文档索引](index.md)

Lingran 有三种高速承载：**StreamCore**、**FastTCP raw** 与 **TLS-TCP**。三者都端到端承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。默认单节点配置按 **StreamCore → FastTCP raw → TLS-TCP** 排序：StreamCore 是 UDP 主承载，FastTCP raw 是使用独立端口的中间层，TLS-TCP 是同端口、为新流准备的回落。`tlsTcp` 直接选择 TLS-TCP，`fastTcpFallback: false` 或 `tcpFallback: false` 移除可选层。通过 TUN 或移动端 VPN 捕获流量是这些承载之上的一层，不是第四种承载；见 [TUN 与 VPN](tun.md)。

## 一览

| 模式或层级 | 线上传输 | TCP、UDP 与 ICMP 路径 | 可用性 |
| :--- | :--- | :--- | :--- |
| **StreamCore**（`streamCore`，默认） | UDP + TLS 1.3，ALPN `h3` | 每个 TCP 流使用一个 StreamCore/TLS 会话；UDP 关联与 ICMPv4/ICMPv6 echo 使用共享 UDP 监听器上经过认证的加密不可靠数据报 | 默认主承载；单节点默认启用 FastTCP raw 与同端口 TLS-TCP 回退 |
| **FastTCP raw**（`quicStream.fastTcpRaw`） | 经 Linux TUN 或 Windows WinDivert 的原始 IP 包；Kestrel 引导/cover | UDP 与 ICMP echo 使用原生外观数据报，与可靠 TCP 流分开 | 准入密钥与 raw 设备可用时的默认中间层；否则警告并跳过 |
| **TLS-TCP**（`tlsTcp` 或默认回退） | 真实 TCP + TLS 1.3，ALPN `h2` | 多路复用 TCP 流；每个 UDP 关联在 TLS-TCP 流内使用有界 FIFO 消息流；ICMP echo 在单个流内串行传输 | 自动回退与直连配置；比原生数据报慢，但只要 TCP 可用即可用 |
| **TUN 或 VPN 捕获**（不是承载） | 平台 TUN 设备或移动端 VPN API | TCP 由用户态 TCP 栈处理；UDP 与 ICMP echo 经同一策略与活跃承载 | CLI 与桌面端支持全局或分流；Android 与 iOS 支持全局隧道 |

## StreamCore、FastTCP raw 与 TLS-TCP 回退

`quicStream.profile` 接受 `streamCore`（默认）或 `tlsTcp`。在 `streamCore` 上，省略 `tcpFallback` 表示 `true`，服务器在**相同绑定 IP 与数值端口**上同时绑定共享 UDP 监听器与 TLS-TCP 监听器。FastTCP raw 不是 profile：单节点省略 raw 字段时，它在 TCP `quicStream.port + 1` 上自动启用（例如 8443 → 8444）。省略 `fastTcpFallback` 时，只要 TLS-TCP 回退启用，就启用该中间层。`fastTcpFallback: false` 保留两层 StreamCore → TLS-TCP 链；`tcpFallback: false` 移除 TLS-TCP。带有 raw 配置块、`tcpFallback: false` 且没有 `fastTcpFallback` 时，是显式 raw-only 模式，raw 不可用时失败关闭。

客户端按最优优先尝试各层，仅当所有更优层不可用或失效时才使用较低层。后台恢复探测只会把新流切回已恢复的层。已有 TCP、UDP 与 ICMP 流仍归打开它们的承载所有，承载失效时这些流失败；不迁移、不重放、不逐包切换。所有配置层都不可用时，新流失败关闭，没有直连路径。默认链缺少 FastTCP raw 前置条件时会产生警告（`cli.fasttcp_raw_skipped` 或 `desktop_runtime.fasttcp_raw_skipped`），流量继续经 StreamCore → TLS-TCP，证书、域名与令牌校验不会放松。活跃承载切换离开持有 UDP/ICMP 流的承载时，这些关联会被关闭，不会交给新承载。

## StreamCore

StreamCore 使用 TLS 1.3 与标准 ALPN `h3`，在 TLS 内执行 StreamCore admission，按远端端点/会话 id 严格解复用，使用 cookie 握手，每个 TCP 出口流一个 TLS/StreamCore 会话。出口执行数值允许列表与 TCP 连接器。TLS 后端选择为 `auto`（默认）、`platform` 或 `portable`；只有 `streamCore` 接受非 auto 值。调用方必须提供 PEM 信任根，并严格校验证书主机名。没有 0-RTT，StreamCore 可靠流上也不多路复用流。

**原生 UDP 与 ICMP 路径。** UDP 关联的建立与生命周期使用独立的、经过认证的 TLS 1.3 + StreamCore admission 控制会话。该 TLS 会话内返回随机关联 id 与两个独立的 AES-256-GCM 密钥。用户载荷随后以不可靠、无序的原生 `LRUD` 数据报直接在共享 UDP 监听器上传输，每包认证头覆盖方向、关联 id、计数器与长度，并带 64 包重放窗口。ICMPv4/ICMPv6 echo 使用无端口的 kind=3 控制打开，在各自经过认证的 StreamCore 会话与加密 `LRUD` 数据报上传输；它不是 TCP 流，也不携带目标端口。不添加重传、排序或队头阻塞。单个数据报最多携带 65468 字节载荷（线上 65507 字节）；没有 IP 分片，超大数据报会被丢弃。

出口按数值允许列表授权每个 UDP 目标，并先创建上游套接字，再把客户端数据端点绑定到首个经过认证的数据报。它从不解析域名；域名目标只在客户端通过自定义 DNS 解析，SOCKS5 UDP 回复头保留原始域名。服务器限制包括每关联空闲超时、有界数据报队列、每关联包速率以及全局/每 IP 关联上限；认证失败绝不绑定或转发。ICMP echo 在数值目标位于已配置允许列表 CIDR 内时获准，要求在 echo 超时内收到回复，并受并发关联上限约束。

StreamCore 通过 `--streamcore-rate-control`（或配置）提供速率控制模式 `fate`（默认）、`brutal` 与 `bbr`，`--streamcore-rate-mbps` 仅对 `brutal` 有效。Linux 构建在客户端自有套接字与服务器共享监听器上提供共享 UDP `recvmmsg`/`sendmmsg` 快路径，以及可选启用的 `UDP_SEGMENT`（GSO）/`UDP_GRO` offload（`--streamcore-udp-offload`，默认关闭）；非 Linux 或探测失败时回退到托管路径。

## TLS 1.3 与 TLS-TCP

TLS-TCP 是真实 TCP 连接，使用 TLS 1.3、标准 HTTPS ALPN `h2`，并在 TLS 内执行 StreamCore admission。它使用 10 字节帧、最大 64 KiB 数据帧、按流信用窗口（默认 4 MiB）、半关闭支持与内核 TCP 拥塞控制来多路复用 TCP 出口流。`tlsTcp` 直接选择它；`streamCore` 配置上的 `tcpFallback: false` 关闭自动回退监听器。Linux 上默认后端优先原生 OpenSSL 3 并请求 kTLS，原生 OpenSSL 不可用时回退；`LINGRAN_TLS_TCP_TLS_BACKEND=portable|platform|openssl|auto` 覆盖选择，`LINGRAN_TLS_TCP_KTLS=0` 关闭 kTLS。

**TLS-TCP 内的 UDP 与 ICMP。** 只要 TLS 会话已连接，TLS-TCP 出口会话就提供 UDP 与 ICMP。每个 UDP 关联在一条 TLS-TCP 隧道流内作为有界 FIFO 消息流承载，使用独立写入器与读取器、有界队列并统计丢弃最旧消息。投递尽力而为，并按关联保持顺序；关联之间没有逐数据报恢复。ICMPv4/ICMPv6 echo 在单条 TLS-TCP 流内串行承载，不带请求标签，超时会关闭该流。这种 UDP-over-TLS-TCP 路径比原生数据报慢，会继承 TCP 队头阻塞与丢包行为，但在 UDP 被封锁、只有 TCP 可用时仍可使用。切换活跃承载会关闭已有 UDP 与 ICMP 关联，而不是迁移它们。

TLS-TCP 多载体自动策略默认启用，但只在存在有效且为正的 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 测量值时生效。达到或超过 300 Mbps 时选择 4 个载体（范围 2–6）、固定 24 MiB 窗口、最多 8 条流；更低值保持 1 个自适应载体。没有有效探测值时保持单载体手动默认值，因此弱链路或未测量链路不会被切到固定的高带宽调优。`LINGRAN_TLS_TCP_AUTO_HB=0` 关闭策略，`LINGRAN_TLS_TCP_CARRIERS` 显式设置载体数量。

`Lingran.TlsPortable` 是平台 TLS 1.3 不可用时便携与桌面路径使用的纯 C#、仅 TLS 1.3 的流后端。它支持 AES-GCM 与 ChaCha20-Poly1305，要求精确 ALPN，仅信任显式自定义根，不支持 0-RTT、PSK、tickets、恢复、客户端证书、CRL、OCSP 或 CT。服务器私钥必须可导出。与原生 TLS 相比，吞吐可能更低、CPU 占用更高。

## FastTCP raw 载体

FastTCP raw 是默认单节点 `streamCore` 配置的中间层，不是 `quicStream.profile`。单节点且没有 `quicStream` 配置块（或省略 raw 字段）时，两端推导出匹配的默认值：

- **端口：** 三层链使用 `quicStream.port + 1`（例如 8443 → 8444）。该端口必须不同于 StreamCore/TLS-TCP 端口及任何 cover 监听器；服务端口为 65535 时需要显式 raw 端口。客户端 `fastTcpRaw.serverPort` 与服务端 `fastTcpRaw.port` 显式覆盖时须匹配。
- **密钥：** 两端在 `LINGRAN_FASTTCP_ADMISSION_KEY` 中设置相同准入密钥（至少 16 字节，base64、base64url 或 hex）。密钥不会存入 JSON 或写入日志；`admissionKeyEnv` 在两端覆盖变量名。
- **配置：** 两端 `protocolProfile: lossyWan` 选择 BBR、100 Mbps 初始 pacing 与经验证的弱网调优。显式 `default` 选择原始调优，并须与对端一致。
- **客户端端点：** 引导基础 URI 由节点端点 authority 推导（`https://<host>:<endpoint port>/`），raw 服务器地址由端点主机或 IP 解析，本地源地址来自到 raw 端口的路由探测。显式 `coverBaseUri`、`serverAddress`、`localAddress` 与 `serverPort` 覆盖这些字段。
- **设备：** Linux 自动检测已有 TUN 接口并需要 CAP_NET_ADMIN 或 root；Windows 自动发现应用旁随包的 WinDivert 2.2.2 x64 DLL 与驱动，或使用显式 `winDivertDllPath` 与 `winDivertFilter`；Linux 接受显式 `linuxTunInterface`。Windows x64 归档包含固定文件，并在 `validateOfficialWinDivertSupply` 为 true（默认）时于加载时校验。

**原生数据报路径。** FastTCP raw 通过其原生不可靠外观数据报通道承载 UDP 与 ICMPv4/ICMPv6 echo，而不是通过可靠 TCP 流、TLS 多路复用器或隧道核心。它使用 AES-256-GCM 方向密钥、分离的控制与数据密钥和计数器，以及有界队列。数据报帧作为伪 TCP 外观载荷传输，可选 TLS record-look 掩码，因此与 TCP 流量保持相同的 raw 载体外观。出口直接在该数据报通道上打开 UDP 关联与 ICMP echo 关联，并通过相同的数值允许列表授权；没有可靠重传，也没有跨关联排序。

当 `fastTcpRaw` 省略或 `enabled` 不为 false 时，服务器为 `streamCore` 自动启用 raw 监听器，使用现有令牌存储与每次启动的 authority 在配置的真实 cover 监听器上挂载引导端点，并在 `bind` 上绑定独立的 raw TCP 端口。不分发 raw 密钥文件：每端读取配置的环境变量。`fastTcpRaw.enabled: false` 可停用。显式 `enabled: true` 与显式 raw CLI 参数保持严格，缺少前置条件时校验或启动失败。

## TUN 与 VPN 捕获层

TUN 与 VPN 捕获由三种承载共用，本身不是承载。CLI 与桌面端打开平台 TUN 设备，保护本地与中继端点，并把允许的包送入同一用户态流水线。TCP 包由进程内 TCP 终结器处理，并与回环代理流一样经过同一 `ClientHost` 策略、最新出口健康状态与选中的出口分发。UDP 包（包括发往 UDP/53 的 DNS）与 ICMPv4 echo（以及捕获 IPv6 时的 ICMPv6 echo）经同一 `ClientHost` UDP 与 ICMP 路径分发，因此使用活跃承载的原生数据报或其有界 TLS-TCP 流。流水线设置 `InterceptDns=false`，且没有直连传输：不会绕过选中的承载，承载健康也不会改变策略决定。

全局模式捕获全部 IPv4，并在 `includeIpv6` 启用时捕获 IPv6；分流模式只捕获配置的 CIDR；Android 与 iOS 始终运行全局隧道。自定义 DNS、受管系统代理、Fake-IP 与规则集存储不会与 TUN 组合。配置、保护、日志与验证状态见 [TUN 与 VPN](tun.md)。

## ALPN 与主动探测

TLS-TCP（包括 StreamCore 回退）宣告并要求标准 HTTPS ALPN `h2`；StreamCore 宣告并要求标准 HTTP/3 ALPN `h3`。服务器只接受这些值，因此提供旧项目自定义令牌的对端会 TLS 握手失败。这些标准令牌不是完整伪装：StreamCore 与 TLS-TCP 仍绑定自己的端口而不是公开 HTTPS cover 监听器，TLS 握手在 StreamCore bearer admission 之前完成，TCP 监听器不实现 HTTP/2，而且 StreamCore 是 UDP 上的 TLS，不是 HTTP/3 栈。对这些专用端口的主动探测仍可区分该服务。

## 传输限制

- 三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo，但投递语义不同：StreamCore 与 FastTCP raw 保持 UDP/ICMP 不可靠且无序；TLS-TCP 在 TLS-TCP 流内以有界、尽力而为的有序流承载它们，因此较慢。StreamCore 单个数据报最多接收 65468 字节 UDP 载荷（线上 65507 字节）；FastTCP raw 单帧受伪 TCP MTU 约束（1500 字节 MTU 下 IPv4 载荷上限 1413 字节、IPv6 1393 字节）。原生路径会丢弃更大的数据报，不做协议分片。
- 没有直连回退、开放中继、出口侧 DNS 解析、0-RTT、HTTP/2 回退或 WebTransport。已有流绝不迁移或重放；所有配置承载都不健康时，新流失败关闭。
- 服务器允许规则是数值的：TCP 与 UDP 必须同时匹配目标 CIDR 与列出的目标端口；ICMPv4/ICMPv6 echo 没有端口，要求目标地址位于已配置 CIDR 内。客户端策略规则可匹配 `tcp` 或 `udp` 传输；ICMP echo 遵循默认池与相同的保护和策略评估。
- FastTCP raw 与 `lossyWan` 是单节点三层路径的默认组成部分。raw 监听器需要 Linux TUN 加 CAP_NET_ADMIN/root，或 Windows 上随包的 WinDivert 供给（或显式路径）；不可用时默认三层路径会记录清晰警告并降级到较低层。
- 流量与速度计数只统计经桌面运行时本地回环入口的 TCP 载荷（见[桌面流量统计](client.md)）；CLI、TUN、VPN 与移动端宿主不报告这些计数。目标机器上真实 TUN/VPN 端到端流量验证仍未完成；见 [TUN 与 VPN](tun.md)。

---

**简体中文** | [English](../en/protocols.md)
