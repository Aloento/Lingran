# 安全模型

**简体中文** | [English](../en/security.md) · [文档索引](index.md)

> [!WARNING]
> **尚未进行独立安全审计。** Tsubasa-Sharp 是预发布、开发阶段软件。本页描述设计意图、当前控制与证据的局限——不是认证、保证或生产可用声明。

## 概览

Tsubasa-Sharp 把安全性看作一组明确的边界，而不是单个开关。每条边界都有定义好的职责、所有者和失败方式。反复出现的原则是**失败关闭**：没有事实不算命中，被拒绝的流不是路由，不可用的传输不会被更弱的传输替代。

| 边界 | 今天的控制 | 该控制不提供什么 |
| :--- | :--- | :--- |
| **本地应用到入口** | 默认绑定回环；LAN 需要显式来源白名单与校验器；严格的 SOCKS5 与 HTTP CONNECT 解析。 | 回环不会认证本地软件。它限制可达性，而不是本地权限。 |
| **客户端到服务器** | 经 TLS 1.3、不透明 bearer 凭据与逐请求策略决策：Desktop 与旧通道使用 HTTP/2，CLI 与服务器 `quicStream` 路径使用 QUIC-STREAM/1（ALPN `ts1-quic-stream/1`、QUIC v1、bearer 准入）。 | 不使用 0-RTT，不默认 TLS 1.2，也不隐式降级。不是账户系统，也没有 OAuth。 |
| **服务器通道到出口** | 对规范数值 CIDR 与 TCP 端口默认拒绝的授权；QUIC-STREAM/1 只授权数值 TCP 出口；旧通道有独立可选的 UDP 白名单；调用方提供的连接器。 | 不做 DNS、NAT、防火墙或自动直连回退。配置的白名单是运营决策，不是沙箱。 |
| **主机到操作系统** | 显式配置、系统代理的单次运行同意、有界并记录日志的 TUN 计划。 | 这些路径尚未端到端接通；真实操作系统变更的证据大多缺失。见平台小节。 |
| **配置与密钥** | 严格模式、具名密钥引用、脱敏序列化、仅存摘要的令牌存储。 | ACME 与身份密钥在磁盘上未加密。项目不附带密钥保护器。 |
| **诊断** | 注入式探针、显式注册、不读取密钥、尽力脱敏；桌面只运行配置派生探针。 | 诊断结果不能证明控制已强制实施、不会泄漏或连接可用。 |

## 传输与认证

- **会话安全证据。** TS1 会话安全建立在 TLS 1.3、对端认证与排除 0-RTT 之上。HTTP/2 通道要求 HTTPS 与协商 TLS 1.3，没有隐式的 TLS 1.2 回退。QUIC-STREAM/1 薄路径另行要求 QUIC v1 与 TLS 1.3，并校验非空调用方 `TrustRoots`、精确主机名与 serverAuth EKU，不做吊销检查，v0 不使用 0-RTT 或 DATAGRAM。
- **已接通的载体。** CLI 只使用基于 QUIC v1 与 TLS 1.3 的 QUIC-STREAM/1 薄 TCP 出口配置，`run` 与 `check-config --check-secrets` 必须提供 `--trust-root <file>`；没有协议选择器，也没有旧 TS1 回退。`ServerHost` 通过 `quicStream` 在 cover HTTPS 主机旁使用同一薄路径；未配置 `quicStream` 时保留旧路径，包括可选的 HTTP/2 `httpLane` TS1 通道。Desktop 尚未迁移，仍使用经 TLS 1.3 的 HTTP/2。没有实现 HTTP/3。显式选择的 `TsubasaSharp.MsQuic.Hosting` 库只额外提供从代码调用的独立原生直连 QUIC TS1 宿主路径。产品不包含其他语言的辅助进程，也不使用替代协议。
- **实验性原生 MsQuic 与宿主组合。** `TsubasaSharp.MsQuic` 是较低层载体，使用调用方持有的原生 MsQuic 连接，并要求运营者提供、获准且位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时；原生 DLL 未提交，.NET 共享运行时的旧版 2.5.12 不可接受。它承载 TS1 数据报或 `TS1_PACKET` 流帧，不是 HTTP/3 或 WebTransport。该较低层包装器本身不验证证书；调用方必须强制校验 TLS 1.3、受信任证书链、精确主机名与 serverAuth EKU。数据报负载必须适应两端协商的最大值；超出或在实时发送上限下降时失败关闭，绝不截断或回退到流。可选的 `TsubasaSharp.MsQuic.Hosting` 库通过 `MsQuicServerHost`、`MsQuicClientHostComposer` 与 `MsQuicSessionServer`，以仅流方式（`EnableDatagrams=false`）为真实 ClientHost/ServerHost/TS1 组合直连 QUIC。它要求 TLS 1.3、调用方非空 `TrustRoots`、精确主机名与 serverAuth EKU，并在任何 TS1 会话或处理器之前通过 `BearerTokenService` 认证有界的 bearer 准帧；它不在 CLI、配置、默认宿主或 Desktop 中，没有回退、证书热重载或吊销检查（`X509RevocationMode.NoCheck`）。它使用 cover 证书快照，并发会话限制为 1–1024（默认 4）。目前只记录单元测试与本机 Windows x64 回环证据；Linux、ARM64、Schannel、有损网络与生产级验证仍未验证。
- **实验性 QUIC-STREAM/1 TCP 出口配置。** `TsubasaSharp.QuicStreams` 是运行在同一运营者提供 MsQuic 2.6.5 OpenSSL 运行时之上的 QUIC-STREAM/1 薄 TCP 出口配置。它是 CLI 唯一的载体，也是 `ServerHost` 通过 `quicStream` 提供的可选路径；Desktop 尚未迁移，仍使用 HTTP/2。它不是 HTTP/3 或 WebTransport。它只提供基于 QUIC v1 与 TLS 1.3 的 ALPN `ts1-quic-stream/1`，v0 禁用 0-RTT 与 DATAGRAM，不提供 UDP 出口。TLS 1.3、非空调用方 `TrustRoots`、精确主机名与 serverAuth EKU 由同一严格校验器检查，不做吊销检查（`X509RevocationMode.NoCheck`）。客户端 0 号双向流必须是唯一一次 bearer 准入尝试，承载既有有界 `TS1Q` 帧并在任何流存在前通过 `BearerTokenService` 认证；成功为单字节 `0x00` 后跟 FIN，失败为 `0x01` 后跟连接关闭 `0x1001`（认证被拒且致命，不重试），另有 `0x1002` 容量不足、`0x1003` 协议违规、`0x1004` 服务器关闭与 `0x1005` 处理器失败。之后每条客户端双向流是一条 TCP 出口流：有界的 IPv4（9 字节）或 IPv6（21 字节）`TcpExitProtocol` 开放头先由调用方 `ITcpExitAuthorizer`（默认全部拒绝）在调用方连接器拨号前检查，随后写入两字节 `[1, TcpExitStatus]` 回复，只有成功后才转发预先流水线发送的负载。非成功回复以 FIN 与 `FLOW_OPEN_REJECTED` 结束，绝不转发负载也绝不拨号；成功之后，出口套接字或流错误会以 `EXIT_IO_ERROR` 重置该流，而不是伪装成干净的 EOF。薄配置是其接入节点上绑定的唯一传输：ALPN 拒绝（`no_application_protocol`，传输错误 `0x178`）或任何其他启动失败都会干净失败，不创建旧 TS1 载体、连接或 bearer 尝试；证书和主机名失败是致命的。服务器宣告入站双向传输流上限为 `max(66, MaxConcurrentFlowsPerConnection + 2)`（默认 64 条流时为 66，最大 256 条流时为 258），每连接活跃流限制为 64（全局默认 64）、每连接畸形开放头达到三次后以 `0x1003` 关闭连接，接收窗口为每流 16 MiB、每连接 64 MiB 且受 256 MiB 预算约束；会话数乘以连接窗口必须落在预算内，否则拒绝选项。CLI 的 `run` 与 `check-config --check-secrets` 必须提供 `--trust-root <file>`（1–64 个 PEM CA 锚点，至多 1 MiB，绝不存入配置）；没有协议选择器，也没有旧 TS1 回退。服务器端 `quicStream` 要求已存在且可读的令牌存储目录与非空的显式数值 TCP 白名单；`check-config` 只校验不绑定，`serve` 使用 `QuicStreamServerHost`（真实 cover 主机加单独 QUIC 监听器，复制 cover 证书并清理）；`quicStream` 与 `httpLane` 或 `--tls12-compatibility` 组合会被拒绝，未配置 `quicStream` 的服务器文档保留旧路径。薄路径未实现 UDP 出口与 DATAGRAM，TUN/L3 也未接入。合并后本机 Windows x64 证据：QuicStreams 45 项原生通过（11 项非门控单元用例）、CLI 110 项原生通过（包含服务器 CLI `serve` + 客户端 CLI `run` 的 SOCKS5→QUIC-STREAM/1→TCP 出口回环端到端用例）、ServerHost 145 项通过并有 11 项无关跳过、Config 332 项通过；Linux、ARM64、远程节点运行与生产级验证仍未验证，也不作吞吐或抗检测主张。
- **Bearer 凭据。** 令牌是不透明的 256 位秘密。存储只保留 SHA-256 摘要与元数据，不保存明文；以恒定时间比较，未知凭据得到统一的空 401。支持过期、轮换以及按令牌/按设备撤销。
- **重新校验。** 服务器通道周期性重新校验活动凭据（默认 1 s，可配置 50 ms 至 5 min，且不晚于过期时间）。被拒绝的令牌是通道上的致命认证失败。轮询不是即时的，阻塞中的处理器也可能推迟关闭。
- **通道准入。** `httpLane`（旧 TS1 路径，仅在未配置 `quicStream` 时可用）默认关闭。启用时需要已有令牌存储，以及默认拒绝的规范数值 CIDR 与 TCP 端口白名单。TCP 白名单不隐含 UDP：`httpLane.udpExit.allow` 是独立决定，且 `httpLane` 不能与 `quicStream` 组合。
- **QUIC-STREAM/1 准入与 CLI 信任。** `quicStream` 默认关闭。存在时，服务器要求已存在且可读的令牌存储目录、显式的数值 CIDR/TCP 端口白名单与 TLS 1.3（拒绝 `--tls12-compatibility`），并拒绝 `httpLane`；`check-config` 只校验不绑定，`serve` 在 cover 主机旁启动薄监听器。CLI 始终选择薄配置，`run` 与 `check-config --check-secrets` 必须提供显式的 `--trust-root` PEM 包（1–64 个 CERTIFICATE 锚点，至多 1 MiB，绝不存入配置），用于替换平台信任。
- **证书模式。** 默认使用真实证书链。自签名证书需要显式风险确认；TLS 1.2 兼容是本地测试的显式选项；两者都不是默认值，也不能支撑抗检测主张。使用 Schannel 的 Windows 10 无法协商 TLS 1.3。
- **Auth 管理 API。** 可选的令牌管理 API 检查真实对端地址，只接受回环连接；非回环请求会收到空 404。它还需要一枚独立的管理 bearer 密钥。回环上的明文 HTTP 不是认证，管理密钥也不等同于操作系统级进程隔离。
- **Cover 管理监听器。** 可选的管理监听器只绑定回环。它校验 `Host`，并要求任何 `Origin` 与已绑定的回环主机端口一致，以此作为浏览器边界。它仍是匿名明文 HTTP：这些检查不是认证。

## 策略、失败关闭行为与限制

- **策略事实。** 匹配是三值的：缺失事实不算命中。有序规则首命中即生效；显式的 block 与 reject 结果不会变成路由。保护底线适用于默认池路由，受平台保护的目标保持受保护。
- **没有直连回退。** 在 CLI 中，`direct` 策略动作绝不会形成出站路径；拒绝也不会回退到直连。`defaultPool` 同样受保护底线约束。
- **名字解析必须显式开启。** 未设置 `dns.mode: custom` 时，CLI 只接受数值目标。使用自定义 DNS 时，策略必须先放行域名才能解析；随后每个解析得到的 A/AAAA 地址都要再次评估。DoH/DoT 主机名需要显式 bootstrap 与自定义信任根；没有系统解析器回退。
- **失败关闭的细节。** 规则集正则超时时返回 SERVFAIL，并停止求值，不再尝试后续规则、出口池或上游。规则集更新必须在原子切换前校验全部 16 套规则集；失败时保留上一份有效规则集。订阅失败会保留启动快照，被接受的更新需要重启才能生效。
- **出口健康。** 新流健康来自实时 TS1 会话状态：Connected 且存在实时会话为 healthy；Unavailable、Faulted 或 Closed 为 unhealthy；其余为 unknown。没有延迟、目标或出口探测，也没有流中改道。如果没有健康出口，流就失败关闭。
- **UDP 语义。** 经 TS1 的 UDP 出口使用不可靠 TS1 消息：每条消息是一个完整数据报，没有可靠回退。每个关联目标一条流；不做逐数据报重新解析、迁移、重传或分片。这些语义属于旧 TS1/HTTP 通道与 `httpLane.udpExit` 库路径；CLI 的 QUIC-STREAM/1 薄载体 v0 禁用 DATAGRAM，不实现 UDP 出口，也无法承载 SOCKS5 UDP ASSOCIATE。
- **资源有界。** 配置、策略、规则集解析、DNS、HTTP/2 通道、QUIC-STREAM/1 薄配置与排队都施加明确的限制与期限。例子包括最多 128 条有序策略规则、每个匹配字段最多 64 个值，以及通道与出口服务中有界的队列和超时。自有的 HTTP/2 客户端处理程序默认使用 16 MiB 流窗口、64 MiB 连接窗口、每个队列 256 个池化帧，以及至多 256 KiB（且至少一个已编码帧：`MaxPacketSize + 5` 字节，默认包长时为 16,389 字节）的即时写入批次；保留的缓冲区有界，但比以前更大。更大的 Kestrel 服务器窗口需通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）显式启用：`ServerHost` 只在接通已认证的 HTTP/2 通道时启用它们。仅 cover 的监听器保留 Kestrel 的普通窗口，因为未认证的 cover 访问者共享同一连接信用；保持更大的额度默认关闭是一项认证前内存加固措施。TS1 可靠流默认接收窗口与发送预算为 32 MiB（27,963 单位），会话级发送与接收字节预算为 32 MiB 与 64 MiB，每流硬上限为 64 MiB，并按需惰性分配。字节预算覆盖计入的载荷与信用字节，不含每流单元簿记或修复元数据，不是严格的总内存上限。QUIC-STREAM/1 客户端 `quicStream` 调优默认 16 MiB 每流接收窗口、64 KiB 流缓冲、64 MiB 连接流控窗口与 CUBIC；服务器段另外限制接收窗口预算（默认 256 MiB；会话数乘以连接窗口必须落在预算内）、并发会话数（4）、每连接流数（64）与总流数（64），全部严格校验。
- **订阅信任。** 授权订阅在允许的 HTTPS 源上读取公开 GitHub 发布元数据与 JSON 源，校验哈希、大小与数量，再转换进本地存储。它目前不携带离线发布者签名或固定的订阅密钥；信任依赖 GitHub HTTPS、摘要与上游哈希。一个存储同一时间只有一个写入者。

## 密钥、凭据与诊断

- **配置密钥。** 配置文档保存的是引用而非字面密钥。引用可以指向环境变量、仅所有者可读的文件或存储条目；CLI 拒绝存储引用。文件引用必须位于 `--secret-file-root` 下，并有大小上限。脱敏序列化会省略这些值。
- **令牌明文。** 新签发的令牌只显示一次，或写入一个新建的受保护文件；存储只保留其摘要与元数据。轮换与撤销作用于存储中的身份，而不是明文。
- **长期密钥。** 除非调用方提供保护器，ACME 账户密钥与身份文件密钥在磁盘上未加密，而项目不附带保护器。请依赖主机文件权限并妥善保护备份。ACME 只在本地测试机构与模拟环境中验证，未针对公共 CA。
- **诊断。** 诊断主机探针使用显式注册的检查，从不读取密钥值，也不执行修复。25 项目录检查中最多八项可以有主机探针；其余保持 Unavailable。桌面 Tools 只显式运行配置派生检查（含规则集快照），并列出全部 25 项结果，如实保留不可用或不确定状态；它不运行网络、TLS 或本地代理探针，不做操作系统检查，也不执行修复。报告脱敏是尽力而为；导出需要确认。泄漏防护评估器只是建议，不是强制。
- **检查中不包含密钥材料。** 诊断结果可以显示已有证据或证据缺失，不能证明控制已强制实施、不会泄漏、DNS 安全、信任正确或连接可用。

## 本地信任与平台边界

- **回环不是用户认证。** 回环监听器让流量留在本机，但无法区分同一用户下的进程。Entry 的 LAN 模式是显式的，需要来源白名单与校验器；CLI 只运行在回环上，不支持 LAN 共享。
- **桌面运行时。** Avalonia 壳共享一个进程内 `Desktop.Runtime` 控制器。它在单个回环 SOCKS5/HTTP 入口背后组合经过严格校验的配置、策略与密钥准入、进程内 DNS，以及真实的 HTTP/2 TLS 1.3 ClientHost。快照只暴露脱敏摘要，而不是原始配置、令牌或解析出的密钥；日志限于代码与固定消息，预期失败保留为结构化结果。释放时会取消待处理工作，并按顺序释放回环入口与载体资源。取消校验会释放已组合的运行时；释放后的迟到操作会被拒绝或返回有类型的已释放结果。如果运行中的宿主或经核实出口丢失，Refresh 会清除过期的 Connected/载体状态；只有全部出口均为 Healthy 时汇总健康才为 Healthy。Nodes 只对经核实的已连接出口显示载体与健康。Policy 读取已编译快照而不评估流，Tools 只运行配置派生诊断：不可用或不确定的检查如实报告，不执行网络或操作系统探针，也不执行修复。Settings 的结构有效性与运行时准入分开，运行时拒绝会清除结构有效结论。界面尚未提供信任根或规则集存储选项，窗口退出时的清理也不会等待完成；需要有序清理时应显式等待释放。运行时不会修改系统代理、TUN、Fake-IP、LAN 共享或中继设置，也不暴露 HTTP/3 或 QUIC；它尚未迁移到 QUIC-STREAM/1，仍使用 HTTP/2 TLS 1.3。测试覆盖校验、拒绝端点启动失败清理、生命周期与检查绑定、过期状态与取消清理，以及健康汇总；本机 Windows 10 宿主尚未验证真实 TLS 1.3 对外连接成功。
- **Linux TCP 自动调优（仅管理员）。** 单独的 `tsubasa network-tuning` 命令从不是 `run` 或 `check-config` 的一部分。apply/restore 要求 Linux 有效 root 与 `--consent`；其效果作用于当前网络命名空间内的每个 TCP 套接字（在该空间内为宿主全局）。它只把 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值提高至至多 32 MiB，绝不降低数值或改动 `net.core.*`，并保留最小值/默认值。带 SHA-256 封条的日志记录精确基线，用于读回校验与回滚；`--persist` 只拥有 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`，依赖操作系统启动加载器。外来值、篡改与冲突都会失败关闭。没有守护进程、看门狗、自动还原、命名空间切换或跨进程锁；测试使用注入文件系统，真实 Linux 适配器尚未经实机验证。
- **系统代理。** 应用代理需要 `systemProxy.enabled`、单次运行显式同意参数与应用数据目录。适配器记录自己改动过的字段，正常退出或 Ctrl+C 时还原，并在状态为外来、冲突或损坏时失败关闭。它只在注入后端上测试过；真实操作系统行为未验证。没有崩溃看门狗，也不支持 WinINet/WPAD/PAC 或全局管理员模式。
- **TUN。** TUN 抓取尚未接入 CLI 或主机。Linux 设备与路由后端，以及 Windows Wintun 设备与有界 IPv4 路由事务后端都是库。Windows 路由变更只由伪 PowerShell 运行器覆盖；只读快照探针验证了真实输出解析器。Windows 实际路由变更未测试，IPv6 抓取被拒绝，也没有 macOS 实现。
- **权限。** 创建 TUN 设备或修改路由是可能需要提权的操作系统操作。后端在适用处使用参数数组与经过校验的计划，而不是任意 shell 文本，并拒绝冲突或有歧义的路径。这些都不是对真实特权部署已验证的声明。

## 验证局限

本页背后的证据是有边界的，应当按这个前提阅读。大多数测试使用回环、本地夹具、合成对端或伪运行器。ACME 测试使用本地测试机构与模拟环境。Windows TUN 后端没有运行真实路由变更；真实操作系统的系统代理路径未验证；尚未执行针对真实远程节点的 CLI 运行。桌面证据包括自动调色板与对比度检查、无头 Skia 渲染，以及在默认尺寸窗口上记录的原生 Windows 10 走查；该原生覆盖早于新的检查卡片，尚无新卡片的原生截图，也不是完整的键盘、读屏或 DPI 审计。自动测试覆盖真实运行时检查卡片、诊断与生命周期保护，但本机 Windows 10 桌面对外 TLS 1.3 仍未验证。传输数据仅来自本机回环观测（HTTP/2 计时使用原始 h2c，候选使用同进程内原生 MsQuic）；它们只是描述性结果，不是保证或生产级验证。可选直连 MsQuic 宿主组合只经过单元测试与使用运营者提供运行时的 Windows x64 回环验证；Linux/ARM64 仍未验证。QUIC-STREAM/1 薄配置（`TsubasaSharp.QuicStreams`）已有单元测试、使用运营者提供 2.6.5 运行时的环境开关控制本机 Windows x64 回环证据，以及合并后的 CLI/ServerHost 回环证据：QuicStreams.Tests 45 项原生通过（11 项非门控单元用例）、Cli.Tests 110 项原生通过（包含服务器 CLI `serve` + 客户端 CLI `run` 的 SOCKS5→QUIC-STREAM/1→TCP 出口端到端用例）、ServerHost.Tests 145 项通过并有 11 项无关跳过、Config.Tests 332 项通过。Linux/ARM64、远程节点运行与生产级验证仍未验证，也不作吞吐、公平性或抗检测主张。TCP 自动调优测试只使用注入文件系统与固定时钟；真实 Linux 文件适配器未经验证，也不作性能主张。

项目尚未有独立安全审计或生产级验证。没有可用的 HTTP/3 载体；直连原生 MsQuic TS1 宿主路径（`MsQuic.Hosting`）仍是显式可选的库组合，不在 CLI、配置或默认宿主中；也没有通用 VPN；没有设置或声称吞吐、公平性或抗检测阈值。CLI 的 QUIC-STREAM/1 薄配置仅承载 TCP 出口：没有 UDP 出口或 DATAGRAM，TUN/L3 尚未接入。完整矩阵见[项目状态](status.md)，各测试层的覆盖范围见[开发与测试](development.md)。

## 相关文档

- [架构](architecture.md) —— 边界、载体与组合规则
- [项目状态](status.md) —— 能力矩阵与明确非目标
- [模块参考](modules.md) —— 逐项目的职责与限制
- [开发与测试](development.md) —— 测试范围与贡献流程
- [文档索引](index.md)

---

**简体中文** | [English](../en/security.md)
