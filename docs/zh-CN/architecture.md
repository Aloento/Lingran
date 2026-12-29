# 架构

**简体中文** | [English](../en/architecture.md) · [文档索引](index.md)

> [!NOTE]
> 本页既描述 Tsubasa-Sharp 期望的整体形态，也描述实际存在的切片。项目没有完整主机：标为**已接入**的路径可以通过 `tsubasa` CLI 或 `ServerHost` 到达，但仍属开发阶段。

## 概览

Tsubasa-Sharp 把四个问题分开：本地应用如何请求一条流？策略允许什么、选择哪个出口？由哪个 TS1 会话与载体承载？数值出口如何打开目标？把这些问题放在彼此独立的库里，才能让某个切片被实现、审查和测试，而不假装其余系统已经存在。

| 分层 | 职责 | 主要项目 | 状态 |
| :--- | :--- | :--- | :--- |
| **本地入口** | 接受回环代理协议，生成有类型的流请求 | Entry、ClientHost | 已接入 CLI |
| **策略与命名** | 依据已编译快照选择出口；仅在显式配置时解析域名 | Policy、Policy.RuleSets、Dns.Host | 在限定范围内接入 CLI |
| **会话** | 流的建立、流类型、窗口、生命周期与可选修复 | TS1、Session | 由开发主机使用的库 |
| **载体** | 通过认证的流承载会话帧，或通过薄配置承载 TCP 出口流 | HttpLane、HttpLane.Hosting、QuicStreams | CLI：QUIC-STREAM/1 薄 TCP 出口配置（ALPN `ts1-quic-stream/1`，单独 QUIC 监听器，仅 TCP，无 UDP/DATAGRAM）。Desktop 与未配置 `quicStream` 的 `ServerHost` 旧路径：经 TLS 1.3 的 HTTP/2。分组 HTTP/2 通道及旧 HttpLane/ClientHost.Http2 库目前仍保留在解决方案中。 |
| **原生 MsQuic 载体** | 通过原生 MsQuic 承载仅流的直接 TS1、较低层流/数据报载体，或 QUIC-STREAM/1 TCP 出口 | TsubasaSharp.MsQuic、TsubasaSharp.MsQuic.Hosting、TsubasaSharp.QuicStreams | MsQuic 与 MsQuic.Hosting 仍仅通过显式代码组合的实验性库，不在 CLI、配置或 Desktop 中；不是 HTTP/3。`TsubasaSharp.QuicStreams` 实现 QUIC-STREAM/1 薄 TCP 出口配置，由 CLI 与服务器 `quicStream` 路径组合；Desktop 尚未迁移。 |
| **出口** | 授权并连接数值目标；在旧通道上提供 TS1 UDP 数据报 | Exit、Exit.Hosting | 库；在旧 `ServerHost` 通道中可选。QUIC-STREAM/1 薄路径只使用 TCP 出口。 |
| **服务器基础设施** | HTTPS、Cover 内容、令牌与证书生命周期 | Cover、Auth、Acme、ServerHost | 边界明确的开发可执行程序 |
| **平台** | TUN 规划、操作系统路由设备与事务式系统代理设置 | Tun、SplitTun、SystemProxy.Host | 多为独立组件；尚未端到端接通 |
| **桌面** | 本地配置与客户端会话界面 | Desktop、Desktop.Core、Desktop.Runtime | 由有界真实客户端运行时支撑的本地优先 Avalonia 壳，提供实时 TS1 检查与按需配置派生诊断；仍使用经 TLS 1.3 的 HTTP/2，尚未迁移到 QUIC-STREAM/1；预览，不是打包产品 |

## 工作方式

当前已接通的路径刻意保持很窄，并有两种主机形态。在 CLI 上，回环 TCP 代理请求变成策略放行的 TCP 出口流，经直连 QUIC-STREAM/1 流（ALPN `ts1-quic-stream/1`，QUIC v1 与 TLS 1.3，bearer 准入）到达配置了 `quicStream` 的 `ServerHost`，最后落在数值 TCP 出口。服务器同时运行 Cover HTTPS 与单独的 QUIC-STREAM/1 监听器。桌面壳尚未迁移：它仍通过服务器的旧路径（未配置 `quicStream` 且配置了 `httpLane` 的服务器文档）在经认证的 HTTP/2 通道上组合 TS1 会话。

```mermaid
flowchart LR
    subgraph Client["客户端主机"]
        E["入口<br/>SOCKS5 CONNECT · HTTP CONNECT"] --> P["策略快照"]
        P --> CH["ClientHost"]
        CH --> QS["QuicStreamExitSession<br/>直连 TCP 出口"]
    end

    subgraph ThinServer["带 quicStream 的 ServerHost"]
        COV["HTTPS cover 监听器<br/>Cover + 令牌"]
        QL["QUIC-STREAM/1 监听器<br/>ts1-quic-stream/1"]
        COV -.->|启动时复制 cover 当前证书| QL
        QL --> TCPEX["TCP 出口服务<br/>TcpExitProtocol + 授权器"]
    end

    QS -- "QUIC v1 + TLS 1.3<br/>bearer 准入" --> QL
    TCPEX --> D["数值目标"]

    subgraph LegacyPath["Desktop / 旧服务器路径"]
        DR["Desktop.Runtime<br/>HTTP/2 TLS 1.3"] --> HL["HttpLane.Hosting<br/>HTTP/2 通道"]
        HL --> LSH["未配置 quicStream 的 ServerHost<br/>HTTPS 监听器 + 可选 httpLane"]
    end
    LSH --> D
```

1. **入口**接受回环 SOCKS5 或 HTTP CONNECT 请求，转换成一条有类型的流请求。
2. **ClientHost** 用已编译的策略快照评估该请求。CLI 组合的主机只承载 QUIC-STREAM/1 直连 TCP 出口。只有显式配置自定义 DNS 时，CLI 才会解析域名。
3. **TS1 会话**在 Desktop 与旧服务器路径上经所选出口、通过 HTTP/2 通道建立；出口健康来自实时会话状态，而不是探针。在 CLI 的薄路径上，每个节点是一个 `QuicStreamExitSession` 直连 TCP 出口，健康来自其实时状态；每条放行的 TCP 流通过 `TcpExitProtocol` 打开一条可靠的 QUIC 双向流。薄配置只承载 TCP 出口流，不承载 TS1 会话或数据包，v0 禁用 DATAGRAM 与 0-RTT。可选的 MsQuic.Hosting 库仍是独立的、仅从代码调用的直接仅流原生 QUIC 载体，用于 TS1 会话。
4. **ServerHost** 在配置 `quicStream` 时于 `check-config` 中校验该段而不绑定，`serve` 启动 `QuicStreamServerHost`：真实 cover HTTPS 主机加单独的 QUIC-STREAM/1 监听器，复制 cover 证书快照，并在失败或释放时清理两者。未配置 `quicStream` 时，`ServerHost` 保留旧路径：Cover HTTPS，且只有配置了 `httpLane` 才有 TS1 HTTP/2 通道；它重新校验 bearer 凭据，并把 TS1 会话交给出口适配器。`quicStream` 不能与 `httpLane` 或 `--tls12-compatibility` 组合。
5. **出口**接受数值目标，向调用方提供的授权器询问，再通过调用方提供的连接器拨号。它从不做 DNS，也没有自动直连回退。
### 传输预算

已接通的 HTTP/2 通道使用更大但有界的缓冲。自有的客户端处理程序默认使用 16 MiB 流窗口和 64 MiB 连接窗口。对应的 Kestrel 服务器窗口需通过 `CoverServerOptions.EnableHttpLaneHttp2Tuning`（默认 `false`）显式启用；`ServerHost` 只在接通已认证的 HTTP/2 通道时才启用该选项，因此仅 cover 的监听器保留 Kestrel 的普通窗口，因为未认证的 cover 访问者共享同一连接信用。队列与写合批默认值从 `HttpLane` 经 `HttpLane.Hosting` 传播到 `ClientHost.Http2` 与 `ServerHost`。调用方提供的 `HttpClient` 自行管理窗口设置。每一侧的帧队列默认包含 256 个池化帧；写入器会立即把至多 256 KiB 的已排队帧排空为一次写入和刷新，不使用定时器；第一帧与初始握手立即刷新。只有完整的已编码帧（含其头部）才会合批；至少需要一个完整的已编码帧（总长 `MaxPacketSize + 5` 字节，在默认的 16,384 字节包长下为 16,389 字节），借用与池化的视图在所有路径上都会归还。TLS、认证、帧或流控规则与背压保持不变；保留内存有界，但可以比之前更大。TS1 可靠流的接收窗口与发送预算默认为 32 MiB（27,963 单位），会话级发送与接收字节预算分别为 32 MiB 和 64 MiB，每流硬上限为 64 MiB（1,048,576 单位），并按需惰性分配。这些预算限制计入的载荷与信用字节；每流单元簿记与修复元数据还需额外内存，因此它们不是严格的总内存上限。流状态与接收元数据按需惰性分配。QUIC-STREAM/1 还有自己的有界默认值：客户端 `quicStream` 调优默认 16 MiB 每流接收窗口、64 KiB 流缓冲、64 MiB 连接流控窗口与 CUBIC；服务器段另外限制接收窗口预算（默认 256 MiB）与并发（默认 4 个会话、每连接 64 条流、总计 64 条流），默认 CUBIC，BBR 需显式选择。

### 策略与命名

**策略**是在不可变快照上运行的纯进程内求值器。规则有序，首命中即生效；动作包括 direct、block、reject、DNS 与 route。route 指向一个池，池再根据调用方提供的健康观测挑选出口。保护底线与失败关闭的默认值会在接受终端路由前生效。在 CLI 中，direct 动作不会形成隐式出站路径。求值器自身不联网、不探测，也不做 DNS 分配。CLI 的离线 simulate-policy 命令通过同一份已编译策略与求值器评估严格合成的流事实（版本 1，至多 256 条流、262,144 字节），不启用宿主、解析器、套接字或密钥访问；只有带已选出口的 Route 才标记为 permit-route，这只是假设推演，并非准予连接。

**命名必须显式开启。** 默认情况下，CLI 只接受数值目标，且薄配置只承载 TCP 出口流（SOCKS5 UDP ASSOCIATE 不可用）。客户端文档可以配置 `dns.mode: custom`，并给出命名池与默认池；CLI 随后构建进程内 `DnsHost`（不监听端口）和域名解析器。策略必须先放行域名，之后每一个解析得到的 A/AAAA 地址还要再次评估，才能进入数值 TCP 出口；薄配置没有 UDP 出口。DoH/DoT 上游若使用主机名，需要显式 bootstrap；DoH/DoT 池必须提供 `--dns-trust-root`。这里没有系统解析器，也没有直连回退。

**规则数据**遵循同样的显式路径。内置目录是已嵌入的规范规则集包。调用方也可以借助 `--rule-set-store` 读取预先初始化的存储：`check-config` 离线只读，`run` 会启动不依赖主机的订阅调度器。被接受的更新会经过校验，并在下一次启动时生效，不做热重载。存储要通过一次离线 bootstrap 命令初始化。同一时间只应有一个写入者操作存储。

### 出口健康与故障切换

每条新流的出口健康都来自实时 `Ts1SessionRuntime`，不使用主动的延迟、目标或出口探测。

| 观测 | 用于新流选择的健康状态 |
| :--- | :--- |
| `Connected` 且存在打开的实时会话 | Healthy |
| `Unavailable`、`Faulted` 或 `Closed` | Unhealthy |
| `Idle`、`Connecting`、`Reconnecting` 或没有实时会话的 `Connected` | Unknown |

运行时从不上报 `Degraded`。Auto、Smart 与 Failover 选择器会让新流避开没有健康出口的节点；如果没有任何可用出口，就失败关闭。Sticky 与 LoadBalance 的选择保持原样。已有流不会被改道，也没有流中迁移。

## 组合规则

- **QUIC-STREAM/1 薄路径（服务器与客户端）。** `ServerConfig.quicStream` 可选。存在时必须提供 `bind`（IP 字面量）、`port`（1–65535）、`tokenStoreDirectory`（已存在且可读的绝对本机 bearer 令牌存储目录；`check-config` 与 `serve` 都不会创建它），以及非空的 `allow` 列表（规范数值 CIDR 与 TCP 端口规则）。可选边界包括 `streamReceiveWindowBytes`（默认 16 MiB，2 的幂，1–64 MiB）、`streamReceiveBufferBytes`（默认 64 KiB，4 KiB–1 MiB）、`connectionFlowControlWindowBytes`（默认 64 MiB，2 的幂，4 KiB–256 MiB 且不小于流窗口）、`receiveWindowBudgetBytes`（默认 256 MiB，64 MiB 至 `long.MaxValue/2`；`maxConcurrentSessions × connectionFlowControlWindowBytes` 不得超过它）、`congestionControl`（默认 `cubic` 或 `bbr`）、`maxConcurrentSessions`（默认 4，1–32）、`maxConcurrentFlowsPerConnection`（默认 64，1–256）与 `maxConcurrentFlows`（默认 64，1–4096）。`check-config` 校验该段与存储但不绑定；`serve` 使用 `QuicStreamServerHost`，启动真实 Cover 主机与单独的 QUIC-STREAM/1 监听器（ALPN `ts1-quic-stream/1`，TLS 1.3），复制 cover 证书快照，并在失败与关闭时释放两者。`quicStream` 与 `httpLane` 或 `--tls12-compatibility` 组合会被拒绝。未配置 `quicStream` 的服务器文档保留旧路径。客户端始终组合 QUIC-STREAM/1：`ClientConfig.quicStream` 只是可选调优（流窗口、流缓冲、连接窗口、拥塞控制四个字段），省略段或字段使用默认值；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root <file>`（1–64 个 PEM CA 锚点，至多 1 MiB），且绝不从配置读取。没有协议选择器，也没有旧 TS1 回退；v0 未实现 UDP 出口与 DATAGRAM，TUN/L3 也未接入。Desktop 尚未迁移。
- **服务器上的旧 HTTP/2 通道（未配置 `quicStream`）。** 未配置 `quicStream` 时，`ServerHost` 默认提供 Cover HTTPS。只有服务器文档包含 `httpLane` 时才存在 TS1 通道：需要已有的令牌存储目录，以及默认拒绝的白名单（规范数值 CIDR 与 TCP 端口），还可设置路径（默认 `/api/stream`）。添加 `httpLane.udpExit.allow` 才会独立地让已准入会话使用 UDP 出口；TCP 与 UDP 不会互相隐含。`httpLane` 不能与 `quicStream` 组合，CLI 也不使用它。
- **库组合。** `ServerHostOptions.HttpLane` 允许调用方提供处理器与令牌存储，而不是配置通道；两种形式不能混用。`ClientHost.Http2` 组合辅助器为每个出口把一个 HTTP/2 载体工厂绑定到一个凭据绑定的准入校验，自身不做网络 I/O。
- **分组 HTTP/2 通道（实验性）。** `TsubasaSharp.HttpLane.Bond` 与 `HttpLaneBondSessionServer` 托管路径把恰好一、二、四或八条独立连接的 TLS HTTP/2 通道聚合为一个 TS1 会话。每条通道都必须满足生产就绪安全证据，属于同一个已认证 bearer 主体、group id/能力且索引互异。任一子通道失败、取消或关闭都会使整个分组失败关闭；没有单通道重连或替换。入站完整包会按有界窗口（默认 64，范围 1–1024）重排。普通单通道路径不变；分组通道只能通过 `BindBonded`、`BindBondedExits` 或 `CreateHostBonded` 显式选择，不出现在 CLI 或配置中。`ecaf27a9` 的合并晚于已记录的全绿 CI；它的真实 TLS 1.3 测试当时仍在等待 Ubuntu CI 证实。
- **桌面运行时。** `TsubasaSharp.Desktop.Runtime` 位于 Avalonia 壳背后，组合严格配置加载、策略与密钥校验、进程内 DNS，以及真实的 HTTP/2 TLS 1.3 ClientHost。它提供显式的加载、校验、连接、断开、取消、刷新与释放操作，只暴露脱敏快照并支持实时检查。Nodes 视图把已配置出口与真实运行时 TS1 状态及健康合并；只有经核实的已连接出口才显示载体与健康，否则保持 Unknown。Policy 卡片读取已加载运行时的已编译快照，包括指纹、出口池、选择器与有序规则，不评估具体流。Tools 只能显式运行配置派生诊断探针（含规则集快照）：列出全部 25 项结果，没有探针的检查保持不可用或不确定，不执行网络或操作系统检查，也不实施修复。Settings 将结构有效性与运行时准入分开标注；运行时拒绝会清除结构有效的结论。如果运行中的宿主或经核实已连接的出口丢失，Refresh 会清除过期的 Connected/载体状态；汇总健康只有在全部出口均为 Healthy 时才显示 Healthy。取消 Validate 会释放已组合的运行时；释放后发起的操作返回有类型的已释放结果，不再登记工作。界面尚未提供信任根或规则集存储选项，窗口退出时的清理启动后不会等待完成；需要有序清理时应显式等待释放。范围仍限于一个回环 SOCKS5/HTTP 入口；不会启用 HTTP/3，也尚未迁移到 QUIC-STREAM/1 薄路径，不提供 TUN、系统代理变更、Fake-IP、LAN 共享或持久化设置。由于 Schannel 不支持 TLS 1.3，本机 Windows 10 尚未验证真实对外连接成功。

- **Bearer 凭据。** `Auth` 库签发不透明 256 位令牌，只存 SHA-256 摘要，并支持过期、轮换以及按令牌/按设备撤销。服务器通道通过轮询重新校验。`ServerHost` CLI 提供基于令牌存储的签发、列出、撤销和轮换命令。
- **传输安全。** HTTP/2 通道要求 HTTPS 与协商出的 TLS 1.3。会话安全证据是 TLS 1.3、认证以及不使用 0-RTT。使用 Schannel 的 Windows 10 无法协商 TLS 1.3，因此不能作为兼容的通道端点。不存在隐式的 TLS 1.2 回退。
- **证书。** `ServerHost` 自持证书生命周期：手动 PEM/PFX 材料、需显式确认风险的开发自签名选项，或 ACME。ACME 路径包含账户密钥、订单、HTTP-01、手动 DNS-01、TLS-ALPN-01 与 Cloudflare DNS-01 适配器。它只在本地测试机构与模拟环境中验证，未使用公共 CA。ACME 密钥以明文存储并依赖主机文件权限，也没有 ACME CLI。
- **Linux TCP 自动调优（仅管理员）。** 单独的 `tsubasa network-tuning status|apply --consent [--persist]|restore --consent` 命令组从不会被 `run` 或 `check-config` 调用。在 Linux 上要求有效 root 与显式同意。它只作用于当前网络命名空间，因此在该空间内是宿主全局的；只把 `net.ipv4.tcp_wmem` 与 `tcp_rmem` 的最大值提高至至多 32 MiB，保留当前最小值/默认值及原本更大的最大值，且绝不改动 `net.core.*`。`TsubasaSharp.SystemTuning` 写入带 SHA-256 封条的日志并读回校验、验证回滚；`--persist` 只安装自有的 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` drop-in。外来值、篡改与冲突都会失败关闭。没有守护进程、看门狗、自动还原、命名空间切换或跨进程锁；测试使用注入文件系统，真实 Linux 适配器尚未经实机验证。
- **系统代理。** 应用代理是单次运行的 CLI 显式选项，且在本地监听器就绪后才会发生；需要 `systemProxy.enabled`、`--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <directory>`（macOS 还需要 `--system-proxy-service <name>`）。`system-proxy-restore` 与 `system-proxy-recover` 是显式的维护命令。正常退出或 Ctrl+C 时还原。没有崩溃看门狗或自动崩溃恢复，也只用注入的内存后端测试过。平台细节见[安全模型](security.md)。
- **实验性原生 MsQuic 载体。** `TsubasaSharp.MsQuic` 是独立的实验性载体，通过 MIT 许可的 `Meziantou.Framework.MsQuic` 1.0.4 绑定调用原生 MsQuic，并实现 `ITs1CarrierConnection`。它可以把一个 `TS1_PACKET` 放在一条 QUIC 双向流上，或把每个 RFC 9221 数据报承载一个 TS1 包；它不是 HTTP/3 或 WebTransport，也不增加 HTTP/3 覆盖。可选的 `TsubasaSharp.MsQuic.Hosting` 库增加了只从代码调用的组合，使用真实 `ClientHost`、`ServerHost` 与单独的直连 QUIC 监听器；CLI、配置与 Desktop 不会选择它。该宿主路径仅支持流（`EnableDatagrams=false`），在 TS1 会话或处理器之前通过 `BearerTokenService` 进行真实 bearer 准入；服务器容量受 `MaxConcurrentSessions` 限制（默认 4，范围 1–1024）。它要求非空的调用方 `TrustRoots`，只按这些信任根进行 TLS 1.3、精确主机名与 serverAuth EKU 校验，不做吊销检查，并使用 cover 证书快照且不热重载。较低层载体本身不验证证书。调用方提供已经过 TLS 1.3、对端认证与无 0-RTT 校验的连接或流，并提交 `Ts1CarrierSecurityEvidence`；载体本身不验证证书。数据报负载必须适应两端当前协商的最大值，不截断，也不回退到流。测试需要运营者提供、获准且位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时；原生 DLL 未提交，不能使用 .NET 共享运行时附带的较旧 2.5.12 版本。已记录证据为单元测试以及环境开关控制的本机 Windows x64 回环测试（使用获准的 2.6.5 OpenSSL 运行时时，三项较低层与两项 MsQuic.Hosting 原生集成测试）；Linux、ARM64、Schannel、有损网络与生产级验证均未验证。产品不包含其他语言的辅助进程。另一个模块 `TsubasaSharp.QuicStreams` 实现 QUIC-STREAM/1 TCP 出口配置（ALPN `ts1-quic-stream/1`，仅 QUIC v1 与 TLS 1.3，无 0-RTT），接入真实 `ClientHost`、`ServerHost` 与 `TcpExitService`；CLI 与服务器的 `quicStream` 路径会组合它，Desktop 尚未迁移。客户端 0 号双向流必须承载既有 `TS1Q` bearer 准入帧并接收单字节状态；之后每条客户端发起的双向流是一条可靠 TCP 出口流，以既有 `TcpExitProtocol` 开放头与两字节状态开头，随后是原始中继字节；FIN 表示半关闭，流重置码为 0x2001–0x2005，连接关闭码为 0x1001–0x1005。它复用现有证书校验、bearer 认证、授权器与连接器；v0 禁用数据报与 UDP 出口，服务器宣告入站双向流上限 max(66, MaxConcurrentFlowsPerConnection + 2)（默认 64 条流时为 66，最大 256 条流时为 258），每连接活跃流上限 64（全局默认 64），每连接畸形开放头达到三次即关闭 0x1003，接收窗口为 16 MiB 流 / 64 MiB 连接、预算 256 MiB。薄配置是其接入节点上绑定的唯一传输：ALPN 拒绝或任何其他启动失败都会干净失败，不创建旧 TS1 载体、连接、bearer 尝试或本地代理；证书或主机名失败是致命的。它尚未达到生产级验证，也不作远程节点或吞吐主张；本机 Windows x64 CLI 测试在运营者提供的 MsQuic 2.6.5 运行时上经回环验证了 `tsubasa run` 到 `ServerHost serve`。

## 设计原则

- **在边界失败关闭。** 拒绝不是路由；缺失事实不算命中；出口不可用时会失败，而非回退直连。
- **窄接口。** 策略、命名、载体、出口授权与操作系统集成通过小型接口相接，敏感部分由调用方提供。
- **资源有界。** 队列、表、超时、请求大小与策略集合都有上限。域名匹配使用非回溯模式，并在超时时失败关闭。
- **托管实现与一个原生候选依赖。** Tsubasa-Sharp 用 .NET 上的 C# 编写，没有其他语言的辅助进程。实验性 MsQuic TS1 载体及其 `MsQuic.Hosting` 组合是对运营者提供的第三方原生运行时的托管绑定，仅通过显式代码提供，不属于默认宿主。实验性 `TsubasaSharp.QuicStreams` QUIC-STREAM/1 TCP 出口配置是 CLI 唯一的载体，也是 `ServerHost` 的可选路径；它使用同一运行时，仍属预发布阶段，尚未达到生产级验证。
- **证据与结论相称。** 伪运行器就称为伪运行器；回环测试不会被称为真实网络或操作系统集成。见[开发与测试](development.md)。

## 今天尚未接通的部分

以下内容仍只是库或未验证的构件，尚未组合进 `ServerHost`、CLI 或完整主机：QUIC-STREAM/1 上的 UDP 出口或 SOCKS5 UDP ASSOCIATE（v0 禁用 DATAGRAM）、TUN 抓取、L3 与路由激活、split-TUN 规划、中继、Gateway 与 KernelGateway、`Policy.Entry` 门、较低层原生 MsQuic 数据报模式、非回环 DNS 监听器，以及系统级 DNS 或路由变更。`Diagnostics.Host` 的网络探针（`net.tcp-tls` 与 `net.local-proxy`）尚未接入任何 GUI。桌面壳只显式组合配置派生诊断与实时检查；TUN、系统代理变更与中继仍不在其范围内，其客户端路径也仍是 HTTP/2 而非 QUIC-STREAM/1。

## 相关文档

- [项目状态](status.md) —— 能力矩阵，包括明确不做的范围
- [模块参考](modules.md) —— 逐项目的职责与边界
- [安全模型](security.md) —— 信任边界、资源限制与验证范围
- [开发与测试](development.md) —— 构建、测试与贡献流程
- [文档索引](index.md)

---

**简体中文** | [English](../en/architecture.md)
