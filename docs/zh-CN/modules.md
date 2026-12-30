# 模块参考

**简体中文** | [English](../en/modules.md) · [文档索引](index.md)

> [!NOTE]
> 一个模块就是一个职责狭窄的项目。链到的模块 README 是该项目的工程说明；本页是地图。这里有某个库切片，不代表某个主机会组合它——见[项目状态](status.md)。

## 概览

Tsubasa-Sharp 被拆成许多小项目，以便每个边界都能独立审查和测试。下表沿着流的路径展开：传输与会话、客户端入口、服务器边缘、策略与规则数据、DNS、配置与身份、平台集成、诊断与桌面壳。支持性库放在最后。 解决方案包含 91 个项目：48 个源代码项目与 43 个测试项目。

### 传输与会话

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.MsQuic](../../src/TsubasaSharp.MsQuic/README.md) | 通过 MIT 许可的 Meziantou.Framework.MsQuic 1.0.4 绑定为 QUIC-STREAM/1 主机提供原生 MsQuic 连接统计快照（`MsQuicConnectionStatisticsSnapshot`）。 | 不是载体；旧的原生直连 TS1 载体与数据报辅助器已删除。需要运营者提供位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时；原生 DLL 未提交。 |
| [TsubasaSharp.MsQuic.Hosting](../../src/TsubasaSharp.MsQuic.Hosting/README.md) | 为 QUIC-STREAM/1 保留的共享原生 MsQuic 主机辅助器：运行时加载、绑定异常、严格证书校验、主机超时与 bearer 准入协议。 | 仅辅助库；旧的 TS1 宿主组合器、会话服务器与旧宿主测试已删除。需要位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时（未提交；`scripts/ci/stage-msquic.py` 为原生测试暂存固定产物，可选的 Windows x64 打包脚本会将其放入生成的包中）。 |
| [TsubasaSharp.QuicStreams](../../src/TsubasaSharp.QuicStreams/README.md) | 两种显式配置：默认 LegacyV0 QUIC-STREAM/1 薄 TCP 出口与可选 RFC 9221 DATAGRAM UDP 出口（ALPN `ts1-quic-stream/1`），以及显式启用的 Http3Exit（标准 HTTP/3，ALPN `h3`，在配置的公共 cover 监听器/端口上；已认证 H3 POST 流沿用相同 `TcpExitProtocol` 打开/状态前缀，认证无效时进入 cover 回退，共享证书快照/实时轮换并在 TCP 上提供 `Alt-Svc`；不支持 WebTransport、0-RTT 或 HTTP/3 DATAGRAM）。LegacyV0：`QuicStreamServerHost`、`QuicStreamClientHostComposer` 与 `QuicStreamExitSession` 把单独的 QUIC 监听器和客户端出口组合进真实 ServerHost/ClientHost，并复用现有授权器、连接器与严格证书校验。0 号客户端流上的准入沿用 bearer 准入格式（`TS1Q` 形式并返回单字节状态）。之后每条客户端双向流承载一个不带标签的 `TcpExitProtocol` 流（IPv4 9 / IPv6 21 字节打开头、两字节 `[1, TcpExitStatus]` 状态与原始中继字节），或在双方协商 DATAGRAM 时承载带 `0x02` 标签的可靠 UDP 控制流（`0x02 | UdpExitProtocol.EncodeOpen`，10/22 字节，三字节 `UdpExitProtocol` 状态）与同连接尽力而为 DATAGRAM（6 字节头部：大端 `u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`）。UDP 边界：最大载荷 `min(65507, MaxDatagramSendSize - 6)`、准入前 32 条数据报队列、每流 16 条待处理、打开/认证 5 s、连接 10 s、空闲 60 s、生命周期 5 min、清理 5 s，并共享流并发上限；无排序/重传/去重/FEC/分片及可靠 UDP 回退。 | CLI 通过 `QuicStreamClientHostComposer` 组合所选的 `quicStream.profile`（默认 LegacyV0，可选 Http3Exit；`check-config --check-secrets` 也会组合并释放同一主机）；Desktop 运行时保持仅 LegacyV0/TCP。可选 `ServerHost` `quicStream`：LegacyV0 启动独立监听器；Http3Exit 在匹配 cover 监听器上运行 HTTP/3 cover 与隧道中间件、共享证书重载且 `DirectServer` 为 null（`TunnelEndpoint` 报告绑定端点）；`check-config` 只校验不绑定；`--tls12-compatibility` 与 quicStream 一起使用时被拒绝。CLI 传入 `quicStream.enableDatagrams`（默认 `false`），服务端 `quicStream.udpExit.allow` 仅在 LegacyV0 下启用 DATAGRAM；Http3Exit 拒绝二者，因为不支持 HTTP/3 DATAGRAM/UDP 出口。LegacyV0 客户端调优可选；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root`。不承载旧 TS1 包或 0-RTT；不支持 WebTransport。需要位于本地应用目录的 MsQuic 2.6.5 OpenSSL 运行时（未提交；`scripts/ci/stage-msquic.py` 为 win-x64/win-arm64/linux-x64/linux-arm64/osx-arm64/osx-x64 暂存固定产物）。72 项测试：27 项非门控单元测试与 45 项环境开关控制的原生用例（本机记录为 Windows x64；CI 在 Windows/Ubuntu x64 上暂存并运行原生测试，并在 `macos-native` 作业中用固定 dylib 执行 macOS arm64/x64 的 QuicStreams 72/72、CLI 119/119 与 ServerHost 原生组 4/4；Windows/Linux ARM64 仅交叉构建）；Linux 高吞吐 UDP 部署需操作者设置 `net.core.rmem_max >= 32 MiB`（MsQuic 设置 `SO_RCVBUF`；产品绝不修改 sysctl）。Windows/Linux ARM64 原生执行与生产级验证未验证。 |
| [TsubasaSharp.Client.Net](../../src/TsubasaSharp.Client.Net/) | IP 包、流、包写入器与拦截原语。 | 只是构件；不是主机或完整 TCP/IP 栈。 |
| [TsubasaSharp.TcpStack](../../src/TsubasaSharp.TcpStack/) | TCP 终止辅助与统计。 | 只是辅助库，不是集成的网络栈。 |

### 客户端入口

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Entry](../../src/TsubasaSharp.Entry/README.md) | 本地监听入口：把 SOCKS5 CONNECT、SOCKS5 UDP ASSOCIATE 与 HTTP/1.1 CONNECT 转成一条有类型的流请求。 | 不做 DNS、拨号或策略。默认仅回环；LAN 需要显式白名单与校验器。 |
| [TsubasaSharp.ClientHost](../../src/TsubasaSharp.ClientHost/README.md) | CLI 与 Desktop 运行时背后的库：在回环 SOCKS5/HTTP CONNECT 与可选 SOCKS5 UDP ASSOCIATE 后面组合策略快照与注入的直连 TCP 出口（可附带 UDP 能力）。还为显式启用的 Windows TUN 宿主暴露 `DispatchTunTcpAsync`（数值 IPv4 TCP 经同一策略/选中出口调度，无直连回退）与 `GetConnectedDirectExitEndPoints`（经 `IClientHostDirectExitEndpoint` 报告实际已连接中继端点）。 | 从不自动发现载体或修改系统；调用方提供的域名解析器是唯一的域名解析路径。仅当直连出口实现 `IClientHostDirectUdpExit`、`IsUdpEnabled=true` 且完成 RFC 9221 DATAGRAM 协商时才声明 SOCKS5 UDP ASSOCIATE；否则拒绝 UDP 并以 `Unavailable` 失败关闭，无旧载体或可靠流回退。TUN 调度不改变默认循环，也不新增 UDP。 |
| [TsubasaSharp.Cli](../../src/TsubasaSharp.Cli/README.md) | 边界明确的前台主机：check-config、run、离线 simulate-policy、rule-set bootstrap、system-proxy restore/recover、显式管理员 Linux network-tuning（status/apply/restore）与 help。回环 QUIC-STREAM/1 薄 TCP 出口与可选 UDP DATAGRAM 出口；显式 Windows TUN 选项（`run --tun-adapter <name> --tun-state-dir <dir> [--tun-create] [--tun-wintun-dll <file>]`）经同一 `ClientHost` 承载来自 Wintun 的数值 IPv4 TCP。 | 不是服务、安装器或 GUI。`run` 始终通过 `QuicStreamClientHostComposer.CreateHost` 组合 QUIC-STREAM/1，没有协议选择器，也没有旧 TS1 回退；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root`。客户端 `quicStream` 可选调优（默认 16 MiB 流窗口 / 64 KiB 缓冲 / 64 MiB 连接窗口 / CUBIC）与 `enableDatagrams`（默认 `false`）；仅当服务端也配置 `quicStream.udpExit.allow` 且协商 DATAGRAM 时才提供 UDP ASSOCIATE，否则失败关闭。普通 `run` 与 `check-config` 仍拒绝配置了 `tun` 的文档；TUN 选项仅由 `run` 接受，要求成对的适配器/状态目录与 `tun` 配置（IPv4 split 或 full，不支持 IPv6），并使用已连接直连出口的中继地址。TUN 数据路径仅支持 IPv4 TCP，与 CLI 的 UDP DATAGRAM 选项相互独立：UDP/DNS/自定义 DNS、系统代理、规则集存储与 IPv6 均被拒绝，启动失败及正常/Ctrl+C/意外退出都会清理并回滚。尚未测试真实 Wintun/路由变更。没有任何 `HttpLane`/`ClientHost.Http2` 引用。`simulate-policy` 用真实已编译求值器评估严格的版本 1 合成事实（至多 256 条流、262,144 字节），不打开套接字、不解析域名、不读取密钥；只有带已选出口的 Route 才标记为 permit-route。不支持 LAN 共享或存储型密钥引用；域名目标必须显式配置自定义 DNS。`network-tuning` 从不在 `run`/`check-config` 中运行；它要求有效 root Linux 与 `--consent`，只把当前命名空间的 `tcp_wmem`/`tcp_rmem` 最大值提高至至多 32 MiB，绝不修改 `net.core.*`（Linux 高吞吐 QUIC DATAGRAM 需操作者设置 `net.core.rmem_max >= 32 MiB`；MsQuic 自行设置 `SO_RCVBUF`），写入封条日志，且只用注入文件系统接缝测试。 |
| [TsubasaSharp.Socks5](../../src/TsubasaSharp.Socks5/) | SOCKS5 与 HTTP 代理协议的解析与应答辅助。 | 只是协议辅助库。 |

### 服务器边缘

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.ServerHost](../../src/TsubasaSharp.ServerHost/README.md) | 把严格的 ServerConfig 变成 Kestrel HTTPS 开发主机：Cover 站点、令牌 CLI、可选的 QUIC-STREAM/1 TCP 出口监听器（`quicStream`）与可选 RFC 9221 DATAGRAM UDP 出口（`udpExit.allow`）以及可选的主机自持 ACME 生命周期。 | 没有应用处理器、API 网关、TUN、服务管理器或通用热重载。`check-config` 校验 `quicStream`（含可选 `udpExit` 及其独立数值 UDP 允许列表）与已存在的令牌存储但不绑定；`serve` 使用 `QuicStreamServerHost`（真实 cover 主机 + 单独监听器，可热重载的 cover 证书，失败/关闭时清理）。除非配置 `udpExit` 且客户端显式启用，否则 UDP 关闭；`quicStream` 与 `--tls12-compatibility` 冲突；未配置它时主机仅提供 cover。 |
| [TsubasaSharp.Cover](../../src/TsubasaSharp.Cover/README.md) | Kestrel HTTPS 站点，支持欢迎页、静态目录或只读镜像模式；含证书加载、校验与热重载。 | 是库，不是独立可执行程序。TLS 1.2 与自签名模式是需要显式确认的测试选项。Kestrel 保留默认的 HTTP/2 流控窗口。 |
| [TsubasaSharp.Auth](../../src/TsubasaSharp.Auth/README.md) | 不透明 bearer 令牌：仅存摘要、过期、轮换、撤销，以及可选的回环管理 API。 | 不是账户系统，也不含 OAuth、限流或 TLS 终止；活动凭据通过轮询收敛。 |
| [TsubasaSharp.Acme](../../src/TsubasaSharp.Acme/README.md) | ACME v2 证书操作：账户与订单处理、挑战模型与持久的本地状态。 | 只针对本地测试机构验证，未对公共 CA 验证。密钥在磁盘上未加密；没有 ACME CLI。 |
| [TsubasaSharp.Acme.Hosting](../../src/TsubasaSharp.Acme.Hosting/) | ACME 路径的挑战应答托管，以及证书选择与重载辅助。 | 由 ServerHost 使用的构件，不是独立服务。 |
| [TsubasaSharp.Exit](../../src/TsubasaSharp.Exit/README.md) | 版本 1 数值 TCP/UDP 出口线格式编解码、授权器/连接器契约与套接字连接器。 | 由调用方提供授权器与连接器，默认拒绝；QUIC-STREAM/1 薄路径驱动 `TcpExitProtocol` 与可选 UDP DATAGRAM 控制/数据路径。绑定 TS1 的出口服务已删除；UDP 仅为尽力而为，无 FEC 或可靠回退；不做 DNS、NAT 或防火墙。 |

### 策略、规则集与命名

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Policy](../../src/TsubasaSharp.Policy/README.md) | 纯进程内编译器与求值器：不可变快照、三值匹配、有序动作、出口池与保护底线。健康观测由调用方提供。 | 不联网、不探测、不做 DNS 分配，也没有持久化或 UI。 |
| [TsubasaSharp.Policy.Entry](../../src/TsubasaSharp.Policy.Entry/README.md) | 面向 Entry 的失败关闭门：把有类型的 Entry 流请求接到真实 Policy 求值；符合条件的规则路由只委托一次。 | 尚未接入 ClientHost、CLI 或 TUN；被选中的出口不会穿过调度器接口。 |
| [TsubasaSharp.Policy.RuleSets](../../src/TsubasaSharp.Policy.RuleSets/README.md) | 把 Policy 的规则集接口接到已编译规则集与只读存储目录。 | 自身不联网、不做文件 I/O，也不做策略决定。 |
| [TsubasaSharp.RuleSets](../../src/TsubasaSharp.RuleSets/README.md) | 确定性的进程内 SRS v5 编译器与匹配器，带严格的解析上限与非回溯正则支持。 | 临时配置档：尚未证明可互操作，也没有完整的线上格式规范。 |
| [TsubasaSharp.RuleSets.Builtin](../../src/TsubasaSharp.RuleSets.Builtin/README.md) | 内嵌的规范规则集包：16 套规则集，以及清单、许可与声明。 | 不做 I/O，没有订阅或源网络。 |
| [TsubasaSharp.RuleSets.Feed](../../src/TsubasaSharp.RuleSets.Feed/README.md) | 由主机驱动的、仅传输数据的拉取：从授权的公开 GitHub 发布元数据与 JSON 源进入经过校验的本地存储。 | 没有定时器或守护进程。信任锚是 GitHub HTTPS、摘要与上游哈希；调度由调用方负责。 |
| [TsubasaSharp.RuleSets.Update](../../src/TsubasaSharp.RuleSets.Update/README.md) | 本地存储的严格清单、全套校验、分阶段切换、上一版本或内置版本回退，以及手动回滚。 | 每个根目录只允许一个写入者；只用 HTTPS，可选固定 P-256 验签；没有调度器。 |
| [TsubasaSharp.RuleSets.Tool](../../src/TsubasaSharp.RuleSets.Tool/README.md) | 不联网的原型规则集数据构建工具。 | 源格式不是生产契约；法律审查仍未完成。 |
| [TsubasaSharp.Dns](../../src/TsubasaSharp.Dns/README.md) | DNS 线格式编解码、DoH（HTTP/1.1 POST）与 DoT 客户端、UDP/TCP 上游、按池路由与缓存、Fake-IP 以及回环 DNS 服务器。 | 不支持 DoH GET 或 HTTP/2、DNSSEC、DoQ、系统解析器挂钩或明文回退。正则匹配超时时失败关闭。 |
| [TsubasaSharp.Dns.Host](../../src/TsubasaSharp.Dns.Host/README.md) | 围绕 Dns 的受校验生命周期：回环优先的 UDP 与可选 TCP 监听器、进程内解析、状态与释放。 | 除 CLI 的进程内路径外未接入任何主机；非回环绑定需要显式允许客户端列表。没有守护进程、重载或持久化。 |

### 配置、节点与身份

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Config](../../src/TsubasaSharp.Config/README.md) | 带版本的严格 JSON 契约（服务器与客户端文档，含可选的 `quicStream` 段）、确定性序列化与脱敏序列化、密钥引用以及本地数据路径规划。 | 只是解析库；无效输入以结果返回而不是抛出异常。解析不读取密钥或令牌存储；存储存在性与运行时冲突由主机适配器强制校验。 |
| [TsubasaSharp.Nodes](../../src/TsubasaSharp.Nodes/README.md) | 节点清单、访问凭据、带校验和的本地快照、分享 URI，以及一次性有界订阅读取。 | 没有调度器、运行时切换或主机集成；凭据存储只存在于进程内。 |
| [TsubasaSharp.Identity](../../src/TsubasaSharp.Identity/) | P-256 节点与成员密钥及 ID、已签名的成员日志归约器、邀请令牌与进程内分享授权账本。 | 不是账户系统，也未接入传输或主机。除非调用方提供保护器，文件密钥未加密。 |
| [TsubasaSharp.Qr](../../src/TsubasaSharp.Qr/) | Nodes 使用的 QR 载荷渲染辅助。 | 只是展示辅助，不是凭据存储。 |
| [TsubasaSharp.Rollout](../../src/TsubasaSharp.Rollout/) | 发布清单的签名与验签布局辅助。 | 不是发布流水线或更新机制。 |

### 平台集成

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Tun](../../src/TsubasaSharp.Tun/README.md) | TUN 的操作系统路由适配器：Linux 的 iproute2 后端与 Windows 的有界 IPv4 NetTCPIP 后端，另含只读本地 IPv4 接口清单（`ReadLocalInterfacesAsync`）。 | 是库，不是守护进程。Windows 路由变更只有伪运行器覆盖，外加一个只读快照探针；实际变更未测试。没有 macOS 路由后端。 |
| [TsubasaSharp.Tun.Host](../../src/TsubasaSharp.Tun.Host/README.md) | 显式启用的前台 Windows TUN 宿主切片：打开 Wintun、规划分流 TUN 抓取/保护、应用带日志的 IPv4 路由事务、恢复/回滚陈旧状态，并以注入 TCP 流打开回调运行真实 `TunPipeline` + `VpnHoodTcpTerminator`。包含独占锁的持久化文件日志存储。 | 仅由 `run --tun-adapter ... --tun-state-dir ...` 使用；目标 IPv4 TCP 经 `ClientHost.DispatchTunTcpAsync` 与同一 QUIC-STREAM/1 策略/出口。UDP/DNS、ICMP、分片、IPv6 与受保护目标被丢弃；本地/中继/私有默认/平台保留保护生效；清理在适配器仍打开时回滚路由，回滚失败保留日志并标记宿主故障。没有服务、DNS/Fake-IP、UDP 传输、Desktop/ServerHost 集成或真实 Wintun/路由验证；测试使用注入替身。 |
| [TsubasaSharp.Tun.Primitives](../../src/TsubasaSharp.Tun.Primitives/) | 共享的底层 TUN 原语与平台设备：Linux /dev/net/tun、Windows Wintun 与 macOS utun（`MacOsUtunDevice`），由 `TunDeviceFactory` 选择。 | 只是构件；显式启用的 `Tun.Host` Windows 切片使用 Windows Wintun 设备，macOS utun 设备在本树中也没有路由后端或实际验证。 |
| [TsubasaSharp.SplitTun](../../src/TsubasaSharp.SplitTun/README.md) | 完整与分流 TUN 的抓取规划、保护排除、Fake-IP 覆盖，以及事务日志状态机。 | 库的默认日志存储在内存中；`TsubasaSharp.Tun.Host` 提供独占锁的持久化文件存储，并且是唯一组合该规划器的宿主（Windows CLI 显式启用路径）。其他宿主与 Desktop 路径均未组合。 |
| [TsubasaSharp.SystemProxy.Host](../../src/TsubasaSharp.SystemProxy.Host/README.md) | 校验系统代理计划、记录原始值，并在 Windows、GNOME、macOS 与子进程环境覆盖层上以事务方式应用、还原或恢复设置。 | 需要显式同意；只有注入后端，真实操作系统行为未验证。没有看门狗、管理员范围、WinINet/WPAD/PAC。 |
| [TsubasaSharp.SystemTuning](../../src/TsubasaSharp.SystemTuning/README.md) | 仅 Linux 的显式管理员 TCP 自动调优，位于 `tsubasa network-tuning` 背后：只把 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值提高至至多 32 MiB，保留最小值与默认值，写入带 SHA-256 封条的日志并读回校验与回滚，可选安装自有的 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` drop-in。 | 要求有效 root 与同意，作用于当前网络命名空间（在该空间内为宿主全局），绝不改动 `net.core.*`；没有自动还原、守护进程、看门狗、跨进程锁或命名空间切换。测试只用注入文件系统；真实 Linux 适配器尚未经实机验证。 |
| [TsubasaSharp.Firewall](../../src/TsubasaSharp.Firewall/) | Linux nftables 泛洪防护辅助。 | 只是辅助库；尚未接入。 |
| [TsubasaSharp.Gateway](../../src/TsubasaSharp.Gateway/) | 不依赖载体的 L3 策略、五元组/流绑定模型、IP 包处理、流挂接与监听防火墙声明。 | 尚未接入；绑定 TS1 的 L3 适配器已删除，不再有数据包转发网关运行时。只在内存中测试。 |
| [TsubasaSharp.KernelGateway](../../src/TsubasaSharp.KernelGateway/) | 部分的 Linux 内核网关 TUN、路由与防火墙辅助，带日志。 | 尚未接入；没有特权端到端验证。 |
| [TsubasaSharp.Relay](../../src/TsubasaSharp.Relay/README.md) | 中继路由封套、拓扑、标识符与分享授权模型。 | 不再有逐跳运行时、端点或载体接线：`RelayHopNode` 与 TS1 对端认证接缝已删除。尚未接入；失败关闭。 |

### 诊断与桌面

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.Diagnostics](../../src/TsubasaSharp.Diagnostics/README.md) | 25 项检查目录、证据分类、双语消息、报告生成、泄漏防护评估（不是强制）、修复预览，以及内存中的报告存储。 | 不附带探针，不做网络 I/O，也没有修复执行器。脱敏是尽力而为；导出需要确认。 |
| [TsubasaSharp.Diagnostics.Host](../../src/TsubasaSharp.Diagnostics.Host/README.md) | 白名单式主机探针适配器：默认只有规则快照，最多一个 TLS 探针、一个本地代理探针，以及五个可选的配置派生检查。 | 25 项检查中最多八项能有探针；它从不读取密钥，也不能证明执行、连通性或信任；未接入 CLI；桌面运行时只显式组合配置派生探针，绝不使用网络探针。 |
| [TsubasaSharp.Desktop](../../src/TsubasaSharp.Desktop/README.md) | Fluent 2 浅色/深色 Avalonia 壳：七个页面、会话级主题与共享进程内运行时。Nodes 显示实时已配置的薄 QUIC-STREAM/1 出口及经核实的载体/健康；Policy 显示已编译快照、出口池、选择器与规则；Tools 显式运行配置派生诊断并展示全部 25 项结果，不可用或不确定的状态如实保留。Settings 区分结构有效性与运行时准入。 | 自动化调色板/对比度检查、无头渲染与默认窗口的 Windows 10 原生走查，不是完整的键盘、读屏或 DPI 审计。这些渲染与走查早于检查卡片，尚无新卡片的原生截图。Desktop 保持仅 LegacyV0（无 HTTP/3）且禁用 UDP/DATAGRAM 显式启用（Desktop.Runtime 保持 DATAGRAM 关闭）、TUN、系统代理变更、Fake-IP、LAN 共享、流量指标、网络/操作系统诊断、修复或持久化设置；没有打包构建。GUI 的信任根与规则集存储选项以及等待完成的窗口退出清理仍暂缓。Windows 10 上真实对外连接成功尚未验证。 |
| [TsubasaSharp.Desktop.Core](../../src/TsubasaSharp.Desktop.Core/) | 桌面壳背后的本地工作区、配置、快照与导入预览模型。 | 与 UI 无关，也不联网。 |
| [TsubasaSharp.Desktop.Runtime](../../src/TsubasaSharp.Desktop.Runtime/README.md) | 桌面壳背后的进程内控制器：严格配置加载与校验、策略与密钥准入、进程内 DNS、真实 QUIC-STREAM/1 ClientHost 组合、生命周期控制、脱敏快照、已编译规则检查、薄直连出口健康，以及仅限配置派生的诊断。 | 仅一个回环 SOCKS5/HTTP TCP 入口；不声明 SOCKS5 UDP ASSOCIATE，也不启用 DATAGRAM。不运行网络或操作系统探针，也不执行修复。不含 HTTP/3、TUN、系统代理、Fake-IP、LAN 或中继变更，也不持久化设置。取消校验会释放已组合资源；宿主或经核实出口丢失时，Refresh 会清除过期的 Connected/载体状态；只有全部出口均为 Healthy 时汇总健康才为 Healthy。预期失败返回结构化结果；日志有界，快照不含密钥。本机 Windows 10 宿主尚未验证真实 QUIC-STREAM/1 对外连接成功。 |

### 支持性库与工具

| 项目 | 职责 | 边界 |
| :--- | :--- | :--- |
| [TsubasaSharp.NetemBench](../../src/TsubasaSharp.NetemBench/) | 网络仿真基准测试工具。 | 只是基准工具；结果不构成生产证据。 |
| [TsubasaSharp.UdpIoBench](../../src/TsubasaSharp.UdpIoBench/) | UDP I/O 基准测试工具。 | 只是基准工具；结果不构成生产证据。 |

## 怎样阅读模块 README

模块 README 会更深入地说明线格式、API、限制与测试范围。如果本页与某个项目的 README 不一致，以 README 与代码为准——也请告诉我们，因为文档漂移就是缺陷。

库切片、已接入主机与明确非目标之间的完整边界，见[项目状态](status.md)。端到端路径见[架构](architecture.md)。

## 相关文档

- [架构](architecture.md) —— 各切片如何组成已接通的流路径
- [项目状态](status.md) —— 能力矩阵与明确非目标
- [安全模型](security.md) —— 信任边界、限制与证据
- [开发与测试](development.md) —— 构建与测试流程
- [文档索引](index.md)

---

**简体中文** | [English](../en/modules.md)
