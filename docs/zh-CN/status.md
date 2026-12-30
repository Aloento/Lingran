# 项目状态

[English](../en/status.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> **v1.0.0 尚未发布。** 没有 v1.0.0 tag、已发布版本、可安装包、安装器、服务或完整宿主。Tsubasa-Sharp 是带边界、经测试的预发布基础，不是生产产品；下文所述的脚本化 Windows x64 参考包只是本地验证切片，不是发布版本。

## 概览

仓库包含经测试的库、范围受限的客户端 CLI 与开发服务器，以及由进程内运行时支撑的 Avalonia 桌面外壳。三者都组合 thin **QUIC-STREAM/1** TCP 出口配置（默认 LegacyV0，原生 MsQuic）；CLI 还可显式启用公共 cover 端点上的 **Http3Exit** 配置，且 CLI 与共享的 `ClientHost` 库在 LegacyV0 下可在双方启用 RFC 9221 时承载可选的 thin **UDP DATAGRAM** 出口。TS1 会话/运行时、HTTP-lane 传输层、旧直连 TS1 MsQuic 载体/宿主 API、Relay 跳点运行时与 Gateway L3 适配器已在 v1 中移除；不存在旧传输层选择器或兼容承诺。

| 问题 | 回答 |
| :--- | :--- |
| v1.0.0 是否发布？ | 否。没有 v1.0.0 tag、已发布的包、安装器、服务或完整可部署宿主。 |
| 基础是什么？ | 基于 QUIC v1 + TLS 1.3 的 QUIC-STREAM/1 thin TCP 出口配置（`ts1-quic-stream/1`）与显式启用的 Http3Exit 配置（配置的公共 cover 监听器/端口上的标准 HTTP/3 cover/隧道）；二者与 `ClientHost`、`Entry`、`ServerHost` 和 `TcpExitProtocol` 组合。LegacyV0 另通过 `UdpExitProtocol`/`IUdpExitConnector` 提供可选的尽力而为 RFC 9221 DATAGRAM UDP 出口；以及策略、规则集、DNS、Config、Auth/ACME、Nodes 与平台库。 |
| 从源码可实际运行什么？ | `tsubasa` CLI 与 `ServerHost`：回环 SOCKS5/HTTP CONNECT、经 QUIC-STREAM/1（LegacyV0）或显式启用的 Http3Exit 配置（公共 cover 端点上的 HTTP/3 cover/隧道，含 H3+TUN 中继端点）的数值化 TCP 出口、域名目标的显式自定义 DNS、在客户端 `quicStream.enableDatagrams: true` 与服务端 `quicStream.udpExit.allow` 同时启用时经 QUIC-STREAM/1 DATAGRAM 的可选 SOCKS5 UDP ASSOCIATE、策略/规则集流程、离线 `simulate-policy`；Desktop 的检视与生命周期控制走同一 thin 路径（仅 TCP；DATAGRAM 保持关闭）。在 Windows 上，`run --tun-adapter <name> --tun-state-dir <dir>` 是显式启用的前台 TUN 选项，仅承载数值 IPv4 TCP，且仅由注入替身测试覆盖。 |
| 什么被禁用或未验证？ | UDP 默认关闭，未显式启用并完成 RFC 9221 协商时以不可用失败关闭；无可靠 UDP 回退与 FEC。另未支持或未验证：HTTP/3 生产级或抗检测资格、WebTransport、0-RTT，以及 Http3Exit 下的 HTTP/3 DATAGRAM/UDP 出口；真实/系统 TUN 抓包（显式启用的 Windows TUN CLI 切片仅有注入替身测试覆盖）、网关 L3 转发、中继跳点、远程节点与生产级验证、Windows/Linux ARM64 原生执行。原生 MsQuic 测试用例有环境门控，需应用本地的 2.6.5 OpenSSL 运行时，由操作者提供或通过 `scripts/ci/stage-msquic.py` 从固定产物暂存；Windows x64 打包脚本可将固定的 DLL 放到其生成包的应用本地，固定的 macOS dylib 则从固定的 MsQuic v2.6.5 与 OpenSSL 源码构建，并作为固定哈希的发布资产暂存。 |
| 不作哪些声明？ | 生产就绪、独立安全审计、性能/公平性/抗检测阈值、丢包网络或跨平台验证，或完整 VPN。 |

## 能力矩阵

| 能力 | 已实现的库切片 | 已接入宿主或 CLI | 显式不支持或未验证 |
| :--- | :--- | :--- | :--- |
| **QUIC-STREAM/1 与 HTTP/3 出口配置** | `TsubasaSharp.QuicStreams` 在原生 MsQuic 上以 LegacyV0 的独立监听器与客户端出口运行 `ts1-quic-stream/1`，并与真实 `ServerHost`/`ClientHost` 组合；客户端流 0 用 `TS1Q` bearer 帧与单字节回复准入。显式启用的 Http3Exit 配置则在匹配的公共 cover 监听器/端口上以 TCP 提供 HTTP/1.1+HTTP/2、以 UDP 提供 HTTP/3，共享同一证书快照/实时轮换并在 TCP 上提供 `Alt-Svc`；已认证 H3 POST 流沿用相同的 `TcpExitProtocol` 打开头与 `[1, TcpExitStatus]` 前缀，未认证或认证无效的请求原样进入 cover 管线。后续每个客户端双向流承载一条 `TcpExitProtocol` 流（IPv4 9 / IPv6 21 字节打开头、两字节 `[1, TcpExitStatus]` 回复与原始中继字节），或在首字节为 `0x02` 且双方协商 RFC 9221 DATAGRAM 时承载 UDP 控制打开（`0x02 | UdpExitProtocol.EncodeOpen`，10/22 字节）、三字节 `UdpExitProtocol.EncodeStatus` 回复与同连接的尽力而为 DATAGRAM（`u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`，6 字节头部）。未知、已关闭、尚未成功建立、格式错误、版本或类型错误的流数据报直接丢弃；载荷永不分片；最大 UDP 载荷 `min(65507, MaxDatagramSendSize - 6)`。UDP 默认/边界：准入前接收队列 32（接收后丢弃）、每流 16 条待处理数据报（丢最旧）、打开/认证 5 s、连接 10 s、空闲 60 s、最大流生命周期 5 min、清理 5 s；流并发上限与 TCP 共享；无排序/重传/去重/FEC/分片保证。TCP 默认：服务端入站双向流 66（max(66, MaxConcurrentFlowsPerConnection + 2)，上限 258）、每连接 64 条活动流、流接收窗口 16 MiB / 连接 64 MiB 且在 256 MiB 预算内、64 KiB 缓冲、5 s 头部超时、10 s 握手/准入/连接超时。客户端调优：流窗口 16 MiB、缓冲 64 KiB、连接窗口 64 MiB、`cubic`（默认）或 `bbr`。 | CLI 通过 `QuicStreamClientHostComposer.CreateHost` 组合所选的 `quicStream.profile`（默认 `legacyV0`，可选 `http3Exit`）（将 `quicStream.enableDatagrams`，默认 `false`，传入作为 DATAGRAM 开关），`check-config --check-secrets` 组合并释放同一宿主；`--trust-root <file>`（1–64 个 PEM 锚）必需且绝不存入配置。`ServerConfig.quicStream` 可选：必填 `bind` IP 字面量、`port`、已存在的 `tokenStoreDirectory`、非空数值 `allow` 列表；可选 `udpExit: { allow: [...] }` 启用 DATAGRAM 并映射到独立的 `UdpExitAllowlistAuthorizer`；TCP `allow` 永不授权 UDP；可选边界/调优。`check-config` 仅校验不绑定；`serve` 使用 `QuicStreamServerHost`（LegacyV0：真实 cover 宿主 + 独立监听器；Http3Exit：同一端口上的 cover Kestrel 监听器、HTTP/3 与隧道中间件；共享可热重载的 cover 证书快照；清理；证书重载无需重启监听器即可作用于新的 TCP/UDP 握手）。Desktop 运行时组合同一 composer，但保持 LegacyV0/仅 TCP 与 DATAGRAM 关闭。 | LegacyV0 保持默认，是冻结的实验性 v0 配置；Http3Exit 需显式启用。二者均禁用 0-RTT；Http3Exit 仅支持 TCP 出口，拒绝 `udpExit`/`enableDatagrams`，不支持 HTTP/3 DATAGRAM 或 WebTransport。LegacyV0 的 UDP DATAGRAM 仅显式启用（未协商时客户端返回不可用，服务端回复 `InvalidRequest` + FIN；无可靠流回退）；该路径不携带 TS1 包；无 FEC、HTTP/3 或 WebTransport。需应用本地的 MsQuic 2.6.5 OpenSSL 运行时（未入库；由操作者提供、由 `scripts/ci/stage-msquic.py` 为原生测试暂存，或由 Windows x64 参考打包放到应用本地）。CI 暂存固定运行时并在 Windows x64 与 Ubuntu 24.04 x64 上运行原生测试，并在 `macos-native` 作业中用固定 dylib 执行 macOS arm64/x64 的 QuicStreams 72/72、CLI 119/119 与 ServerHost 原生组 4/4；独立的 `build-test` macOS 运行器仍仅做纯托管构建/测试，ARM64 仅交叉构建不执行。Linux 高吞吐 UDP 部署需操作者设置 `net.core.rmem_max >= 32 MiB`（MsQuic 自行设置 `SO_RCVBUF`；本产品仅文档说明，绝不修改 sysctl）。显式启用的 Windows CLI TUN 切片仅对数值 IPv4 流复用该 TCP 出口（TUN 路径本身仍仅 IPv4 TCP，不启用 UDP DATAGRAM）；无真实 Wintun/路由证据，也无网关 L3 转发。无生产级验证、远程节点运行或吞吐/抗检测声明。Windows/Linux ARM64 原生执行未验证。原生测试用例受环境门控。 |
| **客户端入口与 CLI** | `Entry`（SOCKS5 CONNECT、HTTP CONNECT、可选 SOCKS5 UDP ASSOCIATE）、带注入直连 TCP 出口与可选 UDP 能力（`IClientHostDirectUdpExit`）的 `ClientHost`、Windows TUN 宿主切片（`TsubasaSharp.Tun.Host`）、按匹配的 TCP/UDP 传输事实进行策略评估、运行时派生的实时出口健康、域名目标的显式自定义 DNS、严格配置/密钥校验、规则集存储/订阅、离线 `simulate-policy`、系统代理命令与 Linux `network-tuning`。 | 回环 TCP 入口，且仅当组合的 QUIC-STREAM/1 直连出口协商 DATAGRAM、客户端 `quicStream.enableDatagrams: true` 与服务端 `quicStream.udpExit.allow` 同时启用时才提供可选 UDP ASSOCIATE；CLI 承载 TCP 流与可选 UDP 数据报。`run --tun-adapter <name> --tun-state-dir <dir>` 是独立的显式 Windows 前台 TUN 路径，仅承载数值 IPv4 TCP：打开/创建 Wintun，规划带受保护中继/本地/私有默认/平台保留路由的分流或完整 IPv4 抓取，应用带持久化日志的路由事务，并让获准 TCP 经同一 `ClientHost` 策略/选中的 QUIC-STREAM/1 出口中继；停止/Ctrl+C/启动失败都在适配器仍打开时清理并回滚，回滚失败保留日志。`simulate-policy` 用真实评估器评估严格版本 1 合成事实（最多 256 条流、262,144 字节），不打开套接字、不解析域名、不读取密钥，且仅对选中出口的 `Route` 标记 permit-route。 | 未协商时 UDP 不可用并失败关闭；无旧载体或可靠 UDP 回退。CLI 无 LAN 共享、本地 DNS 监听器、安装器或服务；无 OS 解析器回退。普通 `run`/`check-config` 仍拒绝配置了 `tun` 的文档；TUN 路径仅承载 IPv4 TCP，拒绝 UDP/DNS/自定义 DNS、系统代理、规则集存储、IPv6/IPv6 抓取与域名目标，且无真实 Wintun/路由证据。`network-tuning` 需有效 root 的 Linux + `--consent`，绝不由 `run`/`check-config` 调用，仅修改 `net.ipv4.tcp_wmem`/`tcp_rmem`，将 `net.core.*` 视为操作者所有且绝不写入，只有假文件系统测试。 |
| **出口库** | 版本 1 数值化 TCP 与 UDP 线协议编解码、`ITcpExitAuthorizer`/`IUdpExitAuthorizer`、`ITcpExitConnector`/`IUdpExitConnector`、`SocketTcpExitConnector`/`SocketUdpExitConnector`。 | `QuicStreamExitSession` 使用 `TcpExitProtocol` 及可选的 UDP DATAGRAM 控制/数据路径、授权器与连接器；旧 `TcpExitService`/`UdpExitService` 已移除。 | UDP 出口仅作为可选尽力而为 DATAGRAM 扩展接线；无 DNS、NAT 或防火墙；无可靠 UDP 回退与 FEC。 |
| **策略与路由** | 不可变快照、三值匹配、有序规则、池、保护下限与失败关闭默认值。 | ClientHost 与 CLI 中的有序 `policy.rules`/`policy.ruleSetIds`；基于实时出口状态的新流故障转移。 | 无主动延迟/目标/出口探测；无流内重路由；无直连回退；ClientHost 不支持接口地址集合。 |
| **规则集与订阅** | 确定性编译器与匹配器；固定 16 集内置包；经校验的存储、严格清单、订阅、回滚与离线 bootstrap。 | `--rule-set-store` 启用存储；`run` 启动订阅调度器；`rule-sets-bootstrap` 离线初始化首个存储。更新在重启后生效。 | 无热重载；每个存储单写者。订阅无离线发布者签名与固定订阅密钥，依赖 GitHub HTTPS 与摘要。构建器格式为原型。 |
| **DNS** | DNS 线协议编解码、DoH、DoT、UDP/TCP 上游、按池缓存、Fake-IP、回环监听器与进程内解析。 | CLI 自定义 DNS 仅使用进程内 `DnsHost`。策略先准入域名，再对每个 A/AAAA 结果重新评估；自定义信任根需显式提供。 | 无 OS 解析器钩子、默认 DNS 使用、CLI DNS 监听器、DNSSEC、DoQ 或 HTTP/2 上的 DoH。无明文回退。正则超时按失败关闭处理。 |
| **ServerHost、令牌与证书** | ServerHost 开发宿主、Cover HTTPS、Auth bearer 生命周期、ACME 操作/托管，以及 QUIC-STREAM/1 监听器组合（`QuicStreamServerHost`）。 | `serve` 与 `check-config`；令牌签发/列出/吊销/轮换；可选 `quicStream`（独立 LegacyV0 监听器，或匹配 cover 监听器上的 `http3Exit`；Http3Exit 中 `DirectServer` 为 null，由 `TunnelEndpoint` 报告绑定端点）；宿主自持 ACME 生命周期。无 `quicStream` 时仅 cover。 | 旧 `httpLane` 与 HTTP-lane 托管栈已移除。无公共 CA 或实时 DNS 验证；无 ACME CLI；无应用处理器、安装器、服务管理器或管理 UI。密钥静态未加密。证书重载（`QuicStreamServerHost.ReloadCertificateAsync`）从共享快照实时更新新的 cover TCP 与 QUIC/HTTP/3 握手；已建立的连接保留其证书。`quicStream` 与 `--tls12-compatibility` 冲突。 |
| **Desktop** | Fluent 2 浅色/深色 Avalonia 外壳，七个页面与进程内 `Desktop.Runtime` 控制器。 | 严格配置加载、连接/取消/断开/重试：一个回环 SOCKS5/HTTP TCP 入口，经真实 QUIC-STREAM/1 `ClientHost`。Nodes 仅对已验证连接的出口显示实时 thin 出口状态与 carrier/health；Policy 显示编译快照；Tools 仅运行配置派生诊断并如实列出全部 25 项；Settings 区分模式合法性与运行时接受。 | 未打包。无 HTTP/3、Desktop UDP/DATAGRAM 显式启用（Desktop.Runtime 保持 DATAGRAM 关闭）、TUN、系统代理变更、Fake-IP、LAN 共享、流量指标、网络/OS 诊断、强制实施或持久化设置。GUI 信任根/规则集存储选项与窗口退出等待清理仍待完成。未声明在 Windows 10 上成功建立真实远程/出站 QUIC-STREAM/1 连接。 |
| **平台集成** | TUN 规划/后端、Windows Wintun 设备与有界 IPv4 路由事务、显式启用的前台 Windows TUN 宿主切片（`TsubasaSharp.Tun.Host`，含真实 `TunPipeline`/TCP 栈与独占锁持久化文件日志）、事务化系统代理适配器、Linux `SystemTuning`。 | Windows TUN 宿主仅接入 `run --tun-adapter ... --tun-state-dir ...`（仅 IPv4 TCP；UDP/DNS/IPv6 被丢弃或拒绝；保护与清理/回滚同上）；系统代理 apply/restore 为每次运行显式同意的 CLI 选项；`network-tuning` 命令需显式管理员权限。 | TUN 宿主测试注入后端/设备/流替身：不声明真实 Wintun 适配器、路由/MTU/地址变更、系统 TUN 抓包、Desktop/ServerHost/服务集成或远程 TUN 会话已验证。其他 TUN 路径均未接入宿主；Windows 路由变更仍只有伪运行器测试加只读快照探测；真实 OS 代理变更未验证；Linux 自动调优仅有假文件系统测试。 |
| **诊断** | 25 项检查目录、证据分类、双语报告与显式启用的宿主探测适配器。 | CLI 不运行探测。Desktop Tools 仅显式运行配置派生检查（含规则集快照）；列出全部结果，不可用/不确定状态保持显式。 | 最多八项检查可带探测；结果不证明强制执行或连通性。无自动扫描或修复执行器。 |
| **身份、Relay、Gateway、MsQuic 辅助** | P-256 身份、签名成员资格归约器、共享授权账本；Relay 信封/拓扑/标识符/共享授权；传输层中立的 Gateway L3 策略/流模型与监听声明；`MsQuicConnectionStatisticsSnapshot` 与五个共享 MsQuic 宿主辅助。 | 无（MsQuic 辅助由 QuicStreams/ServerHost 组合）。 | 未端到端接入，也不是账号系统。Relay 跳点运行时/端点与 Gateway L3 适配器已移除；无可运行的 relay 跳点或数据包转发网关运行时。除快照外的 MsQuic 包装/载体 API 已移除。 |

## 本树已验证

- 仓库检查通过：`check-v1-tree.py`（91 个项目，48 源码、43 测试，无已退役旧项目引用）、`check-docs.py`（七个配对页面，链接可解析）、`check-privacy.py` 与 `privacy-scan.py --tracked`（0 发现）。
- 本地 Windows x64 Release 构建与运行成功，0 警告、0 错误。非门控运行通过：43 个测试程序集共 3,802 项，3,710 通过、92 跳过、0 失败。设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 并通过 `-p:MsQuicNativeDll=<path>` 提供运营者自备的 MsQuic 2.6.5 OpenSSL x64 DLL 时，原生门控运行也通过：共 3,802 项，3,790 通过、12 跳过、0 失败（QuicStreams 72/72、CLI 119/119、ServerHost 133 通过/1 跳过、Tun.Host 17/17）。
- 测试套件覆盖严格配置校验、回环 SOCKS5/HTTP CONNECT、经 QUIC-STREAM/1 的数值化 TCP 出口、TCP 的显式自定义 DNS、策略/规则集流程、auth/ACME、Cover 默认值、桌面运行时检视/生命周期、平台规划器以及注入的系统代理/TUN 后端，还覆盖可选 UDP DATAGRAM 回环用例（带标签控制流、同连接数据报、未协商失败关闭、共享并发上限、准入前/未知流/格式错误数据报丢弃、控制流 FIN/RESET 退役、空闲/生命周期到期、载荷边界、上游重置 `0x2002`，以及真实 `ClientHost` + `EntryServer` SOCKS5 UDP ASSOCIATE 中继）。它还覆盖显式启用的 Windows TUN 宿主切片（真实宿主、规划、持久化文件日志、`TunPipeline` 与 `VpnHoodTcpTerminator` 配合注入后端/设备/流替身，另有 CLI 与 `ClientHost` 接线测试）。原 TS1/Session、HTTP-lane、旧出口服务、Relay 跳点/节点与 Gateway L3 适配器测试已随对应运行时移除。
- 原生 QUIC-STREAM/1 测试用例为受环境门控的回环测试；本机记录证据为 Windows x64。CI 暂存固定的 2.6.5 OpenSSL 运行时，并在 Windows x64 与 Ubuntu 24.04 x64 上运行原生测试；`macos-native` 作业在 macOS arm64 与 x64 上用固定 dylib 执行 QuicStreams（72/72）、CLI（119/119）与 ServerHost 原生组（4/4），并断言零跳过；新增的 H3 `ServerHostHttp3NativeTests` 组（18 项）与 Cover HTTP/3 原生测试在 Windows/Ubuntu x64 原生作业中运行，但不在 `macos-native` 过滤器中；`build-test` 的 macOS 运行器执行纯托管测试套件（含 Network.framework TLS 1.3 opt-in 步骤）。Linux/Windows ARM64 库仅暂存并交叉构建，不执行。CI 原生证据不构成对远程节点、丢包网络、Linux/Windows ARM64 原生执行、Android、iOS 或生产的声明。
- Linux 高吞吐 thin QUIC DATAGRAM 部署需要操作者设置 `net.core.rmem_max >= 32 MiB`；MsQuic 自行设置 `SO_RCVBUF`。本产品仅记录这一要求，绝不修改 `net.core.*` sysctl。
- Windows x64 参考打包切片：`packaging/windows-x64/build.ps1` 发布自包含 CLI 与 ServerHost，将固定的 MsQuic 2.6.5 OpenSSL 与 Wintun 0.14.1 DLL 放到应用本地，并在 `artifacts/windows-x64/` 下生成 `manifest.json`、CycloneDX 1.5 SBOM、`SHA256SUMS` 与确定性 ZIP。`smoke.ps1` 在验证主机上校验了包内哈希、CLI 帮助、`check-config` / `--check-secrets` 宿主组合，以及打包后的回环 SOCKS5 -> QUIC-STREAM/1 -> TCP 回显流程。这只是单个平台切片，不是六平台交付物、发布产物或安装器；MsQuic DLL 仍未提交，打包产物本身未接入 CI（固定的 MsQuic 清单校验与原生门控测试另行接入 `.github/workflows/ci.yml`）。

## 未展示

- 可安装的 v1.0.0、完整宿主、系统 TUN 抓包或任何端到端 VPN 路径。
- 生产级传输验证、独立安全审计或认证。
- 生产吞吐、公平性、抗检测或六平台声明；完整无障碍审计；已打包桌面构建；在 Windows 10 上成功的真实出站 Desktop 连接。
- 公共 ACME 签发、实时 DNS 验证、真实 OS 系统代理变更、真实 Wintun 适配器/会话、真实 Windows 路由/MTU/地址变更、实时 Linux sysctl 验证，或 CLI 对真实远程节点的运行（包括经 TUN）。
- HTTP/3 生产级或抗检测资格、HTTP/3 DATAGRAM/UDP 出口、WebTransport、Desktop UDP/DATAGRAM 显式启用（Desktop.Runtime 保持仅 LegacyV0/TCP 且 DATAGRAM 关闭）、FEC 或可靠 UDP 回退，或 Relay/Gateway 转发运行时。

## 兼容性

- C# / .NET，目标框架 `net11.0`；SDK 由 `global.json` 固定（11.0.101）。构建/测试说明见[开发与测试](development.md)。
- 配置为严格版本 1：未知或重复字段被拒绝；不接受版本 0 文档。旧 `httpLane`/出口服务配置形状已移除。
- v1 不承诺旧传输层兼容。TS1/HTTP-lane 会话与传输层项目、旧 MsQuic 载体/宿主 API 及其测试已删除。thin 使用的协议/契约名称（如 `TcpExitProtocol`、Config `quicStream` 模型、Nodes `Ts1Credential`/快照模式名）有意保留。
- 无通用 OS 支持矩阵。TUN 设备实现覆盖 Linux、Windows（Wintun）与 macOS（utun，位于 `TsubasaSharp.Tun.Primitives` 的 `MacOsUtunDevice`），成熟度各不相同；平台路由后端只有 Linux 与 Windows。Windows 设备/路由切片仅由显式启用的前台 `run --tun-adapter ... --tun-state-dir ...` 选项组合，且只有注入替身测试；其他 TUN 路径均未接入宿主，macOS 设备在本树中没有路由后端或实际验证。QUIC-STREAM/1 需要 TLS 1.3，拒绝 `--tls12-compatibility`。

## 相关文档

- [架构](architecture.md) — 组件、流程与组合规则
- [安全模型](security.md) — 信任边界与验证局限
- [模块参考](modules.md) — 按角色列出每个项目
- [开发与测试](development.md) — 构建、测试与贡献流程
- [文档索引](index.md) · [README](../../README.zh-CN.md)

---

[English](../en/status.md) | **简体中文**
