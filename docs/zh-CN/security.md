# 安全与信任

[English](../en/security.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> 本页说明本仓库的设计意图与已测试边界。它不是独立审计、认证或生产安全声明。项目仍是从源码构建的预发布版本。

## 信任边界

| 边界 | 信任方 | 控制与假设 |
| :--- | :--- | :--- |
| **本地应用 → 回环代理** | 同一主机上以你的账户运行的进程 | 客户端只监听回环，提供 HTTP CONNECT 与 SOCKS5 CONNECT。只有当双方都显式启用 DATAGRAM 且协商成功时才提供 SOCKS5 UDP ASSOCIATE。局域网共享被拒绝。 |
| **客户端 → 服务端 QUIC 传输** | 客户端配置与显式 PEM 信任根 | 仅 TLS 1.3；从不提供或接受 0-RTT。客户端按 `--trust-root`（1–64 个 `CERTIFICATE` 块，至多 1 MiB）校验证书，它会替换平台信任；同时核对 endpoint 主机或 `serverName` 与 `serverAuth` EKU。不存在静默的配置或载体回退；显式仅客户端 `quicStream.fec.allowPlainFallback` 只可在发送任何 bearer 字节前因服务端拒绝 FEC ALPN（`0x178`）时重试普通 v1。 |
| **Bearer 准入** | 服务端令牌存储与配置 | 0 号流承载 bearer 准入帧；服务器在准入出口流前检查存储。存储保存摘要而非明文令牌。签发、轮换与吊销都是显式命令。 |
| **出口授权 → 目标** | 服务端数值允许列表与主机 OS 套接字 | 出口在拨号前按 `allow`（TCP）或 `udpExit.allow`（UDP）授权数值目标与端口。列表默认拒绝，按传输独立，不接受通配符、主机名或 `/0`。出口不运行 DNS 或开放中继。 |
| **配置 → 运行时** | 本地操作者 | 严格的版本 1 JSON 拒绝未知或重复字段、注释与错误类型。密钥作为引用留在文档之外。修改配置需要重启。 |
| **策略与 DNS** | 已编译策略快照、显式 DNS 设置与信任根 | 策略按顺序首个匹配，带保护底线且没有直连回退。自定义 DNS 在进程内运行，不回退操作系统解析器；每个解析出的地址都会重新求值。加密 DoH/DoT 需要 `--dns-trust-root`。不提供 DNS 监听器。 |
| **平台变更** | 操作者显式同意 | 系统代理变更需要按次同意参数；Windows TUN 需要显式 `run` 参数与提升权限；Linux `network-tuning` 需要 root 与 `--consent`。`check-config` 期间都不会运行。 |

## 证书、令牌与密钥

- **服务端证书：** `manualPem` 与 `manualPfx` 只有在带 `--allow-external-certificate-files` 时才加载外部证书和私钥文件。证书与私钥文件都必须仅所有者可访问。Unix 上清除组和其他用户权限（`chmod 600`）；Windows 上 ACL 只能允许当前用户、`SYSTEM` 与 `Administrators`。`selfSigned` 每次启动生成新的临时证书，不适合固定信任。
- **ACME：** schema 与 ServerHost 支持在显式配置后启用宿主自持的 ACME 生命周期。它需要账户密钥、HTTPS 目录、私有状态目录、服务条款与签发同意、验证与续期设置。公共 CA 签发与实时 DNS 验证尚未经过资格验证；没有专用的 ACME CLI 管理。文档中的实用方式是手动 PEM/PFX。
- **信任根：** `--trust-root` 用于 `run` 与 `check-config --check-secrets`；`--dns-trust-root` 独立，加密 DNS 必须提供。两者都是 1–64 个 `CERTIFICATE` 块的 UTF-8 PEM 包，至多 1 MiB，绝不存入配置。
- **客户端凭据：** CLI 只支持 `environment` 与 `file` 密钥引用，拒绝 `store`。文件密钥需要 `--secret-file-root <dir>`，必须是该根目录下单个、至多 4096 字节且仅所有者可访问的文件，并包含服务端签发的令牌。绝不要把令牌或私钥粘贴到共享配置、问题报告或仓库中。
- **令牌存储：** `bearer-tokens.json` 保存摘要。`token issue` 只显示一次明文（或用 `--output` 写入新的受保护文件）；丢失后需要重新签发或轮换令牌。存储与配置文件依靠文件权限/ACL 保护，而不是应用层加密。
- **私钥与证书口令：** 产品依赖主机所有权与 ACL 保护文件，不提供加密保险库。请同样保护 `ca.pem`、`server.pem`、`server-key.pem`、令牌目录及任何密钥文件。

## 传输与出口保证

- **QUIC-STREAM/1 LegacyV0：** QUIC v1 + TLS 1.3，ALPN `ts1-quic-stream/1`，无 0-RTT。0 号流认证一个 bearer 令牌；之后每条客户端双向流承载一条可靠 TCP 流，服务器绝不向客户端发起流。会话数、每连接流数、总流数、流数量与超时都有上限。
- **QUIC-FEC/1 TCP 配置：** 两端显式启用且默认关闭；独立 ALPN `ts1-quic-fec/1`，仅 TCP 出口。每条流保留一条可靠 QUIC 控制流，载荷与修复符号使用 RFC 9221 DATAGRAM，采用 GF(2^8) 上的系统 Cauchy Reed-Solomon 码。接收窗口与信用有界；UDP CDF 未实现，`tcpFec: false`/`udpFec: true` 会被拒绝。客户端还必须设置 `enableDatagrams: true`，启用 FEC 的服务端会自行对该监听器开启 DATAGRAM。`allowPlainFallback` 仅限客户端，且只用于上述 bearer 前的 ALPN 重试。不声明性能或抗检测优势。见 [QUIC-FEC/1](quic-fec.md)。
- **TCP 与 UDP 授权：** `TcpExitProtocol` 与 `UdpExitProtocol` 的目标都是数值。TCP 与 UDP 允许列表相互独立，开启 UDP 不会放宽 TCP 访问。流上限与超时限制资源占用；非法目标失败关闭。
- **UDP DATAGRAM：** 两端显式启用，且仅限 LegacyV0。它尽力而为，不提供排序、重传、去重、FEC、分片或可靠流回退。格式错误、未知、已关闭或尚未建立的数据报会被丢弃。Linux 高吞吐部署必须设置 `net.core.rmem_max >= 32 MiB`；产品绝不修改 `net.core.*`。
- **HTTP/3 cover 配置：** 两端在共享的公共 cover 端口上显式启用。服务器用共享证书快照在 TCP 上提供 HTTP/1.1 与 HTTP/2、在 UDP 上提供 HTTP/3；证书轮换对新握手生效。缺失或无效认证会进入普通 cover 管线。客户端使用显式信任根校验服务器名称，只使用 TLS 1.3 与 HTTP/3，不回退到 TCP/HTTP/2。不支持 WebTransport、0-RTT 或 HTTP/3 数据报。仅 TCP 出口；拒绝 `udpExit` 与 `enableDatagrams`。 `http3Exit` 上仅客户端的 `lookProfile: u2Look` 为 CLI 与桌面选择受管的 U2 外观栈；不会静默回退，只接受 CUBIC 且固定 U2 接收窗口，并拒绝 DATAGRAM 或相互冲突的调优。M4 加固与可行性基准测试已合入；测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍，不声明速度优势或最终抗检测资格（u2Look 的抗检测评估尚未通过）。

## 策略与 DNS

- 客户端策略按顺序求值不可变快照。需要缺失事实的规则会被跳过，不会当作匹配。只有策略选中允许的出口时流才会被准入。没有直连回退，也没有流中途改道。
- 回环、链路本地、组播、广播、本机/源地址和平台保留范围受保护且仅直连。私有范围默认直连，除非更早的显式 RuleBased 路由覆盖它们。CLI 宿主只会把 `route` 决策交给选中出口。
- 使用 `dns.mode: custom` 时，解析经配置的 UDP、TCP、DoH 或 DoT 上游在进程内完成。没有操作系统解析器回退、DoH/DoT 明文降级或 DNS 监听器。每个 A/AAAA 应答都会重新经过策略求值。基于主机名的 DoH/DoT 上游会失败关闭（`bootstrap_required`），因为 CLI schema 没有 bootstrap 地址字段；请使用 IP 字面量。Fake-IP 仅存在于 schema，CLI 会拒绝。
- 规则集匹配基于证据。内嵌目录有版本；订阅使用 GitHub HTTPS 与摘要。本发布切片没有离线发布者签名或固定签名密钥。采纳的规则集更新在下次启动生效，不支持热重载。

## 显式启用的平台变更

- **Windows TUN：** 只能通过 `run --tun-adapter <name> --tun-state-dir <dir>`，配合 IPv4 `split`/`full`、`includeIpv6: false`、Wintun 与提升权限运行。它拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。仅数值 IPv4 TCP；UDP、DNS、IPv6、分片和受保护目标会被丢弃或拒绝。所有自动化 TUN 测试都使用注入的平台、设备和流替身。未验证真实 Wintun 适配器、提升权限的路由变更、系统捕获或远程节点 TUN 会话。
- **系统代理：** 只有 `systemProxy.enabled: true` 并带按次同意与 app-data 参数时才运行；macOS 还需要服务名称。日志支持显式恢复。尚未验证真实操作系统代理变更。
- **Linux 网络调优：** 只有带有效 root 与 `--consent` 的 `network-tuning apply/restore`。它只管理 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 最大值（至多 32 MiB），绝不碰 `net.core.*`，影响当前网络命名空间中的所有 TCP 套接字，只有 `--persist` 才持久化，也不会安排自动恢复。测试使用虚拟文件系统。

## 已知限制与非目标

- 不声明独立安全审计、模糊测试、生产加固评审或侧信道评估。原生 QUIC 测试是受环境门控的回环测试；CI 在 Windows x64、Ubuntu 24.04 x64 与 macOS 原生组（完整运行 `QuicStreams.Tests` 与 `CLI.Tests` 项目，以及选中的 ServerHost 原生组 4 项测试）上运行它们，而 H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。远程节点、有损网络、生产吞吐与抗检测都未经资格验证。
- 没有带标签/已发布的 v1.0.0 版本或签名安装器。不会自动安装或启动 OS 服务：桌面归档在 `service/README.md` 中说明可选的 C# ServerHost `service install|uninstall|status` 命令，操作者可在 Unix/Windows 上以提升权限显式运行；归档 smoke 只校验 README/help，C# 单元测试使用 fake 进程 runner/filesystem，不校验真实服务管理器安装与运行时。桌面仅作为未签名开发者预览二进制包含在便携归档中（归档 smoke 校验其文件，但不启动 GUI）：默认 LegacyV0 TCP，可显式启用 `http3Exit`（可选 `lookProfile: u2Look`）；DATAGRAM、TUN、系统代理、Fake-IP、局域网共享与持久化不可用；QUIC-FEC/1 未接入 Desktop。移动产物明确标注为 Android 调试签名预览或 iOS 未签名模拟器预览，不是可上架软件包。
- 不交付完整的移动 VPN 应用。Android 客户端基础仅构建已验证，尚未在 Android 上做运行时验证：它加载置入应用私有 `files/l3` 的共享客户端 v1 配置，接入真实 L3 QUIC 适配器与感知捕获的 VPN 服务，配置缺失/无效或原生预检失败时失败关闭，当前没有配置下发界面/Keystore 存储/DNS 代理，且已安装客户端在应用进程重启前不会重新加载。iOS 客户端基础（55 个托管测试）把操作者置入 App Group 的配置、信任根 PEM 与节点凭据文件（Unix 上仅属主可读；只支持 `environment`/`file` 引用）加载到共享 `L3QuicTunClient`/`L3QuicClientSession`，驱动基于 `NEPacketTunnelFlow` 的 `NEPacketTunnelProvider`，并静态链接 CI 构建的固定 MsQuic/OpenSSL 归档；其未签名模拟器应用与内嵌 `.appex` 在 CI 构建。尚未在设备或模拟器上做运行时验证，未签名也未配置 provisioning，没有配置导入 UI，应用不嵌入密钥；配置缺失或无效时失败关闭。不交付 OpenWrt 应用。原生 macOS arm64/x64 宿主使用固定、自构建的 MsQuic 2.6.5 OpenSSL dylib，并由 CI 执行；本手册的本地手工验证为 Windows x64。ARM64 构建只交叉编译、不执行原生测试。不声明 Linux 运维资格验证。
- L3 转发仅通过 [QUIC-L3/1 宿主显式启用](l3-host.md)所述的显式 opt-in 宿主路径提供；默认关闭，且绝不回退到 TCP/UDP 代理载体。CLI 与 ServerHost 只在显式 `l3` 配置及 `--l3 --l3-state-dir` 下组合它。客户端路由/地址后端支持 Linux、Windows 与 macOS（Linux 客户端全链端到端门禁——真实 TUN + `L3TunHost` + QUIC + 内核网关 + 真实 TCP/UDP/ICMP 目标——已在评审 tip `0b99e044` 于 2026-12-30 通过，含干净 `StopAsync` 回滚；Windows Wintun 与 macOS utun 后端有真实地址/路由事务门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；macOS 不增加签名）。ServerHost 组合 Linux 或 macOS 14+ 内核网关及 Windows WinDivert Model R2 网关（WinDivert 由操作者提供 2.2.2；不是 WFP 内核 NAT；LGPL/发布批准仍待完成），其中 macOS 网关为双栈，仅针对 XNU 丢弃 IPv4 Fragmentation Needed 的问题增加范围受控的有界 C# RFC 792 type 3 code 4 回退（真实门禁运行 52879994546 通过；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M）；Phase 1 WFP/WinNAT Windows 切片未交付。不声明 Windows 或 macOS 上完整的 L3 宿主栈真实客户端 OS TUN/路由流量运行；在缺少 OS 管理员权限的测试中注入 TUN/平台/网关替身，另有独立的 Linux 全链真实运行、Windows 部分真实宿主运行与 Windows/macOS 客户端地址/路由门禁。Linux 与 macOS 内核网关处理转发/NAT/ICMP；macOS 仅增加范围受控的有界 C# IPv4 Fragmentation Needed 回退，不使用用户态 NAT、转发、中继或其他合成 ICMP；Windows WinDivert Model R2 网关在 WinDivert 之上的有界 C# 引擎中处理 NAT/允许列表/状态以及内核发出的 ICMP 差错/PTB 转换，不合成 ICMP 回复。iOS 扩展在同一客户端契约之上以 `NEPacketTunnelFlow` 取代原始 fd，使用共享严格客户端配置/信任根/凭据加载器与静态链接 MsQuic，并在 App Group 配置缺失或无效时失败关闭；尚未在设备或模拟器上运行。旧 Gateway、KernelGateway、Firewall 与 Relay 项目及测试已移除；Relay 未交付。局域网共享被拒绝，CLI 拒绝 Fake-IP。
- HTTP/3 生产加固与抗检测未经资格验证，且 u2Look 的抗检测评估尚未通过。`http3Exit` 不支持 WebTransport、0-RTT 或 HTTP/3 数据报。

## 相关页面

[状态与限制](status.md) · [协议与功能](protocols.md) · [服务端配置](server.md) · [客户端配置](client.md) · [故障排查](troubleshooting.md)

---

[English](../en/security.md) | **简体中文** · [文档索引](index.md)
