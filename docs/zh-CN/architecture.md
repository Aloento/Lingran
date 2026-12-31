# 架构

[English](../en/architecture.md) | **简体中文** · [文档索引](index.md)

Tsubasa-Sharp 拆分为多个边界清晰的小型项目，便于各自测试。面向用户的路径是一条薄管线：回环代理入口把流交给客户端宿主，策略选择出口，QUIC-STREAM/1 把流承载到服务端，出口授权并连接数值目标。

```text
应用程序
  → Entry（回环 HTTP CONNECT · SOCKS5 CONNECT · 按需 SOCKS5 UDP ASSOCIATE）
  → ClientHost（策略快照 · 域名自定义 DNS · 实时出口健康）
  → QUIC-STREAM/1 家族（默认 LegacyV0；可按需启用 QUIC-FEC/1 TCP 配置或 http3Exit）
  → ServerHost（cover HTTPS + quicStream 出口监听器）
  → Exit（TcpExitProtocol，可选 UdpExitProtocol；数值允许列表）
  → TCP 目标 / UDP 数据报

Windows TUN 显式启用：Wintun IPv4 TCP 数据包 → TunPipeline → TCP 终结器
  → ClientHost.DispatchTunTcpAsync → 同一策略与选中出口
```

## 平面与职责

| 平面 | 主要项目 | 职责与边界 |
| :--- | :--- | :--- |
| **客户端入口** | `Entry`、`Socks5` | 接受回环 HTTP CONNECT、SOCKS5 CONNECT 与协商后的 SOCKS5 UDP ASSOCIATE，生成有类型的流请求。不做 DNS、策略或拨号。 |
| **客户端宿主与策略** | `ClientHost`、`Policy`、`Policy.RuleSets`、`RuleSets.*` | 编译并求值有序策略、池、出口选择器与保护底线；提供运行时健康、逐地址 DNS 重新求值与选中出口。只调度被允许的 `route`；无直连回退。 |
| **DNS** | `Dns`、`Dns.Host` | 为 CLI 域名目标提供 DoH/DoT/UDP/TCP 上游、缓存与进程内解析。CLI 不启动 DNS 监听器。Fake-IP 仍仅存在于 schema，CLI 会拒绝。 |
| **传输** | `QuicStreams`、`QuicFec`、`MsQuic`、`MsQuic.Hosting`、`QuicLook`、`Auth` | QUIC-STREAM/1 的 `legacyV0` 与 `http3Exit` 配置，以及显式启用的仅 TCP `QUIC-FEC/1` 配置（ALPN `ts1-quic-fec/1`，默认关闭；RFC 9221 DATAGRAM 承载载荷/修复符号并配可靠控制流，系统 Cauchy Reed-Solomon 编码，接收端信用；UDP CDF 未实现）。bearer 准入、TLS 1.3 校验、TCP 流、可选 LegacyV0 UDP DATAGRAM、有界流与超时。`QuicLook` 是为显式 `http3Exit` + `lookProfile: u2Look` 提供的受管、仅客户端 U2 外观栈（M4 加固与基准测试已合入；测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍，不声明速度优势或最终抗检测资格，且 u2Look 的抗检测评估尚未通过）；服务端 schema 与出口语义不变。没有静默回退配置或载体；QUIC-FEC/1 的显式仅客户端 `allowPlainFallback` 只可在发送 bearer 前因 ALPN `0x178` 被拒时重试普通 v1。 |
| **服务端** | `ServerHost`、`Cover`、`Auth`、`Config` | 严格配置加载、HTTPS cover 监听器、cover/QUIC 证书处理、bearer 令牌生命周期、可选出口服务，以及显式启用的宿主自持 ACME 生命周期（公共 CA/实时 DNS 未经资格验证）。 |
| **出口** | `Exit` | 版本 1 数值 TCP/UDP 线格式编解码、授权器/连接器契约与套接字连接器。默认拒绝；无 DNS、NAT 或防火墙；UDP 仅为尽力而为。 |
| **平台显式启用** | `Tun.Host`、`Tun`、`SplitTun`、`SystemProxy.Host`、`SystemTuning` | 前台 Windows TUN 切片、系统代理事务辅助、Linux TCP 调优命令。全部需要显式参数或同意；都不属于默认代理路径。 |
| **桌面** | `Desktop`、`Desktop.Runtime`、`Desktop.Core` | 共享进程内运行时的 Avalonia 开发者预览。默认 LegacyV0/TCP，可显式启用 `http3Exit`（可选 `lookProfile: u2Look`）；DATAGRAM 关闭；作为开发者预览包含在未签名 v1.0.0 便携归档中（归档 smoke 不启动 GUI）。 |
| **移动客户端基础** | `Mobile.Core`、`Mobile.Android`、`Mobile.iOS`、`Mobile.iOS.Core`、`Mobile.iOS.Tunnel` | Android：构建已验证的客户端，含基于 `L3QuicClientSession` 的共享 `L3QuicTunClient` 适配器、共享客户端 v1 配置加载（`files/l3/client.json`、信任根、环境/文件凭据）、感知捕获的 `VpnService.Builder`/POSIX fd TUN 路径、有界重连 VPN 生命周期控制器与 Avalonia.Android 外壳（尚未在 Android 上做运行时验证；配置缺失/无效或原生预检失败时失败关闭；已安装客户端在应用进程重启前不会重新加载）。iOS：Avalonia.iOS 外壳、生产 `NETunnelProviderManager` 控制器，以及基于 `NEPacketTunnelFlow` 的真实 NetworkExtension 数据包隧道扩展（无原始 TUN fd）。App Group 的 L3 配置/信任根/仅属主可读密钥加载接入真实 `L3QuicTunClient`/`L3QuicClientSession`；完整或分流捕获计划均已校验，生命周期保证所有权安全，扩展静态链接 CI 构建的固定 MsQuic/OpenSSL 归档。未签名模拟器应用与扩展在 CI 构建，55 个托管测试通过；iOS 尚未在设备或模拟器上运行，未签名/未配置 provisioning，配置必须手工置入（缺失/无效时失败关闭）。没有 OpenWrt 应用。见 [iOS 客户端基础](ios-client.md)。 |
| **配置** | `Config` | 严格版本化 JSON 契约、密钥引用、校验与脱敏序列化。解析不读取密钥，也不绑定套接字。 |
| **QUIC-L3/1 宿主（显式启用）** | `L3`、`L3.Quic`、`L3.Hosts` | 确定性 QUIC-L3/1 核心、MsQuic 客户端/服务端会话、带 Linux/Windows/macOS 客户端路由/地址平台的 `L3TunHost`，以及 Linux/macOS 14+ 内核网关后端与 Windows WinDivert Model R2 网关后端。CLI 与 ServerHost 只在显式 `l3` 配置及 `--l3 --l3-state-dir` 下组合它们；不支持的平台失败关闭。见 [QUIC-L3/1 宿主显式启用](l3-host.md)。 |

QUIC-L3/1 核心、会话库与 `TsubasaSharp.L3.Hosts` 组合成显式启用的原始 IP 宿主路径（IPv4/IPv6 转发；Linux/macOS 内核网关处理 NAT/ICMP，而 Windows WinDivert Model R2 网关在 WinDivert 之上的有界 C# 引擎中处理 NAT/允许列表/状态与内核发出的 ICMP 差错/PTB）；已合并的宿主路径接入 Linux、Windows 与 macOS 客户端路由/地址后端，以及 Linux/macOS 14+ 内核网关与 Windows WinDivert Model R2 网关（WinDivert 由操作者提供 2.2.2；不是 WFP 内核 NAT；LGPL/发布批准仍待完成）。macOS 网关为双栈，并针对 XNU 的 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退（真实门禁运行 52879994546 通过；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M）。Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过（真实 TUN + `L3TunHost` + QUIC + 内核网关 + 真实 TCP/UDP/ICMP 目标，含干净 `StopAsync` 回滚）。Windows Wintun 与 macOS utun 后端有真实地址/路由事务门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；（这两个平台的 full-tunnel 与 IPv6 绕过路由仅为计划/伪系统覆盖；macOS 不增加签名或 DNS 接管）。不声明 Windows 或 macOS 上完整的 L3 宿主栈真实客户端 OS TUN/路由流量运行。Android 客户端基础在 `TsubasaSharp.Mobile.Core` 中新增 `L3QuicTunClient`、共享客户端 v1 配置加载、感知捕获的 TUN 计划与基于 fd 的 POSIX TUN 设备，并接入 `TsubasaSharp.Mobile.Android`；它已通过构建验证（CI run `52746219529`，head `e7e0beae`），尚未在 Android 上做运行时验证，配置缺失/无效或原生运行时门禁失败时失败关闭。iOS 基础位于 `TsubasaSharp.Mobile.iOS.Core`、`TsubasaSharp.Mobile.iOS.Tunnel` 与 `TsubasaSharp.Mobile.iOS`：其 NetworkExtension provider 通过 `NEPacketTunnelFlow` 而非 TUN fd 交换数据包。其 provider 从操作者提供的 App Group 配置、信任根与凭据加载到共享 `L3QuicTunClient`，并通过 `__Internal` P/Invoke 链接固定的静态 MsQuic/OpenSSL 归档。其未签名模拟器应用与内嵌 `.appex` 在 CI 构建，55 个托管测试通过；尚未在设备或模拟器上运行，未签名/未配置 provisioning，配置既未实际 provision 也无法在应用内导入（缺失或无效时失败关闭）。旧未接入的 Gateway、KernelGateway、Firewall 与 Relay 项目及测试已被移除；Relay 未交付。

## 组合规则

- **一个面向用户的载体家族，三种显式配置：** `legacyV0`（默认）在独立 UDP 监听器/端口上运行 QUIC-STREAM/1；`QUIC-FEC/1` 是显式启用的仅 TCP 配置，ALPN `ts1-quic-fec/1`（默认关闭，协商 DATAGRAM，可靠控制流加 Cauchy Reed-Solomon 修复，无 UDP CDF）；`http3Exit` 使用匹配的公共 cover 监听器/端口，在 TCP 上提供 HTTP/1.1+HTTP/2、在 UDP 上提供 HTTP/3。客户端与服务端必须一致；不存在原地协商。唯一的回退是显式仅客户端 `quicStream.fec.allowPlainFallback` 在发送任何 bearer 字节前因 ALPN `0x178` 被拒时重试普通 v1。
- **失败关闭：** 服务端只连接匹配数值允许列表的目标；客户端只在策略选中允许出口时连接。缺失事实会跳过规则，格式错误的输入会被拒绝，没有直连或默认回退。
- **UDP 需显式启用：** UDP DATAGRAM 需要 `legacyV0`、客户端 `enableDatagrams: true` 与服务端 `udpExit.allow`。UDP 允许列表独立于 TCP。`http3Exit` 仅支持 TCP 出口并拒绝 UDP 选项；QUIC-FEC/1 使用 DATAGRAM 承载 TCP CDRL，不启用 UDP 出口。
- **TLS 与密钥：** QUIC 使用 TLS 1.3，禁用 0-RTT。信任根来自 CLI 参数（`--trust-root`、`--dns-trust-root`），不来自配置。凭据是环境/文件引用；证书与私钥必须仅所有者可访问。
- **显式平台变更：** TUN、系统代理变更与 Linux TCP 调优只能通过专用命令/参数运行。`check-config` 与普通 `run` 不会应用它们。

## 磁盘状态

| 状态 | 位置 | 说明 |
| :--- | :--- | :--- |
| 服务端 bearer 令牌 | `quicStream.tokenStoreDirectory/bearer-tokens.json` | 仅摘要；私有目录；通过 `token` 命令管理生命周期。 |
| 规则集存储 | 传给 `rule-sets-bootstrap` / `--rule-set-store` 的目录 | 从内嵌目录离线初始化；只读加载；订阅更新在下次启动采纳。 |
| TUN 事务日志与锁 | `--tun-state-dir`（`tun-host.lock`、`journals/`） | 持久化回滚/恢复；仅显式前台运行。 |
| 系统代理日志 | `--system-proxy-app-data` 目录 | 支持显式 `system-proxy-recover`；操作系统变更未验证。 |
| Linux TCP 调优 | `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf`、`/var/lib/tsubasa-sharp/tcp-autotune/journal.json` | 仅在 `network-tuning apply --consent --persist` 时写入；无自动恢复。 |

## 相关页面

[协议与功能](protocols.md) · [模块地图](modules.md) · [安全与信任](security.md) · [状态与限制](status.md)

---

[English](../en/architecture.md) | **简体中文** · [文档索引](index.md)
