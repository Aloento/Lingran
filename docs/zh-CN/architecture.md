# 架构

[English](../en/architecture.md) | **简体中文** · [文档索引](index.md)

Tsubasa-Sharp 拆分为多个边界清晰的小型项目，便于各自测试。面向用户的路径是一条薄管线：回环代理入口把流交给客户端宿主，策略选择出口，QUIC-STREAM/1 把流承载到服务端，出口授权并连接数值目标。

```text
应用程序
  → Entry（回环 HTTP CONNECT · SOCKS5 CONNECT · 按需 SOCKS5 UDP ASSOCIATE）
  → ClientHost（策略快照 · 域名自定义 DNS · 实时出口健康）
  → QUIC-STREAM/1 配置（默认 LegacyV0，或按需 http3Exit）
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
| **传输** | `QuicStreams`、`MsQuic`、`MsQuic.Hosting`、`QuicLook`、`Auth` | QUIC-STREAM/1 的 `legacyV0` 与 `http3Exit` 配置、bearer 准入、TLS 1.3 校验、TCP 流、可选 LegacyV0 UDP DATAGRAM、有界流与超时。`QuicLook` 是为显式 `http3Exit` + `lookProfile: u2Look` 提供的受管、仅客户端 U2 外观栈；服务端 schema 与出口语义不变。无回退配置或载体。 |
| **服务端** | `ServerHost`、`Cover`、`Auth`、`Config` | 严格配置加载、HTTPS cover 监听器、cover/QUIC 证书处理、bearer 令牌生命周期、可选出口服务，以及显式启用的宿主自持 ACME 生命周期（公共 CA/实时 DNS 未经资格验证）。 |
| **出口** | `Exit` | 版本 1 数值 TCP/UDP 线格式编解码、授权器/连接器契约与套接字连接器。默认拒绝；无 DNS、NAT 或防火墙；UDP 仅为尽力而为。 |
| **平台显式启用** | `Tun.Host`、`Tun`、`SplitTun`、`SystemProxy.Host`、`SystemTuning` | 前台 Windows TUN 切片、系统代理事务辅助、Linux TCP 调优命令。全部需要显式参数或同意；都不属于默认代理路径。 |
| **桌面** | `Desktop`、`Desktop.Runtime`、`Desktop.Core` | 共享进程内运行时的 Avalonia 开发者预览。默认 LegacyV0/TCP，可显式启用 `http3Exit`（可选 `lookProfile: u2Look`）；DATAGRAM 关闭；未打包。 |
| **移动客户端基础** | `Mobile.Core`、`Mobile.Android`、`Mobile.iOS`、`Mobile.iOS.Core`、`Mobile.iOS.Tunnel` | Android：构建已验证的脚手架，含共享 `L3QuicTunClient`、基于 fd 的 POSIX TUN 设备、VPN 生命周期控制器与 Avalonia.Android 外壳（尚未做运行时验证；VPN 启动失败关闭）。iOS：Avalonia.iOS 外壳与真实 NetworkExtension 数据包隧道扩展，使用 `NEPacketTunnelFlow`（无原始 TUN fd）、经过校验的计划/生命周期，以及失败关闭的 provider/应用配置。未签名模拟器应用+扩展在 CI 构建成功，37 个托管测试通过；iOS 尚未在设备上运行、未签名/未配置 provisioning，应用启动失败关闭。无 OpenWrt 应用。见 [iOS 客户端基础](ios-client.md)。 |
| **配置** | `Config` | 严格版本化 JSON 契约、密钥引用、校验与脱敏序列化。解析不读取密钥，也不绑定套接字。 |
| **QUIC-L3/1 库（尚未接入代理宿主）** | `L3`、`L3.Quic` | 确定性 QUIC-L3/1 协议核心与 MsQuic 回环客户端/服务端会话（M1）。Android 基础的 `Mobile.Core` 以适配器和基于 fd 的 POSIX TUN 设备封装会话，但尚未在 Android 上做运行时验证，其 VPN 启动失败关闭。CLI、ServerHost 与 Windows TUN 均未组合 L3；不交付可实际使用的 L3 OS TUN 路径、路由、网关或转发运行时。 |

QUIC-L3/1 核心与回环会话库（`TsubasaSharp.L3`、`TsubasaSharp.L3.Quic`）作为 M1 库/会话切片存在于代码树中。Android 客户端基础在 `TsubasaSharp.Mobile.Core` 中新增 `L3QuicTunClient` 与基于 fd 的 POSIX TUN 设备，但仅构建已验证，尚未在 Android 上做运行时验证，在共享 L3 配置落地前其 VPN 启动失败关闭。iOS 基础位于 `TsubasaSharp.Mobile.iOS.Core`、`TsubasaSharp.Mobile.iOS.Tunnel` 与 `TsubasaSharp.Mobile.iOS`：其 NetworkExtension provider 通过 `NEPacketTunnelFlow` 而非 TUN fd 交换数据包。未签名模拟器应用与内嵌 `.appex` 在 CI 构建成功，37 个托管测试通过；尚未在设备上运行、未签名/未配置 provisioning，在共享 L3 设置与 iOS 原生 MsQuic 运行库落地前，其 provider/应用配置保持失败关闭。L3 尚未接入代理宿主、Windows TUN 或可部署网关；不交付可实际使用的 L3 OS TUN/转发运行时。旧未接入的 Gateway、KernelGateway、Firewall 与 Relay 项目及测试已被移除。

## 组合规则

- **一个面向用户的载体，两种配置：** `legacyV0`（默认）在独立 UDP 监听器/端口上运行 QUIC-STREAM/1；`http3Exit` 使用匹配的公共 cover 监听器/端口，在 TCP 上提供 HTTP/1.1+HTTP/2、在 UDP 上提供 HTTP/3。客户端与服务端必须一致；不存在原地协商或回退。
- **失败关闭：** 服务端只连接匹配数值允许列表的目标；客户端只在策略选中允许出口时连接。缺失事实会跳过规则，格式错误的输入会被拒绝，没有直连或默认回退。
- **UDP 需显式启用：** UDP DATAGRAM 需要 `legacyV0`、客户端 `enableDatagrams: true` 与服务端 `udpExit.allow`。UDP 允许列表独立于 TCP。`http3Exit` 仅支持 TCP 出口并拒绝 UDP 选项。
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
