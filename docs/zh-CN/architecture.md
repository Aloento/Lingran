# 架构

**简体中文** | [English](../en/architecture.md) · [文档索引](index.md)

Lingran 拆分为多个有明确边界的 C# 小项目，便于各自测试。面向用户的路径是一条薄管线：回环代理入口把 TCP 流交给客户端宿主，策略选择出口，载体把流传输到服务器，出口授权并连接数值目标。默认载体路径是两级 **StreamCoreV1 UDP → T1/TLS-TCP**；当前 main 另外在 ClientHost/CLI/Desktop/ServerHost 接入显式 opt-in 的三级链 **StreamCoreV1 UDP → FastTCP（fake-TCP）→ T1/TLS-TCP**（配 `tcpFallback=false` 也可 raw-only；`lossyWan` 是进一步的两端 opt-in），但 FastTCP 默认关闭且尚未通过资格验证。

## 数据路径

```text
Application
  → Entry (loopback HTTP CONNECT · SOCKS5 CONNECT; UDP ASSOCIATE fails closed)
  → ClientHost (policy snapshot · custom DNS for domains · live exit health)
  → current: StreamCoreV1 UDP (TLS 1.3 + TS1Q per flow)
       ↳ same-port T1/TLS-TCP fallback for new flows when UDP is unavailable/lost
     explicit alternatives: tlsTcpV1 direct · http3Exit cover
  → ServerHost (HTTPS cover + StreamCore/T1/HTTP3 exit listener)
  → Exit (TcpExitProtocol; numeric allowlist)
  → TCP destination

Windows TUN opt-in: Wintun IPv4 TCP packet → TunPipeline → TCP terminator
  → ClientHost.DispatchTunTcpAsync → same policy and selected exit
```

## 最终载体回落决定

用户批准的最终架构是三级回落：

```text
StreamCoreV1 (UDP)
  → FastTCP (fake-TCP)
    → T1 (kernel TCP + TLS 1.3)
```

三个载体共享同一隧道核心与公共优化：会话/流生命周期、TS1Q 准入、TcpExit 策略、出口选择/退避/回切、指标与日志、分帧/缓冲池/可行时的少拷贝，以及调度/批量 I/O。只在传输语义必要时分叉：StreamCoreV1 专用的 FEC/HARQ、Linux `sendmmsg`/`recvmmsg`、GSO/GRO 与 pacing；FastTCP 专用的 TCP 线协议/状态机/重传/校验/窗口缩放/SACK/RACK/TLP/公平拥塞控制；T1 专用的内核 TCP/TLS 记录处理与内核拥塞控制。每个载体保留唯一容量权威；不允许上层绕过其拥塞控制另铺恒定速率泵。**默认配置仍是 StreamCoreV1 → T1 两级。** 当前 main 已把 FastTCP 作为显式 opt-in 中间级接入（`fastTcpRaw`，raw-only，或配 `fastTcpFallback=true` 加 raw 独立端口的三级）；FastTCP 必须通过同场淘汰线后才升级为默认，尚未通过资格验证。

## 分层与职责

| 平面 | 主要项目 | 职责与边界 |
| :--- | :--- | :--- |
| **客户端入口** | `Entry` | 回环 HTTP CONNECT 与 SOCKS5 CONNECT；产生强类型流请求。不做 DNS、策略或拨号。仅当出口声明 UDP 时才接受 UDP ASSOCIATE，当前没有配置声明。 |
| **客户端宿主与策略** | `ClientHost`、`Policy`、`Policy.RuleSets`、`RuleSets.*` | 有序策略、池、出口选择器、保护底线、运行时健康、逐地址 DNS 重评估与选中出口。只分派允许的 `route`；无直连回退；已有流不改路由。 |
| **DNS** | `Dns`、`Dns.Host` | DoH/DoT/UDP/TCP 上游、缓存与 CLI 域名目标的进程内解析。无 DNS 监听器；Fake-IP 仅 schema 且被拒绝。 |
| **默认载体** | `StreamCore`、`StreamCore.Carrier`、`StreamCore.Security`、`StreamCore.Client` | 自研 C# StreamCoreV1 引擎、共享监听器解复用、TLS 1.3 + TS1Q 安全层与客户端组合器。默认 UDP 配置；`StreamCoreTcpFallbackClientHostComposer` 增加同端口 T1 回退、真实就绪探测、有界退避与熔断器。每 TCP 流一个会话。 |
| **TCP 回退载体** | `TlsTcp`、`TlsTcp.Portable`、`TlsPortable` | 真实 TCP + TLS 1.3 多路复用，带 10 字节帧、credit 窗口流与内核 TCP 拥塞控制。`TlsPortable` 是便携/Desktop 路径使用的纯 C# 仅 TLS 1.3 后端。 |
| **Cover 与 MsQuic** | `QuicStreams`、`MsQuic`、`MsQuic.Hosting`、`QuicLook`、`Cover`、`Auth` | 显式 `http3Exit` cover（TCP 上 HTTP/1.1+HTTP/2，UDP 上 HTTP/3）与仅客户端 `u2Look`；cover/L3 使用 MsQuic 运行时与宿主；bearer 准入与 TLS 校验。不再保留默认 QUIC-STREAM/1、FEC 或 LUC 载体。 |
| **服务器** | `ServerHost`、`Config` | 严格配置/schema、证书预检、HTTPS cover 监听器、bearer 令牌生命周期、`quicStream`（StreamCoreV1+T1/`tlsTcpV1`/`http3Exit`）或 `l3`、可选宿主自管 ACME（公共 CA/真实 DNS 未资格验证）。 |
| **出口** | `Exit` | 版本 1 数值 TCP/UDP 线编解码、授权/连接器契约与套接字连接器。默认拒绝；核心出口不做 DNS/NAT/防火墙。当前产品配置只交付 TCP 出口。 |
| **研究与基准** | `FastTcp`、`NetemBench`、`UdpIoBench`、`TcpStack` | 仅 C# 的 FastTCP 引擎原型/实验，加显式 opt-in 的 raw 包载体（`FastTcp.Raw`，默认关闭）、引擎/基准辅助与 FairBench 工具。T1 仍是最终回退；T2 经批准可通过 C# P/Invoke 使用已有许可证兼容驱动，不编写新的内核/C 驱动。 |
| **Desktop** | `Desktop`、`Desktop.Runtime`、`Desktop.Core` | Avalonia 开发者预览共享真实进程内运行时：StreamCoreV1 + T1 回退（默认）、直接 `tlsTcpV1`、显式 `http3Exit` 与可选 `u2Look`，以及显式 opt-in 的 FastTCP raw / 三级回退（`fastTcpRaw`、`fastTcpFallback=true`）。界面展示配置载体计划与观测到的主路径/回退/等待连接/未验证状态，并提供非敏感结构化 `quicStream` 编辑器（准入密钥仅环境变量名）。无 TUN/系统代理/Fake-IP/局域网/UDP 入口/持久化；归档 smoke 不启动 GUI。 |
| **移动客户端基础** | `Mobile.Core`、`Mobile.Android`、`Mobile.iOS*` | 共享 L3 配置加载器、基于 `L3QuicClientSession` 的 `L3QuicTunClient`、捕获计划与 VPN 生命周期；Android 调试签名预览与未签名 iOS 模拟器应用+扩展。两者都未验证设备运行时。 |
| **L3 宿主（显式启用）** | `L3`、`L3.Quic`、`L3.Hosts` | 确定性 QUIC-L3/1 核心、带 TS1Q/DATAGRAM/租约/控制的 MsQuic 会话、TUN 客户端路由后端与 Linux/macOS 内核网关及 Windows WinDivert Model R2 网关。只在配置 `l3` 与 `--l3 --l3-state-dir` 时组合。 |
| **平台显式启用** | `Tun.Host`、`Tun`、`SplitTun`、`SystemProxy.Host`、`SystemTuning`、`Diagnostics*`、`Acme` | 前台 Windows TUN、系统代理事务辅助、Linux TCP 调优、诊断与 ACME。仅显式参数/同意；都不在默认代理路径中。 |
| **配置** | `Config` | 严格版本化 JSON 契约、密钥引用、校验与脱敏序列化。解析不读取密钥，也不绑定套接字。 |

## 组合规则

- **一个默认数据平面，默认两级：** `streamCoreV1` 是默认 UDP 配置并默认启用同端口 T1 回退（`tcpFallback` 默认 `true`）；`tlsTcpV1` 直接选择 T1；`http3Exit` 是显式 cover。显式 opt-in 的第三级 FastTCP 通过 `fastTcpFallback=true`、启用 `tcpFallback` 以及独立的 `fastTcpRaw.serverPort`/`--fasttcp-raw-port` 提供；默认关闭且未过门。客户端与服务端配置必须一致。已移除的 `legacyV0`、QUIC-FEC/1、QUIC-UDP-FEC/1、LUC/1 与 thin-QUIC 被拒绝，不存在就地协商或回退到它们。
- **故障切换边界：** 真实 StreamCoreV1 UDP 就绪探测决定回退。UDP 失败/失联时只把新流切换到 T1，使用有界恢复探测与熔断器；已有流不迁移，Open 失败不重放，后台探测只影响后续流。两个载体都不可用时失败关闭，没有 DIRECT 路径。
- **失败关闭：** 服务器只连接匹配数值允许列表的目的地；客户端只在策略选中允许出口时连接。缺失事实使规则跳过；畸形输入、已移除字段与未知配置被拒绝。没有开放中继或出口侧 DNS 解析。
- **TLS 与密钥：** 所有载体都要求 TLS 1.3 且禁用 0-RTT。信任根来自 CLI 参数（`--trust-root`、`--dns-trust-root`），不在配置中。凭据是环境/文件引用；证书与私钥必须仅属主可访问。StreamCoreV1/T1 要求显式 PEM 信任根。
- **显式平台变更：** TUN、系统代理变更与 Linux TCP 调优只通过专用命令/参数运行。`check-config` 与普通 `run` 不会应用它们。核心绝不在载体拥塞权威之上另铺恒定速率泵。

## 磁盘状态

| 状态 | 位置 | 说明 |
| :--- | :--- | :--- |
| 服务端 bearer 令牌 | `quicStream.tokenStoreDirectory/bearer-tokens.json` | 只保存 SHA-256 摘要；私有目录；`token` 命令管理生命周期。 |
| 规则集存储 | `rule-sets-bootstrap` / `--rule-set-store` 传入的目录 | 从内嵌目录离线初始化；只读加载；订阅更新在下次启动生效。 |
| TUN 事务日志与锁 | `--tun-state-dir`（`tun-host.lock`、`journals/`） | 持久回滚/恢复；仅显式前台运行。 |
| 系统代理日志 | `--system-proxy-app-data` 目录 | 支持显式 `system-proxy-recover`；OS 变更未验证。 |
| Linux TCP 调优 | `/etc/sysctl.d/90-lingran-tcp-autotune.conf`、`/var/lib/lingran/tcp-autotune/journal.json` | 仅 `network-tuning apply --consent --persist`；不自动恢复。 |

## 相关页面

[协议与模式](protocols.md) · [模块地图](modules.md) · [安全与信任](security.md) · [状态与限制](status.md)

---

**简体中文** | [English](../en/architecture.md) · [文档索引](index.md)
