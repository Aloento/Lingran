# QUIC-L3/1 主机显式启用（原始 IP）

<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

[English](../en/l3-host.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

QUIC-L3/1 是**显式启用、默认关闭**的原始 IP TUN 主机路径。它独立于旧版 `tun`/Windows TUN 功能切片，不替换也不改变 QUIC-STREAM/1 或 UDP 代理路径。配置 `l3` 的客户端需要 `--l3 --l3-state-dir <absolute-directory>`；服务端和客户端都必须配置 L3。本页说明面向用户的契约和证据边界。完整参数见 [CLI 参考](cli.md)。本页不声明 L3 完整或已通过所有平台资格验证。

## 范围与设计

- 仅 TLS 1.3、ALPN `ts1-quic-l3/1`、TS1Q bearer 准入、带动态租约的 QUIC DATAGRAM 原始 IP 传输，不回退到 QUIC-STREAM/1、HTTP/3 或 UDP 出口。
- Linux 与 macOS 14+ 内核网关处理转发、NAT（IPv4 与 IPv6）以及内核 ICMP/ICMPv6 错误。macOS 网关针对 XNU 丢弃错误 BUG 增加有界、范围受限的 C# IPv4 Fragmentation Needed（type 3 code 4）回退；不做其他用户态 NAT、转发或 ICMP。Windows WinDivert Model R2 网关是在签名 WinDivert 驱动之上的有界 C# 引擎，处理 NAT/允许列表/状态以及内核发出的 ICMP 错误/PTB 转换。它不是 WFP 内核 NAT，也不合成 ICMP 回复。
- 服务端 `l3` 与 `quicStream` 互斥。`--tls12-compatibility` 与 `l3` 一起会被拒绝（`host.l3_tls12_conflict`）。不支持的平台失败关闭（`host.l3_platform_unsupported`）。
- Desktop 未接入 `l3`。L3 模式下客户端绝不修改 OS DNS、`/etc/resolv.conf` 或系统代理设置。

## 平台要求

| 平台 | 客户端后端 | 服务端网关 |
| :--- | :--- | :--- |
| **Linux** | Linux TUN 路由/地址后端。全路径 E2E 在已审查提交 `0b99e044` 上于 2026-12-30 通过，包含真实 TUN、`L3TunHost`、QUIC、内核网关、TCP/UDP/ICMP 目标和干净的 `StopAsync` 回滚。 | Linux 内核网关（`L3LinuxGatewayBackend`），需要 root、nftables/conntrack/iproute2，支持 IPv4+IPv6。 |
| **Windows** | 提权的 Wintun 后端；通过真实地址/路由事务门禁。经 WSL2 Linux 内核网关的双栈套接字级 E2E 在 CI `52966391122`（提交 `afe19e14`）和合并后的 CI `52969721498` 通过。生产客户端平台现将限域入站 ICMPv4 type 3 / ICMPv6 type 1 防火墙允许规则纳入自有隧道适配器与租约的持久化日志事务；更新后的管理员 WSL2 E2E 在 tip `1802a6bd` 的运行 `52994456547`（双栈）与 `52994456584`（仅 IPv4）通过；在 tip `c1cf6380` 上，CI 运行 `53023443714` 的 split-dualstack 与生产 compact full-tunnel 两种模式均通过（每个作业 74 项聚焦托管测试、Windows E2E 1/1、Linux `GatewayRole` 1/1；full-tunnel 应用耗时 4048 ms，在 10 s 预留内）。 | WinDivert Model R2 网关（`L3WindowsWinDivertGatewayBackend`），需要操作者提供 WinDivert 2.2.2 目录。配合 WSL2 Linux 客户端的真实双栈主机路径门禁在 CI `52957182717`（提交 `10541758`）和 CI `52969721541` 通过。不是 WFP 内核 NAT；发布/LGPL 批准待定。 |
| **macOS** | 提权的 utun 后端；通过真实地址/路由门禁（CI `52734662828`：157/157 非特权 + 3/3 特权测试；在 main `650bcc98` 重跑 `52740444092`）。 | macOS 14+ 内核网关，支持双栈 NAT44/NAT66、PF 锚点和范围受限的 IPv4 Fragmentation Needed 回退（真实门禁运行 `52879994546`；服务端网关加 MsQuic 客户端会话原始数据包切片在运行 `52956904443` 通过）。 |

## 服务端配置

在有效的 version 1 服务端文档中添加 `l3` 段，而不是 `quicStream`。下面完整的 `l3` 最小段使用文档值；请替换令牌存储、接口、状态目录、地址池和允许列表。

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/tsubasa/tokens",
    "allow": [
      { "cidr": "0.0.0.0/0", "protocols": ["tcp", "udp"], "ports": [443] },
      { "cidr": "0.0.0.0/0", "protocols": ["icmp"] },
      { "cidr": "::/0", "protocols": ["icmpv6"] }
    ],
    "egressInterface": "eth0",
    "stateDirectory": "/var/lib/tsubasa/l3",
    "includeIpv6": true,
    "ipv4Pool": "203.0.113.0/24",
    "ipv4Gateway": "203.0.113.1",
    "ipv6Pool": "2001:db8:10::/64",
    "ipv6Gateway": "2001:db8:10::1",
    "maxSessions": 8,
    "mtu": 1500,
    "ttlSeconds": 60
  }
}
```

| 字段 | 规则 |
| :--- | :--- |
| `bind`、`port` | 专用 QUIC-L3/1 监听器的规范 IP 字面量和 UDP 端口 1–65535。`--ephemeral-ports-for-testing` 仅测试时绑定端口 0。 |
| `tokenStoreDirectory` | 已存在的绝对 bearer 令牌存储。令牌由 TS1Q 准入检查；每个会话运行租约清理。 |
| `allow` | 网关和 QUIC 服务器共享的 1–256 条显式目的地规则。`protocols` 是 `tcp`、`udp`、`icmp`、`icmpv6` 的非空子集。TCP/UDP 规则需要 `anyPorts: true` 或显式 `ports` 1–65535，二者不能同时使用；ICMP 规则不带端口。使用规范 CIDR。特殊、本地、地址池和网关目的地在允许规则之前被丢弃。示例使用宽泛占位值；真实使用请收窄。 |
| `egressInterface` | 用于内核转发/NAT 的已有主机出口接口，或 Windows 适配器别名。必须不同于 TUN。 |
| `stateDirectory` | 用于网关锁和持久化 journal/恢复数据的绝对专用状态目录。 |
| `includeIpv6` | 默认 `true`。为 true 时 `ipv6Pool` 和 `ipv6Gateway` 都必填；为 false 时两者都必须省略，并禁用 IPv6 租约/NAT。 |
| `ipv4Pool`、`ipv4Gateway` | 必填的规范 IPv4 地址池（无主机位）和网关地址。包含 IPv6 时，`ipv6Pool` 和 `ipv6Gateway` 是必填的规范值。地址池不得与主机/出口子网重叠。 |
| `maxSessions`、`mtu`、`ttlSeconds` | 1–32 个会话、MTU 1280–1500、TTL 1–300 秒（默认 8、1500、60）。 |
| `tunName` | 可选。Linux 默认 `tsl3s0`；macOS 默认 `auto`（内核分配的 `utunN`）或显式 `utun0`–`utun65534`。 |
| `pfAnchorName` | macOS 14+ PF 过滤锚点，默认 `tsl3gw`（`[a-z][a-z0-9_]{0,18}`；NAT 锚点 `<name>_nat`，scrub 锚点 `<name>_scrub`）。适用于仅 IPv4 或双栈；Linux 上被拒绝。 |
| `nftTableName`、`routeTable`、`rulePriority`、`ipCommandPath`、`nftCommandPath` | 仅 Linux 的网关覆盖项；默认 `tsl3`、`4242`、`4240`、`/usr/sbin/ip`、`/usr/sbin/nft`。macOS 上非默认值会被拒绝。 |

服务端命令：

```text
TsubasaSharp.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
TsubasaSharp.ServerHost serve --config /abs/path/server.json --allow-external-certificate-files
```

在 Linux 或 macOS 14+ 上，主机会选择该平台的内核后端。在 Windows 上，当 `l3` 段提供适配器别名 `egressInterface` 和绝对 `winDivertDllDirectory` 时，主机会选择 WinDivert Model R2 网关；随后 `serve` 会在变更 TUN/WFP/路由状态之前校验操作者提供的 WinDivert 2.2.2 DLL/SYS 哈希和驱动 Authenticode。缺失或无效的 Windows WinDivert 供给会失败关闭。其他主机，或没有可用 WinDivert 配置的 Windows 文档，会报告 `host.l3_platform_unsupported`（或具体的后端预检错误），除非嵌入调用者提供文档化的测试/嵌入工厂。启动失败会回滚自有状态；关闭时先释放 QUIC 服务器再回滚网关。租约清理失败会把租约隔离，而不是静默遗忘。

## 客户端配置与命令

在有效的客户端文档中添加 `l3` 段。引用的节点提供端点主机、可选 `serverName` 和 bearer 令牌 `credential`。以下全捕获示例捕获两个地址族：

```json
{
  "l3": {
    "nodeId": "edge-a",
    "port": 4433,
    "capture": { "mode": "full" },
    "requestedMtu": 1500,
    "captureTable": 51820,
    "bypassRuleBasePriority": 16000,
    "dispatchRulePriority": 17000
  }
}
```

对于 split 捕获，把 `capture` 替换为显式非空列表（1–128 个规范且唯一的 IPv4/IPv6 CIDR；允许 `/0`）：

```json
"capture": { "mode": "split", "routes": ["203.0.113.0/24", "2001:db8:10::/64"] }
```

| 字段 | 规则 |
| :--- | :--- |
| `nodeId`、`port` | `nodeId` 必须引用已配置节点；`port` 为 1–65535，与节点端点主机组合为专用 QUIC-L3/1 UDP 端点。 |
| `capture.mode` | `split`（默认）只捕获列出的 `routes`；`full` 捕获 `0.0.0.0/0` 与 `::/0`，并禁止 `routes`。所需租约地址族掩码来自捕获计划。 |
| `capture.routes` | 仅 split：1–128 个规范且唯一的 CIDR。full 模式：省略或为空。 |
| `interfaceName` | 可选 TUN 名称（1–127 个字符，不含控制字符或 `\|`）。Linux 默认 `tsl3c0`。 |
| `requestedMtu` | 1280–1500，默认 1500。服务端 OFFER 必须至少 1280 且不超过请求值；接受的 OFFER MTU 绑定到 TUN 并用于接口/路由设置。 |
| `captureTable`、`bypassRuleBasePriority`、`dispatchRulePriority` | Linux 策略路由输入。表默认 `51820`（1–2,000,000,000，排除 253/254/255）；bypass 基础默认 `16000`，dispatch 默认 `17000`，均为 1–32765 且 bypass 严格小于 dispatch。 |

客户端规则与命令：

- `--l3` 与 `--l3-state-dir` 必须一起提供，且只能配合 `l3` 段。`run` 还需要 `--trust-root <file>`。没有向其他传输的隐式回退。
- 客户端只捕获显式 split CIDR，或显式 full 模式下的两个默认前缀。中继端点、本地接口和平台保留前缀的保护 bypass 会加在 dispatch 规则之前。路由/规则通过持久化 journal 事务性应用。
- 会话意外关闭时，主机进入 `Faulted` 并保留 TUN 和路由直到显式停止，使流量不会在隧道外静默泄漏。`StopAsync` 发送 BYE/Close、释放会话，并在 TUN 仍打开时回滚。回滚失败会保留 journal/TUN 并报告 `l3.rollback_failed`；启动时遇到未完成的前次事务会以 `l3.recovery_failed` 拒绝。
- `l3` 与已配置的 `tun`、自定义 DNS、Fake-IP、`systemProxy.enabled`、`--tun-*` 参数和 `--rule-set-store` 冲突（`cli.l3_conflict` 及相关诊断）。绝不修改 DNS 和 OS 代理设置。

```text
tsubasa check-config --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
tsubasa run --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
```

## Windows 客户端 ICMP 防火墙允许规则

生产 Windows L3 客户端 TUN 平台现已自有管理转换 ICMP 差错所需的两条限域入站允许规则：ICMPv4 type 3 与 ICMPv6 type 1，并限定到自有隧道适配器别名与租约地址。它们与路由、地址处于同一持久化 `PlatformTunTransactionManager` 日志事务：应用时规划并校验；回滚时先于路由/地址移除并校验不存在；部分应用与回滚失败会补偿或恢复，必要时保留日志。过期的自有前缀规则、不可访问的防火墙状态或被替换的规则会失败关闭且不继续变更（被替换的规则会被拒绝而不是删除）。

在 full-tunnel 模式下，Windows 客户端平台以紧凑方式落实语义切分计划：在自有 Wintun 适配器上安装一条 `0.0.0.0/0` 与一条 `::/0` NetMgmt 捕获路由（接口 metric 上限为 4，若观测到物理默认路由会因此打平则继续下调，无法胜出时失败关闭），并在默认路由之前把每个受保护 bypass 安装为更具体的非 TUN 显式路由（仅在验证已有非 TUN 覆盖后才复用）。受保护 bypass 集合之外的既有非 TUN 路由、缺失的中继路径以及应用后的 metric/覆盖漂移都会被拒绝；应用后校验还确认每个 bypass 前缀均被覆盖，回滚移除默认路由与自有 bypass 路由并校验无自有残留。

证据：本地非提权验证在分支 `v1/agent/l3-windows-fulltunnel2` 的 `c1cf63804a76c6110faf46ca8d910399e713ac73` 通过 74/74 项 `WindowsL3ClientTun` 测试与 305/305 项 `TsubasaSharp.L3.Hosts.Tests` 测试，构建 0 警告/0 错误。同一 tip 的管理员 WSL2 E2E 矩阵在 CI 运行 `53023443714`（工作流 `.github/workflows/l3-win-client-v6-wsl-e2e.yml`）的两种模式均通过：`split-dualstack`（`elapsed_ms=2801`）与 `full-tunnel`（`elapsed_ms=4048`，`tun_effective_metric_v4=5 tun_effective_metric_v6=5`，`bypass_plan_prefixes=14 bypass_routes_owned_added=9 all_bypass_prefixes_covered=True`，`target_more_specific_non_tun_routes=0`）；每个作业均为 Windows E2E 1/1、Linux `GatewayRole` 1/1 和 74 项聚焦托管测试。真实套接字验证了 IPv4+IPv6 UDP/TCP/ICMP echo/NAT44/NAT66、以 `WSAECONNRESET` 上报的转换差错以及策略拒绝流量。产品自有 `TsubasaSharp-L3-63d41c2a4923e2de-ICMPv4`（type 3）与 `...-ICMPv6`（type 1）规则以 `temporary=False owner=windows_l3_client_platform` 添加，回滚同时移除并校验规则与 full-tunnel 路由均不存在：`WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED bypass_owned_routes_removed=9 capture_tun_routes_removed=True no_owned_route_residue=True`、`WSL_E2E_CLIENT_ROLLBACK_VERIFIED ... product_owned_firewall_rules_removed=True` 以及 `WSL_E2E_FULL_VERIFIED ... firewall_allowance=product_owned_scoped_icmpv4_type3_and_icmpv6_type1`。较早的 tip `1802a6bd` 运行 `52994456547`（双栈）与 `52994456584`（仅 IPv4，58 项聚焦测试）证明了同一套规则归属；`52966391122` 使用测试临时创建的规则。

WFP、DNS 接管、OS 级 kill switch 与安装器/服务打包仍未管理/未证明；这些允许规则是限域防火墙规则，不是 WFP 集成。Windows 客户端 full-tunnel 切片仅针对 Windows 客户端 → WSL2 Linux 内核网关通过资格验证：Faulted 黑洞证明仅覆盖保留的被捕获目的地（`WSL_E2E_CAPTURE_BLACKHOLE_NO_LEAK_VERIFIED scope=captured_destinations`），不包括 DNS、bypass 目的地或捕获范围外流量；服务端或任意转换 ICMP 主机也没有安装器/服务防火墙预置配置。Windows 客户端 → Windows WinDivert 服务端同拓扑仍未验证，需要第二套 Windows 栈/虚拟机。

## Windows WinDivert 服务端字段

在 Windows 上，服务端需要操作者提供的 WinDivert 2.2.2 目录；除上述通用字段外，还需要以下 `l3` 字段：

| 字段 | 规则与默认值 |
| :--- | :--- |
| `winDivertDllDirectory` | 必填的绝对、末尾无分隔符目录路径，包含 WinDivert DLL/SYS。`check-config` 只检查语法；`serve` 在任何 TUN/WFP/路由/转发变更之前校验固定的 DLL/SYS SHA-256 摘要和驱动 Authenticode。 |
| `winDivertExternalIpv4`、`winDivertExternalIpv6` | 可选地址字面量；省略时后端自动选择可用的出口适配器地址。`includeIpv6` 为 false 时禁止 `winDivertExternalIpv6`。 |
| `winDivertUdpIdleSeconds`、`winDivertTcpIdleSeconds`、`winDivertIcmpIdleSeconds` | 空闲超时；默认分别为 60、300、60 秒。 |
| `winDivertPortRangeStart`、`winDivertPortRangeEnd` | NAT 端口范围；默认 49152 和 65535。 |
| `winDivertWfpSublayerWeight` | WFP 子层权重；默认 32768。 |

WinDivert 不是 WFP 内核 NAT。发布/LGPL 批准待定，也不生成合成 ICMP。

## 证据与剩余缺口

| 声明或路径 | 状态 |
| :--- | :--- |
| Linux 客户端全路径 | 已审查提交 `0b99e044` 于 2026-12-30 通过，包括干净的 `StopAsync` 回滚（journal `RolledBack`，265 条记录）。 |
| Windows 客户端 Wintun 后端 | 通过提权的真实地址/路由事务门禁。针对 WSL2 Linux 内核网关的双栈 E2E 在 CI `52966391122`（提交 `afe19e14`）和合并后的 CI `52969721498` 通过；该运行使用测试临时创建的限域 ICMPv4 type 3/ICMPv6 type 1 防火墙规则。生产客户端平台现已自有并记录这些允许规则（见上文）；更新后的管理员 E2E 在 tip `1802a6bd` 的运行 `52994456547`（双栈）与 `52994456584`（仅 IPv4）通过，均含 58 项聚焦测试。在 tip `c1cf6380` 上，CI 运行 `53023443714` 的 split-dualstack 与 compact full-tunnel 模式均针对 WSL2 Linux 内核网关通过：显式非 TUN bypass 覆盖、紧凑默认路由、无更具体的非 TUN 目标路由、真实流量/拒绝及回滚均无自有路由残留（`WSL_E2E_FULL_TUNNEL_ROUTES_VERIFIED`、`WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED`），每个作业 74 项聚焦测试。 |
| Windows WinDivert 服务端网关 | 配合 WSL2 Linux 客户端的真实双栈主机路径门禁在 CI `52957182717`（提交 `10541758`）和 CI `52969721541` 通过，包含策略拒绝和客户端/网关回滚。 |
| Windows 客户端 → Windows WinDivert 服务端同拓扑 | **未验证。** 托管容器拒绝 Wintun/WinDivert；单台 Windows 主机的租约与服务器 TUN 路径冲突。需要第二台主机/VM 才能测试此路径。 |
| Windows/macOS 全隧道路由 | **仅 Windows 客户端全隧道部分通过资格验证**：CI `53023443714`（tip `c1cf6380`）针对 WSL2 Linux 内核网关通过紧凑 Wintun 默认路由加显式受保护 bypass、路由回读、真实套接字 IPv4+IPv6 TCP/UDP/ICMP echo/NAT44/NAT66、策略拒绝与干净回滚；应用耗时 4048 ms，在 10 s 预留内。Faulted 状态保留捕获路由，真实套接字探测对被捕获目的地超时（范围受限黑洞；不是 DNS 或 OS 级 kill switch）。macOS 全隧道路由仍未通过资格验证。 |
| macOS 客户端后端 | 通过提权的真实 utun 地址/路由门禁（CI `52734662828`：157/157 非特权 + 3/3 特权；在 main `650bcc98` 重跑 `52740444092`）。 |
| macOS 服务端网关 | 支持双栈，并针对 XNU 实现范围受限的 C# IPv4 Fragmentation Needed 回退（真实门禁运行 `52879994546`）；服务端网关加 MsQuic 客户端会话原始数据包切片在运行 `52956904443` 通过。单台 macOS 主机上路由的 `L3TunHost` 客户端加网关 E2E 受单一 XNU FIB 阻塞，LaunchDaemon 打包/签名未验证。尚未作为 M2-M 被接受。 |
| Windows WinDivert 发布条款 | 操作者提供驱动；发布/LGPL 批准待定。Windows L3 客户端平台仅自有其限域入站 ICMP 防火墙允许规则；Windows WinDivert 服务端网关不管理防火墙/WFP，也不合成 ICMP。 |
| 旧版 Windows `tun` 功能切片 | 独立于 L3；仅注入替身测试，没有真实 Wintun/路由变更。见 [Windows TUN 显式启用](windows-tun.md)。 |

## 相关页面

- [协议与模式](protocols.md)：L3 与 QUIC-STREAM/1 配置档案的关系。
- [客户端配置](client.md)与[服务端配置](server.md)：共享字段和非 L3 设置。
- [状态与限制](status.md)：总体交付边界。
- [故障排查](troubleshooting.md)：`cli.l3_*`、`host.l3_*` 和回滚错误。

---

[English](../en/l3-host.md) | **简体中文** · [文档索引](index.md)