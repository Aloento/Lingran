# QUIC-L3 宿主（原始 IP）

<!-- privacy-scan: allow-file ip.public reason="文档示例使用公网目的前缀（8.8.8.0/24）说明 allowlist 配置；不联系真实端点" -->
<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

**简体中文** | [English](../en/l3-host.md) · [文档索引](index.md) · [快速开始](quick-start.md)

QUIC-L3/1 是**显式 opt-in、默认关闭**的原始 IP TUN 宿主路径。它独立于 Windows `tun` 模式，也不替代或改变默认的 StreamCore/FastTCP raw/TLS-TCP 代理路径。配置 `l3` 时，客户端需要 `--l3 --l3-state-dir <绝对目录>`；服务端与客户端都必须配置为 L3。完整参数见 [CLI 参考](cli.md)。

## 范围

- 仅 TLS 1.3，标准 ALPN `h3`，StreamCore 准入，带动态租约的 QUIC DATAGRAM 原始 IP 传输，不回退到 StreamCore、FastTCP raw、TLS-TCP、HTTP/3 或 UDP 出口。
- Linux 与 macOS 14+ 内核网关处理转发、IPv4/IPv6 NAT 与内核 ICMP/ICMPv6 错误。macOS 网关额外提供有界且有作用域的 C# IPv4 Fragmentation Needed 回退。Windows WinDivert Model R2 网关是运行在随包或显式配置的 WinDivert 2.2.2 x64 DLL 与驱动之上的有界 C# 引擎，负责 NAT、允许列表、状态与内核发出的 ICMP 错误转换；它不是 WFP 内核 NAT，也不自行合成 ICMP 回复。
- 服务端 `l3` 与 `quicStream` 互斥。`--tls12-compatibility` 与 `l3` 一起会被拒绝（`host.l3_tls12_conflict`）。不支持的平台失败关闭（`host.l3_platform_unsupported`）。
- 桌面端不暴露 L3。L3 模式下客户端从不修改操作系统 DNS、`/etc/resolv.conf` 或系统代理设置。

## 平台要求

| 平台 | 客户端后端 | 服务端网关 |
| :--- | :--- | :--- |
| **Linux** | TUN 路由/地址后端；按需使用 root 或 CAP_NET_ADMIN。 | 使用 nftables、conntrack 与 iproute2 的内核网关；root；IPv4 与 IPv6。 |
| **Windows** | Wintun 后端，需要提升权限；为隧道适配器拥有作用域内的入站 ICMP 防火墙允许规则。 | WinDivert Model R2 网关，使用 Windows 随包提供的 WinDivert 2.2.2 x64 DLL/驱动（或显式 `winDivertDllDirectory`）；管理员权限。 |
| **macOS** | utun 后端，需要特权；路由变更写入日志。 | macOS 14+ 内核网关，带 PF 锚点与 IPv4/IPv6 NAT；root。 |

## 服务端配置

在有效的 version 1 服务端文档中添加 `l3` 配置段替代 `quicStream`。请按你的主机替换示例中的令牌存储、接口、状态目录、地址池与允许列表。

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/lingran/tokens",
    "allow": [
      { "cidr": "8.8.8.0/24", "protocols": ["tcp", "udp"], "ports": [443] }
    ],
    "egressInterface": "eth0",
    "stateDirectory": "/var/lib/lingran/l3",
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
| `bind`, `port` | QUIC-L3 专用监听器的规范 IP 字面量与 UDP 端口 1–65535。`--ephemeral-ports-for-testing` 仅为测试绑定端口 0。 |
| `tokenStoreDirectory` | 已存在的绝对 bearer 令牌存储。令牌由 StreamCore admission 准入校验；租约清理按会话执行。 |
| `allow` | 1–256 条网关与 QUIC 服务器共享的显式目标规则，未匹配即拒绝。`protocols` 是 `tcp`、`udp`、`icmp`、`icmpv6` 的非空子集。包含 TCP/UDP 的规则需要 `anyPorts: true` 或显式 `ports` 1–65535 之一（不能同时）；`anyPorts` 仅适用于包含 TCP/UDP 的规则；仅 ICMP/ICMPv6 的规则不得带端口或 `anyPorts`。使用规范 CIDR，完全属于特殊用途范围的规则会被宿主映射拒绝。特殊、本地、地址池与网关目标在求值时先于允许规则被丢弃。 |
| `egressInterface` | 用于内核转发/NAT 的现有主机出口接口，或 Windows 适配器别名。必须不同于 TUN。 |
| `stateDirectory` | 网关锁与持久日志/恢复数据的专用绝对状态目录。 |
| `includeIpv6` | 默认 `true`。为 true 时 `ipv6Pool` 与 `ipv6Gateway` 都必需；为 false 时两者都必须省略，IPv6 租约与 NAT 禁用。 |
| `ipv4Pool`, `ipv4Gateway` | 必需的规范 IPv4 地址池（无主机位）与网关地址。启用 IPv6 时，`ipv6Pool` 与 `ipv6Gateway` 是必需的规范值。地址池不得与主机或出口子网重叠。 |
| `maxSessions`, `mtu`, `ttlSeconds` | 会话数 1–32、MTU 1280–1500、TTL 1–300 秒（默认 8、1500、60）。`mtu` 是服务端上限：高于它的客户端 `requestedMtu` 会以 `0x1204` 被拒绝；否则 OFFER 使用已接受的请求值且从不超过。 |
| `tunName` | 可选。Linux 默认 `tsl3s0`；macOS 默认 `auto`（内核分配的 `utunN`）或显式 `utun0`–`utun65534`。 |
| `pfAnchorName` | macOS 14+ PF 过滤器锚点，默认 `tsl3gw`（`[a-z][a-z0-9_]{0,18}`；NAT 锚点 `<name>_nat`，scrub 锚点 `<name>_scrub`）。IPv4-only 或双栈有效；Linux 上拒绝。 |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | 仅 Linux 的网关覆盖项；默认 `tsl3`、`4242`、`4240`、`/usr/sbin/ip`、`/usr/sbin/nft`。macOS 上的非默认值会被拒绝。 |

`allow` 默认拒绝，示例只放行一个公网目标网段的 443 端口；需要 ICMP/ICMPv6 或其它端口时显式追加规则，例如 `{ "cidr": "8.8.8.0/24", "protocols": ["icmp"] }`。ICMP/ICMPv6 规则不得带端口或 `anyPorts`；`anyPorts` 只适用于包含 TCP/UDP 的规则。完全位于特殊用途网段（私网、回环、链路本地、CGNAT、文档、基准测试、组播等）的规则会被宿主映射拒绝；与公网重叠的较宽前缀仍只匹配公网目标。

服务端命令：

```text
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost serve --config /abs/path/server.json --allow-external-certificate-files
```

在 Linux 或 macOS 14+ 上，宿主选择对应平台的内核后端。Windows 上，当 `l3` 提供适配器别名的 `egressInterface` 与绝对 `winDivertDllDirectory` 时，宿主选择 WinDivert Model R2 网关。Windows x64 归档已在 `server/` 中提供官方 WinDivert 2.2.2 x64 文件，因此可直接把解压后的该目录（或其他已校验副本）作为该值。`serve` 会在修改 TUN、路由或转发状态之前校验固定的 WinDivert 2.2.2 DLL/SYS SHA-256 摘要与驱动 Authenticode。缺失或无效的 Windows WinDivert 供应会失败关闭（`host.l3_platform_unsupported` 或具体后端预检错误）。启动失败会回滚自有状态；关闭时先释放 QUIC 服务器再回滚网关。租约清理失败会隔离该租约。

## Windows WinDivert 服务端字段

Windows 上 `l3` 配置段还需要以下字段。Windows x64 归档已在服务端可执行文件旁包含未修改的官方 WinDivert 2.2.2 x64 `WinDivert.dll` 与 `WinDivert64.sys`（许可、声明、来源与校验文件位于 `licenses/`）；网关仍通过 `winDivertDllDirectory` 显式指定已校验目录。

| 字段 | 规则与默认值 |
| :--- | :--- |
| `winDivertDllDirectory` | 必需的绝对、无尾随分隔符目录路径，包含固定的 WinDivert 2.2.2 DLL/SYS（例如解压后的 `server` 目录）。`check-config` 只检查语法；`serve` 在任何 TUN/WFP/路由/转发变更之前校验固定的 DLL/SYS SHA-256 摘要与驱动 Authenticode。 |
| `winDivertExternalIpv4`, `winDivertExternalIpv6` | 可选地址字面量；省略时后端自动选择可用的出口适配器地址。`includeIpv6` 为 false 时禁止 `winDivertExternalIpv6`。 |
| `winDivertUdpIdleSeconds`, `winDivertTcpIdleSeconds`, `winDivertIcmpIdleSeconds` | 空闲超时；默认 60、300、60 秒。 |
| `winDivertPortRangeStart`, `winDivertPortRangeEnd` | NAT 端口范围；默认 49152 与 65535。 |
| `winDivertWfpSublayerWeight` | WFP 子层权重；默认 32768。 |

Windows 网关不管理防火墙或 WFP 内核 NAT：客户端到出口方向的 PMTU 交给 Windows 内核，而共享的 `L3QuicServer` 会合成发往发送方的下行 PMTU 错误（见[下行 PMTU 信令](#下行-pmtu-信令)），WinDivert 转发错误路径只放行这些精确类型/代码。

## macOS LaunchDaemon 辅助命令

`ServerHost service` 是 macOS L3 网关专用的 LaunchDaemon 辅助命令。它不是通用服务管理器，也不提供签名 PKG。

```text
Lingran.ServerHost service render    --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]
Lingran.ServerHost service install   --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]
Lingran.ServerHost service status    [--label <label>]
Lingran.ServerHost service uninstall [--label <label>]
```

- `render` 与 `install` 执行与 `check-config` 相同的严格服务端文档、证书、令牌存储与 macOS 网关选项检查。`render` 只把 plist XML 写到 stdout，诊断写到 stderr；`--server-executable` 是仅 render 的覆盖项。`install` 使用当前运行的自包含 ServerHost 可执行文件。卸载不会复制或删除配置、可执行文件、日志、令牌存储与网关状态。
- 默认标签 `com.lingran.l3-gateway`；plist 位于 `/Library/LaunchDaemons/<label>.plist`；所有权记录（schema 版本、标签、plist SHA-256）位于 `/Library/Application Support/Lingran/launchd/<label>.json`。守护进程以 `root:wheel` 运行，带 `RunAtLoad`、`KeepAlive`、`ThrottleInterval=10`、`Umask=0077`，日志在 `/Library/Logs/Lingran/` 下，并设置 `DOTNET_EnableDiagnostics=0`。
- `install`、`status` 与 `uninstall` 需要 root，并使用系统 launchd 域。全新安装或自动修复缺失的自有 plist 前，要求 `launchctl print` 报告该标签未加载；已加载的标签会在写入或删除任何文件之前以 `l3.macos_launchd_unmanaged` 失败关闭。安装先写所有权记录，用 `plutil -lint` 校验，bootstrap 后验证标签；失败时只移除此尝试创建的文件与任务，若无法验证回滚则报告 `l3.macos_launchd_rollback_failed`。
- 已存在的非自有或被修改文件绝不会被覆盖、卸载或删除。具有不同定义的自有服务会被拒绝（`l3.macos_launchd_definition_changed`）；安装变更后的定义前请先运行 `service uninstall`。`uninstall` 会 bootout 已加载服务、验证其已卸载，然后只移除自有 plist 与记录。
- `serve` 的通用 systemd/launchd/SCM 服务管理使用 `--name` 或其他通用选项；见[服务器配置](server.md#服务管理)。在 macOS 上省略通用选项就会选中此 L3 辅助命令。该辅助命令只管理 launchd 任务；DNS、客户端防火墙规则与路由状态仍需单独处理。

## 客户端配置与命令

在有效的客户端文档中添加 `l3` 配置段。引用的节点提供端点主机、可选 `serverName` 与 bearer 令牌 `credential`。下面的 full 捕获示例同时捕获两个地址族：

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

split 捕获时，把 `capture` 换成显式非空列表（1–128 个规范且唯一的 IPv4/IPv6 CIDR；允许 `/0`）：

```json
"capture": { "mode": "split", "routes": ["203.0.113.0/24", "2001:db8:10::/64"] }
```

| 字段 | 规则 |
| :--- | :--- |
| `nodeId`, `port` | `nodeId` 必须引用已配置节点；`port` 为 1–65535，与节点端点主机组合成专用的 QUIC-L3 UDP 端点。 |
| `capture.mode` | `split`（默认）只捕获列出的 `routes`；`full` 捕获 `0.0.0.0/0` 与 `::/0`，并禁止 `routes`。所需租约地址族掩码来自捕获计划。 |
| `capture.routes` | 仅 split：1–128 个规范且唯一的 CIDR。full 模式：省略或为空。 |
| `interfaceName` | 可选 TUN 名称（1–127 字符，不含控制字符或 `\|`）。Linux 默认 `tsl3c0`。 |
| `requestedMtu` | 1280–1500，默认 1500。客户端可接受的最大 MTU；不得超过服务端 `mtu`（否则服务端以 `0x1204` 拒绝请求）。接受后，服务端 OFFER 恰好携带该值，客户端会拒绝更大的 OFFER。接受的 OFFER MTU 绑定到 TUN 并用于接口/路由配置。 |
| `captureTable`, `bypassRuleBasePriority`, `dispatchRulePriority` | Linux 策略路由输入。表默认 `51820`（1–2,000,000,000，排除 253/254/255）；bypass 基准默认 `16000`，dispatch 默认 `17000`，均为 1–32765 且 bypass 严格小于 dispatch。 |

客户端规则与命令：

- `--l3` 与 `--l3-state-dir` 必须一起提供，且只在存在 `l3` 段时有效。`run` 还需要 `--trust-root <file>`。不存在到其他传输的隐式回退。
- 客户端只捕获显式 split CIDR，或在显式 full 模式下捕获两个默认前缀。中继端点、本地接口与平台保留前缀的保护绕过路由会在分派规则之前添加。路由与规则通过持久日志以事务方式应用。
- 会话意外关闭后宿主进入 `Faulted`，并保留 TUN 与路由直到显式停止，从而避免被捕获的流量静默泄漏。`StopAsync` 发送 BYE/Close、释放会话，并在 TUN 仍打开时回滚。回滚失败会保留日志/TUN 并报告 `l3.rollback_failed`；不完整的历史事务会在启动时以 `l3.recovery_failed` 被拒绝。
- `l3` 与已配置的 `tun`、自定义 DNS、Fake-IP、`systemProxy.enabled`、`--tun-*` 参数与 `--rule-set-store` 冲突（`cli.l3_conflict` 及相关诊断）。绝不修改 DNS 与操作系统代理设置。
- Windows 客户端：平台在隧道适配器与租约上拥有并记录作用域内的入站 ICMPv4 type 3 / ICMPv6 type 1 防火墙允许规则。split 模式下，如果某个地址族没有非 Wintun 默认路由，受保护绕向前缀保持不路由；紧凑 full-tunnel 在默认路由之前安装显式的受保护非 TUN 绕向路由，并在中继路径、度量或覆盖无法验证时失败关闭。这些是作用域内防火墙规则，不是 WFP 集成。
- macOS 客户端：符合条件的全地址族捕获会在受保护绕向路由之后以本地 `/1` 半默认路由应用，不安装或替换默认路由；否则平台回退到切分后的有效路由。应用后会验证路由基线、绕向路径与标志，失败时通过日志回滚。仅 IPv4 的配置不读取也不要求 `inet6` 路由表。

```text
lingran check-config --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
lingran run --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
```

## 下行 PMTU 信令

`L3QuicServer` 让网关 TUN 保持服务端配置的 `mtu`。当从该 TUN 读到的完整下行数据包面向活动租约、且大于已接受的租约 MTU 时，服务器丢弃它，并在符合条件时通过 `L3PmtuSignal` 合成一个标准的、发往发送方的错误：IPv4 ICMP Destination Unreachable / Fragmentation Needed and DF Set（type 3 code 4），下一跳 MTU = 租约 MTU，总长度至多 576 字节（引用截断到 548 字节）；或 ICMPv6 Packet Too Big（type 2 code 0），MTU = 租约 MTU，总长度至多 1280 字节（引用截断到 1232 字节）。错误的外层源是租约地址（NAT 前源），并通过网关 TUN 写回，由现有租约到出口的策略/NAT 路径路由给原始发送方。IPv4 头、ICMP 与 ICMPv6 伪首部校验和由服务器计算。

资格判断为失败关闭：原始包必须是完整的、有效的、未分片的 IPv4/IPv6 数据包，长度不超过该地址族上限 1500 字节，目标为租约，源是非特殊、非地址池且不同于租约的地址。只有直接 TCP（数据偏移合理）、UDP（长度字段匹配）、IPv4 ICMP echo type 0/8 或 ICMPv6 echo type 128/129 才会产生信令。分片、IGMP、未知或不支持的下一协议、IPv6 扩展头、ICMP 错误类型、畸形传输头以及伪造/地址池/特殊源会被丢弃且不发信令。

边界：每租约令牌桶初始满，突发 8 个，每秒补充 8 个；至多跟踪 32 个租约，空闲超过 120 秒的桶会清理，到达上限时淘汰最近最少使用的桶，租约清理会移除其桶。信令进入一个容量 64 的有界通道，由单个写入者排空。未允许该地址族 ICMP 协议的网关规则只会增加一条精确允许，从租约地址池到已允许目标（Linux nftables 带 `ct state related`，macOS PF 使用匹配 type/code 与状态的规则，Windows WinDivert 转发策略检查）。仅允许 TCP/UDP 的规则下，其他 ICMP 错误类型/代码仍被拒绝。

计数器名称包括 `OversizedPacketsDropped`、`PmtuSignalsGenerated`、`PmtuSignalsSkipped`、`PmtuSignalsRateLimited`、`PmtuSignalsQueueDropped` 与 `TunWriteFailures`。内核网关与 Windows WinDivert 引擎仍会在网关 TUN MTU 处限制数据包，服务器无法读到超限包；服务器也不会重新分片超大的 IPv4 数据包。

## 限制

- **已验证（2027-01-02）**：x86_64 Linux（Ubuntu 24.04.5，内核 6.8.0-155-generic，.NET SDK 11.0.101，MsQuic 2.6.5 OpenSSL）上，当前 main 的未改动 `scripts/v1/l3-linux-e2e-test.sh` 分别以 `standard` 与 `LINGRAN_L3_E2E_SCENARIO=pmtu` 真实通过（退出码 0；客户端、网关、目标 PMTU 探测角色全部 1/1）。拓扑是真实客户端 TUN → MsQuic QUIC-L3 → 内核 nftables/NAT 网关 TUN → 目标命名空间；覆盖 IPv4/IPv6 TCP、UDP、ICMP/ICMPv6 echo、UDP 关闭端口的内核 ICMP 错误、策略拒绝端口与目标、关闭后的 Faulted 黑洞、显式停止回滚及 1280 MTU 的 IPv4 Fragmentation Needed / IPv6 Packet Too Big。外部抓包与内核快照作为本地验证证据保存，未纳入仓库。该主机无公网出口，未验证真实公网目标。
- Windows 客户端到 Windows WinDivert 服务端的 L3，以及 macOS 全隧道捕获在真实路由表上的运行，尚未经过端到端验证；依赖前请先测试你的拓扑。Windows 客户端紧凑 full-tunnel 只在面向 WSL2 Linux 内核网关时验证过。
- Windows 客户端只拥有其作用域内的入站 ICMP 防火墙允许规则；Windows WinDivert 服务端网关不管理防火墙或 WFP 状态。
- 任何 L3 模式都不提供 DNS 代理、系统 DNS 接管、全系统断路开关或系统代理集成。桌面端不暴露 L3；Android 与 iOS 从应用私有 JSON 配置 L3。
- WinDivert 2.2.2 以未修改的官方文件随 Windows x64 归档分发，仅由显式 raw FastTCP 与 Windows L3 网关路径加载；Lingran 从上游 LGPL-3.0-only OR GPL-2.0-only 双许可中选择 LGPL-3.0-only，并在 `licenses/` 中包含许可、声明、来源与源码要约文件。macOS LaunchDaemon 辅助命令生成未签名的 plist，不是签名安装器。

## 相关页面

- [协议与模式](protocols.md) 中 L3 与 StreamCore/FastTCP raw/TLS-TCP 配置的关系。
- [客户端配置](client.md) 与[服务器配置](server.md) 的共享字段与非 L3 设置。
- [安全与信任](security.md) 中的权限与信任边界。
- [故障排查](troubleshooting.md) 中的 `cli.l3_*`、`host.l3_*` 与回滚错误。

---

**简体中文** | [English](../en/l3-host.md) · [文档索引](index.md)
