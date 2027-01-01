# QUIC-L3/1 主机显式启用（原始 IP）

<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

[English](../en/l3-host.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

QUIC-L3/1 是**显式启用、默认关闭**的原始 IP TUN 主机路径。它独立于旧版 `tun`/Windows TUN 功能切片，不替换也不改变默认 StreamCoreV1/T1 UDP 代理路径。配置 `l3` 的客户端需要 `--l3 --l3-state-dir <absolute-directory>`；服务端和客户端都必须配置 L3。本页说明面向用户的契约和证据边界。完整参数见 [CLI 参考](cli.md)。本页不声明 L3 完整或已通过所有平台资格验证。

## 范围与设计

- 仅 TLS 1.3、ALPN `ts1-quic-l3/1`、TS1Q bearer 准入、带动态租约的 QUIC DATAGRAM 原始 IP 传输，不回退到 StreamCoreV1、T1、HTTP/3 或 UDP 出口。
- Linux 与 macOS 14+ 内核网关处理转发、NAT（IPv4 与 IPv6）以及内核 ICMP/ICMPv6 错误。macOS 网关针对 XNU 丢弃错误 BUG 增加有界、范围受限的 C# IPv4 Fragmentation Needed（type 3 code 4）回退；不做其他用户态 NAT、转发或 ICMP。Windows WinDivert Model R2 网关是在签名 WinDivert 驱动之上的有界 C# 引擎，处理 NAT/允许列表/状态以及内核发出的 ICMP 错误/PTB 转换。它不是 WFP 内核 NAT，也不合成 ICMP 回复。
- 服务端 `l3` 与 `quicStream` 互斥。`--tls12-compatibility` 与 `l3` 一起会被拒绝（`host.l3_tls12_conflict`）。不支持的平台失败关闭（`host.l3_platform_unsupported`）。
- Desktop 未接入 `l3`。L3 模式下客户端绝不修改 OS DNS、`/etc/resolv.conf` 或系统代理设置。

## 平台要求

| 平台 | 客户端后端 | 服务端网关 |
| :--- | :--- | :--- |
| **Linux** | Linux TUN 路由/地址后端。全路径 E2E 在已审查提交 `0b99e044` 上于 2026-12-30 通过，包含真实 TUN、`L3TunHost`、QUIC、内核网关、TCP/UDP/ICMP 目标和干净的 `StopAsync` 回滚。 | Linux 内核网关（`L3LinuxGatewayBackend`），需要 root、nftables/conntrack/iproute2，支持 IPv4+IPv6。 |
| **Windows** | 提权的 Wintun 后端；通过真实地址/路由事务门禁。经 WSL2 Linux 内核网关的双栈套接字级 E2E 在 CI `52966391122`（提交 `afe19e14`）和合并后的 CI `52969721498` 通过。生产客户端平台将限域入站 ICMPv4 type 3 / ICMPv6 type 1 防火墙允许规则纳入自有隧道适配器与租约的持久化日志事务，按规则 Name/Description/精确后缀校验自有规则身份，并在某地址族缺少非 Wintun 默认路由时不安装非中继受保护 bypass 路由（中继端点仍失败关闭）。更新后的管理员 WSL2 E2E 在 tip `ca387695` 的运行 `53005375937`（双栈）与 `53006158244`（仅 IPv4），以及 tip `7082db93` 的运行 `53006749549` 通过，含 68 项聚焦测试，且不使用测试自有防火墙规则或 IPv6 默认路径 fixture（`WSL_E2E_IPV6_DEFAULT_PATH_NOT_ADDED`）。在 tip `c1cf6380` 上，CI 运行 `53023443714` 的 split-dualstack 与 compact full-tunnel 模式均通过，每个作业含 74 项聚焦托管测试、Windows E2E 1/1 与 Linux `GatewayRole` 1/1（full-tunnel 应用耗时 4048 ms，在 10 s 预留内）。合并后代码树本地验证 74/74 项 `WindowsL3ClientTun` 与 334/334 项 `L3.Hosts.Tests` 通过，构建 0 警告/0 错误。 | WinDivert Model R2 网关（`L3WindowsWinDivertGatewayBackend`），需要操作者提供 WinDivert 2.2.2 目录。配合 WSL2 Linux 客户端的真实双栈主机路径门禁在 CI `52957182717`（提交 `10541758`）和 CI `52969721541` 通过。不是 WFP 内核 NAT；发布/LGPL 批准待定。 |
| **macOS** | 提权的 utun 后端；通过真实地址/路由门禁（CI `52734662828`：157/157 非特权 + 3/3 特权测试；在 main `650bcc98` 重跑 `52740444092`）。生产客户端平台可在受保护 bypass 路由之后，把符合条件的整族捕获规划为紧凑的本地 `/1` 半默认路由，应用前记录已配置地址族的默认路由与目标 utun 路由基线，应用后校验默认路由/目标 utun 路由身份、可用 bypass 路径与 flags 并通过持久化日志回滚；本地伪 runner 测试通过（`L3.Hosts.Tests` 350/350、`MacOsL3ClientTunPlatformTests` 34/34），但该路径尚未在真实 macOS 路由表上运行。 | macOS 14+ 内核网关，支持双栈 NAT44/NAT66、PF 锚点和范围受限的 IPv4 Fragmentation Needed 回退（真实门禁运行 `52879994546`；服务端网关加 MsQuic 客户端会话原始数据包切片在运行 `52956904443` 通过）。未签名的 C# LaunchDaemon 辅助功能及受控的真实 root ServerHost launchd 生命周期门禁在 tip `ab9f1072` 的 CI `53011403330` 通过（见下文）。 |

## 服务端配置

在有效的 version 1 服务端文档中添加 `l3` 段，而不是 `quicStream`。下面完整的 `l3` 最小段使用文档值；请替换令牌存储、接口、状态目录、地址池和允许列表。

```json
{
  "l3": {
    "bind": "0.0.0.0",
    "port": 4433,
    "tokenStoreDirectory": "/var/lib/lingran/tokens",
    "allow": [
      { "cidr": "0.0.0.0/0", "protocols": ["tcp", "udp"], "ports": [443] },
      { "cidr": "0.0.0.0/0", "protocols": ["icmp"] },
      { "cidr": "::/0", "protocols": ["icmpv6"] }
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
| `bind`、`port` | 专用 QUIC-L3/1 监听器的规范 IP 字面量和 UDP 端口 1–65535。`--ephemeral-ports-for-testing` 仅测试时绑定端口 0。 |
| `tokenStoreDirectory` | 已存在的绝对 bearer 令牌存储。令牌由 TS1Q 准入检查；每个会话运行租约清理。 |
| `allow` | 网关和 QUIC 服务器共享的 1–256 条显式目的地规则。`protocols` 是 `tcp`、`udp`、`icmp`、`icmpv6` 的非空子集。TCP/UDP 规则需要 `anyPorts: true` 或显式 `ports` 1–65535，二者不能同时使用；ICMP 规则不带端口。使用规范 CIDR。特殊、本地、地址池和网关目的地在允许规则之前被丢弃。示例使用宽泛占位值；真实使用请收窄。 |
| `egressInterface` | 用于内核转发/NAT 的已有主机出口接口，或 Windows 适配器别名。必须不同于 TUN。 |
| `stateDirectory` | 用于网关锁和持久化 journal/恢复数据的绝对专用状态目录。 |
| `includeIpv6` | 默认 `true`。为 true 时 `ipv6Pool` 和 `ipv6Gateway` 都必填；为 false 时两者都必须省略，并禁用 IPv6 租约/NAT。 |
| `ipv4Pool`、`ipv4Gateway` | 必填的规范 IPv4 地址池（无主机位）和网关地址。包含 IPv6 时，`ipv6Pool` 和 `ipv6Gateway` 是必填的规范值。地址池不得与主机/出口子网重叠。 |
| `maxSessions`、`mtu`、`ttlSeconds` | 1–32 个会话、MTU 1280–1500、TTL 1–300 秒（默认 8、1500、60）。`mtu` 是服务端允许的最大 MTU：客户端 `requestedMtu` 高于它时以 `0x1204` 拒绝；否则 OFFER 使用被接受的请求值，绝不超过请求值。 |
| `tunName` | 可选。Linux 默认 `tsl3s0`；macOS 默认 `auto`（内核分配的 `utunN`）或显式 `utun0`–`utun65534`。 |
| `pfAnchorName` | macOS 14+ PF 过滤锚点，默认 `tsl3gw`（`[a-z][a-z0-9_]{0,18}`；NAT 锚点 `<name>_nat`，scrub 锚点 `<name>_scrub`）。适用于仅 IPv4 或双栈；Linux 上被拒绝。 |
| `nftTableName`、`routeTable`、`rulePriority`、`ipCommandPath`、`nftCommandPath` | 仅 Linux 的网关覆盖项；默认 `tsl3`、`4242`、`4240`、`/usr/sbin/ip`、`/usr/sbin/nft`。macOS 上非默认值会被拒绝。 |

服务端命令：

```text
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost serve --config /abs/path/server.json --allow-external-certificate-files
```

在 Linux 或 macOS 14+ 上，主机会选择该平台的内核后端。在 Windows 上，当 `l3` 段提供适配器别名 `egressInterface` 和绝对 `winDivertDllDirectory` 时，主机会选择 WinDivert Model R2 网关；随后 `serve` 会在变更 TUN/WFP/路由状态之前校验固定 WinDivert 2.2.2 DLL/SYS SHA-256 哈希和驱动 Authenticode。缺失或无效的 Windows WinDivert 供给会失败关闭。其他主机，或没有可用 WinDivert 配置的 Windows 文档，会报告 `host.l3_platform_unsupported`（或具体的后端预检错误），除非嵌入调用者提供文档化的测试/嵌入工厂。启动失败会回滚自有状态；关闭时先释放 QUIC 服务器再回滚网关。租约清理失败会把租约隔离，而不是静默遗忘。

## macOS LaunchDaemon 服务辅助命令

`ServerHost service` 是针对 macOS L3 网关的有边界、未签名 LaunchDaemon 辅助功能。它不是通用服务管理器，也不会安装 PKG。

```text
Lingran.ServerHost service render    --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]
Lingran.ServerHost service install   --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]
Lingran.ServerHost service status    [--label <label>]
Lingran.ServerHost service uninstall [--label <label>]
```

- `render` 与 `install` 执行与 `check-config` 相同的严格服务端文档、证书、令牌存储及 macOS 网关选项映射校验。`render` 先校验，只把 plist XML 写到 stdout，警告/诊断写到 stderr；`--server-executable` 仅是 render 的覆盖参数。`install` 使用正在运行的自包含 ServerHost 可执行文件。两者都要求规范的绝对 macOS 路径；不复制配置文件和可执行文件，卸载也不会删除配置、日志、令牌存储或网关状态。
- 默认 label 为 `com.lingran.l3-gateway`，plist 路径为 `/Library/LaunchDaemons/<label>.plist`，所有权记录（schema 版本、label、plist SHA-256）位于 `/Library/Application Support/Lingran/launchd/<label>.json`。守护进程以 `root:wheel` 运行，启用 `RunAtLoad`、`KeepAlive`、`ThrottleInterval=10`、`Umask=0077`，标准日志写到 `/Library/Logs/Lingran/`，并设置 `DOTNET_EnableDiagnostics=0`。
- `install`、`status` 与 `uninstall` 在 macOS 上需要 root，并操作系统 launchd 域。全新安装以及在缺失自有 plist 时自动修复前，先要求 `launchctl print` 报告 label 未加载；若 label 已加载，会在写入或删除任何文件前以 `l3.macos_launchd_unmanaged` 失败关闭。全新安装先写所有权记录再写 plist，用 `plutil -lint` 校验，通过 `launchctl bootstrap system <plist>` 加载，并用 `launchctl print` 验证 label。若安装或 bootstrap 后验证失败，只 bootout 本次尝试中 bootstrap 确实成功的项，并且只移除本次新写入的自有文件对；bootstrap 失败时绝不会卸载可能复用同一 label 的既有已加载任务。若回滚无法验证，则保留所有权记录并以 `l3.macos_launchd_rollback_failed` 失败关闭。
- 已存在但不属于本安装器或已被修改的文件永远不会被覆盖、卸载或删除。若已归本安装器所有但定义不同，会以 `l3.macos_launchd_definition_changed` 拒绝；更换定义前必须先显式执行 `service uninstall`。`uninstall` 会 bootout 已加载服务、验证其已卸载，然后只删除归本安装器所有的 plist 与所有权记录。
- 该契约由伪 launchctl 单元测试以及受控真实 launchctl 工作流 `.github/workflows/l3-macos-service.yml` 覆盖。该门禁安装唯一 label、运行 `/bin/sleep` 的生成 plist，以验证 plist 被接受、权限/属主、实时状态、修改后拒绝以及干净卸载；同时使用合成 PKI、bearer 令牌存储和 IPv4 L3 配置，以 root 身份在 launchd 下运行已发布的自包含 ServerHost。真实 ServerHost 门禁验证 `launchctl print` 的 running 状态/PID、root 所有的 `serve --config` 参数、已绑定的 TCP cover（LISTEN）与 UDP L3 套接字、`serve: listening`/listener/`carrier: QUIC-L3/1`/`quic-l3` 日志、SIGTERM 触发的 `serve: stopping`/`stopped` 优雅退出、干净卸载以及进程/监听消失。它有意不断言 TCP TLS 1.3 cover 握手：macOS 上的 .NET 11 `SslStream` 默认使用 SecureTransport（最高 TLS 1.2），而 Network.framework 的 TLS 1.3 可选提供程序存在进程内握手停顿缺陷（`dotnet/runtime#138774`，仅在 .NET 12 修复）。该门禁不让客户端 `L3TunHost` 流量经过守护进程，也不证明签名/公证 PKG 或完整监管资格。
- 通过证据：运行 `53011403330`（macOS 26.7.3 arm64、.NET SDK 11.0.101）在 tip `ab9f1072` 通过 `L3.Hosts.Tests` 307/307、`ServerHostMacOsServiceTests` 7/7、特权 `/bin/sleep` launchctl 门禁 1/1、受控 render 门禁 1/1 以及真实 launchd 下 ServerHost 1/1（标记 `[macos-service-gate] real-serverhost-under-launchd completed`）。保留的产物 `macos-l3-service-gate-53011403330-1` 记录 launchd 运行中 pid `2201`、root 所有的 `serve --config` 参数、TCP cover LISTEN `127.0.0.1:49237`、UDP L3 套接字 `:59151`（macOS lsof 将 MsQuic 套接字显示为 IPv6 通配符 `*:59151`；服务器日志报告 `127.0.0.1:59151`）、协议日志、`bootoutExit=0`、`serve: stopping`/`stopped` 优雅退出、`uninstallExit=0`、最终 `plist=false record=false ownership=absent loaded=false`、`pidGone=true`、`portsFreed=true`，以及始终运行的清理未留下任何测试 plist、所有权记录、日志或 root-host 暂存目录。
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
| `requestedMtu` | 1280–1500，默认 1500。客户端可接受的最大 MTU，不得高于服务端 `mtu`（否则服务端以 `0x1204` 拒绝）；被接受时服务端 OFFER 携带该请求值，客户端在 `beforeConfirm` 之前拒绝高于请求值的 OFFER。接受的 OFFER MTU 绑定到 TUN 并用于接口/路由设置。 |
| `captureTable`、`bypassRuleBasePriority`、`dispatchRulePriority` | Linux 策略路由输入。表默认 `51820`（1–2,000,000,000，排除 253/254/255）；bypass 基础默认 `16000`，dispatch 默认 `17000`，均为 1–32765 且 bypass 严格小于 dispatch。 |

客户端规则与命令：

- `--l3` 与 `--l3-state-dir` 必须一起提供，且只能配合 `l3` 段。`run` 还需要 `--trust-root <file>`。没有向其他传输的隐式回退。
- 客户端只捕获显式 split CIDR，或显式 full 模式下的两个默认前缀。中继端点、本地接口和平台保留前缀的保护 bypass 会加在 dispatch 规则之前。路由/规则通过持久化 journal 事务性应用。
- 会话意外关闭时，主机进入 `Faulted` 并保留 TUN 和路由直到显式停止，使流量不会在隧道外静默泄漏。`StopAsync` 发送 BYE/Close、释放会话，并在 TUN 仍打开时回滚。回滚失败会保留 journal/TUN 并报告 `l3.rollback_failed`；启动时遇到未完成的前次事务会以 `l3.recovery_failed` 拒绝。
- `l3` 与已配置的 `tun`、自定义 DNS、Fake-IP、`systemProxy.enabled`、`--tun-*` 参数和 `--rule-set-store` 冲突（`cli.l3_conflict` 及相关诊断）。绝不修改 DNS 和 OS 代理设置。
- Windows 客户端平台将限域入站 ICMPv4 type 3 / ICMPv6 type 1 防火墙允许规则纳入自有隧道适配器与租约的持久化日志事务（见下文）。在非紧凑 split 模式下，当某地址族没有非 Wintun 默认路由时，Windows 规划器把非中继受保护绕过前缀记录为 `unrouted-no-physical-default`，而不是安装绕过路由；切分后的捕获路由已与绕过前缀校验不相交，因此这些前缀仍在 TUN 外。在 compact full-tunnel 模式下，规划器改为在默认路由之前安装显式受保护绕过路由，复用经校验的已有非 TUN 覆盖，或在无物理默认路径时使用非 Wintun 适配器上的 on-link 路径（管理员 full-tunnel E2E 在没有测试自有 IPv6 默认路径 fixture 的情况下验证了此行为）；中继端点仍要求主机路由，无物理默认路径时失败关闭（`route.no-physical-default`）。

```text
lingran check-config --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
lingran run --config /abs/path/client.json --l3 --l3-state-dir /abs/path/l3-state --trust-root /abs/path/ca.pem
```

## Windows 客户端 ICMP 防火墙允许规则

生产 Windows L3 客户端 TUN 平台现已自有管理转换 ICMP 差错所需的两条限域入站允许规则：ICMPv4 type 3 与 ICMPv6 type 1，并限定到自有隧道适配器别名与租约地址。它们与路由、地址处于同一持久化 `PlatformTunTransactionManager` 日志事务：应用时规划并校验；回滚时先于路由/地址移除并校验不存在；部分应用与回滚失败会补偿或恢复，必要时保留日志。过期的自有前缀规则、不可访问的防火墙状态或被替换的规则会失败关闭且不继续变更（被替换的规则会被拒绝而不是删除）。

在 compact full-tunnel 模式下，Windows 客户端平台以一条 `0.0.0.0/0` 与一条 `::/0` Wintun 适配器 NetMgmt 捕获路由落实语义切分计划（接口 metric 上限为 4，若观测到物理默认路由会因此打平或胜出则继续下调；无法胜出时在变更前失败关闭）。每个受保护 bypass 都会在默认路由之前安装为更具体的非 TUN 显式路由，复用经校验的已有覆盖，或在无物理默认路径时使用非 Wintun 适配器上的 on-link bypass 路由；中继端点在缺少非 TUN 默认路径时仍失败关闭。受保护 bypass 集合之外的既有非 TUN 路由、缺失的中继路径以及应用后的 metric 或覆盖漂移都会被拒绝；应用后校验确认每个 bypass 前缀均被覆盖，回滚移除默认路由与自有 bypass 路由并校验无自有路由残留。

证据：本地非提权验证通过 68/68 项 `WindowsL3ClientTun` 测试，构建 0 警告/0 错误（同一斜片 `L3.Hosts` 299/299 项通过）。产品自有规则最早由 tip `337656ce` 的管理员运行 `52995656838`（双栈）与 `52995656884`（仅 IPv4）以 58 项聚焦测试验证。tip `ca387695` 的规则回读/身份加固与 IPv6 无默认路径绕过变更通过管理员运行 `53005375937`（双栈）与 `53006158244`（仅 IPv4），最终 tip `7082db93` 通过运行 `53006749549`（工作流 `.github/workflows/l3-win-client-v6-wsl-e2e.yml`：Windows E2E 1/1、Linux `GatewayRole` 1/1、68 项聚焦托管测试；`elapsed_ms=2678`、`timeout_overrides=none`）。E2E 测试现仅依赖产品自有规则，断言产品快照与原始 Windows 防火墙回读（按规则 Name/Description/精确身份），输出 `WSL_E2E_CLIENT_FIREWALL_RULE_ADDED ... temporary=False owner=windows_l3_client_platform`、`WSL_E2E_CLIENT_FIREWALL_RULE_REMOVED ... absent=True owner=windows_l3_client_platform`、`WSL_E2E_CLIENT_ROLLBACK_VERIFIED ... product_owned_firewall_rules_removed=True`，并且不再安装测试自有 IPv6 默认路径 fixture（`WSL_E2E_IPV6_DEFAULT_PATH_NOT_ADDED production_bypass_policy=True test_owned_route=False test_owned_address=False`）。转换差错以 `WSAECONNRESET` 上报（`nat44`/`nat66`）。较早的运行 `52966391122`（tip `afe19e14`）使用测试临时创建的规则与测试自有 IPv6 默认路径 fixture，保留为历史证据。在 tip `c1cf6380` 上，管理员 CI 运行 `53023443714` 的 split-dualstack（`elapsed_ms=2801`）与 compact full-tunnel（`elapsed_ms=4048`、`tun_effective_metric_v4=5 tun_effective_metric_v6=5`、`bypass_plan_prefixes=14 bypass_routes_owned_added=9 all_bypass_prefixes_covered=True`、`target_more_specific_non_tun_routes=0`）两个作业均通过，每个作业包含 Windows E2E 1/1、Linux `GatewayRole` 1/1 与 74 项聚焦托管测试。full-tunnel 回滚恢复了基线 Wintun metric 5 与 `AutomaticMetric=Enabled`，移除了 9 条自有 bypass 路由（`WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED bypass_owned_routes_removed=9 capture_tun_routes_removed=True no_owned_route_residue=True`）；平台 worker 将基础 `Set-NetIPInterface` 恢复属性与 metric/自动 metric 恢复分开，并改为从每会话临时 PowerShell 脚本启动而非 `-EncodedCommand`。合并 main `3fb1b395` 后，本地验证通过 74/74 项聚焦测试与 334/334 项 `L3.Hosts.Tests`，构建 0 警告/0 错误。

WFP、DNS 接管、OS 级 kill switch、安装器/服务打包与服务端/任意主机的转换 ICMP 防火墙预置仍未管理/未证明；这些允许规则是限域防火墙规则，不是 WFP 集成。compact Windows full-tunnel 仅针对 Windows 客户端 → WSL2 Linux 内核网关通过资格验证：Faulted 黑洞证明覆盖保留的被捕获目的地（`WSL_E2E_CAPTURE_BLACKHOLE_NO_LEAK_VERIFIED ... scope=captured_destinations`），不覆盖 DNS、bypass 目的地或捕获范围外流量。Windows 客户端 -> Windows WinDivert 服务端同拓扑仍未证明。

## macOS 客户端紧凑全隧道（compact full-tunnel）路由

生产 macOS 客户端 TUN 平台（`MacOsTunPlatformBackend` / `MacOsL3ClientTunPlatform`）可以把整族捕获落实为每个符合条件的地址族两条本地 `/1` 捕获路由（`0.0.0.0/1` + `128.0.0.0/1`、`::/1` + `8000::/1`），而不必安装大量由主机路由切分出的前缀，并且绝不安装或替换 IPv4/IPv6 默认路由。只有当某地址族的有效捕获与受保护 bypass 完整划分该地址族、目标 utun 上没有该族任何路由、所有既有非默认路由都完全位于某个受保护 bypass 前缀内，并且每个受保护 bypass 要么已有唯一一条可用的、受支持的精确非 TUN 路由（保持非自有），要么存在唯一一条可用的非 TUN 原始路径时，才对该族启用紧凑形式。多条精确路由、带 reject/blackhole 标记的精确路由、不受支持的原始路径、缺失路径或歧义原始路径都会使该族失格，平台回退到现有的切分有效路由并保留这些原始路径不变。在切分模式下，缺失的 bypass 路径或与有效捕获重叠的歧义/不受支持原始路径会在变更前失败关闭（`route.bypass-unrealizable`、`route.ambiguous-original`、`route.unsupported-original`）；若没有有效捕获覆盖该 bypass，则保留原始路径不变。任何 bypass 之外更具体的路由或目标 utun 上已有的路由会使紧凑形式失格，并在其与切分捕获或计划 bypass 重叠时于变更前以 `route.collision` 失败关闭。

受保护的 bypass 路由在紧凑 `/1` 捕获路由之前安装。写入前，平台只读取已配置的地址族（有捕获或接口地址要求的族），记录其默认路由身份（前缀、网关、接口与 flags）、目标 utun 上的既有路由以及每个受保护 bypass 预期的可用非 TUN 路径。应用后也仅回读已配置地址族：默认路由必须与基线完全一致（包含 flags）且不是 reject/blackhole；每个紧凑地址族必须存在两条位于目标 utun 的自有 `/1` 直接半默认路由且 flags 可用；目标 utun 上既有基线路由必须保持不变，除两条自有半默认和精确的计划接口地址主机路由之外不得出现其他 utun 路由（包括位于 bypass 内的意外更具体路由）；除受保护 bypass 外不得存在比 `/1` 更具体的非 TUN 路由；每个 bypass 必须仍由唯一一条与预期一致的可用非 TUN 直接或网关路由精确匹配，校验前缀、接口、网关与 flags（拒绝错误网关/接口、direct/gateway 变化以及 reject/blackhole 标记）。IPv4-only 配置不读取也不依赖 `inet6` 路由表。任何失败都通过同一持久化 journal 补偿并报告 `l3.apply_verify_failed`；若补偿也失败，则保留 journal 供显式恢复并报告 `l3.rollback_failed`。DNS 与 OS 代理设置保持不变，这也不是 OS 级 kill switch。

证据：本地伪 runner 验证（2027-01-01，Windows 工作站，.NET SDK 11.0.101）通过 `L3.Hosts.Tests` 350/350，其中包括 34 项 `MacOsL3ClientTunPlatformTests`，覆盖双栈/仅 IPv4 紧凑规划、bypass 先于捕获的顺序、不满足紧凑条件时的切分回退、应用前失败关闭冲突、应用后泄漏路由/默认路由/bypass 覆盖回读拒绝与回滚、回滚失败保留 journal 后重试，以及路由/MTU/地址的精确恢复。新增校验用例覆盖：在应用后向目标 utun 注入位于 bypass 内的意外路由；既有 bypass 被替换为错误网关/接口；自有中继 bypass 网关被修改（应用校验失败、回滚拒绝改动后的自有路由、恢复所有权后重试回滚成功）；bypass 路由、物理默认路由或自有 `/1` 半默认上的 blackhole/reject 标记；以及 IPv4-only 规划不读取也不要求 `inet6` 表。尚无 macOS 主机或 CI 在真实 utun 路由表上运行紧凑全隧道路径；现有特权 macOS 门禁仍只覆盖非默认切分捕获前缀，macOS 全隧道资格与真实 `L3TunHost` 流量仍未证明。

## 下行 PMTU 通告

`L3QuicServer` 将网关 TUN 保持为服务端配置的 `mtu`（共享设备绝不按会话变更）。当从该 TUN 读到的完整下行包目的地址属于活跃租约且长度超过已接受租约 MTU 时，服务端不转发该包，也绝不通过 QUIC 向客户端 TUN 发送 ICMP 错误。服务端丢弃原始包，并在符合条件时通过 `L3PmtuSignal` 合成一条标准的、面向原始发送方 S 的错误：IPv4 ICMP Destination Unreachable / Fragmentation Needed and DF Set（type 3 code 4），下一跳 MTU = 租约 MTU，总长度不超过 576 字节（引用截断到 548 字节）；或 ICMPv6 Packet Too Big（type 2 code 0），MTU = 租约 MTU，总长度不超过 1280 字节（引用截断到 1232 字节）。错误外层目的地址是原始发送方 S，外层源地址是租约地址（NAT 前源地址），并写回网关 TUN，由既有租约→出口策略/NAT 路径以网关外部地址路由到 S；IPv4 头、ICMP 与 ICMPv6 伪首部校验和均由服务端计算。

新增服务端计数：`OversizedPacketsDropped`、`PmtuSignalsGenerated`、`PmtuSignalsSkipped`、`PmtuSignalsRateLimited`、`PmtuSignalsQueueDropped`；TUN 写错误仍计入 `TunWriteFailures`。资格判定失败关闭：原始包必须是启用地址族内、不超过 1500 字节、完整有效且未分片的 IPv4/IPv6 包，目的地址为该租约，源地址为非特殊、非地址池且不等于租约；只有直接 TCP（data offset 合理）、UDP（长度字段一致）、IPv4 ICMP echo type 0/8 或 ICMPv6 echo type 128/129 才产生信号。分片、IGMP、未知或不支持的下一协议、IPv6 扩展头、ICMP 错误类型、畸形传输层头以及伪造/池内/特殊源地址都直接丢弃且不产生信号。

状态严格有界：每租约令牌桶初始满，突发 8，每秒补充 8 条信号；最多跟踪 `LeaseOptions.MaxSessions`（不超过 32）个租约，空闲超过 120 秒的桶会被清理，达到上限时淘汰最久未用桶，租约清理时删除其桶。信号进入 64 项有界队列，由单个写泵处理，并与客户端→TUN 写泵共享写闸门；TUN 读泵不会阻塞在设备写上。未允许对应地址族 ICMP 协议的策略规则只新增一条精确允许：Linux nftables 增加从租约池到该允许目的地址的 forward accept，仅匹配 IPv4 type 3 code 4 或 IPv6 type 2 code 0 且 `ct state related`；macOS PF 增加精确的 `icmp-type 3 code 4` / `icmp6-type 2 code 0` 入向 `no state` 与出向 `keep state (if-bound)` 规则；Windows WinDivert 的 forward ICMP 错误策略检查只对已在允许列表中的目的地址放行这两个精确 type/code（强制特殊/池/本地拒绝仍优先），随后既有错误翻译会把外层源地址及引用的目的地址/端口/id 改写为外部映射。已经允许 ICMP/ICMPv6 的规则不变；仅 TCP/UDP 规则上的其他 ICMP 错误 type/code 仍全部拒绝。

证据（2027-01-01，Windows 工作站，.NET SDK 11.0.101，暂存 MsQuic 2.6.5 OpenSSL）：Release 构建 0 警告/0 错误；`L3.Tests` 79/79、`L3.Hosts.Tests` 354/354、启用 `LINGRAN_MSQUIC_INTEGRATION=1` 的原生 `L3.Quic.Tests` 59/59（均 0 跳过）。测试覆盖 IPv4/IPv6 与 TCP/UDP/ICMP echo 的 1500/1280 和 1500/1400 不对称、校验和/引用/下一跳 MTU、恰好等于租约 MTU 的转发、IGMP/未知协议/ICMP 错误/扩展头/源地址伪造边界、每租约突发/补充/清理、并发租约独立 MTU、TUN 写阻塞时的有界队列，以及精确失败关闭的网关规则。限制：本轮未在特权真实 OS TUN、nft、PF 或 WinDivert 数据路径上运行；Linux nft 语法及 conntrack `related`/对引用包的 SNAT 处理、macOS PF 解析/有状态翻译、Windows 实时 WinDivert 对合成错误的拦截，仅由生成计划与单元测试覆盖。内核网关对超过服务端配置 TUN MTU 的包仍受内核/设备行为约束；Windows WinDivert 引擎仍会在服务端读到之前丢弃超过其 TUN MTU 的返回包，因此服务端 `mtu` 小于 1500 时仍保留这些既有边界。服务端不对超大 IPv4 包重新分片；符合条件的完整包会收到面向协商租约 MTU 的 Fragmentation Needed 或 Packet Too Big。

2027-01-01 后续（同一工作站，.NET SDK 11.0.101）：`L3.Tests` 79/79、`L3.Hosts.Tests` 356/356、启用 `LINGRAN_MSQUIC_INTEGRATION=1` 且暂存 MsQuic 2.6.5 OpenSSL 的原生 `L3.Quic.Tests` 59/59（均 0 跳过；其中 `L3.Hosts.Tests` 新增 2 项离线 Linux E2E 用例）。为未改动的 `scripts/v1/l3-linux-e2e-test.sh` 增加了只读调用方环境变量 `LINGRAN_L3_E2E_SCENARIO=pmtu` 的 C# 场景（脚本与目标 helper 均未修改）：服务端 `mtu=1500`/客户端 `requestedMtu=1280` 下，精确 1280 字节的 IPv4/IPv6 ping、既有目标 helper 的最大 UDP 请求与超租约 MTU 下行回复、网关丢弃与计数、目标命名空间 `/proc/<pid>/net/snmp` 与 `snmp6` 的 ICMP 接收计数增量，以及丢弃后的小 UDP 回包均由 C# 角色断言；离线 `L3LinuxEndToEndIntegrationTests|LinuxGatewayIntegrationTests` 过滤运行 6/6 通过（特权角色在 Windows 提前返回）。该特权 `pmtu` 场景已于 2027-01-01 在 A1（Ubuntu 26.04 aarch64，内核 7.0.0-1013-oracle，.NET SDK 11.0.101，main `0a98108c`）用未改动脚本实跑通过：`standard` 与 `pmtu` 两场景退出码均为 0，gateway/client 各 1/1（standard 27s/25s，pmtu 31s/28s）；pmtu 的网关 PMTU 计数、目标命名空间 `InDestUnreachs` 与 `Icmp6InPktTooBigs` 增量、以及目标日志中的 IPv4/IPv6 `bytes=1252`/`1232` 和丢弃后 25 字节 UDP 事件均通过。它仍不证明目标 socket 收到 `EMSGSIZE`、主机路由 PMTU 下调，或仅 TCP/UDP 规则上的 `related` nft 路径。命令与证据边界见 [L3 Hosts README](../../src/Lingran.L3.Hosts/README.md)。

2027-01-01 分支 `v1/agent/l3-real-pmtu-test` 追加（本地 Windows 托管验证与通用 Linux x86_64 特权实跑）：在未改动的 Linux E2E 脚本与 C# 角色内新增目标命名空间探测事实 `TargetProbeRole_observes_target_emsgsize_route_mtu_and_small_recovery`。网关角色在发布 `ready.json` 前用 `ip netns exec tsl3e2etarget ... dotnet test --no-build --no-restore --filter FullyQualifiedName~TargetProbeRole` 启动该探测（使用导出的 `DOTNET` 或 `dotnet` 回退）；探测在既有的 IPv4/IPv6 允许目标地址上绑定 UDP 5355 端口并启用 `IP_PMTUDISC_DO`/`IPV6_PMTUDISC_DO`，对每个地址族测量：首次发送 1306 字节下行回复成功（此时目标路由 MTU 仍为 1500，由网关丢弃并合成 PMTU 信号）；Linux 连接后的 UDP socket 可能在下一次接收时先上报内核排队的 `EMSGSIZE`，探测记录辅助事件 `receive_emsgsize` 并消费该错误，随后读取 `IP_MTU`/`IPV6_MTU` 应为 1280 且发送路径也返回 `EMSGSIZE`；第三次发送 32 字节回复恢复（IPv4/IPv6 IP 包分别 60/80 字节）。探测写入 `target-probe.jsonl`，网关断言探测退出码 0 与每族完整的 `sent`/`emsgsize`/`small_sent` 事件，客户端断言前两次 1500 ms 超时且第三次收到 32 字节回复；失败或清理时网关终止探测进程树。该探测取代了旧的 helper 超大下行回复丢弃断言：探测将目标路由 PMTU 降到 1280 后，Linux 默认 PMTU 发现会把未改动 helper 的 1306 字节大回复分片（均可装入租约 MTU），网关会转发分片；仅 C# 测试移除了该旧断言，脚本与目标 helper 未改动。测试策略在允许目的地址上增加 UDP 5355 规则。离线 `Pmtu_probe_event_contract_requires_emsgsize_route_mtu_and_small_recovery`（已含 `receive_emsgsize` 辅助事件）、`L3.Tests` 79/79、`L3.Hosts.Tests` 358/358、过滤 Linux E2E 7/7 通过（特权探测事实在 Windows 提前返回，不计为特权通过）。2027-01-01 在通用 Linux x86_64 测试机 `ubuntu@172.16.0.137`（Ubuntu 24.04.5、内核 6.8.0-155-generic；.NET SDK 11.0.101 装入自有目录，固定 MsQuic 2.6.5 x64 由未改动 `scripts/ci/stage-msquic.py` 校验暂存；单项目构建 0 警告/0 错误）用未改动脚本实跑 pmtu 场景：最终 script exit 0，GatewayRole 1/1（33s）、ClientRole 1/1（30s）、TargetProbeRole 1/1（26s）；`target-probe.jsonl` 记录 IPv4 `sent`(1306)/`emsgsize`(1306, mtu=1280)/`small_sent`(60)，IPv6 `sent`(1306)/`receive_emsgsize`(1306, mtu=1280)/`emsgsize`(1306, mtu=1280)/`small_sent`(80)；网关 PMTU 计数、零 skipped/rate-limited/queue-dropped、目标命名空间 ICMP 计数增量、网关清理与客户端黑洞/StopAsync 回滚均通过。证据存于本地 `C:/Codes/Lingran/tmp/v1.0.0-run/reports/l3-real-pmtu-test-20270101/`，远端自建目录与状态目录已删除且 post-clean 无自有 netns/链接/规则/nft/进程/临时文件。剩余限制：仅 TCP/UDP 规则上的 `related` nft 路径仍未证明；Windows/macOS 特权 full-tunnel、DNS/OS kill switch 与签名/打包资格仍未证明。A1 无需为该探测重跑，早先 A1 `0a98108c` 证据属于探测前版本。

## Windows WinDivert 服务端字段

在 Windows 上，服务端需要一个包含官方 x64 DLL/SYS 的 WinDivert 2.2.2 目录；除上述通用字段外，还需要以下 `l3` 字段。官方 WinDivert 2.2.2 采用 LGPLv3/GPLv2 双许可，已获准随 Windows 包分发；声明、许可文本、对应源码获取方式与可替换库义务由后续打包处理。在该打包落地并验证前，目录仍由操作者提供：

| 字段 | 规则与默认值 |
| :--- | :--- |
| `winDivertDllDirectory` | 必填的绝对、末尾无分隔符目录路径，包含 WinDivert DLL/SYS。`check-config` 只检查语法；`serve` 在任何 TUN/WFP/路由/转发变更之前校验固定的 DLL/SYS SHA-256 摘要和驱动 Authenticode。 |
| `winDivertExternalIpv4`、`winDivertExternalIpv6` | 可选地址字面量；省略时后端自动选择可用的出口适配器地址。`includeIpv6` 为 false 时禁止 `winDivertExternalIpv6`。 |
| `winDivertUdpIdleSeconds`、`winDivertTcpIdleSeconds`、`winDivertIcmpIdleSeconds` | 空闲超时；默认分别为 60、300、60 秒。 |
| `winDivertPortRangeStart`、`winDivertPortRangeEnd` | NAT 端口范围；默认 49152 和 65535。 |
| `winDivertWfpSublayerWeight` | WFP 子层权重；默认 32768。 |

WinDivert 不是 WFP 内核 NAT。LGPL 分发批准已记录，但打包义务/声明和随包验证尚未在本代码树落地。WinDivert 引擎自身不合成 ICMP：客户端→出口方向的 PMTU 仍交给 Windows 内核；共享 `L3QuicServer` 另行合成面向发送方的下行 PMTU 错误，WinDivert 的 forward 错误路径只放行这两个精确 type/code 值（见[下行 PMTU 通告](#下行-pmtu-通告)）。

## 证据与剩余缺口

| 声明或路径 | 状态 |
| :--- | :--- |
| Linux 客户端全路径 | 已审查提交 `0b99e044` 于 2026-12-30 通过，包括干净的 `StopAsync` 回滚（journal `RolledBack`，265 条记录）。 |
| L3 MTU 协商与 OFFER 上界 | 本地验证（2027-01-01，Windows 工作站，.NET SDK 11.0.101，暂存 MsQuic 2.6.5 OpenSSL）：OFFER 上界修复时 `L3.Tests` 68/68、启用 `LINGRAN_MSQUIC_INTEGRATION=1` 的原生 `L3.Quic.Tests` 54/54、`L3.Hosts.Tests` 351/351。修复前服务端在 `requestedMtu` 小于配置 `mtu` 时仍 OFFER 配置值（例如请求 1280/1400、配置 1500），而 `L3TunHost` 以 `l3.offer_mtu_invalid` 拒绝，导致服务端与客户端 MTU 不对称时握手必然失败；现在服务端对被接受（`1280 ≤ requestedMtu ≤ mtu`）的请求 OFFER 请求值，客户端 session 也对超过请求值的 OFFER 在 `beforeConfirm` 之前报 `ProtocolViolation`。新增原生用例覆盖 1500/1280 不对称协商、1281 字节包拒绝，以及原始对端 OFFER 1500 对请求 1280 的拒绝；新增 host 用例覆盖 OFFER 1401 超过请求 1400 时在平台应用前拒绝并释放占有的 TUN/platform；相关过滤的消费方 L3 测试也通过：`Cli.Tests` 14/14、`ServerHost.Tests` 17/17、`Mobile.Core.Tests` 26/26。同一日期与工具链的后续运行：`L3.Tests` 79/79、原生 `L3.Quic.Tests` 59/59、`L3.Hosts.Tests` 354/354；网关 TUN 仍保持服务端配置 MTU，但超租约 MTU 的下行包现在会按[下行 PMTU 通告](#下行-pmtu-通告)生成面向发送方的完整信号。未在真实 OS TUN 或特权路径上重跑。 |
| Windows 客户端 Wintun 后端 | 通过提权的真实地址/路由事务门禁。针对 WSL2 Linux 内核网关的双栈 E2E 在 CI `52966391122`（提交 `afe19e14`）和合并后的 CI `52969721498` 通过；该运行使用测试临时创建的限域 ICMPv4 type 3/ICMPv6 type 1 防火墙规则。生产客户端平台现已自有并记录这些允许规则，并加固回读/身份校验（见上文）。管理员 E2E 在 tip `ca387695` 的运行 `53005375937`（双栈）与 `53006158244`（仅 IPv4），以及 tip `7082db93` 的运行 `53006749549` 通过，均含 68 项聚焦测试，不使用测试自有防火墙规则与测试自有 IPv6 默认路径 fixture。在 tip `c1cf6380` 上，管理员 CI 运行 `53023443714` 的 split-dualstack 与 compact full-tunnel 作业均通过（每个作业 74 项聚焦测试、Windows E2E 1/1、Linux `GatewayRole` 1/1；验证紧凑默认路由与显式受保护 bypass 覆盖及回滚无残留）；合并 main `3fb1b395` 后，本地聚焦测试 74/74、`L3.Hosts.Tests` 334/334 通过。 |
| Windows WinDivert 服务端网关 | 配合 WSL2 Linux 客户端的真实双栈主机路径门禁在 CI `52957182717`（提交 `10541758`）和 CI `52969721541` 通过，包含策略拒绝和客户端/网关回滚。 |
| Windows 客户端 → Windows WinDivert 服务端同拓扑 | **未验证。** 托管容器拒绝 Wintun/WinDivert；单台 Windows 主机的租约与服务器 TUN 路径冲突。需要第二台主机/VM 才能测试此路径。 |
| Windows/macOS 全隧道路由 | **仅 Windows 客户端全隧道部分通过资格验证**：管理员 CI `53023443714`（tip `c1cf6380`）针对 WSL2 Linux 内核网关通过紧凑 Wintun 默认路由（`0.0.0.0/0`、`::/0`）加显式受保护非 TUN bypass（包括 runner 没有非 Wintun IPv6 默认路径时的 on-link bypass 路径）、路由回读、真实套接字 IPv4+IPv6 TCP/UDP/ICMP echo/NAT44/NAT66、策略拒绝、被捕获目的地黑洞探测与干净回滚；应用耗时 4048 ms，在 10 s 预留内。Faulted 状态保留捕获路由，对捕获目的地的真实 TCP 探测超时（范围受限黑洞，不是 DNS 或 OS 级 kill switch）。macOS full-tunnel 路由仍未通过资格验证：生产 macOS 客户端平台现已具备紧凑全隧道半默认规划/应用/回读/回滚代码，但仅有伪系统单元覆盖（2027-01-01 本地 `L3.Hosts.Tests` 350/350，含 34 项 `MacOsL3ClientTunPlatformTests`，覆盖严格目标 utun 基线校验、预期 bypass 路径/flags 校验、默认路由 flags 与仅已配置地址族读取），尚未在真实 macOS 路由表上运行紧凑全隧道或 IPv6 bypass 路由。 |
| macOS 客户端后端 | 通过提权的真实 utun 地址/路由门禁（CI `52734662828`：157/157 非特权 + 3/3 特权；在 main `650bcc98` 重跑 `52740444092`）。 |
| macOS 服务端网关 | 支持双栈，并针对 XNU 实现范围受限的 C# IPv4 Fragmentation Needed 回退（真实门禁运行 `52879994546`）；服务端网关加 MsQuic 客户端会话原始数据包切片在运行 `52956904443` 通过。单台 macOS 主机上路由的 `L3TunHost` 客户端加网关 E2E 受单一 XNU FIB 阻塞，签名 LaunchDaemon 打包仍未验证。尚未作为 M2-M 被接受。 |
| macOS LaunchDaemon ServerHost 门禁 | **通过**：运行 `53011403330`，tip `ab9f1072`（macOS 26.7.3 arm64、.NET SDK 11.0.101；工作流 `.github/workflows/l3-macos-service.yml`）。非特权 `L3.Hosts.Tests` 307/307 与 `ServerHostMacOsServiceTests` 7/7；特权 `/bin/sleep` launchctl 门禁 1/1、受控 render 1/1、真实 launchd 下 ServerHost 1/1。生产 C# 安装器使用合成 PKI、bearer 令牌存储和 IPv4 L3 配置安装以 root 运行的已发布 ServerHost；保留证据显示 `launchctl print` 运行中 pid `2201`、root 所有的 `serve --config` 参数、TCP cover LISTEN `127.0.0.1:49237`、UDP L3 套接字 `:59151`（lsof 显示 IPv6 通配符 `*:59151`；服务器日志为 `quic-l3: address=127.0.0.1 port=59151`）、`serve: listening`/listener/`carrier: QUIC-L3/1` 日志、SIGTERM 触发的 `serve: stopping`/`stopped`、已发布 `service uninstall`/`status` 干净状态、进程/监听消失，以及始终运行的清理未留下任何测试 plist、所有权记录、日志或暂存目录。产物 `macos-l3-service-gate-53011403330-1`。该门禁有意不断言 TCP TLS 1.3 cover 握手（macOS 上的 .NET 11 `SslStream` 默认使用 SecureTransport，最高 TLS 1.2；Network.framework 的 TLS 1.3 可选提供程序存在 `dotnet/runtime#138774` 进程内握手停顿缺陷，仅在 .NET 12 修复），不在守护进程下运行路由化 `L3TunHost` 客户端流量，也不证明签名/公证 PKG 或完整监管资格。 |
| Windows WinDivert 发布条款 | WinDivert 2.2.2 采用 LGPLv3/GPLv2 双许可（选 LGPLv3），在落实并验证许可文本/声明/源码获取/可替换库义务后可随 Windows 包分发；打包待落地，所以当前驱动仍由操作者提供。Windows L3 客户端平台仅自有其限域入站 ICMP 防火墙允许规则；Windows WinDivert 服务端网关不管理防火墙/WFP，引擎自身不合成 ICMP，但会放行共享服务端生成的精确发送方下行 PMTU 错误类型（见[下行 PMTU 通告](#下行-pmtu-通告)）。 |
| 旧版 Windows `tun` 功能切片 | 独立于 L3；仅注入替身测试，没有真实 Wintun/路由变更。见 [Windows TUN 显式启用](windows-tun.md)。 |

## 相关页面

- [协议与模式](protocols.md)：L3 与 StreamCoreV1/T1 配置档案的关系。
- [客户端配置](client.md)与[服务端配置](server.md)：共享字段和非 L3 设置。
- [状态与限制](status.md)：总体交付边界。
- [故障排查](troubleshooting.md)：`cli.l3_*`、`host.l3_*` 和回滚错误。

---

[English](../en/l3-host.md) | **简体中文** · [文档索引](index.md)
