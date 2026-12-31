# QUIC-L3/1 宿主显式启用（IPv4、IPv6、内核 ICMP）

<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->

[English](../en/l3-host.md) | **简体中文**

> [!IMPORTANT]
> QUIC-L3/1 宿主路径**显式启用且默认关闭**。它不会替换或改变现有的 QUIC-STREAM/1、HTTP/3 出口或 UDP DATAGRAM 代理路径。配置 `l3` 时必须同时提供 `--l3` 与 `--l3-state-dir`；缺少它们会直接拒绝配置，而不是回退到其他载体。Linux/macOS 内核网关处理转发与 NAT；macOS 内核/PF 处理 ICMPv6、Time Exceeded 及其余 ICMP，同时 macOS 网关为超出 MTU 的 IPv4 DF 租约包加入经根审批、有边界的 C# RFC 792 IPv4 Fragmentation Needed（type 3 code 4）回退，因为 XNU 会丢弃该内核差错（没有用户态 NAT、转发或其他 ICMP）。Windows WinDivert Model R2 网关则通过签名 WinDivert 驱动之上的有界 C# 引擎处理 NAT/允许列表/状态以及内核发出的 ICMP 差错/PTB 转换（不是 WFP 内核 NAT，也不合成 ICMP 回复）。这是有边界的一期宿主切片，不代表平台已经完整：剩余证据缺口见[证据与剩余缺口](#证据与剩余缺口)。

## 本次宿主整合范围

- **配置**：客户端与服务端均有严格 `l3` 配置段；未知字段被拒绝，平台相关字段没有静默默认值。服务端同一文档内 `l3` 与 `quicStream` 互斥；客户端 `l3` 与旧 `tun`、自定义 DNS、Fake-IP 及 `systemProxy.enabled` 互斥。
- **客户端 CLI**：`check-config` 与前台 `run` 接受 `--l3 --l3-state-dir <directory>`。CLI 用共享 `L3TunHost` 组合真实 `L3QuicClientSession`（TLS 1.3、ALPN `ts1-quic-l3/1`、TS1Q bearer 准入）。
- **ServerHost**：`check-config` 与 `serve` 校验并在 cover 宿主旁显式启动 QUIC-L3/1 监听器，组合 **Linux**、**macOS 14+** 或 **Windows WinDivert Model R2** 网关后端。Linux、Windows WinDivert 后端与 macOS 均保持 IPv4+IPv6 双栈；macOS 也支持 `includeIpv6: false`（IPv4-only）与 `pfAnchorName`；macOS 的 IPv4 Fragmentation Needed 投递使用针对 XNU 缺陷的有界 C# type 3 code 4 回退（真实 macOS 门禁运行 `52879994546` 通过；见 README）；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片在运行 `52956904443` 中通过（见 README），但同一 macOS 宿主上路由化 `L3TunHost` 客户端 + 网关端到端受 XNU 单一 FIB 阻塞。另有未签名的 C# LaunchDaemon 辅助功能（`service render|install|status|uninstall`）生成经校验的 plist，并通过所有权记录与 launchctl 管理；见 [macOS LaunchDaemon 服务辅助命令](#macos-launchdaemon-service-helper)。真实 ServerHost/L3 网关在 launchd 下运行及路由化客户端+网关流量仍未证明。Windows 后端需要操作者提供的绝对 WinDivert 2.2.2 目录（`winDivertDllDirectory`）与适配器别名出口；外部 IPv4/IPv6 地址是可选配置字段，省略时后端会从出口适配器自动选择可用地址。`check-config` 只校验选项语法（非空、绝对且非尾部斜杠的目录路径，合法地址字面量），不检查目录或二进制是否存在。`serve` 先启动 cover 宿主并构造后端，然后在后端启动阶段、任何 TUN/WFP/路由/转发变更之前校验 WinDivert 目录、固定 DLL/SYS 的 SHA-256 与驱动 Authenticode；无效供给会在该处失败关闭（构造之后、OS 变更之前）。该网关不是 WFP 内核 NAT（LGPL/发布批准仍待完成）。不支持的平台以 `host.l3_platform_unsupported` 失败关闭。
- **客户端平台**：共享的 `L3ClientTunPlatform.Create` 按平台选择 Linux、Windows 或 macOS 客户端路由/地址后端。Windows 的 Wintun 后端已通过管理员权限下的真实 Wintun 地址/路由事务门禁：双栈租约地址、IPv4 捕获/绕过路由、回滚与崩溃恢复测试（该切片 `L3.Hosts` 131/131）。macOS 后端已通过特权真实 utun 地址/路由门禁：CI 运行 `52734662828`（job `163212601790`）记录 157/157 非特权 `L3.Hosts` 测试与 3/3 特权 `MacOsL3ClientIntegrationTests`，覆盖双栈非默认捕获前缀、内核报告的 utun 回读、现有路由冲突失败关闭，以及部分应用失败补偿与带日志回滚；隐私门禁运行 `52734662893` 成功。Windows 上客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与回滚；测试限域 IPv6 默认路径 fixture 与防火墙规则已校验移除），WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁；较早的单宿主部分运行 `52821799186` 保留为历史证据。Windows 客户端 -> Windows WinDivert 服务端同拓扑与 full-tunnel 路由仍未证明（见[证据与剩余缺口](#证据与剩余缺口)）。macOS 客户端仍仅有地址/路由事务门禁，两者都不增加签名，full-tunnel/IPv6 绕过路由仅有计划/伪系统覆盖。DNS 与 OS 代理设置从不被触碰。
- **桌面 UI**：本切片未接入 `l3`。

## 服务端配置

在原本有效的 version 1 服务端文档中加入 `l3` 段。一个最小但完整的 QUIC-L3/1 配置示例如下（使用文档地址段）：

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
| `bind`, `port` | 专用 QUIC-L3/1 监听器的规范 IP 字面量与 UDP 端口 1–65535。`--ephemeral-ports-for-testing` 仅测试时绑定端口 0。 |
| `tokenStoreDirectory` | 已存在且可读的宿主 bearer 令牌存储。令牌由 TS1Q 准入检查，租约清理按会话执行；路径永不打印。 |
| `allow` | 1–256 条显式目标规则，由内核网关与 QUIC 服务端共享同一个策略实例。`protocols` 是 `tcp`、`udp`、`icmp`、`icmpv6` 的非空子集；TCP/UDP 规则必须使用 `anyPorts: true` 或显式 `ports` 1–65535（不能同时使用）。CIDR 必须规范。特殊、本地、地址池与网关地址在允许规则之前丢弃。 |
| `egressInterface` | 用于内核转发/NAT 的现有宿主出口接口，必须与 TUN 不同。 |
| `stateDirectory` | 专用宿主状态目录，保存网关锁与持久化日志/恢复数据。 |
| `includeIpv6` | 默认 `true`。为 true 时 `ipv6Pool` 与 `ipv6Gateway` 都必填；为 false 时两者都必须缺省。禁用 IPv6 也会禁用 IPv6 租约/NAT 并只接受 IPv4 地址族客户端。Linux 与 macOS 均支持 IPv4+IPv6；`includeIpv6: false` 时为 IPv4-only 网关。 |
| `ipv4Pool`, `ipv4Gateway` | 必填的规范 IPv4 地址池（不能带主机位）与网关地址。启用 IPv6 时，`ipv6Pool` 与 `ipv6Gateway` 同样必填且必须规范。地址池不能与宿主/出口子网重叠。 |
| `maxSessions`, `mtu`, `ttlSeconds` | 会话数 1–32、MTU 1280–1500、TTL 1–300 秒。 |
| `tunName` | 可选。Linux 默认 `tsl3s0`；macOS 默认 `auto`（内核分配的 `utunN`）或显式规范 `utun0`–`utun65534`。必须符合所选平台。 |
| `pfAnchorName` | 仅 macOS 14+；可选 PF 过滤锚点，默认 `tsl3gw`（`[a-z][a-z0-9_]{0,18}`；NAT 锚点为 `<name>_nat`，scrub 锚点为 `<name>_scrub`）。可用于 IPv4-only 或双栈（`includeIpv6: true`）。Linux 上拒绝。 |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | 仅 Linux 网关覆盖项。默认值：`tsl3`、`4242`、`4240`、`/usr/sbin/ip`、`/usr/sbin/nft`。使用 macOS 网关时任何非默认值都会以 `host.l3_options_invalid` 拒绝。 |

说明：

- 同一服务端文档内 `l3` 与 `quicStream` 不能同时出现；`l3` 与 TLS 1.2 兼容选项（`--tls12-compatibility`）互斥并报 `host.l3_tls12_conflict`。
- `check-config` 在绑定任何对象前校验文档并映射平台后端选项，但不构造网关后端。`serve` 先启动真实 cover 宿主，再通过 `L3GatewayHost` 启动由宿主拥有的网关与 QUIC-L3/1 服务端；启动失败回滚已拥有的状态，关闭时先释放 QUIC 服务端再回滚网关，并通过后端清理器释放租约。清理失败会把租约隔离，不会静默遗忘。
- Linux 后端：`L3LinuxGatewayBackend`（root；nftables/conntrack/iproute2；IPv4+IPv6）。macOS 14+ 后端：`L3MacOsGatewayBackend`（root/LaunchDaemon；utun、PF 过滤/NAT/scrub 锚点、`sysctlbyname`；双栈 IPv4+IPv6 NAT44/NAT66/ICMPv6/MSS，以及针对 XNU 丢弃内核 IPv4 Fragmentation Needed 的有界 C# 回退）。macOS 后端不构成 v1 完成：真实服务端网关 + MsQuic 客户端会话原始包切片已通过（运行 `52956904443`），另有未签名 LaunchDaemon 辅助功能及单元/真实 launchctl 覆盖，但同一 macOS 宿主上路由化 `L3TunHost` 客户端 + 网关端到端受单一 FIB 拓扑阻塞，真实 L3 流量在 launchd 下运行仍待证明。两者在预检冲突或回滚无法验证时失败关闭，并保留持久化日志供恢复。Windows 在配置运维方提供的 WinDivert 目录时使用 `L3WindowsWinDivertGatewayBackend`（包级 Model R2，不是 WFP 内核 NAT；见 README）。

服务端命令：

```text
TsubasaSharp.ServerHost check-config --config server.json
TsubasaSharp.ServerHost serve --config server.json
```

在 Linux 或 macOS 14+ 上使用平台默认后端。其他宿主上 `check-config`/`serve` 报 `host.l3_platform_unsupported`，除非嵌入调用方提供文档化的测试/嵌入工厂接缝（`ServerHostOptions.L3GatewayBackendFactory` 或 `L3MacOsGatewayBackendFactory`）。被选中的后端暴露其精确的 `LeaseOptions` 与 `Policy`；`L3GatewayHost` 在启动后端前将其与 QUIC 服务端选项校验，因此嵌入工厂不能替换为不匹配的租约池或策略。

### macOS LaunchDaemon 服务辅助命令

<a id="macos-launchdaemon-service-helper"></a>

`ServerHost service` 是针对 macOS L3 网关的有边界、未签名 LaunchDaemon 辅助功能。它不是通用服务管理器，也不会安装 PKG。

```text
TsubasaSharp.ServerHost service render    --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]
TsubasaSharp.ServerHost service install   --config /path/server.json [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]
TsubasaSharp.ServerHost service status    [--label <label>]
TsubasaSharp.ServerHost service uninstall [--label <label>]
```

- `render` 与 `install` 执行与 `check-config` 相同的严格服务端文档、证书、令牌存储及 macOS 网关选项映射校验。`render` 先校验，只把 plist XML 写到 stdout，警告/诊断写到 stderr；`--server-executable` 仅是 render 的覆盖参数。`install` 使用正在运行的自包含 ServerHost 可执行文件。两者都要求规范的绝对 macOS 路径；不复制配置文件和可执行文件，卸载也不会删除配置、日志、令牌存储或网关状态。
- 默认 label 为 `com.tsubasasharp.l3-gateway`，plist 路径为 `/Library/LaunchDaemons/<label>.plist`，所有权记录（schema 版本、label、plist SHA-256）位于 `/Library/Application Support/TsubasaSharp/launchd/<label>.json`。守护进程以 `root:wheel` 运行，启用 `RunAtLoad`、`KeepAlive`、`ThrottleInterval=10`、`Umask=0077`，标准日志写到 `/Library/Logs/TsubasaSharp/`，并设置 `DOTNET_EnableDiagnostics=0`。
- `install`、`status` 与 `uninstall` 在 macOS 上需要 root，并操作系统 launchd 域。全新安装以及在缺失自有 plist 时自动修复前，先要求 `launchctl print` 报告 label 未加载；若 label 已加载，会在写入或删除任何文件前以 `l3.macos_launchd_unmanaged` 失败关闭。全新安装先写所有权记录再写 plist，用 `plutil -lint` 校验，通过 `launchctl bootstrap system <plist>` 加载，并用 `launchctl print` 验证 label。若安装或 bootstrap 后验证失败，只 bootout 本次尝试中 bootstrap 确实成功的项，并且只移除本次新写入的自有文件对；bootstrap 失败时绝不会卸载可能复用同一 label 的既有已加载任务。若回滚无法验证，则保留所有权记录并以 `l3.macos_launchd_rollback_failed` 失败关闭。
- 已存在但不属于本安装器或已被修改的文件永远不会被覆盖、卸载或删除。若已归本安装器所有但定义不同，会以 `l3.macos_launchd_definition_changed` 拒绝；更换定义前必须先显式执行 `service uninstall`。`uninstall` 会 bootout 已加载服务、验证其已卸载，然后只删除归本安装器所有的 plist 与所有权记录。
- 该契约由伪 launchctl 单元测试以及受控真实 launchctl 工作流 `.github/workflows/l3-macos-service.yml` 覆盖。该门禁安装一个唯一 label、运行 `/bin/sleep` 的生成 plist，以验证 plist 被接受、权限/属主、实时状态、修改后拒绝以及干净卸载；同时使用合成 PKI、bearer 令牌存储和 IPv4 L3 配置，以 root 身份在 launchd 下运行已发布的自包含 ServerHost。真实 ServerHost 门禁验证 `launchctl print` 的 running 状态/PID、root 所有的 `serve --config` 参数、已绑定的回环 TCP cover（LISTEN）与 UDP L3 套接字、`serve: listening`/listener/`carrier: QUIC-L3/1`/`quic-l3` 日志、SIGTERM 触发的 `serve: stopping`/`stopped` 优雅退出、干净卸载以及进程/监听消失。它有意不断言 TCP TLS 1.3 cover 握手：macOS 上的 .NET 11 `SslStream` 默认使用 SecureTransport（最高 TLS 1.2），而 Network.framework 的 TLS 1.3 可选提供程序存在进程内握手停顿缺陷（dotnet/runtime#138774，仅在 .NET 12 修复）。该门禁不让客户端 `L3TunHost` 流量经过守护进程，也不证明签名/公证 PKG 或完整监管资格。

## 客户端配置与 CLI

在原本有效的客户端文档中加入 `l3` 段。被引用节点提供中继 endpoint 主机、可选 `serverName`（默认 endpoint 主机）以及 bearer 令牌凭据。双栈全隧道示例如下：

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

分域捕获时把 `capture` 改为显式非空列表（1–128 个规范、唯一的 IPv4/IPv6 CIDR；允许 `/0`）：

```json
"capture": { "mode": "split", "routes": ["203.0.113.0/24", "2001:db8:10::/64"] }
```

| 字段 | 规则 |
| :--- | :--- |
| `nodeId`, `port` | `nodeId` 必须引用已配置节点；`port` 为 1–65535，与节点 endpoint 主机组成专用 QUIC-L3/1 UDP 端点。 |
| `capture.mode` | `split`（默认）只捕获列出的 `routes`；`full` 捕获 `0.0.0.0/0` 与 `::/0` 两者，并禁止 `routes`。要求的租约地址族掩码由捕获模式导出：split 由路由地址族决定，full 同时要求 IPv4 与 IPv6。 |
| `capture.routes` | 仅 split：1–128 个规范且唯一的 CIDR。full：必须省略/为空。 |
| `interfaceName` | 可选 TUN 名称（非空、最多 127 字符、不含控制字符或 `|`）。Linux 默认 `tsl3c0`。 |
| `requestedMtu` | 1280–1500，默认 1500。服务端 OFFER 不得超过请求的 MTU 且至少为 1280；绑定到 TUN、用于接口/路由设置与写入的是已接受的 OFFER MTU，而不是请求值。 |
| `captureTable`, `bypassRuleBasePriority`, `dispatchRulePriority` | Linux 捕获/保护事务的策略路由输入。表默认 `51820`（1–2,000,000,000，排除 253/254/255）；绕过基址默认 `16000`，分发默认 `17000`；均须在 1–32765 且绕过严格小于分发。 |

客户端所有权与失败关闭边界：

- 宿主从不修改 OS DNS、`/etc/resolv.conf`、系统代理设置，也不使用默认代理路径。自定义 DNS（`dns.mode` 非 `system`）、Fake-IP、启用的旧 `tun` 段、`systemProxy.enabled`、旧 `--tun-*` 参数以及 `--rule-set-store` 与 `l3` 同时出现时会被拒绝（`cli.l3_conflict` / `l3` 配置诊断）。不会回退到 QUIC-STREAM/1、HTTP/3 或 UDP 出口。
- 进入捕获计划的只有显式 split CIDR，或显式 full 模式的两条默认前缀。`ProtectionPolicy` 在分发规则前为中继端点、本地接口与平台保留前缀加入绕过；自有路由/规则以事务方式应用。不存在隐式 catch-all，也不会接管 DNS/系统代理。
- TUN 设备先打开，但地址与 MTU 只来自已接受的 OFFER/租约（从不来自本地猜测）。`L3TunHost` 在 CONFIRM 前校验 OFFER 的地址族掩码、单播地址与 MTU 范围，构造平台计划，应用带持久化日志的 TUN/平台事务，之后才绑定 OFFER MTU 并确认。任何校验/应用失败都会先回滚已拥有的状态再报错。
- 会话意外关闭时宿主进入 `Faulted` 并保留 TUN 与路由，直到显式停止，避免流量静默泄漏到隧道之外。`StopAsync` 先发送 BYE/Close 并释放会话，再在 TUN 仍打开时回滚平台事务。回滚失败会保留日志/TUN 并报 `l3.rollback_failed`；启动时遇到未完成事务会拒绝（`l3.recovery_failed`）。
- 任何 `ApplyAsync` 失败后都会尝试回滚，因为平台可能在抛错前已部分修改状态。若启动回滚在宿主重试后仍无法完成，`StartAsync` 抛出 `L3TunHostStartException`（`L3TunHostException` 的子类，代码为 `l3.rollback_failed`，内部聚合启动与回滚错误）。其调用方可达的 `RetainedHost` 是仍然存活的 `Faulted` 宿主且 `PlatformApplied == true`；TUN、平台与持久化日志保持打开。调用方可对 `RetainedHost.StopAsync()` 重试回滚与释放。CLI 会处理该异常：重试 `StopAsync(CancellationToken.None)`，成功时输出 `run: cleanup-completed`，仍失败时输出 `run: cleanup-retained`，始终返回退出码 1，不会声称隧道已启动。

CLI 参数（仅接受于 `run` 与 `check-config`）：

```text
tsubasa check-config --config client.json --l3 --l3-state-dir <directory> [--trust-root <pem>] [--check-secrets]
tsubasa run --config client.json --l3 --l3-state-dir <directory> --trust-root <pem>
```

- `--l3` 与 `--l3-state-dir` 必须成对提供；配置了 `l3` 却缺少它们会被拒绝（`cli.l3_opt_in_required` / `cli.l3_config_required`），没有 `l3` 段却传 `--l3` 也会被拒绝。它们与旧 `--tun-*` 参数互斥。
- `--l3-state-dir` 必须是最多 1024 字符、不含控制字符的绝对非根目录路径。宿主在该目录拥有锁与日志；请使用专用目录，不要与旧 TUN 状态混用。
- `run` 至少需要一个 `--trust-root <file>` PEM CA 锚点（最多 32 个），通过现有 CLI 密钥加载器解析被引用节点的凭据（规范 43 字符 256 位 bearer 令牌），解析节点 endpoint 主机（优先 IPv4，其次 IPv6；仅单播）并启动 `L3TunHost`。`check-config` 离线运行，不打开套接字/TUN；带 `--check-secrets` 时还会解析令牌并校验离线 L3 宿主选项与信任根。
- `run` 打印 L3 摘要后等待 Ctrl+C 或会话结束。若会话意外关闭，它报告故障并在等待显式 Ctrl+C 期间继续保留已应用的 TUN/路由，随后停止并回滚。启动遇到 `L3TunHostStartException` 时会报告保留宿主故障、重试 `RetainedHost.StopAsync`，并输出 `run: cleanup-completed` 或 `run: cleanup-retained` 及 `run: rejected`。干净停止返回 0；启动被拒、会话故障或回滚失败返回 1。没有自动重启或回退。

## 架构摘要

- **客户端**：`CliCommandLine` → `CliL3` 计划 → `L3TunHost` → 真实 `L3QuicClientSession` + 基于 `TunDeviceFactory` 的 `L3OfferedTunDevice` → `IL3ClientTunPlatform`（Linux 上为 `LinuxL3ClientTunPlatform`，Windows 上为 `WindowsL3ClientTunPlatform`，macOS 上为 `MacOsL3ClientTunPlatform`；其他平台失败关闭）。Linux 平台封装现有 `PlatformTunTransactionManager` / `LinuxTunPlatformBackend` / 文件日志；Windows 平台驱动已打开的 Wintun 适配器完成地址/路由事务与持久日志；macOS 平台驱动已打开的 utun 完成 MTU/地址/绕过/捕获路由事务与持久日志、回滚和崩溃恢复，不替换默认路由。DNS 与 OS 代理不在其契约内。
- **服务端**：`ServerHostCommandLine` → `L3ServerConfiguration`（严格映射、macOS 双栈选项映射与共享租约/策略校验）→ `L3ServerHost`（cover 宿主 + 通过 `L3GatewayHost` 的 MsQuic QUIC-L3/1 监听器）→ `IL3GatewayBackend`（Linux 上 `L3LinuxGatewayBackend`，macOS 14+ 上 `L3MacOsGatewayBackend`，Windows 上在提供 WinDivert 目录时使用 `L3WindowsWinDivertGatewayBackend`，或嵌入/测试注入工厂；通用宿主在启动前校验后端租约/策略并拒绝不匹配）。
- **协议**：ALPN `ts1-quic-l3/1`、TLS 1.3、TS1Q bearer 准入、OFFER/ACCEPT/DECLINE/REJECT 租约交换、承载原始 IP 的 RFC 9221 DATAGRAM 与分片/控制、租约/过期，以及内核处理的 IPv4/IPv6 转发；Linux/macOS 内核网关处理 NAT 与 ICMP/ICMPv6 差错；macOS 还因为 XNU 丢弃内核差错而为策略允许的超大 IPv4 DF 租约包返回一条有边界的 RFC 792 type 3 code 4 消息，而 Windows WinDivert Model R2 网关在 WinDivert 之上的有界 C# 引擎中转换 NAT/允许列表/状态以及内核发出的 ICMP 差错/PTB（不合成 ICMP 回复）。

## 证据与剩余缺口

### 本分支自动化测试

- 2026-12-30 本地运行（Windows x64 Debug，设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 并使用暂存 MsQuic 2.6.5 DLL，在合并 main `79bdb9de` 并加入保留宿主启动契约之后）：串行（`-m:1`）完整解决方案记录 44 个程序集共 **4,076 个测试：4,064 通过、12 跳过、0 失败**；代表性结果包括 Config **328/328**、CLI **134 通过 / 0 跳过**（13 项 `CliL3Tests` + 2 项原生 `CliL3EndToEndTests`）、L3.Hosts **95/95**、L3.Quic **46/46**、QuicStreams **102/102**、QuicFec **72/72**、ServerHost **146 通过 / 1 跳过**（12/12 原生 `ServerHostL3Tests`）、Desktop.Tests **84/84**。同一代码树的全并行运行遇到了不相关的负载敏感偶发失败（ACME ALPN 握手超时、DNS 宿主 DoH 超时、诊断 TLS 探测超时、ServerHost 固定端口绑定，以及已知的 `L3QuicSmokeTests` 握手超时）；受影响测试在定向/单独重跑中通过，串行全量运行全绿。12 个跳过项是平台/环境门控的非 L3 检查；跳过不等于通过，这只是有边界的本地证据，不是生产资格证明。
- `tests/TsubasaSharp.Config.Tests/L3ConfigTests.cs`：客户端/服务端 L3 严格解析、默认值、往返、无效规则/跨字段冲突/未知字段、平台中性 `tunName`/`pfAnchorName` 校验。
- `tests/TsubasaSharp.Cli.Tests/CliL3Tests.cs`：离线 `check-config`、显式启用/状态目录/用法/冲突门禁、密钥与信任根检查，校验过程不打开套接字/TUN。
- `tests/TsubasaSharp.ServerHost.Tests/ServerHostL3Tests.cs`：Linux、Windows（WinDivert）与 macOS 双栈网关选项映射（含 macOS `includeIpv6: true`、`pfAnchorName` 与两个租约池）、平台/默认值选择、拒绝同时提供两个工厂与跨平台覆盖、启动前拒绝通用后端租约/策略不匹配（含通过 ServerHost 工厂接缝）、TLS 1.2 与令牌存储失败关闭检查、原生门控的 MsQuic 回环组合测试、并发 `StopAsync` 等待完整回滚，以及生产 `L3TunHost.StartAsync` 在部分应用失败和两次回滚失败后通过 `RetainedHost.StopAsync` 重试保留宿主的路径。
- `tests/TsubasaSharp.Cli.Tests/CliL3EndToEndTests.cs`：原生门控的真实 CLI/ServerHost 回环 MsQuic 组合。它运行实际 `ServerHostCommandLine serve --ephemeral-ports-for-testing` 与实际 `CliCommandLine run --l3 --l3-state-dir --trust-root`，使用真实配置解析、真实令牌存储、真实 TLS 证书链、真实 `L3ServerHost`/`L3TunHost`/`L3QuicClientSession`，并**注入**网关后端、证书源、TUN 设备与客户端平台。它证明 CLI/ServerHost 组合、OFFER/MTU/地址处理、会话故障时的资源保留与停止/回滚顺序，以及 CLI 在连续回滚失败后重试并释放保留宿主（`run: cleanup-completed`）；但**不**证明客户端真实 OS TUN/路由/地址变更，也不证明通过该 CLI 的真实内核 NAT/ICMP。
- `tests/TsubasaSharp.L3.Hosts.Tests`：Linux/macOS 网关后端与 Linux/Windows/macOS 客户端平台校验/恢复路径的跨平台伪内核测试（包括 `MacOsL3ClientTunPlatformTests` 与 `L3TunHostMacOsLifetimeTests`），以及 `L3TunHostFailedStartTests` 对保留宿主异常、回滚重试、清理/释放与 dispose 失败重试的覆盖（通过注入会话接缝走生产 pre-CONFIRM 钩子）。原生 MsQuic 测试仅在设置 `TSUBASHARP_MSQUIC_INTEGRATION=1`、提供经批准的 MsQuic 2.6.5 DLL 路径并使用 `-p:MsQuicNativeDll=<path>` 构建测试项目时运行；被跳过的原生测试不算通过。特权 `MacOsL3ClientIntegrationTests` 仅在 macOS 上以 root 设置 `TSUBASA_MACOS_L3_GATE=1` 时运行。
- **macOS LaunchDaemon 服务门禁（PASS，运行 `52988205558`，macOS 26.7.3 arm64、.NET SDK 11.0.101，代码 tip `53ab4388`）**：`.github/workflows/l3-macos-service.yml` 通过非特权 `L3.Hosts.Tests` **305/305** 与 `ServerHostMacOsServiceTests` **7/7**，并额外通过两个特权受控测试：`MacOsLaunchDaemonIntegrationTests.Real_launchctl_install_accepts_rendered_plist_refuses_modified_ownership_and_cleans_up`（用真实 `launchctl` 安装唯一 label 的 `/bin/sleep 30` plist，验证权限/属主/状态、修改后拒绝且不卸载、恢复并干净卸载；标记 `[macos-service-gate] launchctl-install-status-ownership-uninstall completed`）与 `ServerHostMacOsServiceTests.Service_render_on_macos_outputs_only_a_validated_l3_gateway_plist_and_warns_on_stderr`（标记 `[macos-service-gate] serverhost-service-render completed`）。始终运行的清理检查确认没有测试 plist 或所有权记录残留。证据产物 `macos-l3-service-gate-52988205558-1`（artifact id 18340041390；本地副本 `tmp/v1.0.0-run/l3-macos-service-52988205558-artifacts/`）。独立的 `/bin/sleep` 门禁加载的是无害测试任务；真实 ServerHost 门禁如下。同一工作流现在还会在真实 launchd 下运行已发布的自包含 ServerHost：运行 `53011403330`（代码 tip `ab9f1072`）通过 `L3.Hosts.Tests` **307/307**、`ServerHostMacOsServiceTests` **7/7**、`/bin/sleep` launchctl 门禁与受控 render 门禁，以及 `ServerHostMacOsLaunchDaemonIntegrationTests.Real_serverhost_runs_under_launchd_opens_cover_tcp_and_l3_udp_listeners_then_boots_out_and_uninstalls_cleanly` **1/1**（标记 `[macos-service-gate] real-serverhost-under-launchd completed`）。真实门禁使用合成 PKI、bearer 令牌存储和 IPv4 L3 配置安装以 root 运行的已发布 ServerHost `serve --config` plist，并验证 `launchctl print` 的 running 状态/PID、root UID 与参数、回环 TCP cover LISTEN + UDP L3 套接字、`serve: listening`/listener/`carrier: QUIC-L3/1`/`quic-l3` 日志、SIGTERM 触发的 `serve: stopping`/`stopped`、已发布的 `service uninstall`/`status` 干净状态、进程/监听消失和端口复用；始终运行的清理确认没有测试 plist 或所有权记录残留。证据产物 `macos-l3-service-gate-53011403330-1`（本地副本 `tmp/v1.0.0-run/l3-macos-service-53011403330-artifacts/`）。该门禁有意不断言 TCP TLS 1.3 cover 握手：macOS 上的 .NET 11 默认使用 SecureTransport（最高 TLS 1.2），而 Network.framework 可选提供程序存在进程内握手停顿（`dotnet/runtime#138774`，仅在 .NET 12 修复），因此 cover 健康性由已绑定的 TCP LISTEN 套接字和协议日志证明，而非 HTTPS 响应。它不在守护进程下运行路由化 L3 客户端流量。
- 在 Windows 开发工作站缺少管理员权限和真实 TUN 的场景下，Linux 客户端端到端/边界测试使用注入的 TUN/平台替身。门控的真实 Linux 端到端套件（`tests/TsubasaSharp.L3.Hosts.Tests/L3LinuxEndToEndIntegrationTests.cs`，由 `scripts/v1/l3-linux-e2e-test.sh` 启动）使用真实 `L3TunHost` 与 `/dev/net/tun` 及客户端路由/地址平台、真实 `L3GatewayHost`/MsQuic 内核网关，以及三个全新网络命名空间中的真实 TCP/UDP/ICMP 目标。该门禁已在 A1 上尝试四次：第一次因测试项目缺少 app-local MsQuic 暂存而中止（已在 `579f1a09` 修复）；第二次进入客户端 TUN 配置阶段并暴露了真实的 Linux TUN IPv6 链路本地地址状态缺陷（已在 `06ba1418` 修复）；第三次（`06ba1418`）通过了真实流量断言，但在客户端 `StopAsync` 回滚失败，因为 Linux 打印主机规则选择器时省略 `/32` 或 `/128`；第四次即最终运行在评审 tip `0b99e044` 上**通过**：2026-12-30 单次有界运行（19:51:16–19:51:47Z；A1 Ubuntu aarch64 内核 7.0.0-1013-oracle，4 核）两个角色测试全部通过——`ClientRole_real_client_tun_quic_gateway_traffic_and_blackhole`（26.73 秒）与 `GatewayRole_real_gateway_quic_server_and_target_complete_cleanup`（28.93 秒）。真实流量覆盖 IPv4/IPv6 ICMP echo（含 1400 字节分片）、经内核 NAT44/NAT66 的 TCP/UDP（目标观测到 NAT 对端 `203.0.113.1` 与 `fd00:300::1`）、ICMP/ICMPv6 端口不可达差错投递、策略拒绝静默、网关清理、客户端故障黑洞保留，以及干净的 `StopAsync` 回滚（客户端 journal `RolledBack`、265 条记录、`needsRecovery=False`；网关无残留 journal）。证据：`C:\Codes\Tsubasa-Sharp\tmp\l3-e2e-0b99e044-evidence`（`notes.md`、`run-gate.log`、角色日志、`target.jsonl`、状态归档）。Linux 客户端路由适配器只把全新捕获表返回的精确 `FIB table does not exist` 视作空表；其他路由读取错误仍然失败关闭。Windows 与 macOS 路由/地址后端分别有独立的真实 Wintun 与特权真实 utun 地址/路由事务门禁，评审 tip `e16aff657` 上的管理员 Windows CI 运行 `52821799186` 执行了部分真实宿主运行（真实 UDP4 套接字经客户端 Wintun + QUIC + 服务端 TUN + WinDivert NAT44 的转发；注入的租约源请求返回客户端 TUN）与套接字接口探针；Windows 客户端路径已在运行 `52966391122`（tip `afe19e14`）中通过完整真实 `L3TunHost` + QUIC + Wintun + WSL2 Linux 内核网关双栈套接字级端到端（UDP/TCP/ICMPv4+ICMPv6 echo、转换 ICMPv4/ICMPv6 差错、策略拒绝与回滚；测试限域 IPv6 默认路径 fixture 与防火墙规则），且 Windows WinDivert 服务端网关在运行 `52957182717`（tip `10541758`）中通过真实双栈宿主路径门禁（WSL2 Linux 客户端；见下文），而 macOS 真实宿主路径、Windows 客户端 -> Windows WinDivert 服务端同拓扑路径、单 Windows 宿主（同一网络栈）正常套接字 echo 接收，以及 Windows/macOS full-tunnel 仍未证明；这两个平台的 full-tunnel/IPv6 绕过路由仍仅由计划/伪系统覆盖，Windows 网关是已实现的操作者提供 WinDivert Model R2 后端（不是 WFP 内核 NAT；LGPL/发布批准仍待完成），macOS 服务端网关已实现双栈内核/PF 及经根审批的有界 C# IPv4 Fragmentation Needed 回退（真实后端门禁运行 `52879994546`；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞）。Linux 通过不等于跨平台 v1 完成，也不代表已有 OS 级 kill switch、DNS/代理接管或签名。

### 网关后端负责的内核级证据

精确命令与日期结果见 [TsubasaSharp.L3.Hosts README](../../src/TsubasaSharp.L3.Hosts/README.md)：

- **Linux netns 真实内核门禁**：网关集成测试创建全新 `tsl3gw`/`tsl3peer` 命名空间，并于 2026-12-30 在 A1（Ubuntu aarch64 内核 7.0.0-1013-oracle，root）针对 Linux 后端分支切片通过。它使用真实 TUN + nftables + conntrack 流量验证：IPv4/IPv6 ICMP echo、NAT44/NAT66、ICMP/ICMPv6 端口不可达差错投递、允许列表拒绝、强制特殊/池/本地地址丢弃、按租约清理 conntrack、出口 MTU 1280/1400/1500 下的 MSS 钳制、干净回滚，以及崩溃恢复。该门禁未在本 Windows 工作站运行，也不能单独证明 CLI/客户端宿主或 v1 完成。
- **Linux 客户端全链端到端门禁（评审 tip `0b99e044` PASS）**：2026-12-30 单次有界 A1 运行（19:51:16–19:51:47Z；Ubuntu aarch64 内核 7.0.0-1013-oracle，4 核）通过 `L3LinuxEndToEndIntegrationTests` 两个角色测试：`ClientRole_real_client_tun_quic_gateway_traffic_and_blackhole`（26.73 秒）与 `GatewayRole_real_gateway_quic_server_and_target_complete_cleanup`（28.93 秒）。真实客户端 `/dev/net/tun` + Linux 客户端路由平台 + `L3TunHost`/`L3QuicClientSession` -> QUIC-L3/1 -> `L3QuicServer`/`L3GatewayHost`/`L3LinuxGatewayBackend` -> 真实 TCP/UDP/ICMP 目标流量覆盖：IPv4/IPv6 ICMP echo（含 1400 字节分片）、经内核 NAT44/NAT66 的 TCP/UDP（目标观测 NAT 对端 `203.0.113.1`/`fd00:300::1`）、ICMP/ICMPv6 端口不可达投递、策略拒绝静默、客户端统计、网关清理、客户端故障黑洞保留，以及干净 `StopAsync` 回滚（客户端 journal `RolledBack`、265 条记录、`needsRecovery=False`；无网关 journal 残留）。预构建使用精确暂存 MsQuic 路径，0 警告/0 错误、31.64 秒，app-local `libmsquic.so.2` 哈希匹配；运行后 A1 检查未发现自有命名空间/链路/表/规则/路由/进程，sysctl 基线已恢复。证据：`C:\Codes\Tsubasa-Sharp\tmp\l3-e2e-0b99e044-evidence`（`notes.md`、`final-summary.md`、`run-gate.log`、角色日志、`target.jsonl`、源码与状态归档）。Windows 双栈客户端 TUN -> QUIC -> WSL2 Linux 内核网关完整套接字级端到端已在运行 `52966391122` 以默认协议超时通过（测试限域 IPv6 默认路径 fixture 与防火墙规则；同拓扑 Windows 客户端/服务端仍未证明，见下文）；Windows WinDivert 服务端网关另外在运行 `52957182717` 中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁；macOS 路由化客户端到网关端到端与 Windows 客户端 -> Windows WinDivert 服务端同拓扑路径仍未证明。Windows 网关是已实现的 WinDivert Model R2 后端（真实宿主与包级证据见下文），macOS 网关已实现双栈内核/PF 及经根审批的有界 C# IPv4 Fragmentation Needed 回退（真实后端门禁运行 `52879994546`；见下文 macOS 条目），macOS 实时服务端网关 + MsQuic 客户端会话原始包切片已在运行 `52956904443` 通过，而同一 macOS 宿主上的路由化 `L3TunHost` 客户端 + 网关流量因单一 FIB 仍未证明。
- **macOS 网关（IPv4+IPv6 双栈，含经根审批的有界 IPv4 Fragmentation Needed 回退）**：本分支加入双栈 utun 地址、自有地址池路由、PF 锚点 `tsl3gate`/`tsl3gate_nat`/`tsl3gate_scrub`、NAT44/NAT66、强制隔离丢弃、TCP MSS 钳制、内核 ICMPv4/ICMPv6 本地与转换差错、按租约状态清理，以及失败关闭的预检/回读/日志/回滚。由于 XNU `ip_forward()` 丢弃内核生成的 IPv4 Fragmentation Needed（`bsd/netinet/ip_input.c:3197-3202` 的 `m_dup_pkthdr()` 返回值缺陷；`bsd/netinet/ip_icmp.c:228`），macOS 后端在 TUN 前加入 `L3MacOsPmtuFallbackTunDevice`：仅策略允许、完整、未分片且总长超过已验证出口 MTU 的 IPv4 DF 租约包（TCP/UDP/ICMPv4 echo request）在写入内核前被拦截，并返回一条 RFC 792 type 3 code 4，携带已验证出口 MTU 与原始 IPv4 头 + 前 8 字节引用；拒绝的或其他包不产生 ICMP，产品中不存在用户态 NAT、转发、重写或中继。按租约令牌桶（突发 16、每秒补充 8）、待发/状态/通道上限、过期 TTL 以及 `ClearLeaseAsync`/回滚清理限定回退状态。`L3QuicServer` 仅允许来自网关、严格有效、引用本租约的 type 3 code 4 作为 pool/special 来源的回程例外（`L3QuicGatewayReturnTests` 本地通过）；其他伪造 ICMP 仍被拒绝。带保护的 `macos-latest` 运行 `52879994546`（2026-12-31，tip `a7c8d5ee`）通过非特权单元步骤（259/259）与 6/6 真实内核测试。`Real_macos_gateway_ipv4_pmtu_fallback_delivers_frag_needed_for_tcp_udp_icmp_and_cleans_up` 证明超大 UDP/TCP/ICMPv4 echo 各自收到 type 3 code 4、MTU 1280、有效校验和与精确引用，无超大数据报泄漏到出口；合规 UDP、TCP SYN（出口观测 MSS 钳制 1240）与小 ICMPv4 echo 继续经内核 NAT/PF 转发；被拒绝的地址池目标静默；清理租约后的排队回退响应被丢弃；48 包突发记录 `generated=16 rateLimited=32 elapsedMs=1 pending=0`；完整回滚（`PF_CONF_RESTORED`、PF 恢复 Disabled 基线、两个转发 sysctl 恢复 0、默认路由基线不变）。既有五个真实测试（全部早期 IPv4 门禁、NAT66/ICMPv6/UDP/TCP/MSS/Port Unreachable/清理、IPv6 Packet Too Big、本地 IPv4 Time Exceeded 与上游 v4/v6 Time Exceeded 转换）同批 6/6 通过。**真实切片（PASS，运行 `52956904443`，macOS 26 arm64，代码 tip `00e1adc0`）：**工作流暂存固定 MsQuic 2.6.5 `osx-arm64`，运行真实 `L3GatewayHost` + `L3MacOsGatewayBackend`（真实 utun/PF/NAT/转发）+ 真实 `L3QuicServer` + 真实 `L3QuicClientSession`，客户端原始包注入独立真实客户端 utun 适配器（非路由化 `L3TunHost`：单一 FIB 阻塞见下）。经实时 QUIC 证明：IPv4/IPv6 ICMP echo、IPv4 UDP NAT44 与 IPv6 UDP NAT66 请求/应答、IPv4/IPv6 TCP SYN/SYN-ACK（MSS 钳制 1240/1220）及 IPv4 双向数据、上游转换 IPv4 不可达/IPv6 端口不可达、经根授权有界 IPv4 Fragmentation Needed（type 3 code 4、MTU 1280、精确 28 字节引用、无出口泄漏）、内核 IPv6 Packet Too Big MTU 1280 与内核 IPv4 TTL-1 Time Exceeded；客户端关闭释放租约（`ActiveLeases=0`、`CompletedSessions>=1`）并清除 PF 状态；回滚恢复 `pf.conf`/sysctl/默认路由/地址池路由并移除目标主机路由。sudo 步骤通过 7/7 真实测试，单元步骤 273/273。**仍未证明/限制：**这是有边界的 C# 回退而非仅内核修复——XNU 缺陷仍在；专用后端测试覆盖回退 TUN 适配器，实时切片覆盖 MsQuic/QUIC 与原始客户端 TUN 包，但同一宿主上路由化 `L3TunHost` 客户端 + macOS 服务端网关受单一 XNU FIB 阻塞（客户端捕获路由与网关出口路由冲突，本地租约地址遮蔽服务端回程地址池路由；PF rtable 仅为接口作用域而非 netns/VRF）。独立客户端平台门禁（运行 `52956408264`，tip `5d2ae4dd`）通过 276/276 单元与 3/3 特权 `MacOsL3ClientIntegrationTests`，证明真实 utun 客户端地址/捕获/绕过/回滚，但不含实时流量。LaunchDaemon 打包与两台 macOS 宿主间路由化客户端到网关运行仍未证明；不构成 v1 完成。
- **macOS 客户端真实 utun 门禁**：CI 运行 `52734662828`（job `163212601790`）在评审 tip `8aceea46`（合并为 `d666f6e5`，现已包含于 main `650bcc98`）通过 **157/157** 非特权 `L3.Hosts` 测试与 **3/3** 特权 `MacOsL3ClientIntegrationTests`。门禁打开内核分配的 utun，验证生产 `MacOsL3ClientTunPlatform` 地址/路由事务：双栈非默认捕获前缀、内核报告的 utun 回读、现有路由冲突失败关闭、部分应用失败补偿与带日志回滚。独立的 `v1 privacy gate` 运行 `52734662893` 成功。同一门禁在 main `650bcc98` 的运行 `52740444092`（job `163232047944`）中再次通过：157/157 非特权测试与 3/3 特权标记全部通过；同一 SHA 的 `v1 privacy gate` 运行 `52740443994` 成功。它从不安装默认路由或真实 full-tunnel 计划；full-tunnel 与 IPv6 绕过路由仅为伪系统/计划覆盖。该门禁在实时切片分支 tip 上再次派发，运行 `52956408264` 通过 276/276 非特权测试 + 3/3 特权标记（`production-apply-rollback`、`partial-failure-compensation`、`collision-fail-closed`），但不运行实时流量。独立的 macOS 实时服务端网关 + MsQuic 客户端会话切片在运行 `52956904443` 通过（原始客户端 TUN 包；见 macOS 网关条目），而同一 macOS 宿主上的路由化 `L3TunHost` + QUIC + 服务端网关流量因单一 FIB 仍未证明（见 README）。macOS 服务端网关通过有界 C# 回退投递 IPv4 Fragmentation Needed，客户端切片不增加签名或 DNS 接管。

- **Windows 宿主级部分运行（历史；下方 WSL2 门禁已覆盖其范围之外的宿主路径）**：评审 tip `e16aff657a4435019a8895727ac7597e40974983` 上的管理员 `windows-latest` CI 运行 `52821799186`（工作流 `.github/workflows/l3-win-e2e.yml`）通过了真实 Windows L3 探针与部分客户端到网关组合。探针通过 `IP_UNICAST_IF`/`IPV6_UNICAST_IF` 将生产 UDP/TCP/原始 ICMPv4/IPv6 套接字经真实客户端 Wintun 发出。组合证明了真实 UDP4 套接字 -> 客户端 Wintun -> `L3QuicClientSession` -> QUIC -> `L3QuicServer` -> 服务端 TUN -> WAN -> WinDivert NAT44 -> 原始对端 echo -> 引擎反向 NAT，并验证策略拒绝、按租约清理与客户端/服务端回滚。另一个子门禁从客户端 Wintun 本地表移除租约地址后，在网关 TUN 注入租约源 UDP4 请求；回程遍历服务端 TUN、`L3QuicServer`、QUIC 与客户端会话并写入客户端 TUN。**该单宿主运行中未证明/阻塞：** 单宿主正常套接字级 echo 接收失败，因为租约地址是客户端 Wintun 上的本地地址并遮蔽服务端 TUN；该拓扑需要两个隔离的网络栈。TCP4 连接/数据/FIN、ICMP4 echo、转换 ICMP 差错、ICMPv6/NAT66 与 IPv6 在该运行中未覆盖；后续 WSL2 门禁覆盖了 Windows 客户端经 Linux 内核网关（IPv4+IPv6，带测试限域 IPv6 默认路径 fixture）与 Windows WinDivert 服务端网关 + WSL2 Linux 客户端，但不覆盖 Windows 客户端 -> Windows 服务端同拓扑。full-tunnel 路由、OS kill switch 与 DNS/代理接管仍未证明。注入回程不是正常套接字接收。另见 Windows WinDivert 网关的管理员包级门禁（运行 `52770565834`，242 项单元测试 + 4/4 真实门禁）：覆盖 NAT44/NAT66 TCP/UDP、转换 ICMP 差错/PTB 与内核 PMTU；详见 L3.Hosts README 与 `WINDOWS-GATEWAY-PHASE2-ARCH.md`。

- **Windows 客户端经由 WSL2 第二网络栈的套接字级端到端门禁（IPv4+IPv6 双栈；默认协议超时）**：管理员 `windows-latest` CI 运行 `52966391122`（tip `afe19e148f8ba187408ce170e301d741a523ea71`，工作流 `.github/workflows/l3-win-client-v6-wsl-e2e.yml`）通过 `WindowsL3WslClientEndToEndTests`（1/1）、Linux `GatewayRole`（1/1）与 47 项聚焦托管 L3 宿主测试（平台 + 真实 PowerShell 会话协议）。真实 Windows `L3TunHost` + Wintun + 生产 Windows 客户端 TUN 平台 + MsQuic `L3QuicClientSession` -> QUIC-L3/1 -> WSL2 Ubuntu 24.04 Linux 内核 网关命名空间（`L3QuicServer`/`L3LinuxGatewayBackend`、真实内核 TUN、nftables NAT44/NAT66/conntrack）-> Linux 目标命名空间。真实 Windows 套接字证明了 UDP4/TCP4/ICMPv4 echo（UDP/TCP 目标观测 NAT 对端 `203.0.113.1`/`fd00:300::1`）、UDP6/TCP6/ICMPv6 echo、发往关闭端口 9 的连接态 UDP 收到转换后的 ICMPv4 与 ICMPv6 端口不可达并以 `WSAECONNRESET` 上报（`nat44`/`nat66`）、UDP/TCP/ICMPv4 与 UDP/TCP/ICMPv6 策略拒绝静默、目标日志隔离、网关关闭后客户端 `Faulted` 黑洞保留，以及干净 `StopAsync` 回滚（适配器、捕获路由、租约地址全部移除）。`WSL_E2E_PLATFORM_APPLY_VERIFIED elapsed_ms=986 ... default_reservation_ms=10000 default_control_timeout_ms=10000 default_offer_to_confirm_ms=10000 timeout_overrides=none warm_worker=True worker_process_starts=1`；`WSL_E2E_FULL_VERIFIED ... ipv6_host_e2e=True ipv6_gateway_wsl=True firewall_prerequisite=test_scoped_icmpv4_type3_and_icmpv6_type1_allow_rules ...`。**限制/前提：** runner 没有普通非 Wintun 的 IPv6 默认路由，因此测试临时安装限域的非 Wintun IPv6 默认路径 fixture（WSL vEthernet `fd00:300:fe::1/64`，`::/0` 经 `fd00:300:fe::2` 度量 6000，`scope=test_only`），并在结束时移除且校验；生产 Windows 客户端平台仍拒绝在 Wintun WAN 默认路由旁安装 IPv6 绕过。为验证 ICMP 差错，测试添加了两条临时入站防火墙规则，均限定到客户端 TUN 别名与租约地址：ICMPv4 type 3 与 ICMPv6 type 1。默认启用的 Core Networking ICMPv6 规则在托管 Wintun 接口上不足：客户端 TUN 写入了有效的转换后 ICMPv6 type 1 code 4 包（118 字节；外层校验和 `D1F8` 与内嵌 UDP 校验和 `EB65` 已经离线核对），但套接字仅在添加限域规则后才收到 `WSAECONNRESET`；两条规则均在 finally 中移除并校验不存在。生产 Windows 客户端平台刻意不管理 firewall/WFP；部署安装器/服务必须提供这些限域允许规则。该运行证明 Windows 客户端 + WSL2 Linux 内核服务端网关路径，**不是**同一拓扑中的 Windows WinDivert/Wintun 服务端网关（见下文）。

### 剩余缺口/阻塞（如实清单）

- **客户端真实 OS TUN/路由后端**：Linux、Windows 与 macOS 客户端路由/地址后端均已接入。Linux 已在评审 tip `0b99e044` 通过完整真实端到端门禁（真实客户端 TUN + QUIC + 内核网关 + 目标，干净 `StopAsync` 回滚；见上）。Windows 后端有管理员权限下的真实 Wintun 地址/路由门禁、历史部分单宿主运行，以及运行 `52966391122` 中以默认协议超时通过的双栈 IPv4+IPv6 真实套接字级 `L3TunHost` + QUIC + Wintun + WSL2 Linux 内核网关端到端（测试限域的 IPv6 默认路径 fixture 与防火墙规则；见上）；macOS 后端有特权真实 utun 地址/路由门禁（运行 `52956408264` 通过 3/3 特权客户端平台测试），其双栈服务端/内核 PF 后端门禁（含经根审批的有界 IPv4 Fragmentation Needed 回退）已通过（运行 `52879994546`）。macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径、Windows/macOS full-tunnel 路由与 IPv6 绕过路由仍未证明（计划/伪系统或包级覆盖）。不声明完整的跨平台 L3 客户端支持。
- **Windows 服务端网关**：WinDivert Model R2 网关（`L3WindowsWinDivertGatewayBackend`）已实现，并在 ServerHost 中通过操作者提供的 WinDivert 2.2.2 目录接入；其管理员包级 NAT44/NAT66、转换 ICMP/PTB 与内核 PMTU 门禁在运行 `52770565834` 中通过，真实双栈宿主路径门禁在管理员 `windows-latest` CI 运行 `52957182717`（tip `10541758`，工作流 `.github/workflows/l3-win-windivert-wsl-e2e.yml`）通过。该门禁让生产 Windows `L3GatewayHost` + `L3QuicServer` + `L3WindowsWinDivertGatewayBackend`（真实 WAN 与网关 Wintun TUN、自有池路由、IPv4/IPv6 转发回读、WFP 仅拒绝兜底、WinDivert 转发/入站句柄、NAT44/NAT66）与 WSL2 Ubuntu-24.04 生产 Linux `L3TunHost` + `/dev/net/tun` + Linux 客户端平台（FullTunnel）的 QUIC 客户端通信；其 WAN 原始对端（位于服务端 WAN Wintun，按精确目标协议应答）观测到 UDP/TCP 与 ICMPv4/ICMPv6 流量。真实客户端套接字证明 UDP4/TCP4/ICMPv4 echo、转换 ICMPv4 端口不可达、UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 端口不可达、IPv4+IPv6 策略拒绝、目标日志隔离，以及客户端 `Faulted` 黑洞保留。标记：`GATEWAY_READY port=61332`，`CLIENT_PHASE1_VERIFIED accepted=1 leases=1 from_clients=32 to_tun=24 from_tun=59 to_clients=16 policy_denied=8 return_invalid_dropped=3 peer_events=18 unexpected_wan=0`，`GATEWAY_ROLLBACK_VERIFIED state=RolledBack journal_removed=True wfp_tun_routes_removed=True forwarding_restored=True`，`CLIENT_ROLLBACK_VERIFIED blackhole=True adapter_removed=True capture_routes_removed=True lease_addresses_removed=True`，`FULL_VERIFIED ... dual_stack=True tcp4=True udp4=True icmp4_echo=True icmp4_error=True tcp6=True udp6=True icmp6_echo=True icmp6_error=True policy_deny=True nat44=True nat66=True client_rollback=True gateway_rollback=True`。测试添加了限定到 QUIC 端口的临时 UDP 入站防火墙规则并校验移除；生产网关/平台不管理防火墙。**限制/未证明：** 这是 Windows 服务端网关 + WSL2 Linux 客户端拓扑，不是 Windows 客户端 -> Windows WinDivert 服务端同拓扑运行（Windows 容器拒绝 Wintun/WinDivert 驱动，且单 Windows 宿主上客户端租约地址遮蔽服务端 TUN）；WAN 对端是原始 WAN-Wintun 响应器，不是第二台 Windows/Linux 目标宿主栈；full-tunnel 路由、OS kill switch/DNS/代理接管、安装器/服务打包与 LGPL 发布批准仍未证明/待完成。Phase 1 WFP/WinNAT 后端仍为部分实现并失败关闭（仅 IPv4、仅空策略、无按会话删除、对 IPv6 不可合并）。
- **macOS 服务端网关**：已实现 IPv4+IPv6 双栈后端，并在真实内核上验证 NAT44/NAT66、ICMPv6 echo/Port Unreachable、IPv6 Packet Too Big、本地 IPv4 Time Exceeded 与上游 IPv4/IPv6 Time Exceeded、TCP MSS 钳制、按租约清理与回滚。**IPv4 Fragmentation Needed** 由经根审批的有界 C# 回退投递（仅对策略允许的超大 IPv4 DF 租约包返回一条 RFC 792 type 3 code 4；真实 macOS 门禁运行 `52879994546` 通过）；底层 XNU `m_dup_pkthdr()` 缺陷仍在，未使用用户态 NAT/转发/其他 ICMP；macOS 实时 `L3QuicServer`/MsQuic 客户端会话切片在运行 `52956904443` 以原始客户端 TUN 包通过，而同一 macOS 宿主上的路由化 `L3TunHost` 客户端 + 网关端到端（单一 FIB 阻塞）以及守护进程下的路由化 L3 流量仍未证明/不在本切片内。未签名 LaunchDaemon 辅助功能（plist 生成/安装/状态/卸载、所有权保护、回滚、受控 launchctl 门禁）另行实现；macOS CI 运行 `53011403330`（tip `ab9f1072`）已在 launchd 下启动带 IPv4 L3 配置的已发布真实 ServerHost，并验证 root 所有的进程/参数、已绑定的 TCP cover 与 UDP L3 监听、协议日志、SIGTERM 优雅停止及干净卸载（在 macOS .NET 11 上不断言 TCP TLS 1.3 cover 握手）。
- **真实客户端宿主证据**：Linux 客户端 TUN -> QUIC -> 内核网关 -> 目标全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过（真实 `/dev/net/tun` + `L3TunHost`/`L3QuicClientSession` + 内核网关 + 真实 TCP/UDP/ICMP 目标，干净 `StopAsync` 回滚与运行后宿主清理）。上述 Windows 客户端 WSL2 双栈运行 `52966391122` 证明了 IPv4+IPv6 套接字级 UDP/TCP/ICMP echo + 转换 ICMP 差错、策略拒绝与回滚，对端为 WSL2 Linux 内核网关（带测试限域 IPv6 默认路径 fixture 与限域防火墙允许规则）；独立的 Windows WinDivert 服务端宿主门禁 `52957182717` 证明了 Windows 服务端后端对 WSL2 Linux 客户端。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径、macOS 真实客户端 TUN + QUIC 运行与 Windows/macOS full-tunnel 仍未证明。Windows 与 macOS 后端有真实 Wintun/utun 地址/路由事务门禁，本代码树剩余客户端组合测试使用注入 TUN/平台替身 + 回环 MsQuic。权限/管理员要求（Linux root/CAP_NET_ADMIN，macOS 客户端 utun 的 root 与网关的 LaunchDaemon，Windows 提升权限的 Wintun/路由）未在通用 CI 中自动化。macOS 客户端切片不增加签名、打包安装器或通用服务管理器；独立的 macOS L3 LaunchDaemon 辅助功能未签名，不构成签名安装器。
- **DNS/代理**：L3 宿主故意不管理 DNS 或 OS 代理设置；full 模式的 DNS 数据包会作为普通 IP 流量被捕获，但没有 DNS 代理/DoH 集成；split 模式除非列出 DNS 目标地址，否则不捕获 DNS。不存在到旧代理路径的 catch-all 回退。
- **其他未解锁项**：无 OS 级 kill switch（D1 仍未关闭）、桌面 UI 未接入 `l3`、无签名/打包安装器或通用服务管理器（macOS L3 LaunchDaemon 辅助功能未签名且未达生产验证；其真实 launchd ServerHost 生命周期门禁在运行 `53011403330`（tip `ab9f1072`）通过）、无生产级/性能/反检测资格验证。网关 README 中关于 macOS 内核窗口恢复的指引仍然适用。

## 相关文档

- [TsubasaSharp.L3.Hosts README](../../src/TsubasaSharp.L3.Hosts/README.md) —— 网关后端、真实内核门禁与精确限制。
- [TsubasaSharp.Cli README](../../src/TsubasaSharp.Cli/README.md) —— CLI 入口与既有代理载体。
- [TsubasaSharp.ServerHost README](../../src/TsubasaSharp.ServerHost/README.md) —— 服务端宿主与监听器组合。
- [Windows TUN 显式启用](windows-tun.md) —— 独立的旧 IPv4 TCP TUN 路径。
- [状态与限制](status.md) · [模块地图](modules.md) · [开发与测试](development.md)
