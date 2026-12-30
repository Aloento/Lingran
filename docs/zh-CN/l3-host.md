# QUIC-L3/1 宿主显式启用（IPv4、IPv6、内核 ICMP）

[English](../en/l3-host.md) | **简体中文**

> [!IMPORTANT]
> QUIC-L3/1 宿主路径**显式启用且默认关闭**。它不会替换或改变现有的 QUIC-STREAM/1、HTTP/3 出口或 UDP DATAGRAM 代理路径。配置 `l3` 时必须同时提供 `--l3` 与 `--l3-state-dir`；缺少它们会直接拒绝配置，而不是回退到其他载体。转发、NAT 与 ICMP 由内核网关处理，宿主或网关中不存在用户态 NAT 或 ICMP 合成。这是有边界的一期宿主切片，不代表平台已经完整：剩余证据缺口见[证据与剩余缺口](#证据与剩余缺口)。

## 本分支范围

- **配置**：客户端与服务端均有严格 `l3` 配置段；未知字段被拒绝，平台相关字段没有静默默认值。服务端同一文档内 `l3` 与 `quicStream` 互斥；客户端 `l3` 与旧 `tun`、自定义 DNS、Fake-IP 及 `systemProxy.enabled` 互斥。
- **客户端 CLI**：`check-config` 与前台 `run` 接受 `--l3 --l3-state-dir <directory>`。CLI 用共享 `L3TunHost` 组合真实 `L3QuicClientSession`（TLS 1.3、ALPN `ts1-quic-l3/1`、TS1Q bearer 准入）。
- **ServerHost**：`check-config` 与 `serve` 校验并在 cover 宿主旁显式启动 QUIC-L3/1 监听器，组合 **Linux** 或 **macOS 14+** 内核网关后端。已合并的 macOS 后端是**评审未通过（NEEDS-CHANGES）的修复前快照**，本分支不声称其已验证或完成 M2-M；不支持的平台以 `host.l3_platform_unsupported` 失败关闭。
- **客户端平台**：本分支接入 Linux TUN 地址/路由事务后端（`LinuxL3ClientTunPlatform`）。Windows 与 macOS 客户端路由/地址/保护后端尚未在本分支接入；`L3TunHost` 在打开 TUN 前检查平台能力，不支持时以 `cli.l3_platform_unsupported` 失败关闭，不会启动半截隧道。专用客户端后端由独立工作分支负责并另行整合。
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
| `includeIpv6` | 默认 `true`。为 true 时 `ipv6Pool` 与 `ipv6Gateway` 都必填；为 false 时两者都必须缺省。禁用 IPv6 也会禁用 IPv6 租约/NAT 并只接受 IPv4 地址族客户端。 |
| `ipv4Pool`, `ipv4Gateway` | 必填的规范 IPv4 地址池（不能带主机位）与网关地址。启用 IPv6 时，`ipv6Pool` 与 `ipv6Gateway` 同样必填且必须规范。地址池不能与宿主/出口子网重叠。 |
| `maxSessions`, `mtu`, `ttlSeconds` | 会话数 1–32、MTU 1280–1500、TTL 1–300 秒。 |
| `tunName` | 可选。Linux 默认 `tsl3s0`；macOS 默认 `auto`（内核分配的 `utunN`）或显式规范 `utun0`–`utun65534`。必须符合所选平台。 |
| `pfAnchorName` | 仅 macOS 14+；可选 PF 过滤锚点，默认 `tsl3gw`（`[a-z][a-z0-9_]{0,18}`；NAT 锚点为 `<name>_nat`）。Linux 上拒绝。 |
| `nftTableName`, `routeTable`, `rulePriority`, `ipCommandPath`, `nftCommandPath` | 仅 Linux 网关覆盖项。默认值：`tsl3`、`4242`、`4240`、`/usr/sbin/ip`、`/usr/sbin/nft`。使用 macOS 网关时任何非默认值都会以 `host.l3_options_invalid` 拒绝。 |

说明：

- 同一服务端文档内 `l3` 与 `quicStream` 不能同时出现；`l3` 与 TLS 1.2 兼容选项（`--tls12-compatibility`）互斥并报 `host.l3_tls12_conflict`。
- `check-config` 在绑定任何对象前校验文档并映射平台后端选项，但不构造网关后端。`serve` 先启动真实 cover 宿主，再通过 `L3GatewayHost` 启动由宿主拥有的网关与 QUIC-L3/1 服务端；启动失败回滚已拥有的状态，关闭时先释放 QUIC 服务端再回滚网关，并通过后端清理器释放租约。清理失败会把租约隔离，不会静默遗忘。
- Linux 后端：`L3LinuxGatewayBackend`（root；nftables/conntrack/iproute2）。macOS 14+ 后端：`L3MacOsGatewayBackend`（root/LaunchDaemon；utun、PF 锚点、`sysctlbyname`）。两者在预检冲突或回滚无法验证时失败关闭，并保留持久化日志供恢复。Windows 在本切片没有服务端网关后端。

服务端命令：

```text
TsubasaSharp.ServerHost check-config --config server.json
TsubasaSharp.ServerHost serve --config server.json
```

在 Linux 或 macOS 14+ 上使用平台默认后端。其他宿主上 `check-config`/`serve` 报 `host.l3_platform_unsupported`，除非嵌入调用方提供文档化的测试/嵌入工厂接缝（`ServerHostOptions.L3GatewayBackendFactory` 或 `L3MacOsGatewayBackendFactory`）。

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

CLI 参数（仅接受于 `run` 与 `check-config`）：

```text
tsubasa check-config --config client.json --l3 --l3-state-dir <directory> [--trust-root <pem>] [--check-secrets]
tsubasa run --config client.json --l3 --l3-state-dir <directory> --trust-root <pem>
```

- `--l3` 与 `--l3-state-dir` 必须成对提供；配置了 `l3` 却缺少它们会被拒绝（`cli.l3_opt_in_required` / `cli.l3_config_required`），没有 `l3` 段却传 `--l3` 也会被拒绝。它们与旧 `--tun-*` 参数互斥。
- `--l3-state-dir` 必须是最多 1024 字符、不含控制字符的绝对非根目录路径。宿主在该目录拥有锁与日志；请使用专用目录，不要与旧 TUN 状态混用。
- `run` 至少需要一个 `--trust-root <file>` PEM CA 锚点（最多 32 个），通过现有 CLI 密钥加载器解析被引用节点的凭据（规范 43 字符 256 位 bearer 令牌），解析节点 endpoint 主机（优先 IPv4，其次 IPv6；仅单播）并启动 `L3TunHost`。`check-config` 离线运行，不打开套接字/TUN；带 `--check-secrets` 时还会解析令牌并校验离线 L3 宿主选项与信任根。
- `run` 打印 L3 摘要后等待 Ctrl+C 或会话结束。若会话意外关闭，它报告故障并在等待显式 Ctrl+C 期间继续保留已应用的 TUN/路由，随后停止并回滚。干净停止返回 0；启动被拒、会话故障或回滚失败返回 1。没有自动重启或回退。

## 架构摘要

- **客户端**：`CliCommandLine` → `CliL3` 计划 → `L3TunHost` → 真实 `L3QuicClientSession` + 基于 `TunDeviceFactory` 的 `L3OfferedTunDevice` → `IL3ClientTunPlatform`（本分支为 `LinuxL3ClientTunPlatform`，其他平台失败关闭）。Linux 平台封装现有 `PlatformTunTransactionManager` / `LinuxTunPlatformBackend` / 文件日志；DNS 与 OS 代理不在其契约内。
- **服务端**：`ServerHostCommandLine` → `L3ServerConfiguration`（严格映射与共享租约/策略校验）→ `L3ServerHost`（cover 宿主 + 通过 `L3GatewayHost` 的 MsQuic QUIC-L3/1 监听器）→ `IL3GatewayBackend`（Linux 上 `L3LinuxGatewayBackend`，macOS 14+ 上 `L3MacOsGatewayBackend`，或嵌入/测试注入工厂）。
- **协议**：ALPN `ts1-quic-l3/1`、TLS 1.3、TS1Q bearer 准入、OFFER/ACCEPT/DECLINE/REJECT 租约交换、承载原始 IP 的 RFC 9221 DATAGRAM 与分片/控制、租约/过期，以及内核处理的 IPv4/IPv6 转发、NAT 与 ICMP/ICMPv6 差错。宿主或网关中不存在用户态 NAT 或 ICMP 生成。

## 证据与剩余缺口

### 本分支自动化测试

- 2026-12-30 本地运行（Windows x64 Debug，设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 并使用暂存 MsQuic 2.6.5 DLL）：43 个程序集的完整解决方案记录 **3,945 通过、12 跳过、0 失败，共 3,957 项**；代表性结果包括 Config **325/325**、CLI **132 通过 / 0 跳过**、L3.Hosts **86/86**、L3.Quic **46/46**、QuicStreams **73/73**、ServerHost **142 通过 / 1 跳过**、Desktop.Tests **84/84**（含新增 L3 配置错误代码的双语翻译）。12 个跳过项是平台/环境门控的非 L3 测试；跳过不等于通过，这只是有边界的本地证据，不是生产资格证明。
- `tests/TsubasaSharp.Config.Tests/L3ConfigTests.cs`：客户端/服务端 L3 严格解析、默认值、往返、无效规则/跨字段冲突/未知字段、平台中性 `tunName`/`pfAnchorName` 校验。
- `tests/TsubasaSharp.Cli.Tests/CliL3Tests.cs`：离线 `check-config`、显式启用/状态目录/用法/冲突门禁、密钥与信任根检查，校验过程不打开套接字/TUN。
- `tests/TsubasaSharp.ServerHost.Tests/ServerHostL3Tests.cs`：Linux 与 macOS 网关选项映射、平台/默认值选择、拒绝同时提供两个工厂与跨平台覆盖、TLS 1.2 与令牌存储失败关闭检查，以及原生门控的 MsQuic 回环组合测试。
- `tests/TsubasaSharp.Cli.Tests/CliL3EndToEndTests.cs`：原生门控的真实 CLI/ServerHost 回环 MsQuic 组合。它运行实际 `ServerHostCommandLine serve --ephemeral-ports-for-testing` 与实际 `CliCommandLine run --l3 --l3-state-dir --trust-root`，使用真实配置解析、真实令牌存储、真实 TLS 证书链、真实 `L3ServerHost`/`L3TunHost`/`L3QuicClientSession`，并**注入**网关后端、证书源、TUN 设备与客户端平台。它证明 CLI/ServerHost 组合、OFFER/MTU/地址处理、会话故障时的资源保留与停止/回滚顺序；但**不**证明客户端真实 OS TUN/路由/地址变更，也不证明通过该 CLI 的真实内核 NAT/ICMP。
- `tests/TsubasaSharp.L3.Hosts.Tests`：Linux/macOS 网关后端与客户端平台校验/恢复路径的跨平台伪内核测试。原生 MsQuic 测试仅在设置 `TSUBASHARP_MSQUIC_INTEGRATION=1`、提供经批准的 MsQuic 2.6.5 DLL 路径并使用 `-p:MsQuicNativeDll=<path>` 构建测试项目时运行；被跳过的原生测试不算通过。
- 在 Windows 开发工作站缺少管理员权限和真实 TUN 的场景下，Linux 客户端端到端/边界测试使用注入的 TUN/平台替身。本分支不声称完成过真实 Wintun、真实 utun 或真实 `/dev/net/tun` 客户端运行。

### 网关后端负责的内核级证据

精确命令与日期结果见 [TsubasaSharp.L3.Hosts README](../../src/TsubasaSharp.L3.Hosts/README.md)：

- **Linux netns 真实内核门禁**：网关集成测试创建全新 `tsl3gw`/`tsl3peer` 命名空间，并于 2026-12-30 在 A1（Ubuntu aarch64 内核 7.0.0-1013-oracle，root）针对 Linux 后端分支切片通过。它使用真实 TUN + nftables + conntrack 流量验证：IPv4/IPv6 ICMP echo、NAT44/NAT66、ICMP/ICMPv6 端口不可达差错投递、允许列表拒绝、强制特殊/池/本地地址丢弃、按租约清理 conntrack、出口 MTU 1280/1400/1500 下的 MSS 钳制、干净回滚，以及崩溃恢复。该门禁未在本 Windows 工作站运行，也不能单独证明 CLI/客户端宿主或 v1 完成。
- **macOS 网关（修复前快照，非已接受证据）**：合入本分支的快照来自 macOS 后端分支先前的 README 声明（PF 锚点/回读、IPv4 转发/地址池路由、经 NAT44 的 ICMPv4 echo/端口不可达转换、原始 TCP SYN 转换、隔离与回滚）。对该快照的独立评审结论为 **NEEDS-CHANGES**，阻塞项包括重叠地址池路由检测、PF floating-state 出口绑定，以及 IPv6/ICMPv6/MSS 门禁不完整或声明过度。修复正在独立分支准备，必须合并并重新评审后才能作任何 macOS M2-M、ICMPv6/NAT66 或 MSS 声明。**本分支不把修复前 macOS 门禁当作已接受验证。** 已合并计划中 PF 未实现 MSS 钳制。

### 剩余缺口/阻塞（如实清单）

- **客户端真实 OS TUN/路由后端**：本分支接入了 Linux；Windows 与 macOS 客户端路由/地址/保护后端不在本分支，且在打开 TUN 前失败关闭。在声称支持 Windows/macOS 客户端 L3 前必须补齐；由专用客户端后端分支负责。
- **Windows 服务端网关**：未实现；Phase 1 对 IPv6 尚不可合并，也不声称任何 Windows 内核网关证据。
- **macOS 服务端网关**：已合并快照为修复前版本且评审未通过（NEEDS-CHANGES：重叠地址池路由检测、PF floating-state 出口绑定、IPv6/ICMPv6/MSS 门禁不完整/声明过度）。真实 NAT66/ICMPv6 内核流量未证明，PF 未实现 MSS 钳制；必须合并修复并重新评审后才能作 M2-M 声明。
- **真实客户端宿主证据**：本切片未执行带生产 TUN/路由/kill-switch 配置的真实 root Linux/macOS/Windows 客户端运行；目前只有注入 TUN/平台替身 + 真实回环 MsQuic 会话。权限/管理员要求（Linux root/CAP_NET_ADMIN，macOS root/LaunchDaemon，Windows 提升权限的 Wintun/路由）未在此自动化。
- **DNS/代理**：L3 宿主故意不管理 DNS 或 OS 代理设置；full 模式的 DNS 数据包会作为普通 IP 流量被捕获，但没有 DNS 代理/DoH 集成；split 模式除非列出 DNS 目标地址，否则不捕获 DNS。不存在到旧代理路径的 catch-all 回退。
- **其他未解锁项**：无 OS 级 kill switch（D1 仍未关闭）、桌面 UI 未接入 `l3`、无安装器/服务管理器、无生产级/性能/反检测资格验证。网关 README 中关于 macOS 内核窗口恢复的指引仍然适用。

## 相关文档

- [TsubasaSharp.L3.Hosts README](../../src/TsubasaSharp.L3.Hosts/README.md) —— 网关后端、真实内核门禁与精确限制。
- [TsubasaSharp.Cli README](../../src/TsubasaSharp.Cli/README.md) —— CLI 入口与既有代理载体。
- [TsubasaSharp.ServerHost README](../../src/TsubasaSharp.ServerHost/README.md) —— 服务端宿主与监听器组合。
- [Windows TUN 显式启用](windows-tun.md) —— 独立的旧 IPv4 TCP TUN 路径。
- [状态与限制](status.md) · [模块地图](modules.md) · [开发与测试](development.md)
