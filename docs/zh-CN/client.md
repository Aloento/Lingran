# 客户端配置与使用

[English](../en/client.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

`tsubasa` 是前台代理客户端。默认只监听回环地址，提供 HTTP CONNECT、SOCKS5 CONNECT，并且仅在协商成功时提供 SOCKS5 UDP ASSOCIATE。被允许的流经 QUIC-STREAM/1 送到选中的节点；没有直连回退。Windows TUN 模式单独提供，需要显式参数。

## 配置文件规则

- UTF-8 的版本 1 JSON，至多 262,144 字节，嵌套深度至多 32。
- 拒绝未知字段、重复字段、大小写错误的名称、注释、尾随逗号，以及需要整数处的非整数值。
- 路径必须是绝对路径。凭据使用引用，不能直接写入令牌。
- 除非另有说明，校验是静态的；修改配置后重启客户端。

## 最小 LegacyV0 配置

与[快速开始](quick-start.md)一致；按你的服务器调整路径与节点 endpoint。

```json
{
  "version": 1,
  "localProxy": { "bind": "127.0.0.1", "port": 7890 },
  "nodes": [
    {
      "id": "edge-a",
      "name": "Edge A",
      "endpoint": "https://edge.example.com:8443/",
      "credential": { "kind": "environment", "name": "TSUBASA_EDGE_A_TOKEN" }
    }
  ],
  "pools": [
    { "id": "primary", "members": ["edge-a"], "selector": "failover" }
  ],
  "policy": { "defaultPool": "primary" }
}
```

## 顶层字段

| 字段 | 必填 | 用途 |
| :--- | :--- | :--- |
| `version` | 是 | 整数 `1`。 |
| `localProxy` | 是 | 回环 HTTP/SOCKS5 入口。默认 `127.0.0.1:7890`。 |
| `nodes` | 是 | 1–256 个远程出口节点。 |
| `pools` | 是 | 1–64 个池，成员为已有节点 ID。 |
| `policy` | 是 | 默认池与有序路由规则。 |
| `dns` | 否 | 用于域名目标的显式进程内 DNS 设置。默认模式为 `system`。 |
| `tun` | 否 | Windows TUN 捕获设置。需要显式 `run` 参数；见 [Windows TUN](windows-tun.md)。 |
| `systemProxy` | 否 | 显式启用操作系统代理集成的开关。见[系统代理](protocols.md#系统代理)。 |
| `lanShare` | 否 | 仅存在于 schema。CLI 拒绝启用，且不支持该功能。 |
| `quicStream` | 否 | QUIC-STREAM/1 客户端的配置与传输调优。 |

## 本地代理

`localProxy.bind` 必须是回环 IP 字面量（默认 `127.0.0.1`）；`localProxy.port` 默认 7890。客户端不是局域网共享代理。应用可以把它用作 HTTP 代理（CONNECT）或 SOCKS5 代理。只有当客户端设置了 `quicStream.enableDatagrams: true`、选中的节点在服务端设置了 `quicStream.udpExit.allow`，并且 QUIC 关联成功协商 DATAGRAM 时，才声明 SOCKS5 UDP ASSOCIATE；否则 UDP 不可用并失败关闭，TCP 不受影响。这条 UDP 路径仅限 LegacyV0；QUIC-FEC/1 只在内部用 DATAGRAM 承载 TCP 出口，不启用 UDP 出口。

## 节点

| 字段 | 规则 |
| :--- | :--- |
| `id` | 供池引用的唯一节点标识符。 |
| `name` | 可选显示名称。 |
| `endpoint` | 不含 userinfo、查询或片段的 HTTPS URL。端口取决于下方配置。 |
| `serverName` | 可选的证书校验与 SNI 主机名覆盖。默认为 endpoint 主机名。endpoint 是 IP 字面量而证书写的是主机名时使用。 |
| `credential` | 密钥引用 `{ "kind": "environment|file|store", "name": "..." }`，保存服务端签发的 bearer 令牌。 |

| 配置 | 节点 `endpoint` |
| :--- | :--- |
| `legacyV0`（默认） | 服务端 `quicStream` 的 UDP 端点，例如 `https://edge.example.com:8443/`。它不是 cover 的 TCP 端口。 |
| `http3Exit` | 共享 TCP/UDP 端口上的公共 cover 端点，例如 `https://edge.example.com/` 或 `https://edge.example.com:443/`。 |

CLI 支持 `environment` 与 `file` 凭据引用。`file` 需要 `--secret-file-root <dir>`；文件必须是该根目录下单个、至多 4096 字节且仅所有者可访问的文件。CLI 不支持 `store`。绝不要把原始令牌写进配置。

## 池与选择器

每个池有唯一 `id`、`members`（1–64 个已有节点 ID）和 `selector`：

| 选择器 | 说明 |
| :--- | :--- |
| `auto` | 默认选择器。 |
| `smart` | 根据出口健康与可用测量值选择。 |
| `manual` | 固定一个节点。需要 `manualNodeId`，且必须是该池成员。 |
| `failover` | 按成员顺序使用第一个健康成员。 |
| `loadBalance` | 在健康成员之间分配流。 |

出口健康状态来自运行时真实出口。新流会跳过不健康的出口；已有流不会在中途改道。策略始终选择池与节点；池成员关系在加载时校验。

## 策略与规则

`policy` 字段：

| 字段 | 规则 |
| :--- | :--- |
| `defaultPool` | 必填；必须引用已有池。隐式终点路由把未匹配流量送到这里。 |
| `ruleSetIds` | 可选；0–64 个规则使用的规则集 ID。 |
| `rulesVersion` | `rules` 非空时必填且必须为 `1`。 |
| `rules` | 可选；1–128 条规则。每条有唯一 `id`、非空 `match` 和 `action`。 |

`action` 为 `block`、`reject` 或 `route`。`route` 需要 `pool`；`block` 与 `reject` 不能带 `pool`。规则按顺序求值，首个匹配生效。缺失或未知的事实会让规则被跳过，而不是匹配。

`match` 是一个对象，可包含以下一个或多个字段（同一列表内的值取 OR；不同字段之间取 AND）：

| 匹配字段 | 值 |
| :--- | :--- |
| `domainExact` | 至多 64 个精确域名。 |
| `domainSuffix` | 至多 64 个域名后缀。 |
| `destinationCidr` | 至多 64 个 CIDR 前缀。 |
| `destinationPorts` | 至多 64 个端口，每个 1–65535。 |
| `transport` | `tcp` 或 `udp`。 |
| `ruleSet` | 在 `ruleSetIds` 中声明的规则集 ID；可选 `ruleSetVersion`。 |

每个列表都必须非空且值不重复。内置安全保护：回环、链路本地、组播、广播、源/本机地址和平台保留范围受保护且仅直连；私有范围（`10.0.0.0/8`、`100.64.0.0/10`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`）默认直连，除非更早的显式 RuleBased 路由覆盖它们。CLI 宿主只会把选中出口的 `route` 决策交给连接层；受保护、`block` 与 `reject` 决策绝不会成为直连绕过。

使用内嵌 `airlane-ads` 规则集的策略示例：

```json
"policy": {
  "defaultPool": "primary",
  "ruleSetIds": ["airlane-ads"],
  "rulesVersion": 1,
  "rules": [
    {
      "id": "block-ads",
      "match": { "ruleSet": "airlane-ads", "transport": "tcp" },
      "action": "block"
    },
    {
      "id": "route-work",
      "match": { "domainSuffix": ["example.com"], "transport": "tcp" },
      "action": "route",
      "pool": "primary"
    }
  ]
}
```

### 规则集

内嵌目录为发布 `v20261227`，含 16 个规则集：`airlane-cn`、`airlane-ads`、`airlane-gfw`、`airlane-google`、`airlane-microsoft`、`airlane-apple`、`airlane-ai`、`airlane-streaming`、`airlane-gaming`、`airlane-social`、`airlane-dev`、`airlane-private`、`airlane-iran`、`airlane-iran-blocked`、`airlane-russia`、`airlane-ru-blocked`。规则集订阅使用 GitHub HTTPS 与摘要；不使用离线发布者签名或固定签名密钥。规则集匹配基于证据，缺少事实的规则会被跳过。

- `tsubasa rule-sets-bootstrap --store <dir>` 离线使用内嵌目录初始化本地存储。
- `--rule-set-store <dir>` 在 `check-config` 与 `simulate-policy` 中以只读方式加载持久化存储，在 `run` 启动时加载。
- `run` 运行期间，订阅调度器在到期时检查获授权的 GitHub 订阅源；被采纳的更新在下次启动生效，不支持热重载。每个存储只能有一个写入者（没有操作系统锁）。

## DNS

`dns.mode` 为 `system`（默认）或 `custom`。CLI 中域名目标需要 `custom` DNS；使用 `system` 模式时请使用 IP 字面量或配置自定义 DNS。显式自定义 DNS 绝不回退到操作系统解析器；解析出的每个 A/AAAA 地址都会重新经过策略求值。解析在进程内完成，不启动 DNS 监听器。

`custom` 模式需要 1–16 个 `pools`、一个 `defaultPool`，以及每个池 1–8 个 `upstreams`：

| 上游 `type` | 字段 |
| :--- | :--- |
| `doh` | `url`：HTTPS URL。 |
| `dot` | `host`：主机名或 IP 字面量；可选 `port`（默认 853）。 |
| `udp` / `tcp` | `address`：IP 字面量；可选 `port`（默认 53）。 |

加密 DNS（`doh` 与 `dot`）需要 `--dns-trust-root <file>`。该信任包会替换加密 DNS 的平台信任根，必须能验证 DNS 端点服务器的 TLS 证书；它与 QUIC 的 `--trust-root` 是分开的。CLI schema 没有 DNS bootstrap 地址字段，因此基于主机名的 DoH/DoT 端点会以 `bootstrap_required` 失败关闭；当前请在 `doh` URL 或 `dot.host` 中使用 IP 字面量。`fakeIp` 仅存在于 schema：CLI 会以 `cli.dns_fakeip_unsupported` 拒绝它。

使用 IP 字面量 DoT 上游的自定义 DNS 示例。请通过 `--dns-trust-root <file>` 传入单独为 DoT 服务器准备的 PEM 信任包；对 `1.1.1.1:853`，该信任包必须信任 Cloudflare 的 DoT 证书（例如包含其证书链对应的公共根 CA）。不要传入快速开始中为 QUIC 服务器创建的私有 `ca.pem`，除非它确实签发了该 DoT 服务器的证书。

```json
"dns": {
  "mode": "custom",
  "pools": [
    {
      "id": "resolver",
      "upstreams": [
        { "type": "udp", "address": "1.1.1.1", "port": 53 },
        { "type": "dot", "host": "1.1.1.1", "port": 853 }
      ]
    }
  ],
  "defaultPool": "resolver"
}
```

## QUIC-STREAM/1 设置

| 字段 | 默认值 | 允许值 |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`、`http3Exit`。必须与服务端一致；没有回退。 |
| `lookProfile` | 省略（平台 MsQuic 外观） | `u2Look` 仅允许与 `profile: http3Exit` 搭配；选择受管、仅客户端的 QUIC 外观栈（QuicLook M4），不会静默回退。它拒绝显式接收窗口/缓冲调优、`congestionControl: bbr` 与 `enableDatagrams`。测得回环吞吐在大流量下仍比原生 MsQuic 慢约 2 倍；不声明速度优势或最终抗检测资格，且 u2Look 的抗检测评估尚未通过。 |
| `enableDatagrams` | `false` | `true` 为 LegacyV0 UDP 出口显式启用客户端 DATAGRAM 协商，且 `fec.enabled: true` 时必须设置。它本身不会开启 UDP：UDP 还需服务端 `udpExit.allow`；QUIC-FEC/1 还需两端 `fec.enabled`。`http3Exit` 下被拒绝。 |
| `fec` | 省略；`enabled: false` | QUIC-FEC/1 设置（`enabled`、`tcpFec`、`udpFec` 与调优字段）。`enabled: true` 进入独立的仅 TCP `ts1-quic-fec/1` 配置，需要 `enableDatagrams: true` 且服务端 `fec.enabled: true`。`tcpFec` 必须保持 `true`；`udpFec` 必须保持 `false`（UDP CDF 未实现）。仅客户端的 `allowPlainFallback` 只可在发送 bearer 前因 ALPN `0x178` 被拒时重试普通 v1。字段与范围见 [QUIC-FEC/1](quic-fec.md)。 |
| `streamReceiveWindowBytes` | 16777216 | 2 的幂，1 MiB 至 64 MiB。 |
| `streamReceiveBufferBytes` | 65536 | 4 KiB 至 1 MiB。 |
| `connectionFlowControlWindowBytes` | 67108864 | 2 的幂，4 KiB 至 256 MiB；不小于流窗口。 |
| `congestionControl` | `cubic` | `cubic`、`bbr`。 |

配置契约与 UDP 上限见[协议与功能](protocols.md)。QUIC-FEC/1 未接入 Desktop。`run` 与 `check-config` 接受 `--quic-fec`/`--no-quic-fec` 与 `--quic-fec-*` 调优参数，覆盖本次运行的 `quicStream.fec`；`--quic-fec-udp` 与 `--no-quic-fec-tcp` 失败关闭。不声明吞吐或抗检测优势。

## TUN（需要显式参数）

schema 接受 `tun` 段，但普通 `run` 与 `check-config` 会拒绝它（`client_host.unsupported_capability`）。TUN 只能通过显式 `run --tun-adapter <name> --tun-state-dir <dir>` 参数运行，配置必须是数值 IPv4 的 split 或 full 且 `includeIpv6: false`，并需要 Wintun DLL 与提升权限。TUN 拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。它只承载数值 IPv4 TCP；见 [Windows TUN 显式启用](windows-tun.md)。另有一条独立的显式启用 QUIC-L3/1 原始 IP 路径，使用 `l3` 段加 `run --l3 --l3-state-dir <dir>`（不是 `tun` 段）；见 [QUIC-L3/1 宿主显式启用](l3-host.md)。

```json
"tun": {
  "mode": "split",
  "includeIpv6": false,
  "routes": ["203.0.113.0/24"]
}
```

## 系统代理

设置 `systemProxy.enabled: true` 需要按次同意参数：`--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <已存在的绝对目录>`；macOS 还需要 `--system-proxy-service <name>`。在 `systemProxy.enabled` 为 false 时提供这些参数会被拒绝。正常退出会恢复原设置；`system-proxy-restore` 与 `system-proxy-recover` 是显式维护命令。尚未验证真实操作系统代理变更。见[系统代理](protocols.md#系统代理)。

## 命令参考

```text
tsubasa help
tsubasa check-config --config <file> [--secret-file-root <dir>] [--rule-set-store <dir>]
tsubasa check-config --config <file> --check-secrets --trust-root <file>
tsubasa run --config <file> --trust-root <file> [--dns-trust-root <file>]
tsubasa simulate-policy --config <file> --facts <file> [--rule-set-store <dir>]
tsubasa rule-sets-bootstrap --store <dir>
tsubasa system-proxy-restore  --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
tsubasa system-proxy-recover  --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
```

| 命令 | 行为 |
| :--- | :--- |
| `check-config` | 校验配置但不绑定套接字。普通模式不解析凭据也不检查 TLS 连接。`--check-secrets` 会解析凭据并组合真实客户端宿主，因此需要 `--trust-root`；使用加密 DNS 时还需要 `--dns-trust-root`。 |
| `run` | 启动回环代理（或显式 TUN 模式）。需要 `--trust-root`。信任根文件是包含 1–64 个 `CERTIFICATE` 块的 UTF-8 PEM，至多 1 MiB，会替换平台信任，绝不存入配置。 |
| `simulate-policy` | 对合成流量事实做离线 what-if 求值；不打开套接字、不做 DNS、不读取密钥，也不运行规则集订阅。 |
| `rule-sets-bootstrap` | 离线从内嵌目录初始化规则集存储。 |
| `system-proxy-restore` / `system-proxy-recover` | 使用显式同意参数恢复正常或中断的操作系统代理事务。 |

退出码：成功或正常退出为 `0`，配置/运行时失败为 `1`，用法错误为 `2`。错误以 `error: <code> [<json-path>]: <message>` 写入 stderr。按 Ctrl+C 后客户端停止并释放监听器。

## 离线模拟策略

`simulate-policy` 使用严格流量事实：版本 1，1–256 条流，至多 262,144 字节。每条流可包含 `domain`、`destinationAddress`、`sourceAddress`、`destinationPort`、`sourcePort` 和 `transport`（`tcp` 或 `udp`）；不接受其他字段。

```json
{
  "version": 1,
  "flows": [
    { "domain": "example.com", "destinationPort": 443, "transport": "tcp" },
    { "destinationAddress": "1.1.1.1", "destinationPort": 443, "transport": "tcp" }
  ]
}
```

报告会列出决策、选择器结果与规则解释。它假定所有合成出口健康、测量值未知，并为每条流使用全新的粘性状态。模拟得到的 `route` 不是连接授权；只有真实运行时调度才使用实时出口健康。

## 此客户端不提供的内容

- 局域网共享：`lanShare.enabled` 会被拒绝。
- CLI 上的 Fake-IP：schema 有该字段，但会被拒绝。
- 系统级默认 VPN 或透明代理：默认只运行回环代理；TUN 与系统代理模式均为显式启用。
- 中继跳、L3 转发与完整的移动 VPN 应用：见[状态与限制](status.md)。独立的显式启用 QUIC-L3/1 原始 IP 宿主路径（IPv4/IPv6、内核处理 ICMP、Linux/macOS 14+ 内核服务端网关与 Windows WinDivert Model R2 网关、Linux/Windows/macOS 客户端路由/地址后端）见 [QUIC-L3/1 宿主显式启用](l3-host.md)；macOS 网关为双栈，并针对 XNU 丢弃 IPv4 Fragmentation Needed 的问题提供范围受控的有界 C# 回退（真实门禁运行 52879994546 通过；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M），Windows 网关使用操作者提供的 WinDivert 2.2.2（不是 WFP 内核 NAT；LGPL/发布批准仍待完成）。Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过（真实 TUN + `L3TunHost` + QUIC + 内核网关 + 真实 TCP/UDP/ICMP 目标，含干净 `StopAsync` 回滚）。Windows 与 macOS 客户端后端有真实 Wintun/utun 地址/路由事务门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；这两个平台的 full-tunnel/IPv6 绕过路由仅有计划/伪系统覆盖，不声明路由化 macOS `L3TunHost` 客户端 + 网关流量运行（实时服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过），且 macOS 不增加签名或 DNS 接管。Relay 与面向用户的非显式启用 L3 转发运行时未交付。Android 客户端基础仅构建已验证（共享客户端 v1 配置加载、真实 `L3QuicTunClient`/`L3QuicClientSession` 接线、感知捕获的 TUN 计划与有界重连；CI run `52746219529`），尚未在 Android 上做运行时验证，配置缺失/无效或原生预检失败时失败关闭。iOS 客户端基础把操作者置入 App Group 的 L3 配置、信任根与凭据文件接入共享 QUIC-L3/1 客户端（`L3QuicTunClient`/`L3QuicClientSession`）、生产 `NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 `NEPacketTunnelProvider`，并链接 CI 构建的固定静态 MsQuic/OpenSSL 归档；它只通过未签名模拟器构建与 55 个托管测试验证。尚未在设备或模拟器上运行，未签名也未配置 provisioning，没有配置导入 UI；配置缺失或无效时在启动隧道前失败关闭。

---

[English](../en/client.md) | **简体中文** · [文档索引](index.md)
