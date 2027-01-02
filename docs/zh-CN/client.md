# 客户端配置与使用

[English](../en/client.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

`lingran` 是前台代理客户端。默认只监听回环地址，提供 HTTP CONNECT 与 SOCKS5 CONNECT。仅当直连出口声明 UDP 时才接受 SOCKS5 UDP ASSOCIATE；当前所有配置都不承载 UDP 出口，所以失败关闭。允许的 TCP 流通过默认 StreamCoreV1 UDP 载体加 T1/TLS-TCP 回退（或直接 `tlsTcpV1`/`http3Exit`）或显式原始 IP QUIC-L3/1 路径发送到选中节点。没有直连回退。TUN、系统代理集成与 L3 都需要显式启用参数。

完整命令和参数见 [CLI 参考](cli.md)。

## 配置文件规则

- UTF-8、`version: 1` 的 JSON，最大 262,144 字节，嵌套深度 32。
- 拒绝未知字段、重复字段、大小写错误、注释、尾随逗号，以及整数字段中的非整数。
- 所有路径必须是绝对路径。在 Windows JSON 中反斜杠写成 `\\`。
- 密钥使用引用，绝不写原始令牌。
- 除特别说明外，校验是静态的。修改配置后需重启客户端。

## 默认客户端配置

以下配置与[快速开始](quick-start.md)相同。省略 `quicStream` 会选择 `streamCoreV1`，且 `tcpFallback` 默认 `true`，因此节点端点的主机与数值端口用于 StreamCoreV1 UDP 以及同端口 T1 回退。请调整端点并显式传入 PEM 信任根。

```json
{
  "version": 1,
  "localProxy": { "bind": "127.0.0.1", "port": 7890 },
  "nodes": [
    {
      "id": "edge-a",
      "name": "Edge A",
      "endpoint": "https://edge.example.com:8443/",
      "credential": { "kind": "environment", "name": "LINGRAN_EDGE_A_TOKEN" }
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
| `nodes` | 是 | 1–256 个远端出口节点。 |
| `pools` | 是 | 1–64 个节点池，成员为已有节点 ID。 |
| `policy` | 是 | 默认节点池和有序路由规则。 |
| `dns` | 否 | 进程内显式 DNS 设置。默认模式 `system`。 |
| `tun` | 否 | 旧版 Windows TUN 捕获设置。需要显式 `run` 参数；见 [Windows TUN 显式启用](windows-tun.md)。 |
| `systemProxy` | 否 | 操作系统代理集成的显式开关。见[系统代理](cli.md)。 |
| `lanShare` | 否 | 仅存在于 schema。启用会被拒绝，不受支持。 |
| `quicStream` | 否 | StreamCoreV1（默认，T1 回退）、直接 T1 或显式 HTTP/3 cover 的载体设置。 |
| `l3` | 否 | 原始 IP QUIC-L3/1 设置。需要显式 `--l3` 参数；见 [QUIC-L3/1 主机显式启用](l3-host.md)。 |

## 本地代理

`localProxy.bind` 必须是回环 IP 字面量（默认 `127.0.0.1`）；`localProxy.port` 默认 7890。客户端不是局域网共享代理。应用可以把它用作 HTTP 代理（CONNECT）或 SOCKS5 代理。

仅当直连出口实际声明 UDP 时才接受 SOCKS5 UDP ASSOCIATE。当前 StreamCoreV1、T1 与 `http3Exit` 配置只承载 TCP 出口，因此 UDP 不可用并失败关闭；TCP 不受影响。已移除的 LegacyV0 DATAGRAM/FEC 字段会被配置校验拒绝。

## 节点

| 字段 | 规则 |
| :--- | :--- |
| `id` | 节点池引用的唯一节点标识符。 |
| `name` | 可选显示名称。 |
| `endpoint` | 无用户信息、查询或片段的 HTTPS URL。端口取决于配置档案。 |
| `serverName` | 可选的证书校验和 SNI 主机名覆盖。默认使用端点主机。端点使用 IP 字面量但证书为某个主机名签发时使用。 |
| `credential` | 保存服务端签发 bearer 令牌的密钥引用 `{ "kind": "environment\|file", "name": "..." }`。schema 标记为可选，但 CLI 主机要求每个已配置节点都有密钥引用。 |

| 配置档案 | 节点 `endpoint` |
| :--- | :--- |
| `streamCoreV1`（默认） | 服务端 `quicStream` 共享 UDP 端点与同端口 T1 回退，例如 `https://edge.example.com:8443/`。只使用主机与端口；不接受路径、查询、用户信息或片段。 |
| `http3Exit` | 共享 TCP/UDP 端口上的公网 cover 端点，例如 `https://edge.example.com/`。 |
| `tlsTcpV1` | 服务端 `quicStream` 的 TCP 端点，例如 `https://edge.example.com:8443/`。它是真实 TLS/TCP 端点，不是 UDP 或 HTTP/3 伪装监听器。 |
| `l3` | 服务端 `l3.port` 端点，例如 `https://edge.example.com:9443/`。 |

CLI 支持 `environment` 和 `file` 密钥引用。`kind: "file"` 需要 `--secret-file-root <dir>`；该文件必须是根目录下仅所有者可读的单个文件，最大 4096 字节。CLI 不支持 `store` 类型。绝不把原始令牌写入配置。

## 节点池与选择器

每个节点池有唯一 `id`、`members`（1–64 个已有节点 ID）和 `selector`：

| 选择器 | 说明 |
| :--- | :--- |
| `auto` | 默认选择器。 |
| `smart` | 根据实时出口健康状态和可用测量选择。 |
| `manual` | 固定一个节点。需要 `manualNodeId`，且必须是池成员。 |
| `failover` | 按成员顺序使用第一个健康成员。 |
| `loadBalance` | 在健康成员之间分散流。 |

出口健康状态来自实时运行中的出口。新流跳过不健康出口；已有流不会在中途改路由。策略总是先选择节点池再选择节点；加载时校验池成员关系。

## 策略与规则

| 字段 | 规则 |
| :--- | :--- |
| `defaultPool` | 必填；必须引用已有节点池。未匹配流量发送到这里。 |
| `ruleSetIds` | 可选；0–64 个规则引用的规则集 ID。 |
| `rulesVersion` | 当 `rules` 非空时必填，且必须为 `1`。 |
| `rules` | 可选；1–128 条规则。每条有唯一 `id`、非空 `match` 和 `action`。 |

`action` 为 `block`、`reject` 或 `route`。`route` 需要 `pool`；`block` 与 `reject` 不得带 `pool`。规则按顺序求值，第一条匹配者生效。缺失或未知的事实会使规则被跳过，而不是匹配。

`match` 包含一个或多个字段。同一列表内的值取 OR；不同字段取 AND：

| 匹配字段 | 值 |
| :--- | :--- |
| `domainExact` | 最多 64 个精确域名。 |
| `domainSuffix` | 最多 64 个域名后缀。 |
| `destinationCidr` | 最多 64 个 CIDR 前缀。 |
| `destinationPorts` | 最多 64 个端口，每个 1–65535。 |
| `transport` | `tcp` 或 `udp`。 |
| `ruleSet` | 在 `ruleSetIds` 中声明的规则集 ID；可选 `ruleSetVersion`。 |

每个列表必须非空且值互异。内置保护使回环、链路本地、多播、广播、源/本地地址和平台保留范围保持受保护或仅直连。私有范围（`10.0.0.0/8`、`100.64.0.0/10`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`）默认直连，除非更早的显式 `route` 规则覆盖它们。CLI 主机只会把 `route` 决策发往选中的出口；受保护、`block` 和 `reject` 决策绝不会成为直连绕过。

使用内置规则集的策略示例（插入顶层对象）：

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

内置目录为版本 `v20261227`，共 16 个规则集：`airlane-cn`、`airlane-ads`、`airlane-gfw`、`airlane-google`、`airlane-microsoft`、`airlane-apple`、`airlane-ai`、`airlane-streaming`、`airlane-gaming`、`airlane-social`、`airlane-dev`、`airlane-private`、`airlane-iran`、`airlane-iran-blocked`、`airlane-russia`、`airlane-ru-blocked`。规则源使用 GitHub HTTPS 和摘要；没有离线发布者签名或固定签名密钥。匹配基于证据，缺少事实的规则会被跳过。

- `lingran rule-sets-bootstrap --store <dir>` 从内置目录离线初始化本地存储。
- `--rule-set-store <dir>` 在 `check-config` 与 `simulate-policy` 中以只读方式加载持久化存储，在 `run` 启动时加载。
- `run` 期间，规则源调度器到期时检查授权的 GitHub 源。采用的更新在下次启动生效；没有热重载。每个存储只保留一个写入者（没有 OS 锁）。

## DNS

`dns.mode` 为 `system`（默认）或 `custom`。CLI 中域名目标需要 `custom` DNS；使用 `system` 模式时请用 IP 字面量，或配置自定义 DNS。显式自定义 DNS 配置绝不回退到 OS 解析器，解析出的每个 A/AAAA 地址都会重新按策略评估。解析在进程内进行；不启动 DNS 监听器。

`custom` 模式需要 1–16 个 `pools`、一个 `defaultPool`，以及每个池 1–8 个 `upstreams`：

| 上游 `type` | 字段 |
| :--- | :--- |
| `doh` | `url`：HTTPS URL。 |
| `dot` | `host`：主机名或 IP 字面量；可选 `port`（默认 853）。 |
| `udp` / `tcp` | `address`：IP 字面量；可选 `port`（默认 53）。 |

加密 DNS（`doh` 与 `dot`）需要 `--dns-trust-root <file>`。该包为加密 DNS 替换平台信任根，必须能校验 DNS 端点的 TLS 证书；QUIC 的 `--trust-root` 与之独立。CLI schema 没有 DNS bootstrap 地址字段，因此基于主机名的 DoH/DoT 端点会以 `bootstrap_required` 失败关闭；请在 `doh` URL 或 `dot.host` 中使用 IP 字面量。`fakeIp` 仅存在于 schema，会被 `cli.dns_fakeip_unsupported` 拒绝。

使用 IP 字面量上游的自定义 DNS 示例。为 DoT 服务器单独传入 PEM 信任包 `--dns-trust-root <file>`；对于 `1.1.1.1:853`，它必须信任 Cloudflare 的 DoT 证书。除非快速开始中的私有服务端 CA 确实签发了 DNS 服务器证书，否则不要传入它。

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

## quicStream 设置

| 字段 | 默认值 | 规则 |
| :--- | :--- | :--- |
| `profile` | `streamCoreV1` | `streamCoreV1`、`tlsTcpV1` 或 `http3Exit`；必须与服务端一致。已移除/未知值校验失败。 |
| `tlsBackend` | `auto` | `auto`、`platform` 或 `portable`；仅对 `streamCoreV1` 有效。`auto` 在有平台 TLS 1.3 时用平台实现，在 Windows 10 用便携后端；`platform` 在没有 TLS 1.3 时失败关闭；`portable` 强制带显式信任根的纯 C# TLS 1.3。 |
| `tcpFallback` | 在 `streamCoreV1` 上 `true` | 省略/null 表示 `true`；`false` 禁用回退；`true` 仅对 `streamCoreV1` 有效。服务端必须启用其同端口 T1 监听器。已有流不迁移、不重放；两个载体都不可用时失败关闭，没有 DIRECT 路径。 |
| `tlsTcpFlowWindowBytes` | 4194304（4 MiB） | T1 每流接收窗口，4096–16777216 字节；对 `tlsTcpV1` 或 `streamCoreV1` 回退有效。这不是 QUIC 流窗口。 |
| `lookProfile` | 省略（`default`） | `u2Look` 仅与 `profile: http3Exit` 一起接受。它选择仅客户端托管的外观栈，没有静默回退，只允许 CUBIC 并拒绝冲突调优；大流量回环吞吐仍比原生 MsQuic 慢约 2 倍，抗检测未通过。 |

`streamCoreV1` 需要带显式 PEM 锚点的 `--trust-root <file>`、HTTPS 节点端点与有效 `serverName`（默认使用端点主机）。CLI 组合真实 StreamCoreV1 客户端宿主；启用 `tcpFallback` 时改用 `StreamCoreTcpFallbackClientHostComposer`。每条 TCP 出口流用一条到选中服务端地址的 StreamCore + TLS 1.3 + TS1Q 会话（ALPN `ts1-streamcore/1`）。先执行真实 UDP 就绪探测；UDP 失败或失联时只把新流切换到同一端点主机与数值端口的 T1，使用有界退避与熔断器，不重放 Open 失败。当前所有配置都不提供 UDP 出口。已移除的 FEC/DATAGRAM/UDP 出口设置与 `--quic-fec-*`/`--quic-udp-fec-*` 选项会被拒绝。StreamCore 速率控制默认 `fate`；`--streamcore-rate-control fate|brutal|bbr` 与 `--streamcore-rate-mbps`（仅 Brutal）只对 `streamCoreV1` 有效。

`tlsTcpV1` 是仅 TCP 出口的直接载体：真实 TCP + TLS 1.3（ALPN `ts1-tls-tcp/1`）、TLS 内 TS1Q bearer 准入与长度帧、按 credit 窗口复用的流（没有自定义 TCP 头或逐帧 ACK/SACK/重传）。它要求显式 `--trust-root` 锚点、HTTPS 端点与严格 `serverName` 校验；Windows 10 使用纯 C# 便携 TLS 1.3 后端。默认每流窗口 4 MiB、最多 64 条并发流；拒绝已移除的 UDP/FEC/DATAGRAM 设置、HTTP/3 cover 共绑与 QUIC 专用调优。见 [T1/TLS-TCP](tls-tcp.md)。

**最终架构方向：** 用户批准的最终目标是三级回落 **StreamCoreV1（UDP）→ FastTCP（fake-TCP）→ T1（内核 TCP + TLS 1.3）**，共享同一隧道核心与公共优化：会话/流/TS1Q/TcpExit/策略/故障切换/指标/分帧/缓冲池/调度，只在传输语义必要时分叉。每个载体保留唯一容量权威，不允许上层绕过拥塞控制另铺恒定速率泵。**默认配置仍是 StreamCoreV1 → T1 两级路径**；当前 main 已把 FastTCP 作为显式 opt-in 中间级接入（`fastTcpRaw`，raw-only，或配 `fastTcpFallback=true` 加 raw 服务端独立端口的三级；`lossyWan` 是进一步的两端 opt-in），但 FastTCP 不是默认且尚未通过同场淘汰线。

## QUIC-L3/1 原始 IP 显式启用

`l3` 段是独立的原始 IP 主机路径，不使用旧版 `tun` 段。配置 `l3` 时，`check-config` 和 `run` 必须带 `--l3 --l3-state-dir <absolute-directory>`，且 `run` 还需要 `--trust-root <file>`。没有 `l3` 段却提供这些参数会被拒绝。`l3` 与已配置的 `tun`、`systemProxy.enabled`、非 system DNS 和 Fake-IP 冲突；不与 `quicStream` 冲突。

```json
"l3": {
  "nodeId": "edge-a",
  "port": 9443,
  "capture": { "mode": "split", "routes": ["203.0.113.0/24"] },
  "interfaceName": "tsl3c0"
}
```

`capture.mode` 为 `split`（默认；1–128 条规范且唯一的路线）或 `full`（不允许 `routes`；捕获 `0.0.0.0/0` 和 `::/0`）。`requestedMtu` 默认 1500（1280–1500）；`captureTable` 默认 51820；`bypassRuleBasePriority` 默认 16000，`dispatchRulePriority` 默认 17000。Linux、Windows 和 macOS 都有客户端地址/路由后端，但测试证据和限制各不相同；见 [QUIC-L3/1 主机显式启用](l3-host.md)。

## Windows TUN 显式启用

schema 接受 `tun` 段，但普通 `run` 和 `check-config` 会拒绝它（`client_host.unsupported_capability`）。旧版 TUN 仅在 Windows 上通过显式 `run --tun-adapter <name> --tun-state-dir <dir>` 参数运行，可选 `--tun-create` 和 `--tun-wintun-dll <file>`，要求数字 IPv4 的 split 或 full 配置且 `includeIpv6: false`、Wintun 0.14.1 和提权终端。TUN 拒绝自定义 DNS、`systemProxy.enabled` 和 `--rule-set-store`。它只承载数字 IPv4 TCP。自动化测试仅使用注入替身；没有验证真实 Wintun 或路由变更。见 [Windows TUN 显式启用](windows-tun.md)。

```json
"tun": {
  "mode": "split",
  "includeIpv6": false,
  "routes": ["203.0.113.0/24"]
}
```

## 系统代理

设置 `systemProxy.enabled: true` 需要按次同意参数：`--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <existing-absolute-directory>`；macOS 还需要 `--system-proxy-service <name>`。在 `systemProxy.enabled` 为 false 时提供这些参数会被拒绝。正常退出会恢复原设置；`system-proxy-restore` 与 `system-proxy-recover` 是显式维护命令。尚未验证真实操作系统代理变更。见[系统代理](cli.md)。

## 命令参考

```text
lingran help
lingran check-config --config <file> [options]
lingran run --config <file> [options]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <dir>]
lingran rule-sets-bootstrap --store <dir>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
lingran system-proxy-restore --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <mode> --system-proxy-app-data <dir> [--system-proxy-service <name>]
```

| 命令 | 行为 |
| :--- | :--- |
| `check-config` | 校验配置但不绑定套接字。普通模式不解析密钥，也不检查 TLS 连接。`--check-secrets` 解析密钥并组合真实主机，因此需要 `--trust-root <file>`；加密 DNS 还需要 `--dns-trust-root <file>`。 |
| `run` | 启动回环代理，或显式 TUN/L3 路径。需要 `--trust-root <file>`。信任根文件是 UTF-8 PEM，包含 1–64 个 `CERTIFICATE` 块，最大 1 MiB，并替换平台信任。 |
| `simulate-policy` | 对合成流事实做离线假设评估；不打开套接字、不访问 DNS 或密钥，也不运行规则源。 |
| `rule-sets-bootstrap` | 不访问网络，从内置目录初始化规则集存储。 |
| `network-tuning` | 仅 Linux 的状态、应用和恢复；见 [Linux 网络调优](cli.md)。 |
| `system-proxy-restore` / `system-proxy-recover` | 使用显式同意参数恢复正常或中断的操作系统代理事务。 |

退出码：`0` 表示成功或干净关闭，`1` 表示配置/运行失败，`2` 表示用法错误。错误以 `error: <code> [<json-path>]: <message>` 输出到 stderr。完整参数列表见 [CLI 参考](cli.md)。Ctrl+C 时客户端停止并释放监听器。常见失败见[故障排查](troubleshooting.md)。

## 离线模拟策略

`simulate-policy` 使用严格的流事实文件，版本 1，1–256 条流，最大 262,144 字节。流可包含 `domain`、`destinationAddress`、`sourceAddress`、`destinationPort`、`sourcePort` 和 `transport`（`tcp` 或 `udp`）；不接受其他字段。

```json
{
  "version": 1,
  "flows": [
    { "domain": "example.com", "destinationPort": 443, "transport": "tcp" },
    { "destinationAddress": "1.1.1.1", "destinationPort": 443, "transport": "tcp" }
  ]
}
```

报告列出决策、选择器结果和规则解释。它假定合成出口健康且测量未知，并为每条流使用全新的粘性状态。模拟的 `route` 不是连接授权；只有真实运行时调度才使用实时出口健康状态。

## 此客户端尚不支持

- 局域网共享：`lanShare.enabled` 会被拒绝。
- CLI 的 Fake-IP：schema 字段存在，但会被拒绝。
- 系统级默认 VPN 或透明代理：默认只运行回环代理；TUN、L3 和系统代理模式均为显式启用。
- 中继跳数和完整的移动端 VPN 应用：见[状态与限制](status.md)。
- Windows/macOS 全隧道 L3 或 Windows 客户端到 Windows 服务端 L3 已获证明的说法：这些路径仍未资格验证。见 [QUIC-L3/1 主机显式启用](l3-host.md)。

---

[English](../en/client.md) | **简体中文** · [文档索引](index.md)