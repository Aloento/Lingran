# 客户端配置与使用

[English](../en/client.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

`lingran` 是前台代理客户端。默认只监听回环地址，提供 HTTP CONNECT、SOCKS5 CONNECT，以及仅在协商成功后提供的 SOCKS5 UDP ASSOCIATE。允许的流通过 QUIC-STREAM/1 或显式启用的原始 IP QUIC-L3/1 路径发送到选中的节点。没有直连回退。TUN、系统代理集成和 L3 都需要显式启用参数。

完整命令和参数见 [CLI 参考](cli.md)。

## 配置文件规则

- UTF-8、`version: 1` 的 JSON，最大 262,144 字节，嵌套深度 32。
- 拒绝未知字段、重复字段、大小写错误、注释、尾随逗号，以及整数字段中的非整数。
- 所有路径必须是绝对路径。在 Windows JSON 中反斜杠写成 `\\`。
- 密钥使用引用，绝不写原始令牌。
- 除特别说明外，校验是静态的。修改配置后需重启客户端。

## 最小 LegacyV0 配置

以下配置与[快速开始](quick-start.md)相同。请把路径和节点端点调整为你的服务器。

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
| `systemProxy` | 否 | 操作系统代理集成的显式开关。见[系统代理](protocols.md#系统代理)。 |
| `lanShare` | 否 | 仅存在于 schema。启用会被拒绝，不受支持。 |
| `quicStream` | 否 | QUIC-STREAM/1 客户端的配置档案和传输设置。 |
| `l3` | 否 | 原始 IP QUIC-L3/1 设置。需要显式 `--l3` 参数；见 [QUIC-L3/1 主机显式启用](l3-host.md)。 |

## 本地代理

`localProxy.bind` 必须是回环 IP 字面量（默认 `127.0.0.1`）；`localProxy.port` 默认 7890。客户端不是局域网共享代理。应用可以把它用作 HTTP 代理（CONNECT）或 SOCKS5 代理。

只有客户端设置 `quicStream.enableDatagrams: true`、选中的服务端通过 `quicStream.udpExit.allow` 允许 UDP，并且 QUIC 关联协商了 DATAGRAM 时，才通告 SOCKS5 UDP ASSOCIATE。否则 UDP 不可用并失败关闭；TCP 不受影响。该路径仅限 LegacyV0。QUIC-FEC/1 在内部使用 DATAGRAM 承载 TCP 出口，不开放 UDP 出口。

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
| `legacyV0`（默认） | 服务端 `quicStream` 的 UDP 端点，例如 `https://edge.example.com:8443/`。它不是伪装 TCP 端口。 |
| `http3Exit` | 共享 TCP/UDP 端口上的公网伪装端点，例如 `https://edge.example.com/`。 |
| `streamCoreV1` | 服务端 `quicStream` 共享 UDP 监听器端点，例如 `https://edge.example.com:8443/`。只使用主机与端口；不接受路径、查询、用户信息或片段。 |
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

## QUIC-STREAM/1 设置

| 字段 | 默认值 | 规则 |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`、`http3Exit`、`streamCoreV1` 或 `tlsTcpV1`。必须与服务端配置档案一致；除显式 `legacyV0` + `tcpFallback` 组合外没有回退。 |
| `tcpFallback` | `false` | 仅 LegacyV0。与同样设置 `tcpFallback: true` 的服务端配合时，QUIC 仍为主路径；只有 QUIC 启动失败/超时，或会话尚未连接时打开流失败，才把新流切换到 T1/TLS-TCP。已有流绝不迁移或重放；两个载体都不可用时失败关闭，绝不 DIRECT。 |
| `tlsTcpFlowWindowBytes` | 4194304（4 MiB） | T1 每流接收窗口，4096–16777216 字节；适用于 `tlsTcpV1` 或 `legacyV0` + `tcpFallback`。这不是 QUIC 流窗口。 |
| `lookProfile` | 省略 | `u2Look` 只能与 `profile: http3Exit` 一起使用。它选择仅客户端受管的 look 栈，没有静默回退，固定接收窗口、缓冲和连接窗口值，只允许 `cubic`，并拒绝 `enableDatagrams`。大文件回环吞吐仍比原生 MsQuic 慢约 2 倍；反探测资格尚未通过。 |
| `enableDatagrams` | `false` | 为 LegacyV0 UDP 出口启用客户端 DATAGRAM 协商，也是 `fec.enabled` 或 `udpFec.enabled` 为 true 时的必需项。UDP 仍需服务端 `udpExit.allow`。与 `http3Exit` 一起被拒绝。 |
| `fec` | 省略；`enabled: false` | QUIC-FEC/1 TCP 配置档案。`enabled: true` 需要 `enableDatagrams: true` 和服务端 `fec.enabled: true`。`tcpFec` 必须保持 `true`，`udpFec` 必须保持 `false`。仅客户端的 `allowPlainFallback` 只在服务端于 bearer 之前拒绝 FEC ALPN 时重试普通 v1。调优见 [QUIC-FEC/1](quic-fec.md)。 |
| `udpFec` | 省略；`enabled: false` | QUIC-UDP-FEC/1 修复。`enabled: true` 需要 `enableDatagrams: true`、服务端 `udpFec.enabled: true` 和 `udpExit.allow`，与 `http3Exit` 一起被拒绝。不能与 `fec.enabled` 组合。调优见 [QUIC-UDP-FEC/1](quic-udp-fec.md)。 |
| `streamReceiveWindowBytes` | 16777216 | 1 MiB 到 64 MiB 的 2 的幂。 |
| `streamReceiveBufferBytes` | 65536 | 4 KiB 到 1 MiB；仅用于 QUIC。`tlsTcpV1` 拒绝非默认值；请改用 `tlsTcpFlowWindowBytes`。 |
| `connectionFlowControlWindowBytes` | 67108864 | 4 KiB 到 256 MiB 的 2 的幂；不小于流窗口。 |
| `congestionControl` | `legacyV0` 下为 `bbr`；`http3Exit`/`u2Look`/`streamCoreV1` 下为 `cubic` | `cubic` 或 `bbr`。MsQuic `legacyV0`/FEC 路径默认 BBR；显式设置 `cubic` 可退出 BBR（BBR 不参与协商，也没有自动回退）。使用 `http3Exit` 时只接受 `cubic`（省略解析为 `cubic`），显式 `bbr` 或非默认接收窗口/缓冲值会被拒绝（`config.option_not_allowed`），因为平台 HTTP/3 客户端自行决定传输参数。`streamCoreV1` 保持自身 CUBIC 默认，不消费该旋钮。 |
| `bbrInflightGain` | 省略（自动） | 发送端 BBR 在途守卫的可选 `double?` 增益。省略/null 仅在生效 profile 为 `legacyV0` 且 `congestionControl` 为 `bbr` 时解析为 1.5，其余组合关闭守卫。`0` 显式禁用（任何 profile 下均作为 no-op 接受）。显式有限增益必须在 `[1.0, 2.0]`；非有限或越界报 `config.out_of_range`，错误 JSON 类型报 `config.invalid_type`，LegacyV0 + BBR 之外的非零值报 `config.option_not_allowed`。守卫只读原生统计（target = gain × 估计 BDP，BDP ≥ 512 KiB 激活，目标夹在 256 KiB–256 MiB，估计不可用时 fail-open），不改变线格式或原生 CC。`http3Exit`、CUBIC、FEC 与 UDP-FEC 流不创建守卫；LegacyV0+BBR 下与 FEC/UDP-FEC 同设的非零值不生效。 |

`streamCoreV1` 要求带显式 PEM 锚点的 `--trust-root <file>`、HTTPS 节点端点和有效 `serverName`（默认使用端点主机）。CLI 按计划节点组合 `StreamCoreClientHostComposer`；每条 TCP 出口流都向选中的服务端地址打开新的已连接 UDP 套接字与一条 StreamCore + TLS 1.3 + TS1Q 会话（ALPN `ts1-streamcore/1`），随后发送现有 TcpExit 打开头。它拒绝 `lookProfile`、`enableDatagrams`、`fec`、`udpFec` 以及任何 QUIC-FEC CLI 覆盖。运行期需要支持 TLS 1.3 的平台提供程序；Windows 10 Schannel 无法协商 TLS 1.3，因此在那里不声明客户端 `run` 经 TLS 已验证（离线组合、凭据校验与端点解析已验证）。

`tlsTcpV1` 是仅承载 TCP 出口的载体：真实 TCP + TLS 1.3（ALPN `ts1-tls-tcp/1`）、TLS 内的 TS1Q bearer 准入，以及长度帧信用窗口流复用器（没有自定义 TCP 头或逐帧 ACK/SACK/重传）。它要求显式 `--trust-root` 锚点、HTTPS 节点端点与严格 `serverName` 校验；Windows 10 使用仅 C# 的可移植 TLS 1.3 后端。默认每流窗口 4 MiB、最多 64 条并发流；拒绝 UDP 出口、DATAGRAM、FEC、HTTP/3 伪装共用监听与 QUIC 专用调优。见 [T1/TLS-TCP 载体](tls-tcp.md)。

配置档案行为见[协议与模式](protocols.md)。`run` 和 `check-config` 接受 `--quic-fec`/`--no-quic-fec`、`--quic-udp-fec`/`--no-quic-udp-fec` 及其调优参数，按次覆盖 `quicStream.fec` 与 `quicStream.udpFec`。未知或不支持的 FEC 开关会失败关闭。不声明吞吐或反探测优势。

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

设置 `systemProxy.enabled: true` 需要按次同意参数：`--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <existing-absolute-directory>`；macOS 还需要 `--system-proxy-service <name>`。在 `systemProxy.enabled` 为 false 时提供这些参数会被拒绝。正常退出会恢复原设置；`system-proxy-restore` 与 `system-proxy-recover` 是显式维护命令。尚未验证真实操作系统代理变更。见[系统代理](protocols.md#系统代理)。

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
| `network-tuning` | 仅 Linux 的状态、应用和恢复；见 [Linux 网络调优](protocols.md#linux-网络调优)。 |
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
