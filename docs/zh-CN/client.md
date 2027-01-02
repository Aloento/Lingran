# 客户端配置与使用

**简体中文** | [English](../en/client.md) · [文档索引](index.md) · [快速开始](quick-start.md)

`lingran` 是前台代理客户端。默认只监听回环地址，提供 HTTP CONNECT 与 SOCKS5 CONNECT。被允许的流经默认三承载链到达选中的单个节点——StreamCore UDP、下一端口上的 FastTCP raw，以及为新流准备的 TLS-TCP 回退——或直接使用 `tlsTcp`。三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。FastTCP raw 中间层需要共享准入密钥与 raw 设备；缺少任一项时会警告并跳过，流量继续使用 StreamCore 与 TLS-TCP。没有直连回退。把 `tun.mode` 设为 `split` 或 `full` 时，`run` 会自动启动跨平台 TUN 全局/分流 VPN 宿主；系统代理与系统 DNS 接管仍是显式 opt-in。见 [CLI 参考](cli.md) 与 [TUN 与 VPN](tun.md)。

## 配置文件规则

- UTF-8、`version: 1` JSON，至多 262,144 字节，嵌套深度 32。
- 未知字段、重复字段、大小写错误、注释、尾逗号及整数位置的非整数值都会被拒绝。
- 每个路径都必须为绝对路径。Windows JSON 中反斜杠写成 `\\`。
- 凭据只使用引用，绝不在文档中写原始令牌。
- 除非另有说明，校验是静态的。修改配置后重启客户端。

## 在桌面应用中导入配置

设置页在手动 JSON 编辑器之外提供 **导入配置** 区域：

- **选择 JSON 文件…** 通过系统文件选择器选择 `.json` 文件；**从剪贴板粘贴** 读取系统剪贴板中的文本。输入在本地读取，限制为 262,144 字节且要求严格 UTF-8。
- 更改任何内容之前，现有客户端解析器会校验文档：未知字段、格式错误的 JSON、无效引用及其他架构错误都会在导入预览中显示为诊断信息，未通过的输入绝不会替换编辑器内容。
- 凭据必须保持为引用；原始令牌与私钥不会被接受写入配置 JSON。导入只会替换编辑器内容，不会写入磁盘。此处不导入信任根，信任根仍由显式运行时选项指定。
- **用此配置替换编辑器内容** 会用已校验的文本替换编辑器内容并自动再次校验。**丢弃预览** 保持编辑器不变。你仍可手动编辑 JSON，并使用原有控件加载到运行时。

## 默认客户端配置

省略 `quicStream` 会选择 `streamCore`、`tcpFallback: true`，并启用 `lossyWan` 的 FastTCP raw 中间层。单节点时，端点主机与数值端口用于 StreamCore UDP 与同端口 TLS-TCP 回退；FastTCP raw 自动推导比端点端口大 1 的 raw 端口、由端点 authority 得到 bootstrap URI、由端点主机/IP 得到 raw 服务器地址，并通过到 raw 端口的路径探测选择本地源地址。它从 `LINGRAN_FASTTCP_ADMISSION_KEY` 读取准入密钥，Linux 自动检测已有 TUN 接口，Windows 自动发现随包的 WinDivert 2.2.2 x64 DLL 与驱动（或使用显式 `winDivertDllPath`）。缺少密钥或设备/权限时，客户端会警告并继续使用 StreamCore → TLS-TCP。请把路径与端点调整为你的服务器，并传入显式 PEM 信任根。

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

| 字段 | 必需 | 用途 |
| :--- | :--- | :--- |
| `version` | 是 | 整数 `1`。 |
| `localProxy` | 是 | 回环 HTTP/SOCKS5 入口。默认 `127.0.0.1:7890`。 |
| `nodes` | 是 | 1–256 个远端出口节点。 |
| `pools` | 是 | 1–64 个由已有节点 ID 组成的池。 |
| `policy` | 是 | 默认池与有序路由规则。 |
| `dns` | 否 | 显式 DNS 设置。默认模式为 `system`；系统级接管需要显式参数或桌面开关。 |
| `tun` | 否 | 跨平台 TUN 捕获设置。`mode` 为 `split` 或 `full` 时 CLI TUN 宿主自动启动；见 [TUN 与 VPN](tun.md)。 |
| `systemProxy` | 否 | 显式操作系统代理集成开关。见 [CLI 参考](cli.md)。 |
| `lanShare` | 否 | 仅存在于 schema。启用会被拒绝且不受支持。 |
| `quicStream` | 否 | StreamCore（默认，含 FastTCP raw 中间层与 TLS-TCP 回退）或直接 TLS-TCP 的载体设置。每种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。 |

## 本地代理

`localProxy.bind` 必须是回环 IP 字面量（默认 `127.0.0.1`）；`localProxy.port` 默认 7890。客户端不是局域网共享代理。应用可把它用作 HTTP 代理（CONNECT）或 SOCKS5 代理。SOCKS5 UDP ASSOCIATE 经活跃承载的 UDP 路径传输：StreamCore 与 FastTCP raw 使用原生不可靠数据报，TLS-TCP 在 TLS-TCP 流内以有界 FIFO 消息流承载每个关联，并按关联提供尽力而为的有序投递。StreamCore UDP 关联使用经过认证的 TLS 1.3 + StreamCore admission 控制会话与独立的已连接 UDP socket。在原生数据报路径上，单个数据报最多携带 65468 字节载荷（线上 65507 字节）：不做 IP 分片，超出即丢弃。出口执行已配置的数值允许列表且不做 DNS 查询。域名目标只由客户端配置的自定义 DNS 解析（不使用系统解析器）；SOCKS5 UDP 响应头保留原始域名。切换活跃承载会关闭已有 UDP 与 ICMP 关联，绝不迁移它们。TCP 不受影响。

## 桌面流量统计

桌面运行时统计经其回环代理入口转发的 TCP 流。仪表盘与洞察页显示这些计数；CLI、TUN、VPN 与移动端宿主不报告这些桌面指标。

- **上行累计**统计写入选中出口的 TCP 载荷字节（客户端 → 出口）；**下行累计**统计从出口读取的 TCP 载荷字节（出口 → 客户端）。计数不包含代理握手、载体分帧、TLS 记录等线路开销，也不包含 UDP。
- **活跃流**是本地宿主已返回且尚未释放的 TCP 流数量；**累计连接**是本次连接中已建立的流总数。打开失败的流不计入。
- **实时速度**按最近 3 秒滑动窗口内的字节增量计算，桌面界面约每秒刷新一次；连续 3 秒没有新字节后降为零。断开连接会清空速度、累计字节与节点行，重新连接后从零开始。
- **节点流量分布**将每条流归属到打开时选中的出口节点。切换节点不会迁移已打开的流，后续健康状态或选择器变化也不会改写此前字节。
- 计数保存在活动 ClientHost 实例的内存中，仅覆盖桌面运行时自己的回环入口，不包含直接发往其他代理的流量或操作系统级捕获。不测量延迟、按主机或进程归因或载体连接数。

显示使用二进制单位（1 KiB = 1024 B）。零值表示未测得 TCP 载荷，而不是缺少数据。

## 节点

| 字段 | 规则 |
| :--- | :--- |
| `id` | 池引用的唯一节点标识。 |
| `name` | 可选显示名称。 |
| `endpoint` | 不带 userinfo、query 或 fragment 的 HTTPS URL。端口取决于配置。 |
| `serverName` | 可选的证书校验与 SNI 主机名覆盖。默认是端点主机。当端点是 IP 字面量但证书写的是域名时使用。 |
| `credential` | 保存服务器签发 bearer 令牌的密钥引用 `{ "kind": "environment\|file", "name": "..." }`。CLI 宿主要求每个已配置节点都有凭据引用。 |

| 配置 | 节点 `endpoint` |
| :--- | :--- |
| `streamCore`（默认） | 服务端 `quicStream` 共享 UDP 端点与同端口 TLS-TCP 回退，例如 `https://edge.example.com:8443/`。只使用主机与端口。 |
| `tlsTcp` | 服务端 `quicStream` TCP 端点，例如 `https://edge.example.com:8443/`。它是真实 TLS/TCP 端点，承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。 |

CLI 支持 `environment` 与 `file` 凭据引用。`kind: "file"` 需要 `--secret-file-root <dir>`；对应文件必须是该根目录下仅属主可访问的单个文件，最大 4096 字节。`store` 类型会被拒绝。绝不要把原始令牌写入配置。

## 池与选择器

每个池有唯一 `id`、`members`（1–64 个已有节点 ID）与 `selector`：

| 选择器 | 说明 |
| :--- | :--- |
| `auto` | 默认选择器。 |
| `smart` | 根据出口健康状态与可用测量选择。 |
| `manual` | 固定一个节点。需要 `manualNodeId`，且必须是池成员。 |
| `failover` | 按成员顺序使用第一个健康成员。 |
| `loadBalance` | 把流分布到健康成员。 |

出口健康状态来自实时运行时出口。新流跳过不健康的出口；已有流不会在传输中途改道。策略总会选择一个池与一个节点；池成员在加载时校验。

## 策略与规则

| 字段 | 规则 |
| :--- | :--- |
| `defaultPool` | 必需；必须命名已有池。未匹配流量发往这里。 |
| `ruleSetIds` | 可选；规则使用的规则集 ID，0–64 个。 |
| `rulesVersion` | 当 `rules` 非空时必需，且必须为 `1`。 |
| `rules` | 可选；1–128 条规则。每条有唯一 `id`、非空 `match` 与 `action`。 |

`action` 为 `block`、`reject` 或 `route`。`route` 需要 `pool`；`block` 与 `reject` 不得带池。规则按顺序评估，首个匹配生效。缺失或未知的事实会跳过规则，而不是匹配。

`match` 包含一个或多个字段。列表内的值是 OR；不同字段之间是 AND：

| 匹配字段 | 值 |
| :--- | :--- |
| `domainExact` | 至多 64 个精确域名。 |
| `domainSuffix` | 至多 64 个域名后缀。 |
| `destinationCidr` | 至多 64 个 CIDR 前缀。 |
| `destinationPorts` | 至多 64 个端口，每个 1–65535。 |
| `transport` | `tcp` 或 `udp`。 |
| `ruleSet` | 在 `ruleSetIds` 中声明的规则集 ID；可选 `ruleSetVersion`。 |

每个列表必须非空且值互异。内置保护会让回环、链路本地、组播、广播、源/本机地址与平台保留网段保持受保护或仅直连。私有网段（`10.0.0.0/8`、`100.64.0.0/10`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`）默认直连，除非更早的显式 `route` 规则覆盖它们。CLI 宿主只把 `route` 决策派发到选中出口；受保护、`block` 与 `reject` 决策绝不会变成直连绕过。TUN 捕获会应用额外的路由计划保护，并且同样没有直连传输：被 TUN 捕获的路由只经选中的承载分发，否则失败关闭。

使用内嵌规则集的策略示例（插入顶层对象）：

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

内嵌目录为发行版 `v20261227`，包含 16 个规则集：`airlane-cn`、`airlane-ads`、`airlane-gfw`、`airlane-google`、`airlane-microsoft`、`airlane-apple`、`airlane-ai`、`airlane-streaming`、`airlane-gaming`、`airlane-social`、`airlane-dev`、`airlane-private`、`airlane-iran`、`airlane-iran-blocked`、`airlane-russia`、`airlane-ru-blocked`。订阅通过 GitHub HTTPS 与摘要校验获取，没有发布者签名或固定签名密钥。匹配会跳过缺失事实的规则。

- `lingran rule-sets-bootstrap --store <dir>` 从内嵌目录离线初始化本地存储。
- `--rule-set-store <dir>` 在 `check-config` 与 `simulate-policy` 中只读加载持久存储，在 `run` 启动时加载。
- `run` 期间，订阅调度器会在到期时检查配置的 GitHub 订阅。采用的更新在下次启动时生效，不热重载。每个存储只应有一个写入者（没有操作系统锁）。

## DNS

`dns.mode` 为 `system`（默认）或 `custom`。CLI 中域名目标需要自定义 DNS；`system` 模式下请使用 IP 字面量。显式自定义 DNS 配置不会回退到操作系统解析器，每个解析出的 A/AAAA 地址都会被策略重新评估。代理策略的域名解析在进程内完成；普通 `run` 不启动 DNS 监听器。只有启用 `--system-dns` 或桌面「系统 DNS」开关时，才按[系统 DNS 接管](#系统-dns-接管)在回环地址启动转发监听器。

`custom` 模式需要 1–16 个 `pools`、一个 `defaultPool`，以及每个池 1–8 个 `upstreams`：

| 上游 `type` | 字段 |
| :--- | :--- |
| `doh` | `url`：HTTPS URL。 |
| `dot` | `host`：主机名或 IP 字面量；可选 `port`（默认 853）。 |
| `udp` / `tcp` | `address`：IP 字面量；可选 `port`（默认 53）。 |

加密 DNS（`doh` 与 `dot`）需要 `--dns-trust-root <file>`。该信任包替代平台信任根用于加密 DNS，并且必须能校验 DNS 端点的 TLS 证书；`quicStream` 的 `--trust-root` 是独立的。schema 没有 DNS bootstrap 地址字段，因此基于主机名的 DoH/DoT 端点会以 `bootstrap_required` 失败关闭；请在 `doh` URL 或 `dot.host` 中使用 IP 字面量。`fakeIp` 仅存在于 schema，会以 `cli.dns_fakeip_unsupported` 被拒绝。

使用 IP 字面量上游的自定义 DNS 示例。通过 `--dns-trust-root <file>` 为 DoT 服务器传入单独的 PEM 信任包；对于 `1.1.1.1:853`，它必须信任该服务器的 DoT 证书。除非快速开始中的私有服务器 CA 确实签发了 DNS 服务器证书，否则不要传入它。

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

| 字段 | 默认 | 规则 |
| :--- | :--- | :--- |
| `profile` | `streamCore` | `streamCore` 或 `tlsTcp`；必须与服务端一致。未知或已移除的值无法通过校验。默认单节点 `streamCore` 配置启用 StreamCore → FastTCP raw → TLS-TCP。 |
| `tlsBackend` | `auto` | `auto`、`platform` 或 `portable`；只对 `streamCore` 有效。`auto` 在可用时使用平台 TLS 1.3，在 Windows 10 上使用便携后端；`platform` 在没有 TLS 1.3 时失败关闭；`portable` 强制使用带显式信任根的纯 C# TLS 1.3。 |
| `tcpFallback` | 在 `streamCore` 上 `true` | 省略/null 表示 `true`；`false` 禁用回退；`true` 只对 `streamCore` 有效。服务端必须启用同端口 TLS-TCP 监听器。已有流不迁移、不重放；所有配置层都不可用时新流失败关闭，没有 DIRECT 路径。 |
| `tlsTcpFlowWindowBytes` | 4194304（4 MiB） | 每流 TLS-TCP 接收窗口，4096–16777216 字节；对 `tlsTcp` 或 `streamCore` 回退有效。这是 TLS-TCP 流窗口，不是原生数据报限制。 |
| `fastTcpFallback` | 省略（单节点 StreamCore 且 `tcpFallback` 启用时默认启用） | 省略/null 在 `profile` 为 `streamCore` 且 TLS-TCP 回退启用时启用 FastTCP raw 中间层。`false` 跳过 raw 层但保留 StreamCore/TLS-TCP；`true` 要求 `tcpFallback` 启用。raw 块配合 `tcpFallback: false` 且未设置 `fastTcpFallback` 时选择遗留 raw-only 模式。 |
| `fastTcpRaw` | 省略（自动推导） | 可选覆盖 `serverPort`、`protocolProfile`、`admissionKeyEnv`、bootstrap URI、地址与设备。默认三级链在密钥或设备不可用时警告并跳过 raw 层。见下文 FastTCP raw 说明。 |

`streamCore` 需要带显式 PEM 锚点的 `--trust-root <file>`、HTTPS 节点端点与有效的 `serverName`（默认是端点主机）。每个 TCP 出口流对选中的服务器地址使用一个 StreamCore + TLS 1.3 + admission 会话（标准 ALPN `h3`）。UDP 关联与 ICMPv4/ICMPv6 echo 使用原生不可靠加密数据报，各自带有经过认证的控制会话。先执行真实的 UDP 就绪探测；UDP 失败或失联时，只把新流以有界退避与熔断器切到同一端点主机和数值端口的 TLS-TCP，且不重放 Open 失败。新的 UDP 关联之后使用 TLS-TCP 的有界 FIFO 流；已有流不迁移。StreamCore 速率控制默认 `fate`；`--streamcore-rate-control fate|brutal|bbr` 与 `--streamcore-rate-mbps`（仅 Brutal）只对 `streamCore` 有效。

`tlsTcp` 是直接 TLS-TCP 载体：真实 TCP + TLS 1.3，标准 HTTPS ALPN `h2`，TLS 内 StreamCore bearer 准入与用于 TCP 的长度分帧信用窗口流多路复用。它在 TLS-TCP 流内以有界 FIFO 消息流承载 UDP 关联，并在单条流内串行承载 ICMPv4/ICMPv6 echo，因此比原生数据报路径慢，但在只有 TCP 可用时仍可用。它需要显式 `--trust-root` 锚点、HTTPS 端点与严格的 `serverName` 校验；Windows 10 使用 C# 便携 TLS 1.3 后端。默认每流 4 MiB 窗口与 64 个并发流；它拒绝 FastTCP raw 字段与仅适用于其他配置的选项。见[协议与模式](protocols.md)。

**FastTCP raw 中间层（默认）。** 单节点 `streamCore` 配置省略 `quicStream` 或其 raw 字段时，会启用 StreamCore → FastTCP raw → TLS-TCP 三级链。FastTCP raw 承载 TCP、UDP 与 ICMPv4/ICMPv6 echo；UDP 与 ICMP echo 使用其原生不可靠外观数据报通道，而不是可靠 TCP 流。raw 端口默认比节点端点端口大 1（例如 8443 → 8444），bootstrap URI 由端点 authority 推导（`https://<host>:8443/`），raw 服务器地址来自端点主机/IP，本地源地址来自到 raw 端口的路径探测，两端的 `protocolProfile` 都默认 `lossyWan`（BBR、100 Mbps 初始 pacing 与已验证的弱网调优）。准入密钥从 `LINGRAN_FASTTCP_ADMISSION_KEY` 读取（至少 16 字节，支持 base64、base64url 或 hex）；`admissionKeyEnv` 可选择其他环境变量。`serverPort`、`coverBaseUri`、`serverAddress`、`localAddress`、`linuxTunInterface`、`winDivertDllPath`、`winDivertFilter`、`mtuBytes`、`enableTcpTimestamps` 与 `protocolProfile: default` 可覆盖自动默认值。Linux 自动检测已有 TUN 接口并需要 CAP_NET_ADMIN 或 root；Windows 自动在应用旁发现随包的 WinDivert 2.2.2 x64 DLL 与驱动，也可用 `winDivertDllPath` 显式指定路径；Windows x64 归档包含固定版本文件，省略 `winDivertFilter` 时会从 `localAddress`、`serverAddress` 与 `serverPort` 推导窄过滤器。

在默认三级链中，如果准入密钥或 raw 设备不可用（或 raw 权限在运行期失败），客户端会报告 `cli.fasttcp_raw_skipped`（Desktop 为 `desktop_runtime.fasttcp_raw_skipped`）并改用 StreamCore → TLS-TCP；信任根、证书主机名校验与 bearer 准入不变。`fastTcpFallback: false` 跳过 raw 层但保留 StreamCore/TLS-TCP。要使用遗留 raw-only 模式，需配置 `fastTcpRaw` 块、`tcpFallback: false` 并省略 `fastTcpFallback`；raw 不可用时失败关闭。显式 `fastTcpFallback: true` 保持三级语义并要求 `tcpFallback` 启用。服务端默认在 `quicStream.port + 1` 启用匹配的 raw 监听器；修改端口时请同时设置客户端 `serverPort` 与服务端 `fastTcpRaw.port`。

**按需提权。** 交互式 CLI `run`（包括启用 TUN 的运行）或必选维护命令缺少权限时，Lingran 会请求 Windows UAC 或 Unix `sudo`；桌面端在 Windows 请求 UAC，在其他平台显示本地化的管理员/sudo 提示。CLI 必选权限被拒绝时退出码为 `126`；默认三级链的可选 FastTCP raw 提权被拒时会警告并回退到 StreamCore → TLS-TCP。桌面端无法提权时显示可重试错误，成功启动提权实例后会关闭原窗口，由新实例重新加载配置并连接；显式传入的内存密钥环境不会交接。设置 `LINGRAN_NO_ELEVATION=1` 可禁用 CLI 自动请求并打印可复制命令。见 [CLI 参考](cli.md)。

**质量触发回退 opt-in。** 省略 `quicStream.qualityFallback` 保持默认的仅按状态切换。显式添加该块才启用（仅限启用了 `tcpFallback` 的 `profile: streamCore`），同时适用于默认三级 StreamCore → FastTCP → TLS-TCP，以及禁用 raw 后的两级 StreamCore → TLS-TCP；它绝不会为两级配置添加 raw FastTCP，也不改变默认配置。每个测量窗口使用活动流的真实 StreamCore 运行期遥测：丢包 EWMA、接收端报告的线上交付速率，以及由已交付字节增量计算的应用 goodput。仅当平滑丢包达到或超过 `lossThreshold`，且已报告的平滑交付速率不超过 `minDeliveryMbps` 或平滑 goodput 不超过 `minGoodputMbps` 时，该窗口才判定为劣化。空闲窗口、缺失或无效遥测与计数器重置不计入劣化。连续 `degradedWindows` 个劣化活动窗口后，只有新流会切换到下一个健康的下级载体（配置三级时为 FastTCP raw，否则为 TLS-TCP）；若没有健康的下级载体，则显式失败关闭（Unavailable/Faulted，无 DIRECT 路径），不会继续向已劣化载体分发。已建流保留在原载体上，质量切换绝不迁移或释放它们。被降级的载体在 `initialCooldownSeconds` 后重试，每次试探仍劣化则翻倍，直至 `maxCooldownSeconds`；重启后的载体处于试探期，只有连续 `healthyWindows` 个健康活动窗口后才完成恢复并重新接收新流。每个载体仍执行各自的策略、认证、allowlist 与 SSRF 校验。字段与默认值：`windowMs` 1000（100–60000）、`lossThreshold` 0.10（0–1）、`minGoodputMbps` 2.0、`minDeliveryMbps` 1.0（0 表示未报告）、`ewmaAlpha` 0.35（(0,1]）、`degradedWindows` 3 与 `healthyWindows` 3（1–100）、`initialCooldownSeconds` 30（1–86400）、`cooldownBackoffMultiplier` 2.0（1–10）、`maxCooldownSeconds` 300（不小于 `initialCooldownSeconds`）。复合快照暴露质量状态、最近原因与平滑指标，质量切换事件可发送给可选观察者；桌面载体编辑器会原样保留该配置块。

## TUN 全局与分流 VPN

`tun` 配置段用于配置跨平台 TUN 捕获。不存在单独的遗留原始 IP 宿主：CLI、桌面端、Android 与 iOS 都使用同一 TUN 流水线与同一三承载 ClientHost 组合。

- `mode`：`disabled`（默认；不得设置 `routes`，且 `includeIpv6` 必须为 false）、`split`（1–128 条规范且唯一的 CIDR `routes`），或 `full`（不接受自定义 `routes`；捕获全部 IPv4，并在 `includeIpv6` 为 true 时捕获 IPv6）。已启用的 `tun` 配置段中，`includeIpv6` 默认 `true`；IPv6 路由要求它启用。
- `bypassLan`：布尔值，默认 `true`。私有局域网网段（RFC1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、CGNAT `100.64.0.0/10`、IPv6 ULA `fc00::/7`）在全局与分流模式下都留在捕获范围之外；回环、链路本地、组播、广播、本机地址与中继端点始终排除。设为 `false` 显式恢复旧的私有网段捕获行为。仅包含私有路由的分流配置会以 `tun.no_effective_capture` 失败关闭。
- `mtu`：整数 `1280`–`1500`，默认 `1400`；应用到 TUN 适配器并作为数据包边界。
- **CLI：** 把 `mode` 设为 `split` 或 `full` 后，`run` 自动进入 TUN 路径，不需要单独的显式启用参数。`check-config` 校验 TUN 配置，但不打开设备、不创建状态目录、不修改路由也不提权。`run` 仍需要 `--trust-root` 与至少一个已连接的直接中继端点（否则为 `cli.tun_relay_unavailable`）。`--tun-state-dir` 在所有平台均可选，默认使用 LocalApplicationData/Lingran/tun 并提供临时回退；`--tun-adapter`（默认 `Lingran`）、`--tun-create` 与 `--tun-wintun-dll` 是 Windows 专用的可选控制项，Linux/macOS 自动选择平台 TUN 设备。TUN 拒绝 `systemProxy.enabled`、自定义 DNS、`--rule-set-store` 与 `--system-dns`；发往 UDP/53 的 DNS 是普通隧道 UDP 载荷。
- **桌面端、Android 与 iOS：** 桌面端编辑并运行同一全局/分流 TUN 路径。Android 与 iOS 从应用私有存储或 iOS App Group 加载标准客户端 JSON，并通过 ProxyTunClient 运行全局隧道 VPN；两者都以 `mobile.config.tun_split_unsupported` 拒绝 `tun.mode: split`。

```json
"tun": {
  "mode": "split",
  "includeIpv6": false,
  "routes": ["203.0.113.0/24"],
  "bypassLan": true,
  "mtu": 1400
}
```

全局模式下捕获全部公网 IPv4，并在 `includeIpv6` 为 true 时捕获公网 IPv6；分流模式下只捕获列出的 CIDR。默认 `bypassLan: true` 时私有局域网网段、链路本地与组播流量留在物理网络；设置 `bypassLan: false` 可显式把 RFC1918、CGNAT 与 IPv6 ULA 网段重新纳入捕获。受保护目标保持旁路，已解析的中继端点受到保护。被 TUN 捕获的 TCP、UDP 与 ICMPv4/ICMPv6 echo 经 `ClientHost` 以与代理流相同的策略、最新健康状态和选中的承载分发；没有直连回退。共享数据路径、平台权限、日志与验证状态见 [TUN 与 VPN](tun.md)。

## 系统代理

设置 `systemProxy.enabled: true` 需要逐次同意参数：`--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <已存在的绝对目录>`，macOS 上再加 `--system-proxy-service <name>`。当 `systemProxy.enabled` 为 false 时传入这些参数会被拒绝。正常退出会恢复之前设置；`system-proxy-restore` 与 `system-proxy-recover` 是显式维护命令。见 [CLI 参考](cli.md)。

## 系统 DNS 接管

系统 DNS 接管默认关闭。CLI 通过 `run --system-dns --system-dns-state-dir <已存在的绝对目录>` 启用，桌面端在设置中打开「系统 DNS」；`check-config` 只校验并报告目标。它要求 `dns.mode: custom`，且只接受使用 IP 字面量端点并由 `--dns-trust-root` 保护的加密 `doh`/`dot` 上游，或位于回环地址的 `udp`/`tcp` 上游。`system` 与 Fake-IP 模式、主机名端点以及远程明文解析器都会被拒绝。TUN 模式（`tun.mode` 为 split 或 full）及 `--tun-*` 选项不能与 `--system-dns` 同时使用；启用 TUN 时，发往 UDP/53 的 DNS 改为普通隧道 UDP 载荷。

客户端同时绑定 `127.0.0.1:53` 与 `[::1]:53` 的 UDP 与 TCP，然后把系统解析器指向这些回环地址。两个监听器都绑定成功后才会修改操作系统解析设置。查询通过直连发往配置的上游；**DNS 查询不经过代理隧道**，DNS 上游能看到查询。监听器只绑定回环地址，不是局域网 DNS 服务器。

平台目标与恢复：

- **Windows：** 选择活动的 IPv4 默认路由网卡，或 `--system-dns-interface <名称>` 指定的网卡。通过注册表捕获 IPv4 与 IPv6 的静态或 DHCP 解析器列表，并用 `netsh` 应用/恢复；需要管理员权限。
- **Linux：** 原子替换 `/etc/resolv.conf`，在日志中保存原普通文件、符号链接或文件不存在三种状态，并精确恢复原形式。需要有效 root 权限。
- **macOS：** 必须指定 `--system-dns-service <networksetup 服务名>`（桌面端填写服务字段）。通过 `networksetup` 读取、设置并恢复该单个网络服务的 IPv4/IPv6 DNS 服务器；可能需要确认对话框或提升权限。

修改系统前，客户端在状态目录写入带完整性校验的日志；存在未解决的日志时会拒绝覆盖（`cli.system_dns_recovery_required`）。应用步骤失败或被取消时会回滚已完成的改动；若无法验证回滚结果，则保留日志并报告失败。正常退出、连接失败、取消与桌面断开都会恢复原解析设置；即使恢复失败也会停止监听器，此时进程或清理会报错并保留日志。异常退出后，重启会拒绝继续，需用相同状态目录与目标参数（`--system-dns-interface` 或 `--system-dns-service`）显式运行 `lingran system-dns-recover`（或 `system-dns-restore`）；没有崩溃自动恢复或看门狗。桌面端在提权后遇到策略、监听器或日志问题时以警告提示，代理连接继续，系统 DNS 保持不变或已回滚；断开时若恢复失败，清理报错并保留日志等待显式恢复。当前进程未提权时，点击连接会在启动前请求 Windows UAC（其他平台显示管理员/sudo 提示）；交互式 `--system-dns` 的 CLI 运行会请求 UAC/sudo。只有在启用系统 DNS、FastTCP raw 或 TUN 且平台要求这些操作提权时才需要管理员权限。

## 离线模拟策略

`simulate-policy` 使用严格流事实，version 1，1–256 条流，至多 262,144 字节。每条流可包含 `domain`、`destinationAddress`、`sourceAddress`、`destinationPort`、`sourcePort` 与 `transport`（`tcp` 或 `udp`）；不接受其他字段。

```json
{
  "version": 1,
  "flows": [
    { "domain": "example.com", "destinationPort": 443, "transport": "tcp" },
    { "destinationAddress": "1.1.1.1", "destinationPort": 443, "transport": "tcp" }
  ]
}
```

报告列出决策、选择器结果与规则解释。它假设合成出口健康、测量未知，且每条流使用新的粘性状态。模拟出的 `route` 不是连接授权；只有真实运行时派发才使用实时出口健康状态。

## 此客户端不提供

- 局域网共享：拒绝 `lanShare.enabled`。
- CLI 上的 Fake-IP：schema 字段存在但会被拒绝。
- 未经配置的全系统默认 VPN 或透明代理：默认只运行回环代理。加入 `mode` 为 `split` 或 `full` 的 `tun` 配置后，下次运行会自动启用 CLI/桌面端 TUN 宿主；Android/iOS 运行全局隧道 VPN。系统 DNS 接管与系统代理模式仍为显式 opt-in。系统 DNS 接管只修改解析器设置，不给 DNS 查询建隧道；TUN 把发往 UDP/53 的 DNS 作为普通隧道 UDP 载荷承载。
- 未实现中继跳。移动客户端从应用私有存储或 iOS App Group 加载配置，并可在应用内从 JSON 文件或剪贴板导入；见 [Android 客户端](android-client.md)与 [iOS 客户端](ios-client.md)。
- Android 与 iOS 不提供 TUN 分流捕获，真机 TUN/VPN 路径与平台提权尚未经过端到端验证；平台后端由 fake-backend 测试覆盖。见 [TUN 与 VPN](tun.md)。

---

**简体中文** | [English](../en/client.md) · [文档索引](index.md)
