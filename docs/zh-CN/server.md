# 服务端配置与运行

[English](../en/server.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

`Lingran.ServerHost` 是参考出口服务器。它始终提供 HTTPS **伪装站点**，并可开放 QUIC-STREAM/1 出口（`quicStream`）或原始 IP 的 QUIC-L3/1 出口（`l3`）。两个配置段互斥；两者都未配置时，服务器只提供伪装站点，不是代理出口。服务器默认在前台运行；不会自动安装服务，也没有签名安装器。可选的 C# ServerHost `service install|uninstall|status` 命令管理 systemd、launchd 与 Windows 服务控制管理器（支持 `--windows-service` 启动器；见 `service/README.md`）；不附带 shell 或 PowerShell 辅助脚本，归档 smoke 不验证真实服务管理器安装与运行时。

完整参数和退出码见 [CLI 参考](cli.md)。原始 IP 路由见 [QUIC-L3/1 主机显式启用](l3-host.md)。

## 配置文件规则

- UTF-8、`version: 1` 的 JSON，最大 262,144 字节，嵌套深度 32。
- 拒绝未知字段、重复字段、大小写错误、注释、尾随逗号，以及整数字段中的非整数。
- 所有路径必须是绝对路径。在 Windows JSON 中反斜杠写成 `\\`，例如 `C:\\lingran\\pki\\server.pem`。
- 密钥只使用引用，绝不把原始值写进配置。
- 除特别说明外，校验是静态的。修改文件后需重启服务器才会生效。
- 失败时 CLI 向 stderr 输出 `error: <code> [<json-path>]: <message>`，并以非零码退出。

## 完整 LegacyV0 示例

以下结构与[快速开始](quick-start.md)相同，使用 Windows 路径。请替换为你主机上的绝对路径。下文的 [HTTP/3 伪装配置](#http3-伪装配置)、[UDP](#udp-datagram-显式启用) 和 [FEC](#quic-fec1-tcp-显式启用) 小节给出显式启用片段。

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [
    { "id": "public", "bind": "0.0.0.0", "port": 443 }
  ],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "C:\\lingran\\pki\\server.pem" },
    "privateKey": { "path": "C:\\lingran\\pki\\server-key.pem" }
  },
  "cover": {
    "mode": "welcome",
    "welcome": { "brandName": "Example" }
  },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\lingran\\example-tokens",
    "allow": [
      { "cidr": "1.1.1.1/32", "ports": [443] }
    ]
  }
}
```

## 顶层字段

| 字段 | 必填 | 规则 |
| :--- | :--- | :--- |
| `version` | 是 | 整数 `1`。 |
| `domains` | 是 | 1–32 个唯一的小写 ASCII 主机名，每个最多 253 个字符。填写客户端使用的公网主机名。 |
| `listeners` | 是 | 1–8 个 HTTPS 伪装站点监听器。每个有唯一 `id`、IP 字面量 `bind` 和 1–65535 的 `port`。两个监听器不得使用相同的绑定地址和端口。允许 `0.0.0.0`。 |
| `certificate` | 是 | 证书来源；见[证书](#证书)。 |
| `cover` | 是 | 未认证 HTTPS 请求看到什么；见[伪装站点](#伪装站点)。 |
| `quicStream` | 否 | QUIC-STREAM/1 出口服务，包括 TCP/UDP 和可选配置档案。与 `l3` 互斥。 |
| `l3` | 否 | 原始 IP 的 QUIC-L3/1 出口。与 `quicStream` 互斥。见 [QUIC-L3/1 主机显式启用](l3-host.md)。 |

## 证书

`certificate.kind` 选择一种形式：

| 类型 | 字段 | 说明 |
| :--- | :--- | :--- |
| `manualPem` | `certificate`（文件引用）、`privateKey`（文件引用）、可选 `privateKeyPassword`（密钥引用） | 实用的 CLI 路径。`check-config` 和 `serve` 都必须带 `--allow-external-certificate-files`。 |
| `manualPfx` | `file`（文件引用）、可选 `password`（密钥引用） | 实用的 CLI 路径。需要相同的参数和权限检查。 |
| `selfSigned` | `acknowledgeRisk: true` | 每次启动生成临时的全新证书。风险高；不适合需要跨重启固定信任的客户端。 |
| `acme` | 账户、目录、状态、质询和续期字段 | 默认关闭的宿主自有 ACME 生命周期。需要显式 `termsOfServiceAgreed: true`、`allowIssuance: true`、账户密钥引用、HTTPS `directoryUrl`、私有 `stateDirectory`、质询和续期设置。公共 CA 签发与实时 DNS 验证尚未资格验证，也没有专用 ACME CLI 管理。本指南使用手动 PEM/PFX。字段见 [Config README](../../src/Lingran.Config/README.md)。 |

文件引用是 `{ "path": "<absolute path>" }`：直接读取，不在 `--secret-file-root` 下解析。密钥引用是 `{ "kind": "environment|file", "name": "..." }`。手动证书材料接受两种形式；密码字段总是使用密钥引用。CLI 解析 `environment` 和 `file`，拒绝 `store`。`kind: "file"` 需传 `--secret-file-root <dir>`；密钥必须是该根目录下仅所有者可读的单个文件，最大 4096 字节。

证书和私钥文件都必须仅所有者可访问。Windows 上 ACL 只能授予当前用户、`SYSTEM` 和 `Administrators`；Unix 上清除所有组和其他用户权限位（`chmod 600`）。服务器会直接检查两个文件，任一权限过宽即报告 `host.certificate_preflight_failed`。证书必须对客户端使用的主机名有效（SAN 和 `serverAuth` EKU）。复制粘贴命令见[快速开始：保护 TLS 文件](quick-start.md#保护-tls-文件)。

`check-config` 会输出 `certificate: source=manual-pem trust=UntrustedChain ...`；主机 OS 不信任该链时还会给出警告。警告不阻止启动，但浏览器和主动探测会拒绝证书，除非它们信任你的 CA。这不是就绪或反探测声明。

## 伪装站点

| `cover.mode` | 匹配对象 | 字段 |
| :--- | :--- | :--- |
| `welcome` | `welcome` | 可选 `brandName`、`tagline`、`description`、`contactEmail`、`language`。 |
| `static` | `static` | `rootDirectory`：静态文件的绝对目录。 |
| `mirror` | `mirror` | `upstreamUrl`：无用户信息、查询或片段的 HTTPS URL，且不能是私有或回环字面量。 |

只允许与 `mode` 匹配的对象。每个 `listeners` 条目都通过 HTTPS 提供伪装站点。伪装请求中无效或缺失的 bearer 令牌会按普通伪装流量处理；在 `http3Exit` 中，HTTP/3 请求也是如此。

## QUIC-STREAM/1 出口

`quicStream` 是可选的。出现时，除非标记为可选，以下字段均必填：

| 字段 | 默认值/范围 | 用途 |
| :--- | :--- | :--- |
| `bind` | 必填；IP 字面量 | QUIC 套接字地址、StreamCoreV1 共享 UDP 监听器地址，或 T1/TLS-TCP 监听器地址（`tlsTcpV1`，包括同一地址上的回退 TCP 监听器）。 |
| `port` | 必填；1–65535 | `legacyV0` 与 `streamCoreV1` 使用独立 UDP 端口；`tlsTcpV1` 使用 TCP 端口；`legacyV0` + `tcpFallback` 下同一数字端口同时用于 UDP 和额外 T1 TCP 监听器。`http3Exit` 下必须与某个伪装监听器的绑定地址和端口一致。 |
| `tokenStoreDirectory` | 必填；已存在的绝对目录 | 存放 `bearer-tokens.json` 的目录。`check-config` 或 `serve` 前必须存在；权限允许时 `token issue` 会创建它。 |
| `allow` | 必填；1–32 条规则 | 数字 TCP 目的地允许列表。每条规则是 `{ "cidr": "<canonical numeric CIDR>", "ports": [1..64 distinct ports] }`。拒绝 `/0`。默认拒绝；不支持通配符或主机名。 |
| `udpExit` | 可选；省略即关闭 | `{ "allow": [ ... ], "socketReceiveBufferBytes": 4194304 }`。`allow` 使用相同规则结构授权 UDP；可选 `socketReceiveBufferBytes` 把已连接出口套接字的请求接收缓冲限制在 64 KiB 到 16 MiB（默认 4 MiB）。与 `http3Exit` 及 `streamCoreV1` 冲突。 |
| `fec` | 可选；省略即关闭 | `{ "enabled": true }` 启用仅 TCP 的 `ts1-quic-fec/1` 配置档案。`tcpFec` 必须为 `true`，`udpFec` 必须为 `false`；UDP CDF 未实现。与 `http3Exit` 及 `streamCoreV1` 冲突。调优见 [QUIC-FEC/1](quic-fec.md)。 |
| `udpFec` | 可选；省略即关闭 | `{ "enabled": true }` 启用尽力而为 UDP 修复。需要 `udpExit.allow`，不得与 `fec.enabled` 组合，且与 `http3Exit` 及 `streamCoreV1` 冲突。调优见 [QUIC-UDP-FEC/1](quic-udp-fec.md)。 |
| `profile` | `legacyV0`（默认）、`http3Exit`、`streamCoreV1` 或 `tlsTcpV1` | 选择协议配置档案。配置档案之间不协商、不回退；`tcpFallback` 是唯一的显式 UDP 优先/T1 组合。 |

### 允许列表

出口只连接匹配对应传输和端口允许规则的数字目的地。TCP 和 UDP 独立授权：TCP 规则绝不授权 UDP。出口路径不做 DNS 查询。没有规则匹配时，流被拒绝。

### 配置与调优

| 字段 | 默认值 | 允许值 |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`、`http3Exit`、`streamCoreV1`、`tlsTcpV1` |
| `tcpFallback` | `false` | 布尔值；仅适用于 `legacyV0`。在 QUIC UDP 监听器的相同绑定地址与数字端口上启动额外 T1/TLS-TCP 监听器。 |
| `tlsTcpFlowWindowBytes` | 4194304（4 MiB） | 4096–16777216 字节；适用于 `tlsTcpV1` 或 `legacyV0` + `tcpFallback`。有效 T1 流数 × 窗口必须适配 `receiveWindowBudgetBytes`（默认 256 MiB）。 |
| `streamReceiveWindowBytes` | 16777216（16 MiB） | 1 MiB 到 64 MiB 的 2 的幂 |
| `streamReceiveBufferBytes` | 65536（64 KiB） | 4 KiB 到 1 MiB |
| `connectionFlowControlWindowBytes` | 67108864（64 MiB） | 4 KiB 到 256 MiB 的 2 的幂；不小于流窗口 |
| `receiveWindowBudgetBytes` | 268435456（256 MiB） | 至少 64 MiB；`maxConcurrentSessions × connectionFlowControlWindowBytes` 不得超过它 |
| `congestionControl` | `legacyV0` 下为 `bbr`；`http3Exit`/`streamCoreV1` 下为 `cubic` | `cubic`、`bbr` |
| `bbrInflightGain` | 省略（自动） | 发送端 BBR 在途守卫的可选 `double?` 增益。省略/null 仅在生效 profile 为 `legacyV0` 且拥塞控制为 `bbr` 时解析为 1.5，否则关闭。`0` 显式禁用（任何 profile 下均为 no-op）；显式有限值必须在 `[1.0, 2.0]`；LegacyV0+`bbr` 之外的非零值报 `config.option_not_allowed`（该字段路径），非有限/越界报 `config.out_of_range`，错误 JSON 类型报 `config.invalid_type`。守卫使用只读 MsQuic 网络统计限制 exit→client 流积压（BDP ≥ 512 KiB 激活，夹在 256 KiB–256 MiB，fail-open）；CUBIC/http3Exit/FEC/UDP-FEC 路径不创建守卫，不改变线格式或原生 CC。 |
| `maxConcurrentSessions` | 4 | 1–32 |
| `maxConcurrentFlowsPerConnection` | 64 | 1–256 |
| `maxConcurrentFlows` | 64 | 1–4096；`streamCoreV1` 下为 1–1024 |

接收窗口字段与 `congestionControl` 调优独立的 MsQuic 监听器。LegacyV0 现在在客户端与服务端都默认 BBR；如需退出请显式设置 `congestionControl: "cubic"`（无自动回退）。使用 `profile: http3Exit` 时隧道由封面 Kestrel HTTP/3 监听器承载，QUIC 传输参数由该监听器决定：省略 `congestionControl` 解析为 `cubic`，而非默认的 `streamReceiveWindowBytes`、`streamReceiveBufferBytes`、`connectionFlowControlWindowBytes` 或 `congestionControl: bbr` 会导致校验失败（该字段路径的 `config.option_not_allowed`）。`receiveWindowBudgetBytes` 仍是 `maxConcurrentSessions × connectionFlowControlWindowBytes` 的校验预算。在 LegacyV0 + BBR 下，省略/null 的 `bbrInflightGain` 自动以 gain 1.5 为 exit→client 批量流写入启用发送端 BBR 在途守卫（两端各自把本方配置值用于自己的出站批量流方向）；设置 `bbrInflightGain: 0` 可禁用，或选 `[1.0, 2.0]` 内有限值调优。LegacyV0 + BBR 之外的非零值、非有限/越界值以及错误 JSON 类型会校验失败；FEC/UDP-FEC 流不创建守卫。pacing 保持 MsQuic 默认。

QUIC 传输只使用 TLS 1.3，绝不提供 0-RTT。`streamCoreV1` 还要求平台提供 TLS 1.3；Windows 10 Schannel 无法协商 TLS 1.3。`--tls12-compatibility` 仅用于伪装站点，配置 `quicStream` 或 `l3` 时会被拒绝。`--ephemeral-ports-for-testing` 仅供测试，请勿用于部署。

### UDP DATAGRAM 显式启用

在 `quicStream` 下添加 `udpExit` 以允许 UDP 数据报。两端都必须启用：服务端有 `udpExit.allow`，客户端设置 `quicStream.enableDatagrams: true`。UDP 允许列表独立于 TCP 的 `allow` 列表。

```json
"quicStream": {
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ],
  "udpExit": {
    "allow": [ { "cidr": "1.1.1.1/32", "ports": [53] } ],
    "socketReceiveBufferBytes": 4194304
  }
}
```

UDP DATAGRAM 仅在 `legacyV0` 可用，属于尽力而为，不提供排序、重传、去重、FEC、分片或可靠回退。未协商它的客户端会看到 UDP 不可用。上限见[协议与模式](protocols.md#udp-datagram-显式启用)。

### QUIC-FEC/1 TCP 显式启用

QUIC-FEC/1 通过 `quicStream.fec.enabled: true` 选择，而不是 `profile`。它默认关闭，仅在 `legacyV0` 可用。客户端还必须设置 `quicStream.fec.enabled: true` 和 `quicStream.enableDatagrams: true`。启用 FEC 的服务端会自行给监听器启用 DATAGRAM；服务端 schema 没有 `enableDatagrams` 字段。在已有的 `quicStream` 对象内添加：

```json
"fec": { "enabled": true }
```

`tcpFec` 必须保持 `true`，`udpFec` 必须保持 `false`；UDP CDF 失败关闭。启用 FEC 时，`maxConcurrentSessions × fec.connectionWindowBytes` 不得超过 `receiveWindowBudgetBytes`。`check-config` 和 `serve` 会输出解析后的 `quic-fec: enabled=...` 行。`--quic-fec`/`--no-quic-fec` 与 `--quic-fec-*` 调优参数会覆盖本次运行的文件配置。不声明吞吐或反探测优势。见 [QUIC-FEC/1](quic-fec.md)。

### QUIC-UDP-FEC/1 显式启用

尽力而为 UDP 修复通过 `quicStream.udpFec.enabled: true` 选择，并且需要 `udpExit.allow`。它默认关闭，仅在 `legacyV0` 可用，与 `fec.enabled` 或 `http3Exit` 一起会被拒绝。客户端必须设置 `quicStream.udpFec.enabled: true` 和 `quicStream.enableDatagrams: true`。在已有的 `quicStream` 对象内添加，并保留 `udpExit` 配置：

```json
"udpFec": { "enabled": true }
```

`udpFec` 段接受 [QUIC-UDP-FEC/1](quic-udp-fec.md) 中的调优字段。`--quic-udp-fec`/`--no-quic-udp-fec` 与 `--quic-udp-fec-*` 参数会覆盖本次运行的文件配置。

### HTTP/3 伪装配置

设置 `profile: http3Exit`，并让 `quicStream.bind` 和 `quicStream.port` 与某个 `listeners` 条目完全一致。该监听器随后在同一地址和端口上通过 TCP 提供 HTTP/1.1 与 HTTP/2，通过 UDP 提供 HTTP/3；此配置档案没有独立的 QUIC 监听器。

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

`http3Exit` 仅支持 TCP 出口。它拒绝 `udpExit`、`enableDatagrams`、`fec` 和 `udpFec`，也不能与 `--tls12-compatibility` 组合。`check-config` 会报告 `profile: http3Exit`、包含 `HTTP/3` 的监听器 HTTP 版本，以及 QUIC `alpn=h3`。未实现 WebTransport、0-RTT 和 HTTP/3 数据报。请求处理见[协议与模式](protocols.md#http3-伪装配置)。

### StreamCoreV1 显式启用配置档案

在服务端和客户端的 `quicStream` 中同时设置 `profile: streamCoreV1`。省略时默认 `legacyV0` QUIC-STREAM/1 路径保持不变；载体之间不协商、不回退。

```json
"quicStream": {
  "profile": "streamCoreV1",
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ],
  "maxConcurrentFlows": 64
}
```

服务端在 `bind`/`port` 启动一个共享 UDP 监听器，使用 StreamCore 引擎的严格远端端点/会话 ID demux。每条获准的流对应一条 StreamCore 会话；生产路径以 TLS 1.3、ALPN `ts1-streamcore/1`、TLS 内的 TS1Q bearer 准入与服务端伪装证书保护它，随后执行现有 TcpExit 打开头、数字允许列表与连接器。一条 TLS/StreamCore 会话只承载一条被代理的 TCP 流：没有 mux。`maxConcurrentFlows` 限定并发会话数（1–1024）。该配置档案拒绝 `udpExit`、非默认 `fec` 与 `udpFec`、HTTP/3 伪装共用监听以及 `--tls12-compatibility`；在 `check-config` 与 `serve` 中，任何 `--quic-fec`、`--no-quic-fec`、`--quic-fec-*`、`--quic-udp-fec`、`--no-quic-udp-fec` 或 `--quic-udp-fec-*` 参数都会在绑定之前以 `host.quic_stream_options_invalid` 被拒绝；令牌存储目录必须已存在。客户端必须提供 `--trust-root`、HTTPS 端点和严格 `serverName` 校验，并拒绝 `lookProfile`、`enableDatagrams`、`fec`、`udpFec` 以及 QUIC-FEC CLI 参数与覆盖。`check-config` 会报告 `profile: streamCoreV1`、`carrier: StreamCoreV1` 与 `streamcore: bind=... port=... alpn=ts1-streamcore/1 tls=TLS 1.3 allowRules=... maxConcurrentFlows=...`，但不绑定端口也不输出存储路径。

运行期强制使用平台提供的 TLS 1.3。在 Windows 10（Schannel 无 TLS 1.3）上，仓库测试验证配置、离线宿主/CLI 组合，以及经仅测试用会话接缝、基于真实 StreamCore cookie 握手与 demux 的共享监听器与 TcpExit 路径环回中继；真实 TLS 1.3 + TS1Q 环回测试在该平台跳过。不声明吞吐或抗检测优势。

### T1/TLS-TCP 显式启用配置档案

在服务端与客户端的 `quicStream` 中设置 `profile: tlsTcpV1`，即可使用显式、仅承载 TCP 出口的载体。服务端在 `bind`/`port` 启动一个真实 TCP 监听器，通过平台 `SslStream`（Windows 10 使用仅 C# 的可移植 TLS 1.3 后端）以服务端伪装证书认证 TLS 1.3 与 ALPN `ts1-tls-tcp/1`，在 TLS 内执行现有 TS1Q bearer 准入，并通过现有数字允许列表与连接器多路复用带信用窗口的 TCP 出口流。每流接收信用默认 4 MiB（通过 `tlsTcpFlowWindowBytes` 可设 4 KiB–16 MiB）；服务端按 `receiveWindowBudgetBytes` 校验有效流数 × 窗口预算，`streamReceiveBufferBytes` 仍仅用于 QUIC。`tlsTcpV1` 拒绝 `udpExit`、`fec`、`udpFec`、DATAGRAM、HTTP/3 伪装共用监听、`lookProfile` 与 QUIC 专用调优。使用 `profile: legacyV0` 与 `tcpFallback: true` 时，服务端在保持 QUIC UDP 监听器不变的同时，在相同绑定地址与数字端口上启动额外 T1 TCP 监听器；客户端需单独显式启用。T1 没有 UDP 出口、FEC、0-RTT、逐帧 ACK/SACK/重传，也没有 DIRECT 回退。架构、配置、安全边界与 A1 测量见 [T1/TLS-TCP 载体](tls-tcp.md)。

## Bearer 令牌

通过 `token` 命令管理同一存储目录中的令牌：

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

- `--store` 必须是绝对目录路径。权限允许时 `issue` 会创建缺失目录；`list`、`revoke` 和 `rotate` 要求存储已存在。
- `issue` 会打印一次凭证描述符和明文 bearer 令牌。丢失后只能签发新令牌或轮换旧令牌；无法从存储中恢复明文。
- `--output` 把新令牌写入新建的受保护文件，而不是只打印到终端。
- 存储把 SHA-256 摘要保存在 `bearer-tokens.json` 中，不保存明文令牌。目录必须私有（Unix 模式 700；Windows 使用受限 ACL）。
- `rotate` 为 `--id` 标识的凭证替换新令牌；`revoke` 禁用该凭证。
- 在客户端配置中通过 `credential` 引用令牌，例如环境变量或 `--secret-file-root` 下仅所有者可读的文件。不要把令牌粘贴进配置文档。

## 命令参考

| 命令 | 作用 |
| :--- | :--- |
| `check-config --config <file> [options]` | 严格 schema 校验、证书预检、令牌存储存在性和配置档案检查。不绑定套接字。接受返回 0，拒绝返回 1。 |
| `serve --config <file> [options]` | 在前台启动伪装监听器和可选出口。Ctrl+C 停止。 |
| `service install\|uninstall\|status [options]` | 可选的 C# OS 服务管理（systemd、launchd、Windows SCM）；`service install --dry-run` 渲染单元/plist/注册预览。见 `service/README.md`；真实服务管理器运行时未经资格验证。 |
| `token issue\|list\|revoke\|rotate --store <absolute-dir>` | 管理所配置存储中的 bearer 凭证。 |
| `--allow-external-certificate-files` | `manualPem` 与 `manualPfx` 证书/密钥材料必需。 |
| `--secret-file-root <dir>` | 仅用于 `kind: "file"` 密钥引用的根目录。不适用于证书/密钥的 `{ "path": ... }` 引用。 |
| `--tls12-compatibility` | 仅用于伪装站点的兼容开关；配置 `quicStream` 或 `l3` 时被拒绝。 |
| `--quic-fec`、`--no-quic-fec`、`--quic-fec-*` | 按次覆盖 QUIC-FEC/1 TCP 监听器配置档案及其调优。客户端也必须显式启用。`quicStream.profile` 为 `streamCoreV1` 时会在绑定前以 `host.quic_stream_options_invalid` 被拒绝。完整列表见 [CLI 参考](cli.md)。 |
| `--quic-udp-fec`、`--no-quic-udp-fec`、`--quic-udp-fec-*` | 按次覆盖 QUIC-UDP-FEC/1 配置档案及其调优。`quicStream.profile` 为 `streamCoreV1` 时会在绑定前以 `host.quic_stream_options_invalid` 被拒绝。完整列表见 [CLI 参考](cli.md)。 |
| `--ephemeral-ports-for-testing` | 仅供测试。 |
| `--help` | 打印命令用法。 |

## 运行说明

- **端口：** LegacyV0 需要伪装 TCP 端口（例如 443）和独立的 `quicStream` UDP 端口（例如 8443）。`http3Exit` 在匹配的伪装端口上同时提供两者。请在主机防火墙打开对应的 TCP 和 UDP 端口。
- **出口不做 DNS：** 客户端发送数字目的地；服务端只授权并连接这些数字地址。使用时，名称解析在客户端通过自定义 DNS 完成。
- **默认仅前台，除非显式安装为服务：** 进程没有内置看门狗或守护进程模式，解压归档也不会安装服务。可选的 C# ServerHost `service install|uninstall|status` 命令管理 systemd、launchd 与 Windows 服务控制管理器（见 `service/README.md`；不附带 shell 或 PowerShell 辅助脚本）。Windows 启动器在 `serve` 之前接受 `--windows-service <name>` 与 `--windows-service-log <绝对路径文件>`；在服务控制管理器之外启动时以 `windows_service_unavailable` 失败关闭。服务器进程退出后，只有配置的服务管理器重启策略（或你的进程管理器）才会重启它。 在 macOS 上，单独的未签名 `ServerHost service render|install|status|uninstall` 辅助命令可安装、查看和卸载带所有权记录的 L3 LaunchDaemon plist，从而在 launchd 下启动已配置的 ServerHost；受控 macOS CI 门禁在运行 `53011403330` 中通过真实 launchd 生命周期（root 进程、TCP cover LISTEN + UDP L3 套接字、协议日志、SIGTERM 优雅停止、干净卸载），但在 macOS .NET 11 上不断言 TCP TLS 1.3 cover 握手，也不运行路由化 L3 流量。它不是通用服务管理器或签名安装器（见 [L3 宿主](l3-host.md#macos-launchdaemon-服务辅助命令)）。
- **失败关闭：** 没有匹配的允许规则，或证书/令牌存储无效时，服务器拒绝启动或拒绝流转发。没有开放中继或直连回退。
- **下一步：** 配置[客户端](client.md)，阅读[安全与信任](security.md)，或在[故障排查](troubleshooting.md)中排查错误。

---

[English](../en/server.md) | **简体中文** · [文档索引](index.md)
