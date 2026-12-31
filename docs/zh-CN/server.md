# 服务端配置与运行

[English](../en/server.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

`TsubasaSharp.ServerHost` 是参考出口服务器。它在 1–8 个 HTTPS **cover**（伪装）监听器上提供站点，并在配置了 `quicStream` 时接受经过认证的 QUIC 出口流。没有 `quicStream` 时服务器只提供 cover，不是代理出口。服务器默认以前台进程运行；不会自动安装服务，也没有签名安装器。可选的 C# ServerHost `service install|uninstall|status` 命令支持 systemd、launchd 与 Windows 服务控制管理器（以及 `--windows-service` 启动器支持）；见 `service/README.md`。不附带 shell 或 PowerShell 辅助脚本，归档 smoke 不验证真实服务管理器安装与运行时。

## 配置文件规则

- UTF-8 的版本 1 JSON，至多 262,144 字节，嵌套深度至多 32。
- 拒绝未知字段、重复字段、大小写错误的名称、注释、尾随逗号，以及需要整数处的非整数值。
- 路径必须是绝对路径。密钥只能写成引用，不能把原始值放进文档。
- 除非另有说明，校验是静态的；修改文件后重启服务器才会生效。
- 失败时 CLI 向 stderr 打印 `error: <code> [<json-path>]: <message>` 并以非零状态退出。

## 完整的 LegacyV0 示例

此示例与[快速开始](quick-start.md)结构相同，使用 Windows 路径；请替换成主机上的绝对路径。下文的 [HTTP/3](#http3-cover-配置) 与 [UDP](#udp-datagram-显式启用) 小节展示显式启用的片段。

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [
    { "id": "public", "bind": "0.0.0.0", "port": 443 }
  ],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "C:\\tsubasa\\pki\\server.pem" },
    "privateKey": { "path": "C:\\tsubasa\\pki\\server-key.pem" }
  },
  "cover": {
    "mode": "welcome",
    "welcome": { "brandName": "Example" }
  },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
    "allow": [
      { "cidr": "1.1.1.1/32", "ports": [443] }
    ]
  }
}
```

## 顶层字段

| 字段 | 必填 | 类型与规则 |
| :--- | :--- | :--- |
| `version` | 是 | 整数 `1`。 |
| `domains` | 是 | 1–32 个不重复的小写 ASCII 主机名，每个至多 253 个字符。把客户端使用的公共主机名放在这里。 |
| `listeners` | 是 | 1–8 个 HTTPS cover 监听器。每个包含唯一的 `id`、IP 字面量 `bind` 和 1–65535 的 `port`。两个监听器不能使用相同的绑定地址和端口。允许 `0.0.0.0`。 |
| `certificate` | 是 | 证书来源。见[证书](#证书)。 |
| `cover` | 是 | 未认证的 HTTPS 请求看到的内容。见[cover 模式](#cover-模式)。 |
| `quicStream` | 否 | 启用 QUIC-STREAM/1 出口服务。见 [QUIC-STREAM/1 出口](#quic-stream1-出口)。省略时服务器只提供 cover。 |

## 证书

`certificate.kind` 选择一种结构：

| 类型 | 字段 | 说明 |
| :--- | :--- | :--- |
| `manualPem` | `certificate`（文件引用）、`privateKey`（文件引用），可选 `privateKeyPassword`（密钥引用） | 当前 CLI 的实用方式。`check-config` 与 `serve` 都必须带 `--allow-external-certificate-files`。 |
| `manualPfx` | `file`（文件引用），可选 `password`（密钥引用） | 当前 CLI 的实用方式。同样需要上述参数并通过权限检查。 |
| `selfSigned` | `acknowledgeRisk: true` | 每次启动都会生成新的临时证书。风险高，不适合需要跨重启固定信任的客户端。 |
| `acme` | ACME 账户、目录、状态、验证与续期字段 | ServerHost 中显式启用的宿主自持 ACME 生命周期。需要显式 `termsOfServiceAgreed: true`、`allowIssuance: true`、账户密钥引用、HTTPS `directoryUrl`、私有 `stateDirectory`、验证与续期设置。公共 CA 签发与实时 DNS 验证尚未经过资格验证；没有专用的 ACME CLI 管理命令。本指南使用手动 PEM/PFX。字段细节见 [Config README](../../src/TsubasaSharp.Config/README.md)。 |

证书字段接受两种引用形式。文件引用为 `{ "path": "<绝对路径>" }`：直接读取该绝对路径，不会在 `--secret-file-root` 下解析。密钥引用为 `{ "kind": "environment|file", "name": "..." }`；`manualPem` 与 `manualPfx` 可用它代替路径，`privateKeyPassword` 与 `password` 始终使用这种形式。CLI 支持 `environment` 与 `file` 密钥类型，拒绝 `store`。使用 `kind: "file"` 时必须传入 `--secret-file-root <dir>`；该密钥必须是根目录下单个、至多 4096 字节且仅所有者可访问的文件。`manualPem` 与 `manualPfx` 无论使用路径还是密钥引用，都需要 `--allow-external-certificate-files`。

证书和私钥文件都必须仅所有者可访问。在 Windows 上 ACL 只能允许当前用户、`SYSTEM` 和 `Administrators`；在 Unix 上清除组和其他用户权限（`chmod 600`）。服务器会直接检查两个文件，而不只是文件夹；任一文件权限过宽都会报告 `host.certificate_preflight_failed`。证书必须对客户端使用的主机名有效（SAN 与 `serverAuth` EKU）。复制即用命令见[快速开始：保护 TLS 文件](quick-start.md#保护-tls-文件)。

当证书链不被主机操作系统信任时，`check-config` 会打印 `certificate: source=manual-pem trust=UntrustedChain ...` 和警告。该警告不阻止启动，但意味着除非浏览器或探测端信任你的 CA，否则它们会拒绝该证书；这不是就绪或抗检测声明。

## cover 模式

| `cover.mode` | 对应对象 | 字段 |
| :--- | :--- | :--- |
| `welcome` | `welcome` | 可选的 `brandName`、`tagline`、`description`、`contactEmail`、`language`。 |
| `static` | `static` | `rootDirectory`：静态文件目录的绝对路径。 |
| `mirror` | `mirror` | `upstreamUrl`：HTTPS URL，不能包含 userinfo、查询或片段，也不能是私有或回环字面量。 |

只允许与 `mode` 匹配的对象。cover 在每个 `listeners` 上以 HTTPS 提供。无效或缺失 bearer 令牌的 cover 请求会按普通 cover 流量处理；在 `http3Exit` 下，HTTP/3 请求同样如此。

## QUIC-STREAM/1 出口

`quicStream` 可选；存在时以下字段均为必填（另有说明除外）：

| 字段 | 默认值 / 范围 | 用途 |
| :--- | :--- | :--- |
| `bind` | 必填；IP 字面量 | QUIC 套接字的绑定地址。 |
| `port` | 必填；1–65535 | LegacyV0 使用独立 UDP 端口；`http3Exit` 下必须与某个 cover 监听器的绑定地址和端口一致。 |
| `tokenStoreDirectory` | 必填；已存在的绝对目录 | 保存 `bearer-tokens.json` 的目录。它必须在服务端 `check-config` 或 `serve` 之前存在；权限允许时 `token issue` 会创建它。 |
| `allow` | 必填；1–32 条规则 | 数值 TCP 目标允许列表。每条规则是 `{ "cidr": "<规范数值 CIDR>", "ports": [1..64 个不同端口] }`。拒绝 `/0`。默认拒绝；不支持通配符或主机名。 |
| `udpExit` | 可选；省略即关闭 | `{ "allow": [ ... ], "socketReceiveBufferBytes": 4194304 }`。`allow` 使用相同规则结构允许 UDP；可选 `socketReceiveBufferBytes` 是已连接 UDP 出口套接字请求的接收缓冲，范围 64 KiB 到 16 MiB（默认 4 MiB）。客户端也显式启用时，它的存在开启尽力而为的 UDP DATAGRAM 出口。`http3Exit` 禁止此项。 |
| `fec` | 可选；省略即关闭 | QUIC-FEC/1 设置。`{ "enabled": true }` 让该监听器进入独立的仅 TCP `ts1-quic-fec/1` 配置，并自动为其开启 DATAGRAM。`tcpFec` 必须保持 `true`；`udpFec` 必须保持 `false`（UDP CDF 未实现）。调优字段与范围见 [QUIC-FEC/1](quic-fec.md)。在 `http3Exit` 下启用 FEC 会被拒绝（该配置也拒绝 DATAGRAM）。 |
| `profile` | `legacyV0`（默认）或 `http3Exit` | 选择协议配置。两者之间没有协商或回退。 |

### 允许列表

出口只会连接与相应传输和端口匹配的数值目标。TCP 与 UDP 独立授权：TCP 规则绝不授权 UDP。出口路径不做 DNS 解析。没有规则匹配时，流会被拒绝。

### 配置与调优

| 字段 | 默认值 | 允许值 |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`、`http3Exit` |
| `streamReceiveWindowBytes` | 16777216（16 MiB） | 2 的幂，1 MiB 至 64 MiB |
| `streamReceiveBufferBytes` | 65536（64 KiB） | 4 KiB 至 1 MiB |
| `connectionFlowControlWindowBytes` | 67108864（64 MiB） | 2 的幂，4 KiB 至 256 MiB；不小于流窗口 |
| `receiveWindowBudgetBytes` | 268435456（256 MiB） | 至少 64 MiB；`maxConcurrentSessions × connectionFlowControlWindowBytes` 不得超过它 |
| `congestionControl` | `cubic` | `cubic`、`bbr` |
| `maxConcurrentSessions` | 4 | 1–32 |
| `maxConcurrentFlowsPerConnection` | 64 | 1–256 |
| `maxConcurrentFlows` | 64 | 1–4096 |

QUIC 传输只使用 TLS 1.3，且从不提供 0-RTT。`--tls12-compatibility` 是仅用于 cover 的选项，存在 `quicStream` 时会被拒绝。`--ephemeral-ports-for-testing` 仅供测试；不要在部署中使用。

### UDP DATAGRAM 显式启用

在 `quicStream` 下添加 `udpExit` 才允许 UDP 数据报。双方都必须显式启用：服务端有 `udpExit.allow`，客户端设置 `quicStream.enableDatagrams: true`。UDP 允许列表独立于 `allow`。

```json
"quicStream": {
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ],
  "udpExit": {
    "allow": [ { "cidr": "1.1.1.1/32", "ports": [53] } ],
    "socketReceiveBufferBytes": 4194304
  }
}
```

UDP DATAGRAM 仅在 `legacyV0` 可用，属于尽力而为，不提供排序、重传、去重、FEC、分片或可靠回退。未协商它的客户端会看到 UDP 不可用。协议上限见[协议与功能](protocols.md#udp-datagram-显式启用)。

### QUIC-FEC/1 TCP 配置（显式启用）

QUIC-FEC/1 在服务端通过 `quicStream.fec.enabled: true` 选择，而不是通过 `profile`。它默认关闭，且仅在 `legacyV0` 可用；客户端还必须设置 `quicStream.fec.enabled: true` 与 `quicStream.enableDatagrams: true`。启用 FEC 的服务端会自行对该监听器开启 DATAGRAM；服务端 schema 没有 `enableDatagrams` 字段。在已有的 `quicStream` 对象内加入以下片段（上方的必填监听字段仍然适用）：

```json
"fec": { "enabled": true }
```

`tcpFec` 必须保持 `true`，`udpFec` 必须保持 `false`；UDP CDF 失败关闭。启用 FEC 时，`maxConcurrentSessions × fec.connectionWindowBytes` 不得超过 `receiveWindowBudgetBytes`。`check-config` 与 `serve` 会打印解析后的 `quic-fec: enabled=...` 行。`--quic-fec`/`--no-quic-fec` 与 `--quic-fec-*` 调优参数会覆盖本次运行的配置文件。不声明吞吐或抗检测优势。见 [QUIC-FEC/1](quic-fec.md)。

### HTTP/3 cover 配置

设置 `profile: http3Exit`，并让 `quicStream.bind` 与 `quicStream.port` 和某个 `listeners` 条目完全一致。该监听器随后在同一地址和端口上用 TCP 提供 HTTP/1.1 与 HTTP/2、用 UDP 提供 HTTP/3；此配置没有独立的 QUIC 监听器。

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

`http3Exit` 仅支持 TCP 出口。它拒绝 `udpExit` 与 `enableDatagrams`，也不能与 `--tls12-compatibility` 组合。此时 `check-config` 会报告 `profile: http3Exit`、监听器 HTTP 版本包含 `HTTP/3`，以及 QUIC `alpn=h3`。未实现 WebTransport、0-RTT 与 HTTP/3 数据报。请求处理细节见[协议与功能](protocols.md#http3-cover-配置)。

## Bearer 令牌

使用 `token` 命令针对同一存储目录管理令牌：

```text
TsubasaSharp.ServerHost token issue  --store <dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
TsubasaSharp.ServerHost token list   --store <dir>
TsubasaSharp.ServerHost token revoke --store <dir> --id <guid>
TsubasaSharp.ServerHost token rotate --store <dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

- `issue` 会打印凭据描述和一次性明文 bearer 令牌。丢失后只能签发新令牌或轮换旧令牌，无法从存储中恢复明文。
- `--output` 把新令牌写入一个新的受保护文件，而不是只打印出来。
- 存储在 `bearer-tokens.json` 中只保存摘要，不保存明文令牌。目录必须私有（Unix 模式 700；Windows 限制 ACL）。
- `rotate` 为 `--id` 指定的凭据生成替代令牌；`revoke` 禁用 `--id` 指定的凭据。
- 在客户端配置中通过 `credential` 引用令牌——例如环境变量，或 `--secret-file-root` 下仅所有者可访问的文件。不要把令牌直接粘贴进配置文档。

## 命令参考

| 命令 | 作用 |
| :--- | :--- |
| `check-config --config <file>` | 严格 schema 校验、证书预检、令牌存储存在性与配置检查。不绑定套接字。接受返回 0，拒绝返回 1。 |
| `serve --config <file>` | 在前台启动 cover 监听器和可选的 QUIC 出口。Ctrl+C 停止。 |
| `token issue\|list\|revoke\|rotate` | 管理配置存储中的 bearer 凭据。 |
| `--allow-external-certificate-files` | `manualPem` 与 `manualPfx` 证书和私钥文件的必需参数。 |
| `--secret-file-root <dir>` | 仅用于 `kind: "file"` 的密钥引用根目录；不适用于证书/私钥的 `{ "path": ... }` 文件引用。 |
| `--tls12-compatibility` | 仅 cover 的兼容开关；存在 `quicStream` 时被拒绝。 |
| `--quic-fec`、`--no-quic-fec` | 按次运行启用或禁用 QUIC-FEC/1 TCP 监听器配置；客户端也必须显式启用。 |
| `--quic-fec-block-k`、`--quic-fec-parity-r`、`--quic-fec-flow-window-bytes` 及其他 `--quic-fec-*` 参数 | 按次运行覆盖 `quicStream.fec` 调优（块/校验/符号上限、窗口、HARQ、直接重传与报告/刷新时序）。`--quic-fec-udp` 与 `--no-quic-fec-tcp` 失败关闭。完整列表与范围见 [QUIC-FEC/1](quic-fec.md)。 |
| `--ephemeral-ports-for-testing` | 仅用于测试。 |
| `--help` | 打印命令用法。 |

## 运行说明

- **端口：** LegacyV0 需要 cover 的 TCP 端口（例如 443）和独立的 `quicStream` UDP 端口（例如 8443）。`http3Exit` 在匹配的 cover 端口上同时服务两者。请在主机防火墙放行对应的 TCP 与 UDP 端口。
- **出口不做 DNS：** 客户端发送数值目标，服务端只授权并连接这些数值。需要域名解析时，由客户端通过自定义 DNS 配置完成。
- **默认仅前台，除非显式安装为服务：** 进程没有内置看门狗或守护进程模式，归档也不会安装服务。可选的 C# ServerHost `service install|uninstall|status` 命令支持 systemd、launchd 与 Windows 服务控制管理器（见 `service/README.md`；不附带 shell 或 PowerShell 辅助脚本）。Windows 启动器在 `serve` 之前接受 `--windows-service <name>` 与 `--windows-service-log <绝对路径文件>`；在服务控制管理器之外启动时以 `windows_service_unavailable` 失败关闭。服务器进程退出后，只有配置的服务管理器重启策略（或你的进程管理器）才会重启它。
- **失败关闭：** 没有匹配的允许规则，或证书/令牌存储配置无效时，服务器拒绝启动或拒绝流。没有开放中继或直连回退。
- **后续：** 配置[客户端](client.md)，查看[安全与信任](security.md)，或在[故障排查](troubleshooting.md)中查找错误原因。

---

[English](../en/server.md) | **简体中文** · [文档索引](index.md)
