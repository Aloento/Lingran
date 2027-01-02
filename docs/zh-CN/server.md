# 服务器配置与运行

**简体中文** | [English](../en/server.md) · [文档索引](index.md) · [快速开始](quick-start.md)

`Lingran.ServerHost` 是参考出口服务器。它始终提供 HTTPS **cover** 站点，并可提供 `quicStream` TCP 出口服务或原始 IP 的 QUIC-L3 出口（`l3`）。两段互斥；都不配置时服务器仅提供 cover。默认前台运行，不会自动安装服务，也没有签名安装器。可选的 C# `service install|uninstall|status` 命令管理 systemd、launchd 或 Windows SCM，另有显式启用的 macOS L3 LaunchDaemon 辅助功能（见[服务管理](#服务管理)与 [L3 宿主](l3-host.md)）。

参数与退出码见 [CLI 参考](cli.md)；原始 IP 路由见 [QUIC-L3 宿主显式启用](l3-host.md)。

## 配置文件规则

- UTF-8、`version: 1` JSON，至多 262,144 字节，嵌套深度 32。
- 未知字段、重复字段、大小写错误、注释、尾随逗号及整数位置的非整数值都会被拒绝。
- 每个路径都必须为绝对路径。Windows JSON 中反斜杠写成 `\\`。密钥只以引用出现，绝不在文档中写原值。
- 除非另有说明，校验是静态的。修改文件并重启后生效。失败会向 stderr 打印 `error: <code> [<json-path>]: <message>` 并以非零退出。

## 默认服务器示例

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
    "profile": "streamCore",
    "tcpFallback": true,
    "fastTcpRaw": {
      "port": 8444,
      "protocolProfile": "lossyWan",
      "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY"
    },
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\lingran\\example-tokens",
    "allow": [
      { "cidr": "203.0.113.10/32", "ports": [443] }
    ]
  }
}
```

省略 `profile` 时同样是 `streamCore`；在 `streamCore` 上省略或 null 的 `tcpFallback` 会启用回退。服务器随后在 UDP `bind:port` 绑定 StreamCore，并在同一 IP 与数值端口以相同证书、令牌存储和允许列表绑定 TLS-TCP。它还会在独立 TCP 端口（默认 `quicStream.port + 1`，这里为 8444）自动启用 `lossyWan` 的 FastTCP raw 监听器，前提是 `LINGRAN_FASTTCP_ADMISSION_KEY` 中的共享准入密钥与 raw 设备/权限可用。缺少密钥、设备或权限时，自动启用的 raw 监听器会记录清晰警告并被跳过，cover、StreamCore 与 TLS-TCP 仍会启动。客户端仍需要信任根。请把所有占位值替换为主机本地绝对路径与 RFC 5737/测试地址，并在两端设置相同准入密钥以启用 FastTCP raw。

## 顶层字段

| 字段 | 必需 | 规则 |
| :--- | :--- | :--- |
| `version` | 是 | 整数 `1`。 |
| `domains` | 是 | 1–32 个唯一小写 ASCII 主机名，每个至多 253 字符；客户端使用的公共主机名。 |
| `listeners` | 是 | 1–8 个 HTTPS cover 监听器。各有唯一 `id`、IP 字面量 `bind` 和 1–65535 的 `port`；两个监听器不得共享绑定地址与端口。允许 `0.0.0.0`。 |
| `certificate` | 是 | 证书来源；见[证书](#证书)。 |
| `cover` | 是 | 未认证 HTTPS 请求看到的内容；见 [cover 模式](#cover-模式)。 |
| `quicStream` | 否 | TCP 出口服务：StreamCore（默认，含 FastTCP raw 中间层与 TLS-TCP 回退）、直接 TLS-TCP 或显式 HTTP/3 cover。与 `l3` 互斥。 |
| `l3` | 否 | 原始 IP QUIC-L3 出口；与 `quicStream` 互斥。见 [L3 宿主](l3-host.md)。 |

## 证书

`certificate.kind` 选择一种形态：

| 类型 | 字段 | 说明 |
| :--- | :--- | :--- |
| `manualPem` | `certificate`、`privateKey`、可选 `privateKeyPassword` 密钥引用 | 实用 CLI 路径；`check-config` 与 `serve` 都需要 `--allow-external-certificate-files`。 |
| `manualPfx` | `file`、可选 `password` 密钥引用 | 同样的参数与权限检查。 |
| `selfSigned` | `acknowledgeRisk: true` | 每次启动生成新的临时证书；高风险，不适用于固定信任根的客户端。 |
| `acme` | 账户、目录、状态、挑战与续期字段 | 显式同意字段包含 `termsOfServiceAgreed: true`、`allowIssuance: true`、账户密钥引用、HTTPS `directoryUrl`、私有 `stateDirectory`、挑战与续期设置。公共 CA 签发与实时 DNS 验证需要你自行配置并验证；没有专用 ACME CLI。 |

文件引用是 `{ "path": "<absolute path>" }`，不会在 `--secret-file-root` 下解析。密钥引用是 `{ "kind": "environment|file", "name": "..." }`；密码字段总是使用它。CLI 解析 environment/file 并拒绝 `store`。对于文件密钥，`--secret-file-root <dir>` 下必须是仅属主文件且不超过 4096 字节。证书和密钥文件都必须仅属主可访问（Windows ACL 只允许当前用户、`SYSTEM`、`Administrators`；Unix 清除 group/other 位）。无效权限产生 `host.certificate_preflight_failed`。证书必须对客户端使用的主机名有效，带 SAN 与 `serverAuth` EKU。`check-config` 打印链信任状态；若主机 OS 不信任会警告。警告不阻止启动，但浏览器与探针可能拒绝该证书。

## cover 模式

| `cover.mode` | 对应对象 | 字段 |
| :--- | :--- | :--- |
| `welcome` | `welcome` | 可选 `brandName`、`tagline`、`description`、`contactEmail`、`language`。 |
| `static` | `static` | `rootDirectory`：静态文件绝对目录。 |
| `mirror` | `mirror` | `upstreamUrl`：不带 userinfo、query 或 fragment 的 HTTPS URL，且不是私有或回环字面量。 |

只允许与 `mode` 对应的对象。每个 `listeners` 条目都通过 HTTPS 提供 cover。cover 请求上缺失/无效的 bearer 令牌按普通 cover 流量处理；`http3Exit` 下 HTTP/3 请求也如此。

## quicStream 字段

| 字段 | 默认/范围 | 用途 |
| :--- | :--- | :--- |
| `bind` | 必需 IP 字面量 | StreamCore UDP 监听器、TLS-TCP 监听器、自动启用的 FastTCP raw 监听器或 HTTP/3 cover 监听器地址。 |
| `port` | 必需 1–65535 | StreamCore 的 UDP 端口；默认回退启用时也是 TLS-TCP 的 TCP 端口。`tlsTcp` 的 TCP 端口；`http3Exit` 必须匹配一个 cover 监听器的绑定地址与端口。FastTCP raw 默认使用 `port + 1`，且必须绑定不同端口。 |
| `tokenStoreDirectory` | 必需的绝对已存在目录 | 保存 `bearer-tokens.json`；`check-config`/`serve` 前必须存在（权限允许时 `token issue` 会创建）。 |
| `allow` | 必需 1–32 条规则 | 数值 TCP 允许列表：`{ "cidr": "<canonical numeric CIDR>", "ports": [1..64 distinct ports] }`；拒绝 `/0`，默认拒绝，不接受通配符或主机名。 |
| `profile` | `streamCore` | `streamCore`、`tlsTcp` 或 `http3Exit`；已移除/未知值校验失败。 |
| `tlsBackend` | `auto` | `auto`、`platform` 或 `portable`；仅对 `streamCore` 合法。`platform` 在没有 TLS 1.3 时失败关闭；`portable` 强制带显式信任根的纯 C# TLS 1.3。 |
| `tcpFallback` | 在 `streamCore` 上 `true` | 省略/null 表示 `true`；`false` 禁用 TLS-TCP 回退。仅对 `streamCore` 合法。 |
| `fastTcpRaw` | 在 `streamCore` 上按推导默认启用 | 可选 raw FastTCP 中间层。省略或 `enabled` 不为 false 时自动启用独立 raw TCP 监听器；`enabled: false` 显式关闭；`enabled: true` 会让缺少前置条件成为校验或启动错误。字段说明见下。 |
| `tlsTcpFlowWindowBytes` | 4194304（4 MiB） | 4096–16777216 字节；`tlsTcp` 或 StreamCore 回退的每流 TLS-TCP credit。有效流数 × 窗口必须不超过 `receiveWindowBudgetBytes`。 |
| `receiveWindowBudgetBytes` | 268435456（256 MiB） | 至少 64 MiB；限制 TLS-TCP 流 credit/并发。 |
| `maxConcurrentSessions` | 4 | 1–32。 |
| `maxConcurrentFlowsPerConnection` | 64 | 1–256。 |
| `maxConcurrentFlows` | 64 | 1–4096；`streamCore` 为 1–1024。 |

在默认 `streamCore` 配置下，raw 监听器默认使用 `port: quicStream.port + 1`（8443 → 8444），可用 `fastTcpRaw.port` 覆盖；它必须不同于 `quicStream.port`、cover 监听器与其他监听器。`protocolProfile` 默认 `lossyWan`（BBR、100 Mbps 初始 pacing 与已验证的弱网调优）；显式 `default` 选择原始调优，且必须与客户端一致。`admissionKeyEnv` 默认 `LINGRAN_FASTTCP_ADMISSION_KEY`，在 `check-config`/`serve` 时读取；密钥值绝不存储或记录。`linuxTunInterface` 自动检测已有 Linux TUN 接口（需要 CAP_NET_ADMIN 或 root）；`winDivertDllPath` 自动在应用旁发现随包的 WinDivert 2.2.2 x64 DLL 与驱动；`winDivertFilter` 默认使用窄 raw 端口过滤器。`validateOfficialWinDivertSupply` 默认 true，`mtuBytes` 默认 1500，`enableTcpTimestamps` 默认 false。服务器使用现有 `tokenStoreDirectory` 与每次启动生成的临时授权在配置的真实 cover 监听器上挂载 FastTCP bootstrap 端点；不分发 raw 密钥文件。自动启用的监听器缺少前置条件时会记录警告，cover、StreamCore 与 TLS-TCP 仍启动。显式 `enabled: true` 与显式 raw CLI 参数（`--fasttcp-raw-*`）保持严格，缺少前置条件时校验或启动失败。客户端用 `fastTcpFallback: false` 跳过中间层；服务端用 `fastTcpRaw.enabled: false` 关闭 raw 监听器。

不支持的字段会被配置校验拒绝；DATAGRAM 与 FEC 开关不属于当前 schema。`http3Exit` 的 cover Kestrel 监听器拥有 QUIC 传输参数；省略 `congestionControl` 解析为 `cubic`，冲突的 QUIC 传输调优会导致校验失败。

## 配置

**StreamCore、FastTCP raw 与 TLS-TCP 回退（默认）。** 共享 UDP 监听器按远端端点与会话 ID 严格解复用。每条准入流映射到一个 StreamCore 会话，由 TLS 1.3 保护（标准 ALPN `h3`、TLS 内 StreamCore 准入、cover 证书），随后复用已有 TcpExit open 头、数值允许列表与连接器。StreamCore 上没有流 mux。原生 UDP 关联使用独立的 TLS 1.3 + StreamCore admission 认证控制会话，并在共享 UDP 监听器上直接承载无序原生数据报，适用相同的数值允许列表；仅当 StreamCore 是活跃载体时提供 UDP ASSOCIATE。启用回退时服务器在同一绑定 IP 与数值端口启动 TLS-TCP 监听器。自动启用的 FastTCP raw 监听器绑定独立 raw TCP 端口（默认 `quicStream.port + 1`），使用同一 cover 证书做 TLS 1.3、raw FastTCP record-look 与 StreamCore admission 准入，从 `LINGRAN_FASTTCP_ADMISSION_KEY` 读取共享准入密钥，并使用现有 cover/令牌存储提供 bootstrap 令牌。如果其密钥、设备或权限不可用，会警告跳过并正常启动下方层级；显式 `fastTcpRaw.enabled: true` 与显式 raw CLI 参数则会失败关闭。客户端执行真实 UDP 就绪探测，并在 UDP 失败或失联时以有界退避/熔断器把新流切到 TLS-TCP；已有流不迁移。`tcpFallback=false` 禁用 TLS-TCP 监听器。TLS 1.3 为强制项；Windows 10 Schannel 不支持，因此 `auto`/`portable` 在那里选择纯 C# 后端。`check-config` 打印所选载体/TLS 后端但不绑定端口，并报告自动启用的 raw 监听器（若将被跳过则给出警告）。服务器默认 `fate` 速率控制；`--streamcore-rate-control fate|brutal|bbr` 与 `--streamcore-rate-mbps`（仅 Brutal）可按次覆盖，其他配置拒绝。

**直接 TLS-TCP（`tlsTcp`）。** 在 `bind:port` 启动一个真实 TCP 监听器，使用 cover 证书做 TLS 1.3（标准 HTTPS ALPN `h2`），在 TLS 内做 StreamCore 准入，然后承载按 credit 窗口复用的 TCP 流（默认每流 4 MiB）。拒绝仅适用于其他配置的选项，包括 QUIC 专用调优、look 配置、HTTP/3 共绑与 `tcpFallback`。见[协议与模式](protocols.md)。

**HTTP/3 cover（`http3Exit`）。** 把 `bind`/`port` 设成与一个 `listeners` 条目相同；该监听器在 TCP 提供 HTTP/1.1+HTTP/2，在 UDP 提供 HTTP/3。仅 TCP 出口；无 WebTransport、0-RTT 或 HTTP/3 数据报；不得与 `--tls12-compatibility` 或已移除的 UDP/FEC 设置组合。见[协议与模式](protocols.md)。

## 允许列表

出口只连接匹配对应传输与端口允许规则的数值目标；TCP 与 UDP 独立授权，尽管当前配置只提供 TCP 出口。出口路径不做 DNS 解析。无规则匹配即拒绝流。允许列表从不接受主机名或通配符；文档与配置使用 example/test/RFC 5737 值。

## Bearer 令牌

令牌通过 `token` 针对同一存储目录管理：

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

- `--store` 必须为绝对路径。权限允许时 `issue` 创建缺失目录；`list`、`revoke` 与 `rotate` 需要已存在存储。
- `issue` 打印一次描述符与明文 bearer 令牌。明文不能从存储恢复；丢失后只能签发新令牌或轮换。
- `--output` 把新令牌写入新的受保护文件，而不仅打印。
- 存储只在 `bearer-tokens.json` 保存 SHA-256 摘要，不保存明文。目录必须私有（Unix 模式 700；Windows 受限 ACL）。
- `rotate --id` 替换该凭据的令牌；`revoke` 禁用它。客户端配置中通过 `credential` 引用令牌（环境或仅属主密钥文件），绝不粘贴到配置。

## 命令参考

| 命令 | 作用 |
| :--- | :--- |
| `check-config --config <file> [options]` | 严格的 schema/证书/令牌存储/配置校验；不绑定套接字。接受返回 0，拒绝返回 1。 |
| `serve --config <file> [options]` | 前台启动 cover 监听器与可选出口；Ctrl+C 停止。 |
| `service install\|uninstall\|status [options]` | 可选 C# 服务管理（systemd、launchd、Windows SCM）；`--dry-run` 渲染预览。见[服务管理](#服务管理)。 |
| `token issue\|list\|revoke\|rotate --store <absolute-dir>` | 管理 bearer 凭据。 |
| `--allow-external-certificate-files` | `manualPem`/`manualPfx` 材料必需。 |
| `--secret-file-root <dir>` | 仅用于 `kind: "file"` 密钥引用；不用于证书/密钥路径引用。 |
| `--tls12-compatibility` | 仅 cover 的兼容开关；对 `quicStream` 或 `l3` 拒绝。 |
| `--streamcore-rate-control`、`--streamcore-rate-mbps` | 按次 StreamCore 速率控制模式与 Brutal 速率；其他配置拒绝。 |
| `--streamcore-udp-offload` | 在共享 StreamCore UDP 监听器上显式启用 Linux `UDP_SEGMENT`（GSO）与 `UDP_GRO`；默认关闭，不支持的内核回退。 |
| `--ephemeral-ports-for-testing` | 仅测试。 |
| `--help` | 打印命令用法。 |

## 运行说明

- **端口：** 默认 StreamCore 加 FastTCP raw 与 TLS-TCP 回退需要 cover TCP 端口（例如 443）、`quicStream` 的 UDP+TCP 端口（例如 8443）以及 FastTCP raw TCP 端口（例如 8444）；主机防火墙需放行 TCP 443、UDP 8443、TCP 8443 与 TCP 8444。若准入密钥或 raw 设备不可用，raw 监听器会被跳过，服务仍使用 443/8443。`http3Exit` 在匹配的 cover 端口上同时提供 cover 与出口；`tlsTcp` 出口只需要 TCP。
- **无出口 DNS：** 客户端发送数值目标；服务器授权并连接这些数值。需要名称解析时在客户端通过自定义 DNS 完成。
- **默认前台：** 解压归档不会安装服务。可选 C# 服务命令见[服务管理](#服务管理)；Windows 在 `serve` 前接受 `--windows-service <name>` 与 `--windows-service-log <absolute file>`，在 SCM 之外以 `windows_service_unavailable` 失败关闭。只有配置的服务管理器或监督器会重启进程。macOS L3 LaunchDaemon 辅助功能不是通用服务管理器或签名安装器。
- **失败关闭：** 缺少或拒绝允许规则、无效证书或令牌存储会拒绝启动或流。没有开放中继或直连回退。见[安全与信任](security.md)与[故障排查](troubleshooting.md)。


## 服务管理

`ServerHost service install|uninstall|status` 通过显式参数向量调用操作系统服务管理器；解压时不会安装任何东西，`smoke.py` 只检查服务命令帮助。该命令原地引用解压归档与配置：服务安装期间不要改变它们的绝对路径。它不创建用户、组、配置、证书、令牌或防火墙规则。`--dry-run` 打印渲染后的 unit、plist 或 Windows 注册预览后退出，不修改主机。卸载失败关闭：如果停止/卸载失败或回读显示服务仍在运行，定义会被保留且命令返回非零。

### Linux（systemd）

```sh
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server --dry-run
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server
sudo ./server/Lingran.ServerHost service status --name lingran-server
sudo ./server/Lingran.ServerHost service uninstall --name lingran-server
```

默认：unit 为 `/etc/systemd/system/<name>.service`，名称为 `lingran-server`，用户与组为 `root`。安装以原子方式写入 unit（模式 0644）、回读、运行 `systemctl daemon-reload`，然后重启已活动的 unit，或启用并启动未活动的 unit，并验证其处于活动状态。unit 传入 `--allow-external-certificate-files`，失败 5 秒后重启，并发送 `SIGINT` 以便优雅关闭；日志进入 systemd journal（`journalctl -u <name>.service`）。`--user <user>` 与 `--group <group>` 选择专用账户，需要你先创建该账户并授予配置文件、PKI 与令牌存储的访问权限。卸载会禁用并停止 unit、验证其不活动、移除 unit 并重载 systemd；缺失的 unit 会被报告且不修改主机。

### macOS（launchd）

```sh
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server --dry-run
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server
sudo ./server/Lingran.ServerHost service status --name lingran-server
sudo ./server/Lingran.ServerHost service uninstall --name lingran-server
```

默认：plist 为 `/Library/LaunchDaemons/<label>.plist`，标签为 `lingran-server`，用户为 `root`；`--group` 可选。安装以原子方式写入 plist（模式 0644）、校验回读、设置 `root:wheel` 属主、用 `plutil -lint` 校验，在替换 plist 前先 bootout 已加载的任务，然后 bootstrap、enable 并验证加载状态。守护进程在加载时启动，非成功退出时保持存活，并把日志写入 `/var/log/<label>.out.log` 与 `/var/log/<label>.err.log`。移动归档后需要重新运行安装；已加载的任务会被卸载、重写并重新加载。

### Windows（服务控制管理器）

```text
.\server\Lingran.ServerHost.exe service install --config C:\ProgramData\Lingran\server.json --name lingran-server --dry-run
.\server\Lingran.ServerHost.exe service install --config C:\ProgramData\Lingran\server.json --name lingran-server
.\server\Lingran.ServerHost.exe service status --name lingran-server
.\server\Lingran.ServerHost.exe service uninstall --name lingran-server
```

默认：服务名 `lingran-server`，日志文件 `%ProgramData%\Lingran\logs\server-service.log`，自动启动，`LocalSystem`，失败恢复在 5、10、30 秒后重启。`--no-start` 只注册不启动；`--log <absolute file>` 更改日志路径。安装拒绝已存在的服务，依次运行 `sc.exe create`、`sc.exe failure` 与（除非 `--no-start`）`sc.exe start`，并通过 `START_PENDING` 轮询到 `RUNNING`。卸载会先确认停止状态与不存在，再停止并删除服务。安装与卸载需要管理员权限。启动器模式在 `serve` 之前接受 `--windows-service <name>` 与 `--windows-service-log <absolute file>`，报告 SCM 状态，将停止/关闭映射到宿主取消，并在 SCM 之外以 `windows_service_unavailable` 失败关闭。

macOS L3 LaunchDaemon 辅助命令（`service render|install|status|uninstall`，带 `--label`、`--allow-external-certificate-files`、`--secret-file-root` 与仅 render 的 `--server-executable`）独立于上述服务管理；见 [L3 宿主](l3-host.md)。

---

**简体中文** | [English](../en/server.md) · [文档索引](index.md)
