# 服务端

**简体中文** | [English](../en/server.md) · [项目 README](../../README.zh-CN.md)

Tsubasa-Sharp 的服务端是**统一服务端**：`serve` 在一个监听器、一套密钥环和一次认证会话上，同时提供 raw-IP Layer 3 网关与上游流中继。`setup server` 生成当前版本 6 的严格服务端配置；`serve` 还接受版本 4、5 迁移输入（版本 5、6 要求 `listen.portEnd`，版本 4 没有该字段）。`relay` 是独立中继命令，`serve` 是发布用的统一服务端。默认的 `userspace` 网关不创建 TUN 设备，不修改主机路由、DNS 或防火墙，也不执行任意本机命令；Linux 下 `serve` 默认管理自己的 nftables 反洪水表（见下文）。可选的 Linux `kernel`/`auto` 后端才创建专用 TUN，并以带 journal 的事务配置转发、专用路由/规则、nftables NAT 与范围受限的 iptables FORWARD 兼容规则（见 [Linux 内核网关](kernel-gateway.md)）。

## 运行方式

| 方式 | 适用平台 | 说明 |
| --- | --- | --- |
| `setup server` + 前台 `serve` | 全部服务端构建 | 先写配置并打印秘密分享材料，再在前台或终端运行；便于验证。 |
| Windows 服务 | Windows x64/arm64 | 服务端安装器注册自动启动的 Windows 服务；服务进程运行 `serve --windows-service --config PATH`。 |
| systemd 单元 | Linux x64/arm64 | 服务端安装器准备加固的 systemd 单元；单元带 `CAP_NET_BIND_SERVICE`、`CAP_NET_RAW`、`CAP_NET_ADMIN` 与 `AF_NETLINK` 等能力。 |
| 当前用户 CLI | macOS arm64 | macOS 安装脚本安装 CLI 与起始配置，打印前台 `serve` 命令；不注册 launchd。 |

前台 `serve` 以控制台身份运行通常不需要管理员权限，除非绑定特权端口（如 Linux 的 1024 以下端口）或需要 fake-TCP 原始捕获；需要 fake-TCP 载体时，Linux 需要原始套接字能力，Windows x64 需要管理员运行 WinDivert。安装系统服务需要管理员/root。

## 生成配置

```text
tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT] [--name NAME]
    [--transport udp|faketcp|auto] [--streams on|off] [--firewall on|off]
    [--peer NAME:CIDR[,CIDR...]] [--config PATH] [--uri-file PATH] [--qr-png PATH]
    [--force] [--json]
```

- `--host` 是写入分享 URI 的对外主机名或地址。省略时选择可用的非回环 IPv4；只得到回环地址时仍使用 `127.0.0.1` 并警告。`--listen` 接受 IP 字面量、`*`（默认，双栈）或 `localhost`；`--port` 必填。
- 默认值：名称 `latest-v1`、`transport=udp`、`streams on`、`firewall on`、FEC 生成数/修复数 `16/2`、`harq=true`、`reorder=true`、没有外层混淆（由 `serve` 自动识别）。网关默认监听/转发 IPv4 与 IPv6 TCP/UDP、终止 DNS、应答本地 ICMP echo，`maxSessions=64`、`maxDeclaredPrefixesPerClient=8`、`clientToClient=false`、`enableIpv6=true`。
- 每个共享配置生成一个随机口令。`--peer NAME:CIDR[,CIDR...]` 可重复，生成**命名对端**：每个对端有独立随机口令，且只允许声明的客户端地址前缀。名字必须是 1–64 个 ASCII 字母、数字、`_` 或 `-`，且唯一；前缀必须是对端的 `/32` 或 `/128` 主机地址，位于 `gateway.clientNetworks` 内且互不重叠。使用命名对端时不会写共享口令，每个对端各得一份 URI/二维码。
- 文本模式打印含明文口令的分享 URI 与终端二维码。`--uri-file PATH` 只把秘密 URI 写入仅属主可读的文件（并抑制终端 URI/二维码）；`--qr-png PATH` 写秘密 PNG；多个命名对端时这两个路径都必须包含 `{name}` 占位符。配置文件、URI 文件与二维码文件不能是同一个路径。URI 超过 2331 个 UTF-8 字节会在写入前失败。
- `--json` 永不包含秘密：`shareUri=null`、`containsSecret=false`、`configContainsSecret=true`、`terminalQr=false`，每个 peer 只有名称、允许前缀与文件路径等非秘密字段（`shareUri=null`、`uriFile`、`qrPng`、`qrPngContainsSecret`）。它适合自动化；要取得 URI 请用文本模式或 `--uri-file`。
- `--force` 才会覆盖已存在的配置/输出文件。写入是原子且仅属主可读的（在平台支持时）。`setup server` 不安装也不启动服务，不修改防火墙。
- `--firewall on|off` 写入可选的 `firewall` 布尔值，默认 `on`（`true`）：Linux `serve` 为监听端口安装并清理自己的带标记 nftables 反洪水表。`off` 记录 `false`，`serve` 不做任何防火墙更改。`setup server` 本身始终不修改防火墙。

### 服务端没有预设

v0.7.0 的服务端始终要求混合后量子会话（CapPq，X25519 + ML-KEM-768）；外层形式由 `serve` 按每个共享/命名凭据自动识别。客户端档案的 `recommended` / `upstream-compatible` 只是**客户端**起始设置，与服务端 `serve` 的配置无关。

## 启动与配置文件

```text
tsubasa-sharp serve --config PATH [--state-file PATH] [--windows-service] [--control ADDRESS] [--cc on|off] [--firewall on|off] [--check]
  [--mesh DIR] [--self-update-* OPTIONS]
  [--tail-repair on|off] [--max-rate RATE] [--workers 1] [--gateway userspace|kernel|auto]
```

`serve` 读取严格校验的 `tsubasa-sharp.server.config` 版本 **6**（`setup server` 写 6），`mode="server"`。未知、重复、缺失或超范围的字段会被拒绝，错误不会回显配置内容。核心字段：

共享调优的只读机器可读目录由 `tsubasa-sharp settings describe --json` 提供，它列出键、范围、默认值、作用域与存储方式，与下文的 serve 控制 API 设置目录不同。

- `transport`：`udp`、`faketcp` 或 `auto`；`auto` 在同一数值端口同时启用 UDP 与 fake-TCP。`streams`（必填布尔）：是否在 Layer 3 网关之外提供上游流中继。`firewall`（可选布尔，默认 `true`）：Linux 下是否为监听端口安装并清理自己的 nftables 反洪水表。
- `listen`、`advertise`、`name`、`password`（共享口令，可为 null）、`peers`（每项 `name`、`password`、`allowedClientPrefixes`）。
- `fecGeneration`（1..256）、`fecRepairs`（≤64）、`harq`（要求正修复数）、`reorder`。这些是 Transport 外层设置。
- `gateway`：`allowedNetworks`（允许的目的网段）、`clientNetworks`（客户端可声明源地址的范围）、`localAddresses`（网关应答 ICMP echo 的地址）、`dnsUpstream`（1..8 个单播解析器）、`maxPacketBytes`、`maxSessions`（0 不限）、`maxDeclaredPrefixesPerClient`（1..8）、`enableIpv6`、`clientToClient`。

文件位置与完整校验规则见[配置](configuration.md#服务端配置)。严格配置可以用 `setup server` 生成后手工编辑；有既有配置时避免直接丢给 `setup server` 覆盖。

### 监听器识别什么

- **UDP 监听器**自动识别：明文协议报文、按共享或命名凭据派生的 PSK 外层混淆（随机 5 字节前缀或 TLS 记录形状）、QUIC Look 握手（包括命名密钥选择）。
- **fake-TCP 监听器**自动识别：明文签名的 Transport 载体，以及每个共享/命名密钥的 TLS 记录 Look。混淆只支持 UDP。
- 所有会话仍要求 CapPq；未通过认证或形状不匹配的报文不会建立会话。Look 会话还会协商 CapBack `0x1000`，并在支持时使用 CapTwoKeys 为后续接触派生独立共享密钥：29 秒无应用活动后休息，新的 Back 流恢复同一会话。Look 宣告 CapAnyCut `0x100000`，其中 TLS 记录 Look 按 TCP 序列顺序重组按对端 MSS 任意切分的回复；未协商该位的对端仍收到完整首个 1400 字节前缀，QUIC Look 不使用该分段。默认会话提供 CapProbed；FEC 提供 CapAlong；流会话还提供 CapStream、Cap310、CapDatagramPacket（普通外层数据报或流 DATAGRAM 回退）与 CapWaits。

`streams=true` 时，同一监听器也接受上游流：可靠 TCP 流，以及以 `udp:` 为目标的数据报流。目标域名只在服务端解析，客户端不解析目标。静默会话会保留且可由 `tuning.restRetentionSeconds`、`restOnCarrierLoss` 与 `maxRetainedSessions` 控制；CapWaits 还允许双方在空闲后以相同密钥和流等待，直到保留期或优雅关闭。`streams=false` 时只提供 raw-IP Layer 3 网关。

### Layer 3 网关

默认的 `userspace` 后端接收客户端通过 raw-IP Transport 发来的完整 IPv4/IPv6 数据包：转发 `allowedNetworks` 内的 TCP 与 UDP，终止本地 TCP/UDP NAT，使用 `dnsUpstream` 终止本地 DNS，应答 `localAddresses` 的 ICMP echo，并向已认证客户端声明的源前缀回包。`gateway.mode` 与 `serve --gateway userspace|kernel|auto` 可选择后端；Linux 内核后端经真实 TUN 和内核转发处理任意 IPv4/IPv6 协议（含非 TCP/UDP 协议与 ICMP 错误），启用转发 sysctl、专用路由/规则、nftables NAT/masquerade 和可选 IPv4 UDP full-cone，并报告能力/回退原因。显式 `kernel` 在非 Linux 或特权设置失败时阻止启动；`auto` 在能力缺失时明确回退。内核后端的事务、journal 崩溃恢复与清理细节见 [Linux 内核网关](kernel-gateway.md)。`enableIpv6=false` 拒绝 IPv6；`clientToClient=true` 才允许客户端之间的数据包转发（默认 false）。`--address`/`--ipv6-address` 等是客户端 TUN 侧的地址设置，不是网关的 `clientNetworks`。

### 可选拥塞控制

`--cc on|off` 可选地启用上游风格数据路径拥塞控制与整形器，**默认关闭**。它覆盖排队应用数据报：队列最多 256 个数据报或 1 MiB，等待超过 50 ms 即丢弃；可靠流绕过 pacer。它不在版本 6 配置文件中，只作为启动参数，修改后需要重启；要与客户端同时开启。它不构成实测性能对等声明。

`--tail-repair on|off` 覆盖本次启动的 `tuning.tailRepairEnabled`，控制流 FEC 的尾部修复，默认开启；`socks5`、`http` 与 `relay` 也接受同一选项，客户端档案可保存 `tuning.tailRepairEnabled`。

`--max-rate RATE` 为所有客户端共享的服务端 STREAM UDP 出站总带宽上限。RATE 以 bit/s 为单位，可带十进制 `K`/`M`/`G`/`T` 后缀（1000 的幂），必须换算为 1–1,000,000,000,000 的整数；`off` 在本次运行取消已配置的上限。每个数据报按其完整 wire 字节数（含 Look 或混淆外框）再加 IPv4/IPv6 与 UDP 头计入预算。同一会话的下一个 STREAM 数据报要等前一个的配额时间结束；有数据的会话按每个数据报轮流出队。未发出的数据报进入有界的每会话与全局队列，满了即丢弃。`--max-rate` 覆盖 `tuning.maxRateBitsPerSecond`；两者都未设置时不启用队列与整形。覆盖率支持 prepared stream datagram 的 UDP 载体（包括网关 UDP 前端）；raw-IP、握手/控制流量以及 fake-TCP 等通用载体不受此上限约束。`GET /v1/status` 的文本扩展与 JSON 都提供 `streamShaper` 计数（排队包/会话、入队与已发包/字节、队列丢弃）。

`--workers N` 只接受 `1`。本版本不启用 SO_REUSEPORT 并行接收：单 UDP 套接字承载共享会话、握手以及每会话重放/nonce 顺序状态，拆到多个套接字会破坏这些保证。其他值会在绑定套接字前以 `E_SERVE_WORKERS_UNSUPPORTED` 被拒绝。

### Linux nftables 反洪水保护

Linux 下，`serve` 在运行期间安装一个 nftables 表 `inet tsubasa_<listenPort>`（例如 `tsubasa_443`）。它需要有效的 `CAP_NET_ADMIN` 以及 `PATH` 上的 `nft`；打包的 systemd 单元提供该能力。缺少 `nft`/能力或 nft 拒绝安装时，`serve` 将原因写入 `serve.log` 并继续无此保护地运行。可选配置布尔值 `firewall` 省略时为 `true`；`firewall: false` 禁用管理，`serve --firewall on|off` 对本次运行覆盖配置。非 Linux 不做更改；`setup server` 本身始终不修改防火墙。

带标记的表只有一个 input 基础链，优先级 `-10`、策略 accept，且仅匹配发往监听端口的 TCP/UDP 流量；它不会 flush 或修改其他表或规则。默认限制针对新流：单个源地址（IPv6 为 `/64`）可为 1000 包/秒、突发 2000 包；所有新流合计为 10000 包/秒、突发 10000 包，超出即丢弃。已建立/关联的 conntrack 报文以及已认证会话的主远端地址被豁免。信任条目 1 小时后过期，只要有活动会话使用该地址就会刷新；此豁免为尽力而为，不跟随客户端漫游，也不覆盖其他端口。主机防火墙重载移除该表后约 1 秒内重建；正常关闭时删除。同名但缺少 `tsubasa-sharp-flood-v1` 归属注释的表视为外部的，不会改动。该反洪水表不是通用主机防火墙；在主机防火墙中放行服务端口仍由运维负责。

## 控制 API 与状态

`--control ADDRESS` 接受仅回环的 HTTP 地址（如 `127.0.0.1:9090`）或 `unix:PATH`；实际绑定地址写入状态目录旁的 `serve.log`。它不会包含口令或派生密钥。可用端点：

| 方法与路径 | 内容 |
| --- | --- |
| `GET /v1/users` | 每个客户端的活动会话与 raw-IP 字节计数。 |
| `GET /v1/flows` | 网关流表。当前网关不登记上游流中继的逐流记录。 |
| `GET /v1/status` | 网关计数、运行时长与实测遥测。 |
| `GET /v1/about` | 产品版本、构建、协议、UTC 启动时间与运行时长 `uptime_ms`。 |
| `GET /v1/logs?after=SEQ[&wait=...]` | 读取有界脱敏内存日志环，可长轮询等待新行。 |
| `GET /v1/settings` | 服务端控制设置目录：值、默认值、含义、来源与重载语义。 |
| `POST /v1/settings` | 校验并应用设置 JSON 对象；只有 `name` 可在线应用，其他改动返回 409 `restart_required`。 |
| `POST /v1/reload` | 重新读取配置中的名称、口令与对端变更：未变化客户端保留会话与计数，变化或被移除者失去会话；其他设置需重启。POSIX 下即使没有 `--control`，`SIGHUP` 也执行同类在线重载。 |
| `GET /v1/mesh` | 仅在同时提供 `--mesh DIR` 与 `--control` 时存在：实时 Mesh 状态、签名映射交换与撤销，不含秘密。 |
| `GET /v1/update` | 启用自更新宿主后：持久化更新/试验状态与期限，不含确认令牌。 |
| `POST /v1/update/trigger` | 下载、校验并暂存签名候选；返回一次性确认票据，响应后停止服务以便服务管理器重启。 |
| `POST /v1/update/keep` | 以 `{generation, confirmationToken}` 确认运行中的试验。 |
| `POST /v1/update/rollback` | 恢复上一二进制，响应后停止服务以便服务管理器重启。 |

`GET /v1/about` 返回 `program`、`version`、`build`、`protocol` 及 UTC `started_at` 与 `uptime_ms`。

`GET /v1/logs?after=SEQ[&wait[=DURATION]]` 读取 serve 的有界内存诊断日志环。序号单调递增；环保留最近 1000 行、每行最多 4096 字符，换行规范化为空格，并对口令、已配置秘密及常见秘密语法脱敏。`after` 超过最新序号时从仍保留的最旧一行重新开始，等于最新序号时不返回旧行。`wait` 不带值（或 `wait=true`）等待 15 秒，纯数字为毫秒，也可带 `ms`/`s` 后缀，上限 30 秒。有新行到达或等待超时时均返回 HTTP 200 与 `last`、`lines`（每项 `{n, text}`）。此环独立于文件 `serve.log`，重启即丢失。

`GET /v1/settings` 返回服务端控制设置目录，每项含 `name`、`value`、`default`、`meaning`、`source`（`config` 或 `command-line`）与 `reload`（`live` 或 `restart`），覆盖名称、transport/streams、监听/广告、FEC/HARQ/reorder、网关限制与控制选项；口令与对端有意省略，轮换仍用 `/v1/reload`。该控制目录与 `tsubasa-sharp settings describe --json` 的共享调优目录不同。`POST /v1/settings` 接受“设置名 → JSON 值”的对象，按严格配置做类型与范围校验，拒绝未知名称；值为 `null` 时在存在公开默认值时恢复默认。只有服务端 `name` 可在线生效：原子写回配置并走重载路径。任何改变非在线设置的请求都返回 HTTP 409、`code: "restart_required"`、`restart_required: true` 与涉及的 `fields`，且不修改任何值（不部分应用）；无效输入返回 HTTP 400 与 `{error, code, ...}`。其他设置不会被误报为可热重载。

控制监听绑定失败会以 `E_SERVE_CONTROL_FAILED` 终止服务端。`--state-file PATH` 指定状态文件（平台默认由 `status` 使用同一路径）并写 schema 为 `tsubasa-sharp.service-state` v1 的心跳：所有监听器绑定成功后才写 `running`，含 PID、进程启动时间与 `health=unknown`，每 5 秒刷新；退出或失败时替换为 `stopped`。状态写入失败会停止网关。诊断日志 `serve.log` 与状态文件放在一起，不记录口令或分享 URI。

`tsubasa-sharp status [--json] [--state-file PATH]` 只读取状态文件：`running` 是新鲜的心跳，`unknown` 是过期、PID 不匹配或不可用的记录，不等于连通性检查。

### 启动前检查（`--check`）

`serve --config PATH --check [--control ADDRESS] [--state-file PATH]` 执行与正式启动相同的严格配置加载、凭据派生、载体平台探测以及网关/控制监听绑定并立即释放，但不提供流量服务。检查按顺序为 `config`、`credentials`、`platform`、`bind`、`control`；首个失败后的检查标为 `[skip]` 且不执行。输出 `preflight: PASS` 或 `preflight: FAIL`，随后每项一行 `[pass]`、`[fail]`（带稳定错误码）或 `[skip]`；可启动返回 0，任一检查失败返回 1，用法错误返回 2。预检不写状态或日志文件，不留下监听、路由或防火墙改动，不能与 `--windows-service` 同用；`--check` 不加载也不校验 `--mesh` 状态，正式启动时以 `E_MESH_LIVE_LOAD_FAILED` 报告此类错误。探测结束后监听器已释放，因此 PASS 不预留端口。平台前置条件失败使用 `E_SERVE_PLATFORM_UNSUPPORTED`，网关绑定失败 `E_SERVE_LISTEN_FAILED`，控制绑定失败 `E_SERVE_CONTROL_FAILED`。

## 安装为服务

发布包中的安装器校验 `SHA256SUMS` 后注册服务。Windows：在已提升权限的 PowerShell 运行 `install-server-en.ps1`（或下载后运行 `install-server-zh-CN.ps1`），注册自动启动的 Windows 服务；服务以 `serve --windows-service --config PATH` 在 SCM 下运行。Linux：`install-server-en.sh` / `install-server-zh-CN.sh` 准备 systemd 单元，默认以服务配置运行并保持 hardening。macOS：`install-server.zsh` 只安装当前用户 CLI 与起始配置并打印前台 `serve` 命令，不创建守护进程，也没有管理员级系统服务安装。

安装后修改配置、重新加载（仅名称、口令/对端可热重载）或重启服务前，先确认新的版本 6 JSON 仍然严格合法。服务状态文件可被 `status` 读取；`--control` 的重载不是任意配置热更新。

## Mesh 控制宿主

`serve --mesh DIR` 按需启用实时 Mesh 运行时，读取离线 `mesh` 命令创建的仅属主可读状态：`owner.pub`、`owner.token`、`node.seed`、`map.bin` 及可选 `shares.bin`。实时模式默认关闭。目录缺失或状态无效会在监听器绑定前以 `E_MESH_LIVE_LOAD_FAILED` 失败；`--check` 不校验 Mesh 状态。同时提供 `--control` 时，`GET /v1/mesh` 以 `tsubasa-sharp.mesh.live-status` v1 提供签名映射交换与撤销状态，不含秘密。撤销会收回 Mesh 凭据并关闭 Mesh 会话。

实时功能仅在服务端宿主提供。Tsubasa-Sharp 当前没有 Mesh 客户端运行时或界面、DHT、打洞、周期反熵、在线邀请交换、节点数据面或出口/路由转发。分享授权会记录和计数，但不执行限制；VIA 只经具有 Relay 权限的活动对等体转发。Mesh 能力是本地按需协商的私有位，不是上游 v313.05 公开能力，两端都须支持；离线 CLI 从不打开网络连接。详见 [Mesh README](../../src/TsubasaSharp.Mesh/README.md)。

## 调优与边界

- FEC/HARQ/重排属于 Transport 外层，随配置或客户端档案设置；`harq=true` 要求 `fecRepairs>0`，修复数大于 64 会被拒绝。
- fake-TCP 依赖平台原始套接字/WinDivert 能力；不支持的绑定会失败（`E_SERVE_LISTEN_FAILED`）。它不会回退为 UDP 监听。
- 服务端不执行客户端请求的命令。默认用户态 Layer 3 网关只处理 IPv4/IPv6 TCP/UDP 与本地 ICMP echo，不修改主机防火墙或 TUN；选择 Linux 内核模式后，内核转发可处理任意 IPv4/IPv6 协议，其主机改动范围、nftables/iptables 规则与事务清理见 [Linux 内核网关](kernel-gateway.md)。不会代理任意非 TCP/UDP 协议这一限制仍适用于用户态模式和上游流中继。除上文 Linux 自有 nftables 反洪水表以及显式启用的内核网关状态外，服务端不提供通用防火墙、TUN 或 DNS 服务器配置。
- **验证边界**：自动化测试覆盖协议行为、严格配置、本地数据路径及 CapProbed/CapAlong/拥塞控制等可选机制的确定性或回环场景；新增的 CapTwoKeys、实时 Mesh 控制、档案路由/重连与签名自更新尚无新的真实网络或丢包环境实验结论，不构成实测性能对等声明。Windows 服务生命周期等平台路径没有全部在实体硬件上验证；请先阅读[运维与故障排查](operations.md)与[协议](protocol.md)。

### 自更新与签名部署

仅当至少给出一个 `--self-update-*` 选项或 `TSUBASA_SELF_UPDATE_*` 环境变量时，`serve` 才启用自更新宿主。feed 与固定信任材料是必填项，没有内置信任锚。绑定监听前恢复中断事务；监听就绪后确认未决试验，启动失败则回滚。显式 CLI 为 `tsubasa-sharp self-update status|check|trigger|keep|rollback|recover|evaluate`；`trigger` 返回一次性确认票据，`evaluate --health` 接受外部健康结论，`rollback` 恢复 `.before`。没有内部定时器、轮询、重新执行或零停机切换：触发与回滚在响应后停止服务，由服务管理器启动磁盘上的二进制。持久化状态仅属主可读，确认令牌不出现在状态、检查、keep、日志或控制 API 的状态响应中。详见 [Self-update wiring](../../src/TsubasaSharp.SelfUpdate/README.md) 与 [CLI 参考](cli.md#环境变量)。
