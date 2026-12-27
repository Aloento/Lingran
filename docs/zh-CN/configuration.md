# 配置

**简体中文** | [English](../en/configuration.md) · [项目 README](../../README.zh-CN.md)

本页列出 v0.7.0 的持久配置与机密边界：服务端配置（当前 schema 版本 6；`serve` 同时接受严格版本 4、5 迁移输入）、分享 URI、客户端配置档案、桌面捕获首选项、系统代理恢复账本、更新信任与环境变量。命令参数见 [CLI 参考](cli.md)；共享调优的机器可读目录见 `tsubasa-sharp settings describe --json`。

## 文件位置

| 文件 | 默认位置 |
| --- | --- |
| 服务端配置 | Linux `/etc/tsubasa-sharp/server.json`；macOS `~/Library/Application Support/TsubasaSharp/server.json`；Windows `%LOCALAPPDATA%\TsubasaSharp\server.json`。`setup server --config PATH` 与 `serve --config PATH` 可显式指定；安装器可能使用自己的服务配置路径，以其输出为准。 |
| 客户端配置档案 | 共享 app-data 目录下的 `TsubasaSharp/profiles/`（每个用户）。`--dir PATH` 可覆盖 CLI 使用的目录。 |
| 桌面捕获首选项 | 共享 app-data 目录下的 `capture.json`（版本 1）。 |
| 系统代理恢复账本 | 共享 app-data 目录下的 `system-proxy-ledger.json`。`--system-proxy-data-dir` 或 `system-proxy --data-dir` 可覆盖。 |
| 更新暂存 | 默认当前用户的 `LocalApplicationData/TsubasaSharp/updates`；CLI 用 `--updates-dir` 覆盖。 |
| 服务状态与日志 | `serve --state-file PATH` 指定状态文件；`serve.log` 写在状态文件旁。`status --state-file PATH` 读取同一文件。 |
| TUN 恢复日志（journal） | 由 `tun --journal PATH` 覆盖；默认在共享 app-data 目录。 |

服务端安装器、桌面应用与 CLI 使用各自的平台目录规则；上表是默认值，不应依赖手工复制的绝对路径。

## 服务端配置

`serve` 读取严格 JSON，schema 为 `tsubasa-sharp.server.config`、`mode` 为 `server`，并接受声明 `version` 为 **4**、**5** 或 **6** 的输入；当前版本为 **6**（`setup server` 只写入 **6**），版本 4、5 为迁移输入。版本 4 的 `listen` 只有 `host` 与 `port`；版本 5、6 必须同时提供 `portEnd`（1–65535，且不小于 `port`）。对象不允许未知或重复成员，除可选的 `firewall` 与 `tuning` 外所有必填字段都必须出现（`password` 可为 `null`）；未知、缺失、重复、类型错误或超范围都会使启动失败，错误不回显配置内容。`tuning` 保存传输、流与会话保留调优；省略时使用下文列出的默认值。顶层字段：

| 字段 | 类型与规则 |
| --- | --- |
| `schema`、`version`、`mode` | `schema` 必须为 `"tsubasa-sharp.server.config"`，`mode` 必须为 `"server"`；当前 `version` 为 `6`，`setup server` 写出 6，`serve` 也接受版本 4、5 迁移输入（版本 4 无 `listen.portEnd`）。 |
| `transport` | `udp`、`faketcp` 或 `auto`。`auto` 在同一数值端口同时启用 UDP 与 fake-TCP。 |
| `streams` | 必填布尔值。`true` 时同一监听器还提供上游可靠 TCP 流与 `udp:` 数据报流；`false` 只提供 raw-IP 网关。 |
| `firewall` | 可选布尔值，缺省或省略时为 `true`，非布尔值被拒绝。Linux 下 `serve` 在具备有效 `CAP_NET_ADMIN` 且能找到 `nft` 时，为监听的 TCP/UDP 端口安装并清理自己带标记的 nftables 反洪水表；`false` 或 `serve --firewall off` 禁用。缺少能力、缺少 `nft` 或安装失败只记录日志并继续无保护运行；非 Linux 不做更改。`setup server --firewall on\|off` 写入此字段。详见[服务端](server.md#linux-nftables-反洪水保护)。 |
| `listen` | `{ "host": ..., "port": ..., "portEnd": ... }`；host 必须是 IP 字面量、`*`（双栈）或 `localhost`，`port` 与 `portEnd` 均为 1–65535 且 `portEnd >= port`。版本 5、6 必须写 `portEnd`，版本 4 只有 `host` 与 `port`。 |
| `advertise` | `{ "host": ..., "port": ... }`；写入分享信息的对外端点。`setup server --host` 设置 host。 |
| `name` | 配置/档案名称。`setup server` 默认为 `latest-v1`。 |
| `password` | 共享口令字符串或 `null`。`password` 为 `null` 时 `peers` 至少有一个条目；所有共享/命名口令必须各不相同且非空。 |
| `peers` | 数组，每项 `{ "name", "password", "allowedClientPrefixes" }`：名称 1–64 个 ASCII 字母/数字/`_`/`-` 且唯一；口令非空且独立；允许前缀 1–64 个，位于 `gateway.clientNetworks` 内，互不重复/重叠，且不同对端的前缀不重叠。`setup server --peer` 要求每个前缀是对端的 `/32` 或 `/128` 主机地址。 |
| `fecGeneration`、`fecRepairs` | Transport 外层 FEC；生成数 1–256，修复数 0–64。`setup server` 默认 16/2。 |
| `harq`、`reorder` | 布尔值；`setup server` 默认都为 `true`。`harq=true` 要求 `fecRepairs>0`。 |
| `tuning` | 可选对象，省略时使用默认值；不允许未知成员。包含传输、流、路径 MTU 与会话保留调优，见下文。 |
| `gateway` | 见下表。 |

`tuning` 的键、默认值与范围由 `tsubasa-sharp settings describe --json` 列出：FEC 最少修复数（默认 0，0–64）、残余目标（0.001）、刷写间隔（25 ms）、重排保持/深度（40 ms / 256）、keepalive/连接/会话空闲超时（15000/15000/120000 ms）、静默保留时长/载体丢失后保留/最多保留会话（86400 秒 / true / 64）、路径 MTU 校准与发现（均默认 true）、尺寸策略（`auto`、`padup` 或 `split`）、最大 wire 数据报（1452 字节）、成对可选的路径 MTU 窗口上下界，以及连接窗口与流窗口（64 MiB / 32 MiB）。未知成员、类型错误与超出范围的值会以 `E_SERVER_CONFIG_INVALID` 被拒绝。

`tuning.maxRateBitsPerSecond` 可选，是 1–1,000,000,000,000 的正整数：所有客户端共享的服务端 STREAM UDP 出站总带宽上限（bit/s）；`null` 或缺省为不限。`tuning.tailRepairEnabled` 可选布尔值，控制流 FEC 尾部修复，生效默认值为 `true`。`serve --max-rate RATE` 与 `--tail-repair on|off` 覆盖本次启动的值；客户端档案也可保存 `tuning.tailRepairEnabled`。两项未设置时不会写出；类型错误或超出范围会被拒绝。速率上限的 wire 字节计费、队列边界与载体范围见[服务端](server.md#启动与配置文件)。

`gateway` 字段：

| 字段 | 默认与含义 |
| --- | --- |
| `allowedNetworks` | 允许转发的目的网段，默认 `0.0.0.0/0` 与 `::/0`；1–256 个 CIDR。 |
| `clientNetworks` | 客户端可声明的源地址总范围，默认 `10.111.222.0/24` 与 `fd74:7375:6261::/64`；命名对端的允许前缀必须在其内。 |
| `localAddresses` | 网关应答 ICMP echo 的本地地址，默认 `10.111.222.2` 与 `fd74:7375:6261::2`；非默认 TUN 身份需与这里匹配。 |
| `dnsUpstream` | 1–8 个单播解析器，默认 `1.1.1.1`、`9.9.9.9`；网关终止本地 DNS 请求时向上游解析。 |
| `maxPacketBytes` | 网关允许的原始 IP 包最大值（协议上限 64 KiB，最小按 Layer 3 协议约束）。 |
| `maxSessions` | 最大会话数，默认 64；`0` 表示不限。 |
| `maxDeclaredPrefixesPerClient` | 每个客户端可声明的源前缀数量，1–8，默认 8。 |
| `enableIpv6` | 默认 `true`；为 `false` 时网关拒绝 IPv6 目的地/前缀。 |
| `clientToClient` | 默认 `false`；为 `true` 才允许客户端之间的数据包（用户态为传输中继；内核模式会在转发策略中允许客户端目的网段，并依赖源所有权交付）。 |
| `mode` | 可选。`userspace`（默认）、`kernel` 或 `auto`；`kernel` 仅支持 Linux。详见 [Linux 内核网关](kernel-gateway.md)。 |
| `kernel` | 可选对象：`interfaceName`（默认 `tsubasa0`）、`routeTable`（默认 `65000`）、`rulePriority`（默认 `100`）、`journalPath`（默认 `/var/lib/tsubasa-sharp/kernel-gateway.journal.json`）、`udpFullCone`（默认 false）。仅内核模式使用。 |

用户态网关校验源所有权、活动地址唯一性、目的白名单、TTL、包大小与回程，在用户态终止 TCP/UDP NAT 并只应答本地 ICMP echo，不安装防火墙规则。显式选择或 `auto` 选中的 Linux [内核网关](kernel-gateway.md)则创建真实 TUN、把内核转发/NAT 和专用路由、nftables、范围受限的 iptables 兼容规则纳入带 journal 的事务；其他平台或缺少能力的 `auto` 回退用户态并报告原因。

建议用 `setup server` 生成配置再按上表修改：它写出 `streams` 必填、`firewall`（默认 `true`）、`tuning`、`fecRepairs`（默认 2）以及默认开启的 HARQ/重排。服务端配置只接受上表字段。外层混淆、Look 与明文由 `serve` 按凭据自动识别，没有服务端开关。重新加载（`POST /v1/reload`）使共享/命名口令变更立即生效；其余字段需重启，完整说明见[服务端](server.md#控制-api-与状态)。

## 分享 URI

配置分享 URI 的格式是 `tsubasa-sharp://v1/share?...`，查询参数包括：

- 必有：`host`、`port`、`name`、`fecGeneration`、`fecRepairs`、`harq`、`reorder`、`obfsPrefix`、`secret`。
- 可选：`carrier`（缺省 `auto`，非 auto 时才写出）、`lookName`、`env`（口令环境变量名，缺省 `TSUBASA_PASSWORD`）。

`secret` 是**明文口令**。URI、终端二维码与 `--qr-png` 生成的图片都包含它，应作为凭据保管，不要粘贴到日志、问题报告或公开渠道。`host` 是服务端对外地址，`port` 是共享端口；`obfsPrefix` 可取 `off`、`random`、`tls`；`lookName` 与混淆互斥且只能搭配 UDP 兼容的载体。URI 有长度上限，超过会被拒绝。

`share inspect`/`share export` 只验证并打印不含机密的描述；`profile export` 默认同样不含机密。`profile export --share-uri` 是秘密输出：读取档案记录的环境变量口令，向 stderr 打印警告后把含 `secret` 的 URI 写到 stdout。`profile import` 不保存/打印分享口令，只保留 `env` 指向的环境变量名。

## 客户端配置档案

配置文件是版本 1 的客户端档案，由 GUI 与 CLI 共用。字段：

| 字段 | 含义 |
| --- | --- |
| `id`、`name` | 档案 ID 与显示名；导入/创建冲突需要显式覆盖，GUI 还提供“另存为副本”。 |
| `serverHost`、`serverPort` | 服务端地址与端口。 |
| `passwordEnvironmentVariable` | 保存口令的环境变量名，默认 `TSUBASA_PASSWORD`；文件不含明文口令。 |
| `fecGeneration`、`fecRepairs`、`harq`、`reorder` | 客户端 Transport/FEC/重排设置；不超过 64 的修复数。 |
| `obfsPrefix` | `off`、`random`（5 个随机 wire-safe 装饰字节，若形式上类似 `17 03 03` 记录头则重新采样）或 `tls`；启用 Look（`lookName` 非空）时必须关闭。 |
| `carrier` | `auto`、`udp` 或 `fake-tcp`。 |
| `lookName` | 可选 Look 主机名或 `null`；需要 UDP 兼容载体。 |
| `servers` | 可选有序故障转移端点列表，1–16 项 `HOST:PORT`；首项必须等于 `serverHost:serverPort`。同一时刻只有一个活动会话，不迁移已有流。主机名每次连接尝试解析并可随重连采用新地址。 |
| `routes` | 可选 IPv4/IPv6 CIDR 数组，加载时规范化，最多 256 条；作为直连分流目的地。 |
| `reconnect` | 可选重连策略对象，拒绝未知成员。字段：`enabled` 默认 `true`；`initialDelayMs` 默认 1000 且至少 1；`maxDelayMs` 默认 30000 且不小于初始延迟；`maxAttempts` 默认 0 表示不限次；`attemptTimeoutMs` 默认 30000 且至少 1；`healthCheckIntervalMs` 默认 2000 且至少 1。 |
| `tuning` | 可选客户端调优对象，接受共享客户端调优键与默认值；分享导出省略该对象。 |
| `active` | 是否活动标记（由目录中的活动指针派生）。 |

档案**不保存**后量子策略：会话始终要求 CapPq。未设置 `routes` 时采用正常默认隧道行为；未设置 `reconnect` 时默认启用重连、无次数上限并定期检查活性。共享目录中的 `profile.shareTuning` 能力不受支持；分享 URI 与无密钥档案导出省略路由、重连和调优。客户端预设只由 `profile create --preset` 与 GUI 新档案使用：

| 预设 | carrier | FEC | HARQ / 重排 | 外层 | 备注 |
| --- | --- | --- | --- | --- | --- |
| `recommended`（默认） | `auto` | 16 / 0 | 关 / 关 | `obfsPrefix=tls` | 填写合法 `--look-name` 时改用 QUIC Look（obfs 改为 `off`），并拒绝 `fake-tcp`。 |
| `upstream-compatible`（别名 `basic`） | `auto` | 16 / 0 | 关 / 关 | `off`，无 Look | 基线兼容设置。 |

这些是**客户端**预设，不是服务端配置的一部分：`serve` 按共享/命名凭据自动识别外层。活动指针位于同一目录，由 `profile use`/GUI 设置；它只影响 GUI/移动界面选择哪个档案，不改变 `--profile PATH` 命令读取的显式文件，也不启动/停止客户端。删除活动档案会留下失效指针（`missingProfile`），直到重新选择一个有效档案。

## 桌面捕获首选项

`capture.json`（版本 1）位于当前用户的 app-data 目录下的 `TsubasaSharp/`，只保存捕获偏好，不保存口令或令牌。JSON 字段为：

| 字段 | 含义 |
| --- | --- |
| `mode` | `tun`、`systemProxy` 或 `none`（界面标签分别为 TUN（Layer 3 VPN）、系统代理、仅本地代理）；新安装桌面默认 `tun`。 |
| `proxyProtocol` | `mixed`（默认）、`http` 或 `socks5`；仅对本地/系统代理有效，TUN 忽略。系统代理在 Windows 可为 mixed/http，Linux/macOS 只能 mixed；socks5 从不适用于系统代理。 |
| `mtu` | 桌面 TUN 的持久 MTU 首选项，默认 1380，范围 1280–1380；仅本次启动的 IPv6 策略不会改写此字段。 |
| `paths` | TUN 的 UDP 路径数，默认 1，1–16；缺失时按 1 处理。 |
| `interfaceName` | TUN 接口名，Windows/Linux 默认 `tsubasa0`，macOS 默认 `utun`。 |
| `wintunDllPath` | 可选的显式 `wintun.dll` 路径；空表示使用捆绑库。 |

首选项保存后，TUN 接口/MTU/路径数在下次 TUN 启动时生效。已存在但为空、超大、不可读、格式错误或值非法的 `capture.json` 会得到警告；应用在保存有效选项或重新选择捕获方式前拒绝启动捕获，不会静默回退到平台默认、明文 UDP 或系统代理。修改捕获方式前先停止会话。未知偏好字段会被忽略。

### 仅本次启动的桌面 TUN 覆盖

仪表盘的**本次启动的隧道策略**只传给下一次 TUN 启动。它保存在运行时界面状态中，从不写入 `capture.json`、档案或日志，并在 TUN 工作区重建时重置。

- **IPv6：** `auto`（默认）、`off` 或 `require`。`auto` 探测 IPv6 并在激活不可用时拦截泄漏；`require` 在探测失败时拒绝启动；`off` 关闭 IPv6。此启动选择不会改写持久 `mtu` 首选项。
- **拥塞控制：** `inherit`（默认，不覆盖）、`on` 或 `off`。
- **Via：** 可选的主机、端口与口令。主机和端口必须同时提供；主机为域名或 IPv4/IPv6 字面量，不带方括号或内嵌端口，端口为 1–65535。Via 是单个最终 raw-IP 中继，不能与 Look、多服务器档案或 fake-TCP 外跳组合。口令留空则使用 `TSUBASA_VIA_PASSWORD`；非空口令只经子进程环境传递，每次启动尝试后从子进程环境清除，并在日志中脱敏，绝不写入文件。

## 系统代理恢复账本

桌面系统代理、`socks5 --system-proxy`/`http --system-proxy` 与 `system-proxy enable` 共用 `system-proxy-ledger.json`。启用时记录原来的手动代理设置与应用的端点；停止/退出或执行 `disable`/`recover` 时还原。`recover` 会在设置仍等于已应用值时恢复；如果用户之后又改了系统代理（`skippedUserModified`），则保留用户的新设置并丢弃账本；损坏或非本应用的账本会被保留且操作失败。不要把账本当普通设置文件手改。`status` 只报告，不修改系统设置。

## 更新与签名

桌面更新检查与 `update check`/`download` 使用 ECDSA P-256 签名的 `tsubasa.update-feed` v1；显式的签名安装/试验/回滚使用 `self-update` 的独立信任与状态，不经过桌面 feed。`self-update` 没有内置信任锚，`TSUBASA_SELF_UPDATE_*` 列出其显式配置；`serve` 宿主需要至少一个 `--self-update-*` 或对应环境变量才启用，详见[服务端](server.md#自更新与签名部署)。没有内置 feed URL；通过 `--feed` 或 `TSUBASA_UPDATE_FEED` 指定（桌面设置同样读取该环境变量），CLI 还可通过 `--channel`/`TSUBASA_UPDATE_CHANNEL` 选择通道。feed 与资产 URL 必须为 HTTPS，重定向有界。签名/模式验证通过前不会信任版本、说明或资产字段。

信任根只来自本地：CLI 未指定时使用内置演示密钥 `tsubasa-demo-2026`；要信任其他签发者必须同时提供公钥文件与 key id（`--public-key`/`--key-id` 或 `TSUBASA_UPDATE_PUBLIC_KEY`/`TSUBASA_UPDATE_KEY_ID`）；key id 绝不取自 feed。默认发布包以临时演示密钥签名，正式发布若未设置 `RELEASE_SIGNING_KEY_PEM` 与身份，`SIGNING.txt` 会反映这一点。`update download` 只在大小与 SHA-256 匹配已签名 feed 后原子写入暂存文件，不安装或执行；显式安装、试验与回滚由 `self-update` 独立完成。Windows 可执行文件未做 Authenticode 签名，macOS 应用为 ad-hoc 未公证；手动安装前请核对 `SHA256SUMS`、`SIGNING.txt` 与 `release-manifest.json`。

## 环境变量

| 变量 | 用途 |
| --- | --- |
| `TSUBASA_PASSWORD` | 默认共享/上游口令；档案可用 `passwordEnvironmentVariable` 选择别的变量名。 |
| `TSUBASA_CARRY_PASSWORD` | `relay --carry-listen` 的外层 CapCarry 口令（缺少 `--carry-password` 时）。必须不同于内层 `--password`。 |
| `TSUBASA_VIA_PASSWORD` | `socks5`/`http --via` 的外层链路口令（缺少 `--via-password` 时）；内层口令仍是 `--password`。 |
| `TSUBASA_UPDATE_FEED` | 更新 feed URL；CLI 与桌面设置使用。 |
| `TSUBASA_UPDATE_CHANNEL` | 更新通道，默认 `stable`。 |
| `TSUBASA_UPDATE_PUBLIC_KEY`、`TSUBASA_UPDATE_KEY_ID` | 自定义更新信任根；必须成对设置。 |
| `TSUBASA_SELF_UPDATE_*` | 显式自更新的 feed、信任、安装位置、状态与试验参数，完整列表见 `self-update --help` 与 [CLI 参考](cli.md#self-update)。 |
| `TSUBASA_VERSION` | 安装脚本固定的版本号（不带 `v`，如 `0.7.0`）。 |

`--password`、`--carry-password`、`--via-password` 等命令行选项优先于对应环境变量，但会出现在进程参数中。不要通过环境变量或命令行在公共主机上传递服务端订阅之外的其他机密。
