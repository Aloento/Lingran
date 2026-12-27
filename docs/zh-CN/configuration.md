# 配置

**简体中文** | [English](../en/configuration.md) · [项目 README](../../README.zh-CN.md)

本页列出 v0.7.0 的持久配置与机密边界：服务端配置（当前版本 6，兼容读取版本 4/5）、分享 URI、客户端配置档案、桌面捕获首选项、系统代理恢复账本、更新信任与环境变量。命令参数见 [CLI 参考](cli.md)。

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

`serve` 只接受严格 JSON，schema 为 `tsubasa-sharp.server.config`、`version` 为 **4、5 或 6**（`setup server` 当前写入 **6**）、`mode` 为 `server`。对象不允许未知或重复成员，除可选的 `firewall` 与 `tuning` 外所有字段都必须出现（`password` 可为 `null`）；未知、缺失、重复、类型错误或超范围都会使启动失败，错误不回显配置内容。版本 6 的 `tuning` 保存传输与流调优；省略时取既有默认值。顶层字段：

| 字段 | 类型与规则 |
| --- | --- |
| `schema`、`version`、`mode` | 必须分别为 `"tsubasa-sharp.server.config"`、`4`/`5`/`6`（兼容迁移；setup 写 6）和 `"server"`。版本 5 允许 `listen` 端口范围；版本 6 增加可选 `tuning`。 |
| `transport` | `udp`、`faketcp` 或 `auto`。`auto` 在同一数值端口同时启用 UDP 与 fake-TCP。 |
| `streams` | 必填布尔值。`true` 时同一监听器还提供上游可靠 TCP 流与 `udp:` 数据报流；`false` 只提供 raw-IP 网关。 |
| `firewall` | 可选布尔值，缺省或省略时为 `true`，非布尔值被拒绝。Linux 下 `serve` 在具备有效 `CAP_NET_ADMIN` 且能找到 `nft` 时，为监听的 TCP/UDP 端口安装并清理自己带标记的 nftables 反洪水表；`false` 或 `serve --firewall off` 禁用。缺少能力、缺少 `nft` 或安装失败只记录日志并继续无保护运行；非 Linux 不做更改。`setup server --firewall on\|off` 写入此字段。详见[服务端](server.md#linux-nftables-反洪水保护)。 |
| `listen` | `{ "host": ..., "port": ... }`；host 必须是 IP 字面量、`*`（双栈）或 `localhost`，端口 1–65535。 |
| `advertise` | `{ "host": ..., "port": ... }`；写入分享信息的对外端点。`setup server --host` 设置 host。 |
| `name` | 配置/档案名称。`setup server` 默认为 `latest-v1`。 |
| `password` | 共享口令字符串或 `null`。`password` 为 `null` 时 `peers` 至少有一个条目；所有共享/命名口令必须各不相同且非空。 |
| `peers` | 数组，每项 `{ "name", "password", "allowedClientPrefixes" }`：名称 1–64 个 ASCII 字母/数字/`_`/`-` 且唯一；口令非空且独立；允许前缀 1–64 个，位于 `gateway.clientNetworks` 内，互不重复/重叠，且不同对端的前缀不重叠。`setup server --peer` 要求每个前缀是对端的 `/32` 或 `/128` 主机地址。 |
| `fecGeneration`、`fecRepairs` | Transport 外层 FEC；生成数 1–256，修复数 0–64。`setup server` 默认 16/2。 |
| `harq`、`reorder` | 布尔值；`setup server` 默认都为 `true`。`harq=true` 要求 `fecRepairs>0`。 |
| `tuning` | 版本 6 可选对象，省略时取既有默认值；不允许未知成员。包含传输与流调优，见下文。 |
| `gateway` | 见下表。 |

`tuning.maxRateBitsPerSecond` 可选，是 1–1,000,000,000,000 的正整数：所有客户端共享的服务端 STREAM UDP 出站总带宽上限（bit/s）；`null` 或缺省为不限。`tuning.tailRepairEnabled` 可选布尔值，控制流 FEC 尾部修复，生效默认值为 `true`。`serve --max-rate RATE` 与 `--tail-repair on|off` 覆盖本次启动的值；客户端档案也可保存 `tuning.tailRepairEnabled`。两项未设置时不会写出（保持既有版本 6 序列化形状）；类型错误或超出范围会以 `E_SERVER_CONFIG_INVALID` 被拒绝。速率上限的 wire 字节计费、队列边界与载体范围见[服务端](server.md#serve)。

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

建议用 `setup server` 生成配置再按上表修改：v4 的 `streams` 是必填项，`firewall` 可省略（默认 `true`），`fecRepairs` 多为正数（默认 2）且 HARQ/重排默认开启。服务端配置只接受上表字段。外层混淆、Look 与明文由 `serve` 按凭据自动识别，不存在服务端开关。重新加载（`POST /v1/reload`）只对共享/命名口令变更立即生效；其余字段需重启，完整说明见[服务端](server.md#控制-api-与状态)。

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
| `obfsPrefix` | `off`、`random` 或 `tls`；启用 Look（`lookName` 非空）时必须关闭。 |
| `carrier` | `auto`、`udp` 或 `fake-tcp`。 |
| `lookName` | 可选 Look 主机名或 `null`；需要 UDP 兼容载体。 |
| `active` | 是否活动标记（由目录中的活动指针派生）。 |

档案**不保存**后量子策略：会话始终要求 CapPq。客户端预设只由 `profile create --preset` 与 GUI 新档案使用：

| 预设 | carrier | FEC | HARQ / 重排 | 外层 | 备注 |
| --- | --- | --- | --- | --- | --- |
| `recommended`（默认） | `auto` | 16 / 0 | 关 / 关 | `obfsPrefix=tls` | 填写合法 `--look-name` 时改用 QUIC Look（obfs 改为 `off`），并拒绝 `fake-tcp`。 |
| `upstream-compatible`（别名 `basic`） | `auto` | 16 / 0 | 关 / 关 | `off`，无 Look | 基线兼容设置。 |

这些是**客户端**预设，不是 v4 服务端配置的一部分：`serve` 按共享/命名凭据自动识别外层。活动指针位于同一目录，由 `profile use`/GUI 设置；它只影响 GUI/移动界面选择哪个档案，不改变 `--profile PATH` 命令读取的显式文件，也不启动/停止客户端。删除活动档案会留下失效指针（`missingProfile`），直到重新选择一个有效档案。

## 桌面捕获首选项

`capture.json`（版本 1）位于当前用户的 app-data 目录下的 `TsubasaSharp/`，只保存捕获偏好，不保存口令或令牌。JSON 字段为：

| 字段 | 含义 |
| --- | --- |
| `mode` | `tun`、`systemProxy` 或 `none`（界面标签分别为 TUN（Layer 3 VPN）、系统代理、仅本地代理）；新安装桌面默认 `tun`。 |
| `proxyProtocol` | `mixed`（默认）、`http` 或 `socks5`；仅对本地/系统代理有效，TUN 忽略。系统代理在 Windows 可为 mixed/http，Linux/macOS 只能 mixed；socks5 从不适用于系统代理。 |
| `mtu` | 桌面 TUN 的 MTU，默认 1380，因 GUI 保持 IPv6 探测启用而必须处于 1280–1380。 |
| `paths` | TUN 的 UDP 路径数，默认 1，1–16；缺失时按 1 处理。 |
| `interfaceName` | TUN 接口名，Windows/Linux 默认 `tsubasa0`，macOS 默认 `utun`。 |
| `wintunDllPath` | 可选的显式 `wintun.dll` 路径；空表示使用捆绑库。 |

首选项保存后，TUN 接口/MTU/路径数在下次 TUN 启动时生效。已存在但为空、超大、不可读、格式错误或值非法的 `capture.json` 会得到警告；应用在保存有效选项或重新选择捕获方式前拒绝启动捕获，不会静默回退到平台默认、明文 UDP 或系统代理。修改捕获方式前先停止会话。未知偏好字段会被忽略。

## 系统代理恢复账本

桌面系统代理、`socks5 --system-proxy`/`http --system-proxy` 与 `system-proxy enable` 共用 `system-proxy-ledger.json`。启用时记录原来的手动代理设置与应用的端点；停止/退出或执行 `disable`/`recover` 时还原。`recover` 会在设置仍等于已应用值时恢复；如果用户之后又改了系统代理（`skippedUserModified`），则保留用户的新设置并丢弃账本；损坏或非本应用的账本会被保留且操作失败。不要把账本当普通设置文件手改。`status` 只报告，不修改系统设置。

## 更新与签名

`update check`/`download` 与桌面设置使用 ECDSA P-256 签名的 `tsubasa.update-feed` v1。没有内置 feed URL；通过 `--feed` 或 `TSUBASA_UPDATE_FEED` 指定（桌面设置同样读取该环境变量），CLI 还可通过 `--channel`/`TSUBASA_UPDATE_CHANNEL` 选择通道。feed 与资产 URL 必须为 HTTPS，重定向有界。签名/模式验证通过前不会信任版本、说明或资产字段。

信任根只来自本地：CLI 未指定时使用内置演示密钥 `tsubasa-demo-2026`；要信任其他签发者必须同时提供公钥文件与 key id（`--public-key`/`--key-id` 或 `TSUBASA_UPDATE_PUBLIC_KEY`/`TSUBASA_UPDATE_KEY_ID`）；key id 绝不取自 feed。默认发布包以临时演示密钥签名，正式发布若未设置 `RELEASE_SIGNING_KEY_PEM` 与身份，`SIGNING.txt` 会反映这一点。下载只暂存到更新目录并在大小与 SHA-256 匹配已签名 feed 后才替换，不会执行或安装。Windows 可执行文件未做 Authenticode 签名，macOS 应用为 ad-hoc 未公证；手动安装前请核对 `SHA256SUMS`、`SIGNING.txt` 与 `release-manifest.json`。

## 环境变量

| 变量 | 用途 |
| --- | --- |
| `TSUBASA_PASSWORD` | 默认共享/上游口令；档案可用 `passwordEnvironmentVariable` 选择别的变量名。 |
| `TSUBASA_CARRY_PASSWORD` | `relay --carry-listen` 的外层 CapCarry 口令（缺少 `--carry-password` 时）。必须不同于内层 `--password`。 |
| `TSUBASA_VIA_PASSWORD` | `socks5`/`http --via` 的外层链路口令（缺少 `--via-password` 时）；内层口令仍是 `--password`。 |
| `TSUBASA_UPDATE_FEED` | 更新 feed URL；CLI 与桌面设置使用。 |
| `TSUBASA_UPDATE_CHANNEL` | 更新通道，默认 `stable`。 |
| `TSUBASA_UPDATE_PUBLIC_KEY`、`TSUBASA_UPDATE_KEY_ID` | 自定义更新信任根；必须成对设置。 |
| `TSUBASA_VERSION` | 安装脚本固定的版本号（不带 `v`，如 `0.7.0`）。 |

`--password`、`--carry-password`、`--via-password` 等命令行选项优先于对应环境变量，但会出现在进程参数中。不要通过环境变量或命令行在公共主机上传递服务端订阅之外的其他机密。
