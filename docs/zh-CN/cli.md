# CLI 参考

**简体中文** | [English](../en/cli.md) · [项目 README](../../README.zh-CN.md)

`tsubasa-sharp` 是每个服务端与桌面发布包中的 NativeAOT 命令行程序。同一个可执行文件提供统一服务端、配置生成、本地代理、中继、raw-IP TUN、配置档案、分享、诊断、更新与部署命令。所有命令都支持 `tsubasa-sharp COMMAND --help`。本页按 v0.7.0 源码列出实际接受的命令与选项。

## 约定

- 退出码：`0` 成功，`1` 运行或校验失败，`2` 用法错误（未知命令、缺少或非法参数）。`status` 例外：对 `stopped`/`running`/`unknown` 都返回 0。
- `--password` 等口令选项优先于默认环境变量；未给出时读取环境变量（`TSUBASA_PASSWORD`，或 `--profile` 档案记录的变量名）。明文口令会出现在进程命令行中，只应在受控环境使用；密码不会打印进 JSON。
- `socks5`、`http`、`tun` 的 `--control` 在标准输出写 JSONL 事件；日志、错误与人读状态到标准错误。`--json` 输出单个 JSON 对象（逐个命令说明）。
- 默认监听地址为回环；本地代理自身不带认证（`socks5`/`http` 的 SOCKS5 可用 `--proxy-username`/`--proxy-passphrase` 要求 RFC 1929 认证；HTTP 代理始终不认证）。不要把本地监听暴露到公网。
- `--cc on|off` 是实验性拥塞控制/应用数据报整形器，默认关，需要两端同时开启；它是可选的实验性机制，不构成实测性能对等声明。

## version

`tsubasa-sharp version [--json]`，`--version` 等价于 `version --json`。打印构建/运行时元数据。

## doctor

```text
tsubasa-sharp doctor [--json] [--check] [--profile PATH] [--listen HOST:PORT] [--transport udp|tcp]
    [--recovery [--data-dir PATH]]
```

离线预检；`--profile` 指向配置文件，`--recovery` 增加对挂起 TUN journal 与系统代理恢复账本的只读文件系统检查。`--recovery` 从不恢复系统路由、DNS 或代理状态。退出码 0 表示所有已执行检查通过，1 表示有检查失败，2 为用法错误；未运行的运行时检查列在 `notRun`，不等同通过。

## status

`tsubasa-sharp status [--json] [--state-file PATH]`：读取服务端状态文件，给出 `stopped`/`running`/`unknown` 及证据来源。`running` 只表示新鲜心跳（监听器已绑定）；`health` 固定为 `unknown`，不是连通性测试。状态文件格式见[服务端](server.md#控制-api-与状态)。

## setup server

```text
tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT] [--name NAME]
    [--transport udp|faketcp|auto] [--streams on|off]
    [--peer NAME:CIDR[,CIDR...]] [--config PATH] [--uri-file PATH] [--qr-png PATH] [--force] [--json]
```

生成并原子写入严格当前版本（6）服务端配置，打印/写出秘密分享 URI 与二维码。默认 `name=latest-v1`、`transport=udp`、`streams on`、FEC 16/2、HARQ/reorder 开启、`*:PORT` 双栈监听、无外层混淆、`enableIpv6=true`。`--peer` 可重复，为每个命名对端生成独立口令并绑定其 `/32` 或 `/128` 源前缀；存在命名对端时不使用共享口令。多个对端时 `--uri-file`/`--qr-png` 必须含 `{name}`。`--json` 不含秘密（`shareUri=null`、`containsSecret=false`），`--force` 才覆盖文件。它不安装/启动服务，不修改防火墙。**不接受** `--preset`、`--pq`、`--obfs`、`--look-site`。字段规则与示例见[服务端](server.md#生成配置)与[配置](configuration.md#服务端配置)。

## serve

```text
tsubasa-sharp serve --config PATH [--state-file PATH] [--windows-service] [--control ADDRESS] [--cc on|off] [--firewall on|off] [--check]
  [--tail-repair on|off] [--max-rate RATE] [--workers 1] [--gateway userspace|kernel|auto]
```

运行统一服务端（接受严格配置版本 4、5、6，`setup server` 当前写入版本 6）：一个监听器同时承载 raw-IP Layer 3 网关与（`streams=true` 时）上游流中继。`--state-file` 指定心跳状态文件；`--windows-service` 只在服务控制管理器下使用；`--control` 接受仅回环 HTTP 地址或 `unix:PATH`，提供 `GET /v1/users`、`GET /v1/flows`、`GET /v1/status`、`GET /v1/about`、`GET /v1/logs`、`GET/POST /v1/settings`、`POST /v1/reload`；`--check` 在真正启动前检查配置、凭据、平台与监听可绑定性（退出码 0 通过、1 失败、2 用法错误，且不能与 `--windows-service` 同用）；`--cc` 是实验性拥塞控制；`--firewall on|off` 覆盖配置的 Linux nftables 反洪水保护。`--tail-repair on|off` 覆盖 `tuning.tailRepairEnabled`；`--max-rate RATE` 设置所有客户端共享的 STREAM UDP wire 级速率上限（bit/s，可带十进制 K/M/G/T 后缀，`off` 取消，最大 1,000,000,000,000 bit/s），`--workers` 只接受 `1`（并行接收 worker 在绑定前被明确拒绝）。`--gateway` 覆盖本次的 `gateway.mode`：`kernel` 要求 Linux 且特权设置成功，`auto` 在缺少能力时回退用户态并报告原因（见 [Linux 内核网关](kernel-gateway.md)）。控制/状态/重载/预检细节见[服务端](server.md#控制-api-与状态)。
可选的 `--self-update-*` 参数或 `TSUBASA_SELF_UPDATE_*` 环境变量启用显式签名自更新宿主：启动监听前恢复未完成事务，监听就绪后确认未决试验（否则回滚并以 `E_SELF_UPDATE_TRIAL_FAILED` 退出）；配合 `--control` 提供仅回环的 `GET /v1/update` 与 `POST /v1/update/trigger|keep|rollback`。触发与回滚在响应后停止服务并以 `E_SELF_UPDATE_RESTART_REQUIRED` 退出，由服务管理器重新启动磁盘上的二进制；没有零停机或进程内重启。详见 [Self-update wiring](../../src/TsubasaSharp.SelfUpdate/README.md)。

## profile

```text
tsubasa-sharp profile list [--json] [--dir PATH]
tsubasa-sharp profile show [ID] [--json] [--dir PATH]
tsubasa-sharp profile use ID [--json] [--dir PATH]
tsubasa-sharp profile activate ID [--json] [--dir PATH]        # use 的别名
tsubasa-sharp profile delete ID [--json] [--dir PATH]
tsubasa-sharp profile import (--uri TEXT | --file PATH) [--id ID] [--overwrite] [--json] [--dir PATH]
tsubasa-sharp profile create --server HOST:PORT [--preset recommended|upstream-compatible|basic] [--name NAME]
    [--look-name NAME] [--carrier auto|udp|fake-tcp] [--env ENV] [--id ID] [--overwrite] [--json] [--dir PATH]
tsubasa-sharp profile export ID [--json | --share-uri] [--dir PATH]
```

配置档案与 GUI 共用版本 1 的目录格式，默认目录是当前用户的 `TsubasaSharp/profiles`。档案只保存口令环境变量名（默认 `TSUBASA_PASSWORD`），不保存明文口令。

- `list`：列出有效档案并标记活动档案（`*`），也会列出无效文件。JSON schema 为 `tsubasa-sharp.profile.list`；`active.status` 可为 `none`、`active`、`missingProfile`、`invalidProfile` 或 `invalidActiveFile`。
- `show`：无 ID 时显示活动档案；没有活动指针是成功的 `none`，损坏的活动指针以 1 退出。
- `use`/`activate`：校验档案并原子写入活动指针，不启动、停止或重启任何客户端；`--profile PATH` 的客户端只读显式文件。`delete` 删除档案；若删除的是活动档案，指针故意保留，随后报告 `missingProfile`。
- `import`：导入恰好一个分享 URI 或 UTF-8 分享文件；ID 默认由分享名称派生，`--id` 覆盖；已存在需要 `--overwrite`。没有活动档案时导入的 ID 会成为活动档案。分享口令不会被保存或打印；请自行设置该档案的环境变量。
- `create`：按命名预设创建档案，不读取、生成、保存或打印口令。`recommended`（默认）：`carrier=auto`、FEC 16/0、HARQ 与重排关闭、`obfsPrefix=tls`；给出合法 `--look-name`（DNS 名，不是 IP）时改用 QUIC Look（`obfsPrefix=off` 并保存名称），Look 只走 UDP，不能与 fake-TCP 同用。`upstream-compatible`（别名 `basic`）：`obfsPrefix=off`、无 Look 名称、`carrier=auto`、FEC 16/0、关闭 HARQ 与重排。`--carrier` 覆盖预设载体，`--env` 覆盖口令变量名。
- `export`：默认输出不含机密的 `tsubasa-sharp.share.export` 描述，不读取任何秘密；`--share-uri` 是**秘密输出**：读取档案记录的环境变量口令，向 stderr 打印警告并把含明文口令的完整 URI 写到 stdout（不能与 `--json` 同用）。

档案对象字段：`id`、`name`、`serverHost`、`serverPort`、`passwordEnvironmentVariable`、`fecGeneration`、`fecRepairs`、`harq`、`reorder`、`obfsPrefix`、`carrier`、`lookName`、`active`。导入/导出与分享 URI 保留 `carrier` 与 `lookName`。错误类代码包括 `E_PROFILE_INVALID_ID`、`E_PROFILE_NOT_FOUND`、`E_PROFILE_EXISTS`、`E_PROFILE_PASSWORD_MISSING`、`E_PROFILE_PASSWORD_INVALID`、`E_PROFILE_ACTIVE_*`、`E_PROFILE_INVALID_PROFILE_FILE`、`E_PROFILE_IO_FAILURE`、`E_SHARE_IMPORT_*`、`E_SHARE_URI_*` 等；运行时失败退出 1，`--json` 下错误为 `tsubasa-sharp.profile.error`。

## share

```text
tsubasa-sharp share inspect (--uri TEXT | --file PATH) [--json]
tsubasa-sharp share export  (--uri TEXT | --file PATH) [--json]
tsubasa-sharp share qr      (--uri TEXT | --file PATH) [--png PATH] [--terminal] [--json] [--force]
```

`inspect` 校验一个分享 URI/文件并打印不含机密的描述；`export` 输出不含机密的档案描述；`qr` 有意输出**秘密**二维码或 PNG（`--png` 写文件，`--terminal` 打印终端二维码）。QR 的 JSON 输出不包含秘密内容。

## relay

```text
tsubasa-sharp relay --listen HOST:PORT [--password PW] [--carrier udp|fake-tcp|auto] [--pq auto|require]
    [--tail-repair on|off]
    [--obfs [--obfs-prefix none|random|tls]]
    [--look quic --look-site HOST:PORT [--look-shape PATH]]
    [--next HOST:PORT[,HOST:PORT...] [--up-password PW]
     [--up-transport udp|faketcp|auto] [--paths N]]
    [--carry-listen HOST:FIRST-LAST --carry-password PW]
```

独立的中继出口/中间节点。`--listen` 监听认证 Transport；`--password`（或 `TSUBASA_PASSWORD`）是共享口令。`--carrier` 默认 `auto`：明文 auto 从 UDP 开始，在具备 raw fake-TCP 的平台添加测量式切换/回退；`--obfs` 或 Look 的 auto 会话留在 UDP。`--look quic --look-site HOST:PORT`：UDP 时提供 QUIC Look，显式 `--carrier fake-tcp` 时提供 TLS 记录 Look；`--look-site` 是未带本中继 Look 握手的 UDP 数据报被转到的真实 HTTP/3 站点，fake-TCP Look 没有无认证站点回退。`--look-shape PATH` 是 `schemaVersion=1` 的校准 JSON，其首个有效样本决定首包长度/类别/填充（默认两个 1250 字节数据报）。`--look` 不能与 `--obfs` 同用。

`--next HOST:PORT[,HOST:PORT...]` 让中继作为中间节点按顺序指向 1–16 个下一跳，提供 CapHops `0x40` 与 CapCarry `0x20`（加基础位为 `0x81f9`）；`--up-password PW` 是下一跳口令，缺省沿用 `--password`。普通上行会话不可用或丢失后按顺序尝试后续节点，再回绕到更早候选，已有流不迁移。`--up-transport udp|faketcp|auto` 只选择普通上行客户端的载体（默认 `udp`）；`--paths N`（1–16）在连接时指定其路径数。CapCarry 转发子链接仍为 UDP。`--carry-listen HOST:FIRST-LAST` 在另外的 UDP 端口范围（也可单端口）打开 CapCarry 监听，外层使用 `--carry-password`（或 `TSUBASA_CARRY_PASSWORD`，必须与内层口令不同），每个认证通道内跑使用 `--password` 的 `0x8199` 会话；`--listen` 仍是普通出口。`--carry-listen` 不能与 `--next` 在同一进程组合。`--hop DURATION` 未实现：在流存活时轮换会话需要交接支持；因此直接拒绝，它也不是跳数选择器，端点选择请用 `--next` 或 `--server`。`--hop-limit` 同样被拒绝。兼容性细节见[协议](protocol.md#能力协商)。

## socks5 与 http

```text
tsubasa-sharp socks5 --listen HOST:PORT (--server HOST:PORT | --via HOST:PORT --via-password PW) [--password PW]
    [--protocol mixed|http|socks5] [--carrier udp|fake-tcp|auto] [--obfs [--obfs-prefix STYLE]]
    [--tail-repair on|off]
    [--look quic --look-name NAME] [--control] [--system-proxy [--system-proxy-data-dir DIR]]
    [--look quic --look-name NAME] [--report DURATION] [--cc on|off] [--control] [--system-proxy [--system-proxy-data-dir DIR]]
    [--pq auto|require] [--paths N] [--hops]
    [--proxy-username NAME --proxy-passphrase VALUE]
tsubasa-sharp socks5 --profile PATH [--listen HOST:PORT] [--server HOST:PORT] [相同选项]

tsubasa-sharp http --listen HOST:PORT --server HOST:PORT [--password PW] [--protocol http|mixed|socks5]
    [--carrier udp|fake-tcp|auto] [--obfs [--obfs-prefix STYLE]] [--look quic --look-name NAME]
    [--report DURATION] [--cc on|off] [--control] [--system-proxy [--system-proxy-data-dir DIR]] [--pq auto|require] [相同选项]
tsubasa-sharp http --profile PATH [--listen HOST:PORT] [--server HOST:PORT] [相同选项]
```

默认监听：`socks5` 为 `127.0.0.1:1080` 且 `--protocol mixed`；`http` 为 `127.0.0.1:8080` 且 `--protocol http`。`--server` 是服务端地址（UDP，或 fake-TCP 时同端口）；`--profile PATH` 从档案读取服务器、混淆、口令环境变量、载体与 Look 名称，命令行覆盖优先。`--listen HOST:PORT` 可取端口 0；`--control` 的 `ready` 会给出实际 `listen` 端点。

流 FEC 尾部修复默认开启；`--tail-repair on|off` 覆盖档案中的 `tuning.tailRepairEnabled`（`http` 与 `relay` 同样接受该选项）。

- **SOCKS5**：CONNECT（IPv4、IPv6 或域名）、UDP ASSOCIATE（仅 FRAG=0）与认证（`--proxy-username`/`--proxy-passphrase`，各 1–255 个 UTF-8 字节）；BIND 被拒绝。
- **HTTP**：CONNECT（不透明字节流）、绝对形式 HTTP/1.x 转发、分块请求体、keep-alive、1xx 响应与 Upgrade/101；120 秒空闲超时。
- 目标主机名只在服务端解析。`--protocol mixed` 同时接受 SOCKS5（含认证）与 HTTP；`--protocol http` 只接受 HTTP，`socks5` 只接受 SOCKS5。HTTP 角色始终不认证。
- `--pq auto|require`：两者都要求 CapPq；`off` 被拒绝。`--carrier` 与 `--obfs` 的约束同 `relay`；`--look quic --look-name NAME` 不能与 `--obfs` 同用，Look 会话可协商 CapBack。
- `--via HOST:PORT --via-password PW` 取代 `--server`：先用 CapCarry 外层（plain 或 `--obfs` UDP；可加 `--paths`）连接 `relay --carry-listen`，内层使用 `--password` 建立 `0x8199` 会话并端到端加密。外层不能使用 Look、`--hops` 或 fake-TCP，且外层与内层口令必须不同。`--hops` 请求中继中间节点的 CapHops 测量报告，不能与 `--via` 同用。
- **`--report DURATION`**：按间隔（Go 时长，如 `30s`、`5m`；`0` 关闭）为当前会话打印实测记分卡。读取路径 RTT、本端队列估计与 RTT 变化、修复前线路丢失、收发字节速率、收到的/由 FEC 重建的应用数据报及由此推导的丢失、可用时间与检测到的 PMTU 窗口；0–100 分使用文档中的时延与丢失权重。未测量项明确打印为缺口，绝不填零。与 `--control` 同用时写到 stderr 以保持 stdout 为 JSONL，否则写 stdout。会话替换后重新聚合，不混用新旧会话计数。
- **`--cc on|off`**（默认 off）：让代理会话的应用数据报启用传输层的逐路径拥塞估计与排队整形（实测交付率、RTT、排队时延；队列有界；等待超过 50 ms 的数据报被丢弃）。可靠流（STREAM 帧）绕过应用整形器。两端都要开启：本地代理加 `--cc on`，服务端用 `serve --cc on`；carry 会话作用于内层会话。
- `--system-proxy`：要等监听器与会话就绪后，通过恢复账本设置操作系统的**手动**系统代理；退出时恢复。`socks5` 必须处于混合模式；`http` 使用其 HTTP-capable 监听器。`--system-proxy-data-dir DIR` 另选账本目录。只有遵守系统代理的应用会受影响。
- `--control`：JSONL `ready`/`stats`（每 500 ms）/`health`/`stopped`；`ready` 含实际监听端点与模式。

## tun

```text
tsubasa-sharp tun --profile PATH [--password PW] [--interface NAME] [--mtu N]
    [--address IPv4] [--ipv6-address IPv6] [--ipv6 [auto|off|require]]
    [--routes CIDR[,CIDR...]] [--journal PATH] [--wintun-dll PATH]
    [--linux-dns-backend resolvectl|resolvconf] [--run-seconds N]
    [--control] [--stop-on-stdin-eof] [--metrics ADDRESS] [--report DURATION]
    [--transport udp|faketcp|auto] [--paths N]
    [--fec-repairs N] [--fec-generation N] [--fec-flush-ms N]
    [--harq on|off] [--reorder on|off] [--reorder-hold-ms N] [--reorder-depth N]
    [--keepalive-ms N] [--connect-timeout-ms N] [--idle-timeout-ms N]
    [--cc on|off] [--obfs] [--obfs-prefix none|random|tls] [--look-name NAME]
    [--server HOST:PORT[,HOST:PORT...] | --via HOST:PORT --via-password PW]
    [--reconnect on|off] [--reconnect-initial-delay-ms N] [--reconnect-max-delay-ms N]
    [--reconnect-attempts N] [--reconnect-timeout-ms N] [--reconnect-health-ms N]
```

打开真实 OS TUN 适配器，把完整 IPv4/IPv6 TCP/UDP/ICMP 包通过最新 raw-IP Transport 发送到服务端 Layer 3 网关；**这是 Layer 3 VPN，不是本地 TCP 栈或代理**。`--profile` 提供服务器、口令环境变量、FEC/HARQ/重排、载体与 `obfsPrefix`/`lookName`；只有当服务端 v4 配置启用了同名密钥与对应网关策略时才可连接。前台运行；Ctrl+C、`--run-seconds N`（1–86400）或 `--stop-on-stdin-eof` 触发优雅停止并恢复 OS 状态。

`--server HOST:PORT[,HOST:PORT...]` 覆盖档案的 1–16 个有序端点；会话丢失后新建会话并按顺序尝试后续服务器，再尝试更早候选，已有流不迁移。`--reconnect on`（默认）在恢复时重新解析端点名，并在活动端点名称解析到新地址时重新应用路由、旁路与 DNS，TUN 设备与 journal 保持不关闭；`--reconnect off` 只尝试首个端点一次，传输失败即停止，也不做 DNS 变化或故障转移恢复。`--reconnect-initial-delay-ms`、`--reconnect-max-delay-ms`、`--reconnect-attempts`（0 表示不限次数）、`--reconnect-timeout-ms` 和 `--reconnect-health-ms` 分别控制退避与存活/DNS 轮询。

`--routes CIDR[,CIDR...]` 选择分流目的地：只把列出的前缀经接口发送（`0.0.0.0/0` 或 `::/0` 选择完整 IPv4 或 IPv6 隧道）；省略时保留既有默认 IPv4 隧道与 IPv6 行为。分流路由添加到现有路由，不移动其他路由；中继端点旁路始终经原始上游路径固定，且优先于等前缀的主机路由。这些路由记入 journal，并在恢复时移除。

`--via HOST:PORT --via-password PW` 通过一个外层 UDP 中继（plain 或 `--obfs`）上的显式 CapCarry 链连接最终 raw-IP 监听器，`--paths` 在连接时应用到该外层链路；外层口令也可用 `TSUBASA_VIA_PASSWORD`，必须不同于内层 `--password`。它要求档案只列一个服务器，不能与 `--look`、显式 fake-TCP、多服务器档案或显式 `--server` 覆盖组合；`--via-password` 必须与 `--via` 同用。不再支持的选项（如 `--l3-vpn`、`--rules`、`--hop`/`--hop-limit`、DNS 传输选项和 `--relay-ip`）由当前解析器拒绝。

### 地址、IPv6 与 MTU

- `--address`（默认 `10.111.222.1/30`）与 `--ipv6-address`（别名 `--l3-ipv6-address`，默认 `fd74:7375:6261::1/64`）是 TUN 隧道身份；非默认值必须与服务端 `gateway.localAddresses` 和对端地址匹配。DNS 使用由这些前缀派生的网关地址。
- `--ipv6` 默认 `auto`：安装 IPv6 身份、路由与 DNS 后探测网关本地 ICMPv6 echo（`/64` 对端）。仅有效应答才启用（`ipv6Status=active`）。无应答则回滚 IPv6 地址/路由/DNS 并安装拦截路由，IPv4 继续，`ready` 报告 `ipv6=false`、`ipv6Status=blocked`。仅 IPv6 服务端端点在回滚后无法保留旁路，因此 `tun` 失败并恢复。`require` 探测失败即启动失败并恢复；`off` 不提供或发送 IPv6，安装拦截路由并报告 `disabled`。裸 `--ipv6` 等于 `auto`。
- `--mtu` 默认 1380；`auto`/`require` 为 1280–1380，只有 `--ipv6 off` 时允许 576–1379。`--ipv6-address` 在 `--ipv6 off` 下被拒绝。
- 接口默认 Linux/Windows `tsubasa0`、macOS `utun`。Linux 需要 root/`CAP_NET_ADMIN`、`iproute2`、`resolvectl` 或 `resolvconf`；macOS 需要 root 或网络授权，使用 utun/ifconfig/route/networksetup；Windows 使用可执行文件旁捆绑的 Wintun（或 `--wintun-dll PATH`），自动创建/复用适配器。`--journal PATH` 覆盖恢复日志。

### 载体、外层与调优

- `--transport` 默认取档案 `carrier`：`udp` 只用 UDP；`faketcp` 只用 raw-TCP 形状的 fake-TCP（Linux 原始套接字与 RST 抑制，或 Windows x64 WinDivert 管理员）；`auto` 优先 UDP，在可用时附加 fake-TCP 并测量式切换：先在 `--connect-timeout-ms` 的一半内尝试 UDP，然后回退到 fake-TCP 主用并在同一预算内继续探测 UDP；fake-TCP 不可用时停在 UDP。显式不可用的 fake-TCP 会在打开设备/路由前失败。
- `--paths N`：在 1–16 内，默认 1；添加 N−1 条额外的**本地 UDP**路径到同一会话/同一已解析服务端端点，要求服务端有 UDP 监听器，不会改变选定的 carrier。Look 会话不支持 `--paths > 1`；混淆 UDP 的额外路径使用包装后的 UDP 套接字。
- `--obfs`/`--obfs-prefix none|random|tls` 覆盖档案混淆；混淆只限 UDP，与 fake-TCP 不能组合，且在 auto 下留在 UDP。`--look-name NAME` 启用 UDP QUIC Look；显式 `--transport fake-tcp` 时改为 fake-TCP 上的 TLS 记录 Look（需要原始套接字权限），auto Look 留在 UDP。Look 与混淆互斥。
- FEC：`--fec-repairs`、`--fec-generation`、`--fec-flush-ms` 覆盖档案；FEC 启用后是自适应的（无固定模式开关），`--fec auto` 保留档案修复数，`--fec off` 关闭 FEC。修复数大于 64 被拒绝。`--harq on` 需要正修复数。`--reorder on|off`、`--reorder-hold-ms`、`--reorder-depth` 覆盖重排（同时会启用重排）。`--keepalive-ms`、`--connect-timeout-ms`、`--idle-timeout-ms` 调整会话活性。`--hop-limit` 会被拒绝。所有值在打开 TUN 设备或路由前校验。
- `--cc on`：实验性上游风格每路径拥塞控制与应用数据报整形器（基于交付率、RTT、队列延迟与丢失报告，发送队列有界，超过 50 ms 等待的数据报丢弃），默认关，两端都开（`serve --cc on`）；STREAM 流量绕过应用整形器但仍计为承载流量。`socks5`/`http` 也可用同样的 `--cc on|off` 与 `--report DURATION`；代理的 `--report` 使用同一实测记分卡，未测量项为缺口，没有往返样本时分数为 unavailable。

### 控制输出、指标与错误

`--control` 在 stdout 写 JSONL：`ready`（`command=tun`，含 `interface`、`ipv6`、`ipv6Mode`、`ipv6Status`、`mtu`、`l3=true`、`backend=raw-ip-udp|raw-ip-faketcp|raw-ip-auto`、`transport`、`activePaths`、`postQuantum=true`、`server`、`front=off|obfs-tls|obfs-random|look-quic|look-tls`）；每 500 ms 的 `stats`（含 `timestampMs`、`activeConnections`、`totalConnections`、`bytesUp/Down`、`packetsUp/Down`、`ipv6BlockedPackets`、`droppedPackets`、`activePaths`、生效载体与 auto 实测状态、Transport 计数及每路径 carrier/delivery/loss/RTT 指标）；以及 `stopped`。不使用 `--control` 时输出人读状态；日志与错误到 stderr。

`--metrics ADDRESS` 在隧道运行后启动遥测：仅回环 HTTP（`127.0.0.1:PORT`、`[::1]:PORT` 或 `localhost:PORT`）或 `unix:PATH`；`/` 为实测 JSON，`/metrics` 为 Prometheus 文本，`/healthz` 存活，`/readyz` 就绪；实际绑定地址写入 stderr。`--report DURATION` 按间隔（如 `30s`、`5m`；`0` 禁用）打印实测路径记分卡；未测量字段为缺口而非零，无往返样本时分数为 unavailable；与 `--control` 同用时记分卡到 stderr 以保持 stdout 为 JSONL。

错误代码：`E_TUN_OPTIONS_INVALID`、`E_TUN_SERVER_ADDRESS`、`E_TUN_CONNECT_FAILED`、`E_TUN_IPV6_UNAVAILABLE`、`E_TUN_RUN_FAILED`、`E_TUN_METRICS_FAILED`、`E_TUN_STOP_FAILED`、`E_TUN_RESTORE_PENDING`。退出码 0 表示干净停止，1 为运行失败，2 为用法错误。`tun` 不修改防火墙规则。

## upgrade / rollback / rollout

```text
tsubasa-sharp upgrade --manifest PATH --artifact-dir DIR [--version SEMVER] [--root DIR] [--public-key FILE]
    [--key-id ID] [--runtime-id RID] [--unit NAME] [--executable REL] [--systemctl PATH]
    [--current-link PATH] [--health-state-file PATH] [--health-timeout SECONDS] [--json]
tsubasa-sharp rollback [相同部署选项] [--json]
tsubasa-sharp rollout (status | recover | bootstrap --version SEMVER --release-dir DIR) [部署选项] [--json]
```

这些命令面向 systemd 部署：验证签名的发布清单和制品摘要后解包，保留上一个 release，切换稳定符号链接，停止/启动 unit 并做健康检查与自动回滚。`--public-key` 是受信任的 ECDSA P-256 SPKI PEM（默认 `/etc/tsubasa-sharp/release-public.pem`），`--key-id` 必须匹配清单签名（默认 `release`）。`bootstrap` 从本地已安装载荷初始化空 rollout 根，是显式的本地信任根操作，不覆盖既有状态。失败、已回滚或回滚失败都以 1 退出，具体看 `status`、`failureCode` 与 `recovery`。

## system-proxy

```text
tsubasa-sharp system-proxy status  [--data-dir DIR] [--json]
tsubasa-sharp system-proxy enable  --endpoint HOST:PORT [--data-dir DIR] [--json]
tsubasa-sharp system-proxy disable [--data-dir DIR] [--json]        # restore 是别名
tsubasa-sharp system-proxy recover [--data-dir DIR] [--json]
```

使用与桌面应用相同的平台后端和恢复账本（共享 app-data 目录下的 `system-proxy-ledger.json`；`--data-dir` 仅本次覆盖）。`status` 只读；`enable` 记录原设置并把系统手动代理指向本地端点，成功后命令退出但设置保持；`disable` 恢复并删除账本；`recover` 做启动式恢复（若用户已改成更新的设置则跳过并丢弃账本）。没有口令或凭据读写。报告字段含 `schema`、`v`、`command`、`ok`、`outcome`、`supported`、`backend`、`roles`、`endpoint`、`appliedAt`、`ledgerPresent`、`ledgerPath`、`error`。

## update

```text
tsubasa-sharp update check [--feed URL] [--channel CHANNEL] [--asset-kind cli|desktop|installer|apk]
    [--public-key FILE --key-id ID] [--json]
tsubasa-sharp update download [相同信任与筛选选项] [--updates-dir DIR] [--json]
```

`check` 获取并验证 ECDSA P-256 签名的更新 feed（`tsubasa.update-feed` v1）后比较版本；`download` 再下载并**暂存**所选资产，永不安装或执行。feed URL 来自 `--feed` 或 `TSUBASA_UPDATE_FEED`，没有内置 feed，启动时也不会自动请求；必须是 HTTPS。`--channel`（或 `TSUBASA_UPDATE_CHANNEL`）默认 `stable`，格式 `[a-z0-9][a-z0-9-]{0,31}`；`--asset-kind` 默认 `cli`，可为 `desktop`、`installer`、`apk`。

信任：未给出信任选项时保留内置演示密钥 `tsubasa-demo-2026`。要信任其他签发者，必须同时给出 `--public-key FILE`（恰好一个 ECDSA P-256 SubjectPublicKeyInfo 公钥 PEM）与 `--key-id ID`，或同时设置 `TSUBASA_UPDATE_PUBLIC_KEY` 与 `TSUBASA_UPDATE_KEY_ID`。key id 只来自本地信任配置，绝不取自 feed。`download` 仅在大小与 SHA-256 匹配已签名 feed 后原子替换暂存文件，只写入暂存根目录并保存不含秘密的 `state.json`。

## self-update

```text
tsubasa-sharp self-update status|check|trigger|keep|rollback|recover|evaluate [选项]
```

显式签名自更新（安装/试验/回滚）：不会轮询，只有 `check` 与 `trigger` 会访问 feed，只有 `trigger` 会下载、解包、暂存并切换二进制。`check`/`trigger` 必须给出 `--feed URL`（HTTPS）与 `--trust FILE`：单个 ECDSA P-256 SPKI 公钥 PEM 加 `--key-id ID`，或 JSON 信任库（`schema: tsubasa.self-update-trust`、`version: 1`、`keys: [{keyId, publicKeyPem}]`）；**没有内置或演示密钥**。`status`/`keep`/`rollback`/`recover`/`evaluate` 只使用布局选项（`--install-dir`、`--state-dir`、`--binary`、`--installed-version`），拒绝 feed/信任/资产选项且不访问网络。

`trigger` 在结果中返回一次性确认票据（`generation`、`confirmationToken`、`deadline` 等）；`keep --ticket FILE`（整个 trigger JSON 或其中的 `ticket` 对象）或 `keep --generation N --token TOKEN` 确认试验；`evaluate --health healthy|start-failed|unhealthy|unreachable` 应用外部健康结论；`rollback` 从 `.before` 恢复上一版本；`recover` 完成中断的事务。所有选项都有 `TSUBASA_SELF_UPDATE_*` 环境默认值（`FEED`、`TRUST`、`KEY_ID`、`CHANNEL`、`PLATFORM`、`RID`、`ASSET_KIND`、`INSTALL_DIR`、`BINARY`、`STATE_DIR`、`PAYLOAD_ENTRY`、`TRIAL_DURATION`、`INSTALLED_VERSION`）。

`--json` 输出 `schema: tsubasa-sharp.self-update`、`v: 1` 的单个对象；确认令牌只在 `trigger` 的 `ticket` 中出现一次，不出现在 `state`、`trial`、状态、keep/rollback 输出或日志中。退出码：0 成功；1 失败（含状态损坏与 check 的 feed/签名错误）；2 用法/配置错误；3 `keep`/`evaluate` 以回滚结束（`trialExpired`、`trialStartFailed`、`trialUnhealthy`、`trialUnreachable`）。`serve` 的宿主接入见 [Self-update wiring](../../src/TsubasaSharp.SelfUpdate/README.md)。

## 退出码与 JSON 摘要

- 所有命令：0 成功；1 运行/校验失败；2 用法错误。`status` 对任何报告状态均返回 0。
- `doctor`：0 所有已执行检查通过，1 有已执行检查失败，2 用法错误。
- `upgrade`/`rollback`/`rollout`：0 成功或已处于目标版本；1 失败、已回滚、回滚失败或取消；2 用法错误。
- `system-proxy`：0 成功或状态报告；1 运行失败（不支持的平台、`ledgerCorrupt`、`applyFailed`、`restoreFailed` 等）；2 用法错误。
- `setup server`/`serve`/`share`：0 成功；1 运行或校验失败；2 用法错误。
- 运行时错误的 JSON 以各命令的 `schema` 与 `v=1` 输出，并带 `ok=false` 与 `error`；具体字段见各节与 [配置](configuration.md)。
