# 运维与故障排查

**简体中文** | [English](../en/operations.md) · [项目 README](../../README.zh-CN.md)

本页面向运行 v0.7.0 的部署：诊断、本地可观测性、恢复流程与验证边界。命令语法摘要见 [CLI 参考](cli.md)，准确选项以 `tsubasa-sharp <command> --help` 为准。

## 首先检查

```bash
tsubasa-sharp --version
tsubasa-sharp doctor --json
tsubasa-sharp status --json
```

`status` 只读本地快照，不建立网络连接；环境检查用 `doctor`。`doctor --check` 执行主动检查，`--listen HOST:PORT --transport udp|tcp` 检查本地监听/套接字。这些命令不应打印口令或分享 URI，但分享 JSON 前仍应遮盖主机名与地址。

退出码 `0` 为成功，`1` 为运行/恢复失败，`2` 为用法/配置错误；错误码比消息文本更有用。常见领域：档案缺失/非法或环境变量缺失、严格服务端配置被拒绝、载体/平台不支持、绑定/权限失败、Look/混淆冲突、路由/DNS 安装失败，或签名/校验和不匹配。请保留 stderr、实际命令与所用功能。

## TUN

**必须了解：** TUN 会在主机上安装路由与 DNS，需要管理员/root。桌面捕获方式为 TUN、系统代理与仅本地代理。IPv4 TCP/UDP/ICMP 以原始 IP 经 Transport 承载；可选 IPv6 `auto` 探测网关本地 IPv6 echo，失败则回滚 IPv6 并安装拦截路由而 IPv4 继续；`require` 会失败并恢复；`off` 安装 IPv6 泄漏拦截但不分配地址。默认 MTU 1380、地址 `10.111.222.1/30`、IPv6 `fd74:7375:6261::1/64`、接口 `tsubasa0`（Linux/Windows）或 `utun`（macOS）。

| 症状 | 检查内容 |
| --- | --- |
| 无法打开适配器/提权 | 桌面以管理员运行，或从提权 shell 运行 CLI 并确认依赖工具；确认 TUN 驱动可加载。Windows 发布包为 x64/arm64 附带 Wintun。 |
| 隧道启动后回退 | 看第一条错误：MTU 范围（IPv6 auto/require 时 1280–1380，仅 `off` 可低至 576）、接口名冲突、路由表/DNS 后端。 |
| IPv6 auto 只得到 IPv4 | 本地网关 ICMPv6 探测失败并按设计回滚；改用可达的 `--ipv6-address`、明确选 `off`，或排查网关 IPv6、`enableIpv6` 与上游路由。 |
| DNS 失败 | TUN 模式 DNS 指向网关，服务端 `gateway.dnsUpstream` 必须能解析；检查本地 DNS 后端（Linux `--linux-dns-backend resolvectl|resolvconf`）。回退不是防泄漏修复。 |
| fake-TCP 不可用 | 改用 UDP，或在支持平台提供前置条件：Linux x64/arm64 原始套接字能力与 iptables/nftables，Windows x64 管理员 + WinDivert。Windows arm64/macOS 只支持 UDP；显式 fake-TCP/冲突的 Look 会失败。 |
| 运行被中断 | 下次启动会处理记录的日志；若清理失败，按错误中的恢复指引处理。路由恢复前不要删除挂起的日志。 |

服务端安装脚本与管理方式不用于桌面 TUN；Linux 桌面请使用受支持的 TUN 启动方式（root/CAP_NET_ADMIN 与 iproute2、resolvectl/resolvconf）。原始诊断可运行 `tun --control`，向 stdout 输出 NDJSON 的 `ready`、`stats`（约每 500 ms）与 `stopped`。统计含活跃/总会话、上行/下行字节与包、被拦截的 IPv6 包、丢弃包、活跃路径与载体计数。用 `--run-seconds N` 做限时运行，用 `--stop-on-stdin-eof` 配合监督进程。

- `--metrics ADDRESS`（回环 HTTP 或 `unix:PATH`）在 `/` 提供本地 JSON，在 `/metrics` 提供 Prometheus 文本，并有 `/healthz`、`/readyz`；它不是面向公网的 API。
- `--report DURATION` 打印本地记分卡（如 `30s`、`5m`，`0` 关闭）；与 `--control` 同用时写到 stderr，让 stdout 保持纯 NDJSON。记分卡仅用于诊断：它报告测量结果，不构成实测性能对等结论。
- 档案中的 FEC/HARQ/重排值配置 raw-IP Transport。适用处可用 `--fec auto|off`、`--fec-repairs`、`--fec-generation`、`--fec-flush-ms`、`--harq on|off`、`--reorder on|off`、重排保持/深度、keepalive/连接/空闲超时、载体、混淆、Look 与可选 `--cc on|off`；`--cc on|off` 由 `tun`、`serve`、`socks5` 与 `http` 接受，默认关，两端必须同时开启。它作用于应用数据报：队列最多 256 个数据报或 1 MiB，等待超过 50 ms 即丢弃，可靠流绕过 pacer；选择应匹配相应传输拓扑。
- 代理流可让多个 Look 路径共同承载；raw-IP `tun` 只接受一个 Look 路径。`tsubasa-sharp settings describe --json` 列出共享调优的默认值与范围。
- 桌面无法应用捕获更改时，先停止隧道并查看报告的恢复错误；关窗口不能代替干净停止。

## 系统代理与本地代理

桌面系统代理模式与 CLI `system-proxy` 只修改操作系统代理设置，不改路由，也不透明接管不遵守代理设置的应用。`system-proxy status` 查看当前状态；`system-proxy enable --endpoint HOST:PORT` 让支持代理的应用指向本地监听器；`disable` 恢复记录的原设置。若应用被中断且设置仍在，用 `system-proxy recover`（或 `doctor --recovery`）读取恢复账本；`--data-dir` 可指定账本目录。另一个隧道仍持有设置时不要运行恢复。

本地端点应是回环上的 `socks5`（默认 `127.0.0.1:1080`，默认混合 SOCKS5/HTTP）或 `http`（默认 `127.0.0.1:8080`，默认仅 HTTP）进程。SOCKS5 用户名/口令只由 SOCKS5 协议接受，HTTP 代理请求不受它保护。始终保持这些监听器绑定回环。SOCKS5 BIND 被拒绝；支持 CONNECT 与 UDP ASSOCIATE。HTTP 侧支持 absolute-form、CONNECT 与 Upgrade/101。

## 统一服务端

`serve` 读取严格 schema `tsubasa-sharp.server.config`、`mode: "server"` 的配置，接受版本 4、5、6；当前版本为 6，版本 4 没有 `listen.portEnd`，版本 5、6 必须提供它，版本 4、5 为迁移输入。未知或拼错的字段会直接失败，不会被忽略。生成的配置含顶层 `firewall` 与 `tuning` 对象，输入时均可省略并采用默认值。Linux 默认路径为 `/etc/tsubasa-sharp/server.json`；Windows 服务未由服务包装器传 `--config` 时使用等价的 program-data 路径。`--state-file PATH` 选择服务状态 JSON（schema `tsubasa-sharp.service-state`，版本 1），它报告当前状态并每 5 秒刷新一次心跳，未知健康状态会明确表示。`--windows-service` 是 Windows 服务宿主入口，应由服务管理器/安装器选择，而不是在交互式 shell 中运行。

**本地管理。** `serve --control ADDRESS` 启用本地管理接口（配置重载、启用时单独存在的 Mesh 状态及自更新操作）。ADDRESS 必须是带端口的回环主机或 `unix:PATH`：`127.0.0.1:PORT`、`[::1]:PORT`、`localhost:PORT` 或 Unix socket 路径。HTTP 层不认证，只应绑定回环/仅属主可访问的 socket 并保护主机账户。响应不含口令/分享 URI，但包含会话地址与计数。

| 端点 | 方法与内容 |
| --- | --- |
| `/v1/status` | GET — 网关计数与遥测（Transport、会话、路径、网关活动等） |
| `/v1/users` | GET — 当前已认证会话/用户及其 raw-IP 字节总量 |
| `/v1/flows` | GET — 网关流记录；代理流连接不会登记到这里的逐流记录 |
| `/v1/about` | GET — 产品版本、构建、协议、UTC 启动时间与运行时长 |
| `/v1/logs` | GET，带 `after` 游标与可选 `wait` — 读取有界脱敏内存日志环（最多 1000 行，等待上限 30 秒） |
| `/v1/settings` | GET — 服务端控制设置目录；POST — 严格校验，仅 `name` 可在线应用，其他改动返回 409 `restart_required` |
| `/v1/reload` | POST — 重新读取配置并在线应用名称、共享口令与命名对端变更；未变客户端保留会话与计数，变更或删除的客户端失去会话；其他设置需重启；POSIX 的 `SIGHUP` 即使没有 `--control` 也执行同类重载 |
| `/v1/mesh` | 仅同时提供 `--mesh DIR` 与 `--control` 时存在的 GET — 实时 Mesh 控制状态、签名映射交换与撤销，不含秘密 |
| `/v1/update` | GET — 启用自更新宿主时的持久化更新/试验状态与期限，不含确认令牌 |
| `/v1/update/trigger` | POST — 下载、校验并暂存签名候选，返回一次性票据，响应后停止服务以便服务管理器重启 |
| `/v1/update/keep` | POST — 以 `{generation, confirmationToken}` 确认运行中的试验 |
| `/v1/update/rollback` | POST — 恢复上一二进制，响应后停止服务以便重启 |

POSIX 的 `SIGHUP` 即使没有 `--control` 也执行同类在线重载，Windows 没有 SIGHUP 处理；它不是二进制零停机切换。仅在提供至少一个 `--self-update-*` 选项或 `TSUBASA_SELF_UPDATE_*` 环境变量时启用更新端点。服务端控制设置目录与 `tsubasa-sharp settings describe --json` 不同，后者说明共享客户端/服务端调优元数据、CLI 选项、默认值、范围、作用域与存储位置。

例如使用常见的回环端口：`curl http://127.0.0.1:9090/v1/status`。不要把端口暴露到网络。`serve --config PATH --check` 是无副作用的启动预检：校验配置与凭据、探测载体平台并绑定后立即释放网关与控制监听，不写状态或日志文件；它不加载也不校验 `--mesh` 状态，实际启动会以 `E_MESH_LIVE_LOAD_FAILED` 报告此类错误；报告格式与退出码见[服务端](server.md#控制-api-与状态)。systemd 下用 `systemctl status tsubasa-sharp` / `journalctl -u tsubasa-sharp` 检查服务与日志；Windows 用 Service Control Manager 或 `Get-Service TsubasaSharpServer`。安装器不修改防火墙；启动时配置错误应修 JSON 并重启服务。

**服务端 Transport 默认值。** 一个监听器同时接受 raw-IP TUN 客户端与流代理客户端，`streams: true` 才启用后者。`transport: auto` 保留 UDP，并在允许时于同一端口附加 fake-TCP；显式 `faketcp` 不支持时会失败。广告的 host/port 必须对客户端可达；默认广告地址是首个可用 IPv4，回退到回环只适合本地使用。setup 预检无法测试运营商防火墙/NAT；请开放选定的 UDP 端口，fake-TCP 还要保证 TCP 形状的 IPv4 流量能到达主机。

## 命名对端、分享与轮换

`setup server --peer NAME:CIDR[,CIDR...]` 创建一个命名凭据及其独立随机口令、允许前缀和各自的分享 URI/二维码。名称必须唯一，前缀必须在 `gateway.clientNetworks` 内且互不重叠；`setup server --peer` 要求每个前缀是 `/32` 或 `/128` 主机地址。多个对端时 `--uri-file PATH` / `--qr-png PATH` 必须含 `{name}` 占位符；二维码载荷上限为 2331 UTF-8 字节。`setup server` 默认开启流，并生成转发 TCP/UDP、支持本地 DNS 与网关本地 ICMP echo 的网关；不安装或启动服务。

`share inspect --uri URI` 或 `--file PATH` 只解析而不输出机密，加 `--json` 得机器可读的不含机密结果；`share export` 生成同样不含机密的导出；`share qr` 从 URI/文件渲染终端或 PNG 输出，覆盖已有文件需要 `--force`。分享输出含连接口令，请保密。泄漏时更换口令或重新生成对端，然后重启或重新加载服务端并只分发新分享；`POST /v1/reload` 会重新读取口令/对端变更并断开变更或删除凭据对应的会话，未变客户端继续，其他字段改动需重启。`setup server --force` 会重写输出文件，覆盖前先确认原文件。

## 实时 Mesh 宿主

`serve --mesh DIR` 显式启用基于离线 `mesh` 命令已有仅属主可读状态的实时 Mesh 运行时：`owner.pub`、`owner.token`、`node.seed`、`map.bin` 与可选 `shares.bin`。默认不启用；状态缺失或无效会在绑定前以 `E_MESH_LIVE_LOAD_FAILED` 失败，`--check` 不校验它。只有同时提供 `--control` 时才有 `GET /v1/mesh`，以 `tsubasa-sharp.mesh.live-status` v1 提供签名映射交换与撤销状态，不含秘密；撤销收回凭据并关闭 Mesh 会话。

当前只在服务端宿主提供实时功能。没有 Mesh 客户端运行时或界面、DHT、打洞、周期反熵、在线邀请交换、节点数据面或出口/路由转发；分享授权只记录和计数，不强制执行，VIA 只经具有 Relay 权限的活动对等体转发。其他实时隧道仍使用文档中的 `serve`、`relay`、`tun` 与代理。

## 更新、回滚与签名 rollout

**Feed 与暂存路径。** 以下命令不会安装或启动安装器：

- `update check` 校验 feed 元数据；`update download` 验证匹配资产并暂存到更新目录，然后打印路径。通过 `--feed`、`--channel`、`--asset-kind`、`--updates-dir`、`--public-key`、`--key-id` 或 `update --help` 所述的成对 `TSUBASA_UPDATE_*` 环境变量提供设置。更新 feed 用 ECDSA P-256 签名；签名、通道/资产/类型与校验和都必须通过。
- 桌面更新器使用内置信任锚（默认/测试构建中为演示密钥），显示可用性、进度与暂存位置，不自动启动安装器。Windows 二进制没有 Authenticode 签名，macOS 应用是 ad-hoc 未公证；依赖演示构建前请独立验证发布签名。
- `rollout status`、`rollout recover`、`rollout bootstrap --version 0.7.0 --release-dir DIR` 管理签名 Linux 更新账本/符号链接；`upgrade` 与 `rollback` 移向经核验的版本并按其文档处理 systemd 服务与健康检查。它们都需要运营者的本地公钥/信任根。
- Android/iOS 没有更新控制器；只从可信来源安装新的构建。

**显式签名自更新试验（CLI/服务端）。** 这是独立的可选路径，可安装经核验的同类试用版本，但不轮询、不定时触发、也不做零停机切换。`tsubasa-sharp self-update status|check|trigger|evaluate|keep|rollback|recover` 对应的 `serve --self-update-*` 宿主必须收到 feed 与运营者提供的信任材料；没有内置自更新信任锚。`trigger` 下载、校验并暂存签名候选，返回一次性确认票据，然后停止服务端以便监督进程重启。服务管理器必须启动磁盘上的二进制；运营者随后用 `evaluate --health` 给出健康结论（或由服务端在启动时检查），在期限前用票据 `keep` 确认试验，或用 `rollback` 恢复。`recover` 恢复中断的事务。打包单元不会自动启用这些选项。

feed、schema 与签名的细节见[packaging/UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md)，自更新的控制与生命周期见[服务端](server.md#自更新与签名部署)，安装/卸载布局见 [packaging/README.md](../../packaging/README.md)。

## 验证状态

发布验证覆盖协议行为、严格配置、本地数据路径、Linux 网关规划器、打包夹具，以及 CapProbed/CapAlong/拥塞控制等可选机制的确定性或回环场景。TLS 记录 Look 覆盖包含 CapAnyCut 协商、按对端 MSS 任意切分或乱序到达的回复分段重组，以及对未协商该位的对端保留完整首个 1400 字节前缀；固定上游 Look 互操作专项运行的五个选定场景全部通过。CapTwoKeys Look、实时 Mesh 控制、档案路由/重连与签名自更新有自动化覆盖，但尚无真实网络或丢包环境实验结论，不构成实测性能对等结论。可选载体、拥塞控制、pacing 与载体切换有自动化覆盖，但不保证吞吐、延迟、CPU 开销或投递。真实 Linux 实验记录的是隔离网络命名空间中用户态 TUN 终端与 DNS sink 的检查。内核网关实际启用、Windows/macOS TUN、真实网络上的 fake-TCP、完整 IPv6 矩阵、客户端互访、实体 Android/iOS 设备与 iOS 签名授权需要在目标环境中验证，自动化测试不能替代这些检查。

升级求助时，请附版本、操作系统/架构、载体/模式/特性、精确 CLI 或界面操作、退出/错误码、遮盖后的状态/控制输出，以及是否有挂起的恢复日志或账本。绝不要在公开渠道发送口令、分享 URI、二维码图片、含凭据的原始配置、密钥材料或抓包。
