# 客户端

**简体中文** | [English](../en/client.md) · [项目 README](../../README.zh-CN.md)

每个 v0.7.0 客户端都使用认证的 Transport。桌面或服务器发布包包含桌面应用及 `tsubasa-sharp` CLI；Android 与 iOS 使用共享的 raw-IP Transport 客户端。桌面应用另有本地服务器工作区；签名自更新试验是显式的 CLI/服务器路径。

## 桌面 GUI

桌面应用提供 Windows x64/arm64、Linux x64/arm64 与 macOS arm64 自包含构建。页面如下：

| 页面 | 用途 |
| --- | --- |
| **仪表盘** | 选择当前节点/档案，启停捕获方式，查看状态与恢复错误，并设置仅本次启动的 TUN IPv6 策略、拥塞控制与单个 Via 中继。 |
| **节点与档案** | 创建、编辑、删除并激活档案；探测端点可达性；导入分享 URI；导出档案或分享。 |
| **连接** | 有界的近期连接列表，仅在代理捕获模式填充；不是系统全部流量的清单。 |
| **日志** | 有界脱敏的本地诊断日志。 |
| **设置** | 捕获方式、代理协议、持久的高级 TUN 选项、语言、主题与更新。 |
| **服务器** | 编辑严格 v6 服务器配置（服务器/传输、命名对端、网关模式与内核网关字段、防火墙与共享调优），校验或原子保存，设置仅本次启动的服务端覆盖，检查就绪，并启动/停止本地 `serve` 进程，查看真实状态与有界日志。 |

在设置中选择 **English** 或 **简体中文** 以及浅色/深色/跟随系统。更新检查必须手动触发；下载经校验的资产只会暂存，不会执行或自动安装。服务器工作区编辑本地服务端配置与生命周期，而不是客户端档案。它持久化网关模式（`userspace`/`kernel`/`auto`）与内核网关字段（接口名、路由表、规则优先级、journal 路径、UDP 全锥）；调优编辑器还覆盖共享目录中的服务器调优与防火墙字段。独立的档案编辑器可持久化路由、重连策略和受支持的档案调优；当前不提供分享中的调优持久化。启动服务器时，工作区可覆盖拥塞控制、防火墙、尾部修复、网关后端、最大速率与控制地址，这些运行覆盖不写回 `server.json`。**检查就绪状态**用同一组覆盖对已保存且未修改的配置运行 `serve --check`，仅在本地进程已停止或处于失败状态时可用，并且不会启动服务器。桌面界面不提供 `--workers`、`--windows-service` 或 `serve --self-update-*` 的控件。显式签名自更新试验属于 `tsubasa-sharp self-update` 与按需启用的 `serve --self-update-*`；桌面设置不安装试验版本，也不提供回滚。

### 捕获方式

| 方式 | 行为 | 注意 |
| --- | --- | --- |
| **TUN（Layer 3 VPN）** | 创建系统 TUN 设备，经 Transport 承载完整 raw IPv4/IPv6 包。 | Windows/Linux/macOS 默认；需管理员/root；MTU 默认 1380，IPv6 策略默认 `auto`，探测不可用时安装防泄漏路由；仪表盘可按次覆盖 IPv6 策略。 |
| **系统代理** | 启动本地回环监听器并修改 OS 代理设置，停止时恢复。 | 只影响遵守系统代理的应用。Windows 可用混合或仅 HTTP；Linux/macOS 需要混合。 |
| **仅本地代理** | 只在 OS 分配的随机回环端口启动代理。 | 可选混合、仅 HTTP 或仅 SOCKS5；不修改路由或系统代理。 |

TUN 没有代理协议选择器。桌面代理监听器不认证且只绑定回环，请勿转发其端口；应用不配置代理用户名/口令。TUN 下档案级 FEC、HARQ 与重排取值来自档案；拥塞控制与 IPv6 策略在仪表盘提供仅本次启动的覆盖，未覆盖时继承档案/默认行为，因此 IPv6 默认为 `auto`。

高级 TUN 设置默认折叠，下次启动 TUN 时生效：接口名、MTU 1280–1380（默认 1380）、UDP 路径数 1–16（默认 1）以及 Windows 可选 `wintun.dll` 路径。运行会话时保存设置不会重定向现有会话，请停止、修改后重新启动。启动 TUN 时提权：Windows 请求 UAC，Linux 使用 `pkexec`，macOS 使用 `osascript`，并保留调用用户配置目录供提权子进程使用。

仪表盘还提供**本次启动的隧道策略**：IPv6 `auto`/`off`/`require`（默认 `auto`）、拥塞控制 `inherit`/`on`/`off`（默认 `inherit`），以及可选的 Via 主机、端口和口令。这些运行覆盖不会写入档案、`capture.json` 或日志，并会在 TUN 工作区重建时重置。`auto` 探测 IPv6 并在不可用时拦截泄漏，`off` 强制关闭，`require` 在探测失败时拒绝启动。Via 是单个最终 raw-IP 中继，不能与 Look、多服务器档案或 fake-TCP 外跳组合；主机填写域名或 IP 字面量（不加方括号），端口范围 1–65535。口令留空则使用 `TSUBASA_VIA_PASSWORD`；非空口令只经子进程环境传递，每次启动尝试后清除，并在日志中脱敏。

**就绪与恢复。** 启动等待选定后端就绪。正常停止经恢复日志/账本还原 TUN 路由/DNS 或系统代理，只有确认恢复成功才报告成功。失败或中断的启停可能留下待恢复状态，请按界面提示或 `tsubasa-sharp doctor --recovery` 处理。TUN 不是通用 kill switch；清理失败时流量可能中断或走其他路由。

### 配置档案

档案保存在每用户应用数据目录 `TsubasaSharp/profiles/<id>.profile.json`，活动 ID 位于 `active-profile`。CLI 与 GUI 共享该目录。GUI 字段包括：

- ID、显示名、服务器主机与端口；
- 口令环境变量名，以及本次应用会话内可选的运行时口令；
- FEC 代数 1–256、修复数 0–64、HARQ、重排；
- 可选的额外服务器端点（`servers[]`），按故障转移顺序排列且首选端点在前；一次只用一个端点，不做负载均衡或流量聚合；
- 可选直连路由（CIDR 前缀，最多 256 条；未指定时应用默认路由）与重连策略：默认启用，初始延迟 1000 ms、最大延迟 30000 ms、无限重试（`0`）、单次超时 30000 ms、健康检查间隔 2000 ms；
- 可选的共享 `tuning`（传输、MTU 校准、保留会话、流控窗口及流限速/尾部修复）；无密钥导出和分享 URI 省略 tuning；
- 混淆前缀（关闭、随机或 TLS 记录）、载体（自动、仅 UDP 或 fake-TCP，位于高级选项）、可选 QUIC Look 主机名。

新档案创建时可选用起始方案 **推荐** 或 **兼容上游版本**。当前值会明确写入，之后编辑不会按方案重写档案。Look 不能与混淆组合，并要求非 fake-TCP 载体。最多 64 个档案；ID 为 1–40 个小写字母/数字/连字符，不能是 Windows 保留设备名；非法文件会被列出并跳过，不会静默覆盖。

活动档案的更改在下次会话启动时生效。延迟探测是对服务器端点直接做 TCP 握手，并非隧道往返时延。档案不保存口令或口令哈希；既无运行时口令也无指定环境变量时，启动会报告口令缺失。请设置启动应用所用环境中的变量。签名自更新试验不会自动写入或激活客户端档案。

### 分享与导出

- **导入** 接受 `tsubasa-sharp://v1/share?…` URI（含明文连接口令）。ID 已存在时可覆盖替换，或以新 ID 另存为副本；覆盖会替换已保存的本次运行口令，副本有自己的 ID。
- **导出档案** 写入与 `share export`/`profile export` 相同的无密钥 JSON 或文本诊断：带校验和，但无密钥 SHA-256 只是完整性检查，不是加密，也不能恢复口令或成为可用分享。
- **分享 URI/二维码** 是秘密输出。只有分享面板打开且运行时或环境变量可提供口令时 GUI 才能生成；保存会把明文口令写入选定文件，按口令保护。

准确档案与导出 schema 见[配置](configuration.md#客户端配置档案)，`capture.json` 见[桌面捕获首选项](configuration.md#桌面捕获首选项)。

## 命令行 TUN

`tsubasa-sharp tun` 是 raw-IP Layer 3 客户端：从真实 OS TUN 适配器捕获完整 IPv4/IPv6 包，不终止用户态 TCP，不提供 SOCKS5，也不执行域名规则或 fake-IP DNS。

```sh
tsubasa-sharp tun --profile /path/to/TsubasaSharp/profiles/office.profile.json
```

无覆盖参数时，档案提供服务器、口令环境变量名、载体、混淆与 Look。服务器主机名在每次连接尝试时解析，优先 IPv4、其次 IPv6，选定地址在本次会话期间固定并绕过其路由以避免回环进 TUN。启用重连时，失败或活动名称地址变化会重新解析端点，但不重装 TUN 设备。口令来自 `PasswordEnvironmentVariable` 或 `--password`，经 Argon2id 派生会话 PSK；每个会话强制协商混合 ML-KEM，无关闭开关。

- **接口：** Linux/Windows 默认 `tsubasa0`；macOS 使用系统分配的 `utun`。
- **地址与 MTU：** IPv4 `10.111.222.1/30`、IPv6 `fd74:7375:6261::1/64`；非默认地址需匹配服务器 `localAddresses` 与对端范围。MTU 默认 1380；IPv6 `auto`/`require` 时 1280–1380，仅 `--ipv6 off` 可低至 576。
- **IPv6：** `--ipv6 auto|off|require`（默认 `auto`）。`auto` 安装 IPv6 后发送网关本地 ICMPv6 echo 探测，只有有效回复才激活；失败时回滚 IPv6、安装防泄漏路由并继续 IPv4（状态 `blocked`）。`require` 探测失败即停止并恢复；`off` 安装拦截路由且不发送 IPv6。仅 IPv6 的服务端端点不可用时失败并恢复。
- **DNS 与传输：** DNS 由客户端地址推导网关对端，无单独 DNS Transport 选项。`--transport udp|faketcp|auto` 覆盖档案载体；`auto` 优先 UDP，平台支持时附加 fake-TCP，按实测条件切换，重连预算一半用于尝试 UDP，之后以 fake-TCP 为主并继续探测；fake-TCP 不可用时保持 UDP。混淆强制 UDP；Look 使用 UDP 上的 QUIC 形状，显式 `faketcp` 时使用 TLS 记录形状。
- **路径与调优：** `--paths 1..16` 为同一端点增加本地 UDP 路径；raw-IP `tun` 的 Look 只允许一个路径，且服务端必须允许 UDP。FEC 选项为 `--fec auto|off`、`--fec-generation`、`--fec-repairs`、`--fec-flush-ms`，另有成对 `--harq`、`--reorder`、`--reorder-hold-ms`、`--reorder-depth`；修复数上限 64。`--cc on` 启用可选拥塞控制与 pacing；`--report 30s|5m` 输出周期路径记分卡（默认 30 秒，`0` 关闭，写入 stderr）。

### 观测与恢复

- `--control` 向 stdout 写 NDJSON：`ready`（接口、IPv6/状态、MTU、后端、传输、活动路径、前端、服务器）、每 500 ms 的 `stats`（字节/包、丢弃、IPv6 拦截、连接/路径与载体/投递/丢失/RTT 等）及 `stopped`；日志写 stderr。
- `--metrics 127.0.0.1:PORT` 或 `--metrics unix:PATH` 在 `/` 提供 JSON、`/metrics` 提供 Prometheus 文本，并有 `/healthz`、`/readyz`；保持回环/本地。
- `--journal PATH` 选择恢复日志（默认平台路径）。不要通过删除日志掩盖恢复失败；正常停止或由下次启动恢复。`doctor --recovery` 检查挂起的 TUN 日志与系统代理账本。
- 还支持 `--run-seconds 1..86400`、`--stop-on-stdin-eof`、地址/MTU/接口覆盖、`--wintun-dll`、`--linux-dns-backend resolvectl|resolvconf`，供服务托管与测试使用。

**平台条件。** Linux 需 root 或 `CAP_NET_ADMIN`、`iproute2` 与适用的 `resolvectl`/`resolvconf`；macOS 需 root 或相应授权并使用系统网络工具；Windows 需管理员与随包 Wintun（或显式 `--wintun-dll`）。fake-TCP 还需 Linux 原始套接字能力与 RST 抑制，或 Windows x64 管理员/WinDivert。全部选项见 [CLI 参考](cli.md#tun)，数据路径见[协议](protocol.md#raw-ip-三层-tun)。

## 本地代理与中继

`socks5` 默认在 `127.0.0.1:1080` 提供混合 SOCKS5/HTTP，支持 SOCKS5 CONNECT（IPv4、IPv6、域名）与 UDP ASSOCIATE（FRAG=0；中继支持 UDP 时可处理 IPv4/IPv6/域名）；SOCKS5 BIND 被拒绝。HTTP 侧支持 CONNECT、absolute-form、keep-alive、分块 body、临时响应、HEAD 与 Upgrade/101。域名在出口解析，本地不解析；代理不拦截 TLS。

`http` 是仅 HTTP 命令，有档案时默认 `127.0.0.1:8080`。两条命令都经 UDP 或 fake-TCP 载体使用可靠流路径（TCP 目标与 `udp:` 流数据报），要求混合后量子与支持 CapStream 的服务端；开启 `streams` 的 `serve` 提供该能力。档案提供服务器、载体、Look 与混淆；本地流代理忽略档案 FEC/HARQ/重排并告警。带 Look 主机名的档案仍必须遵守 Look 规则；档案路由和重连策略仅属于客户端 TUN，不作用于本地代理。

`--protocol mixed|http|socks5` 选择本地协议（`socks5` 默认混合，`http` 默认仅 HTTP）。代理级认证仅用于 SOCKS5，使用 `--proxy-username`/`--proxy-passphrase`（RFC 1929）；HTTP 代理请求不认证。除额外防火墙与风险控制外保持回环绑定；非回环会告警，代理没有 Unix socket 监听。`socks5 --system-proxy` 在退出或失败时恢复系统代理；`http --system-proxy` 仅可用于平台支持仅 HTTP 角色的场合。

代理流可使用 `--paths` 多路径；协商 CapBack 时，额外 Look 路径作为 Back 流加入同一会话（raw-IP `tun` 仍只允许一个 Look 路径）。`tsubasa-sharp relay --listen HOST:PORT --server HOST:PORT` 是经另一中继连接的本地转发入口，不是代理；监听侧要求兼容的会话端点（例如另一个 relay/客户端）。`relay --next`、`--carry-listen`、`socks5/http --via`、`--paths`、`--hops` 见 [CLI 参考](cli.md)。

## Android 与 iOS

- **Android：** 通用 APK，含 arm64-v8a 与 x86_64。使用 Android `VpnService` 与 `LatestRawIpTunnelClient` 经 Transport 传输。不通过 Google Play 分发，请旁加载。自动化测试不能验证实体设备的 VPN 行为，请在目标设备上验证；移动应用没有应用内更新。
- **iOS：** arm64 应用及使用 raw-IP 客户端的 Packet Tunnel 扩展。ad-hoc/自签名 IPA 不能在零售设备启用 Network Extensions；实际隧道需用付费 Apple Developer 团队和匹配的 Network Extensions/App Groups 授权重新签名应用**与**扩展。否则档案管理与查看可用但隧道不工作。仅当所有可选 Apple 签名秘密配置齐备时才生成单独签名的 IPA。实体设备运行验证取决于设备与签名配置，单元测试不提供该验证；没有应用商店更新机制。

发布资产与签名说明见 [packaging](../../packaging/README.md#android-and-ios)。

## 命令行客户端

`tsubasa-sharp` 是各服务端与桌面发布包中的 NativeAOT 可执行文件。GUI 与 CLI 共享档案目录及活动指针，但 `socks5 --profile`、`tun --profile` 接受的是档案 JSON 文件路径，不读取活动指针；`profile use ID` 只修改指针，不启动会话。

```sh
export TSUBASA_PASSWORD='replace-with-your-password'
tsubasa-sharp profile import --uri 'tsubasa-sharp://v1/share?...' --id office
tsubasa-sharp profile use office
tsubasa-sharp socks5 --profile /path/to/TsubasaSharp/profiles/office.profile.json --listen 127.0.0.1:1080
sudo tsubasa-sharp tun --profile /path/to/TsubasaSharp/profiles/office.profile.json
```

`profile import` 导入分享 URI/文件但不保存或打印口令；请设置档案记录的 `passwordEnvironmentVariable`（默认 `TSUBASA_PASSWORD`）。`profile create --server HOST:PORT --preset recommended|upstream-compatible|basic` 可预生成新档案。`socks5` 默认混合 SOCKS5/HTTP，`http` 默认仅 HTTP；两者默认不认证且应只绑定回环。

公开能力包括 CapPq、CapStream、CapDatagram、Cap310、Cap312 与 CapWaits；会话始终要求 CapPq。`tsubasa-sharp settings describe --json` 列出共享调优元数据、CLI 选项、默认值、范围与存储位置；`mesh` 提供离线本地身份、成员、映射、邀请与分享工具，不打开实时 Mesh 网络。

平台限制速查见[文档首页](index.md#验证边界)。
