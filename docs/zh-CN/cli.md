# CLI 参考

**简体中文** | [English](../en/cli.md) · [文档索引](index.md)

`lingran` 是客户端 CLI；`Lingran.ServerHost` 是出口与 cover 服务器。两者都是前台宿主：除非显式使用文档中的 `service` 命令，否则不会安装、启动或托管操作系统服务。所有参数都严格校验：未知选项、重复项、缺值或冲突模式都会失败关闭并返回非零退出码。完整的内置说明以 `lingran --help` 或 `Lingran.ServerHost --help` 为准。

## 客户端命令

```text
lingran check-config --config <file> [--secret-file-root <dir>] [--check-secrets] [--trust-root <file>] [--dns-trust-root <file>] [--rule-set-store <dir>] [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]] [--system-dns --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <dir>]
lingran run --config <file> [--secret-file-root <dir>] [--trust-root <file>] [--dns-trust-root <file>] [--rule-set-store <dir>] [--streamcore-rate-control fate|brutal|bbr] [--streamcore-rate-mbps <n>] [--streamcore-udp-offload] [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]] [--tun-state-dir <dir>] [--tun-adapter <name>] [--tun-create] [--tun-wintun-dll <file>] [--system-dns --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]]
lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]
lingran system-dns-restore --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]
lingran system-dns-recover --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]
lingran rule-sets-bootstrap --store <dir>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
lingran help
```

### check-config

解析并校验 JSON 文档、绝对路径与默认路由策略，不打开 socket。`mode` 为 `split` 或 `full` 的 `tun` 配置段也会在此校验，包括 TUN 选项与路由检查，但不打开设备、不创建状态目录、不修改路由也不提权。`--check-secrets` 还会解析凭据并校验宿主组合（证书/私钥、监听器与载体配置），需要 `--trust-root`。退出码：`0` 接受，`1` 运行时或策略失败，`2` 用法错误，`3` check-config 拒绝。带 `--system-dns` 时还会校验接管策略与状态目录，并打印选中的目标、监听器与直连上游模式；它不绑定 53 端口、不写日志，也不修改操作系统 DNS 设置。

### simulate-policy

仅做离线假设评估：用调用方提供的合成流事实评估编译后的策略，并打印决策及有序解释。它假设所有出口健康，不读取密钥、不打开 socket 或监听器、不发送 DNS 或订阅请求，也从不连接。`--facts` 是严格的合成 JSON 文档（支持 RFC 6901 转义序列）：

```json
{ "version": 1, "flows": [{
  "domain": "api.example.com",
  "destinationAddress": "203.0.113.10",
  "sourceAddress": "127.0.0.1",
  "destinationPort": 443, "sourcePort": 52144, "transport": "tcp"
}] }
```

省略的流字段保持未知。结果是 `block`、`reject` 或 `route`，并带匹配的规则与池。`ruleSet` 匹配不会展开；请先编译存储，或提供显式规则。例如 `lingran simulate-policy --config client.json --facts facts.json`。

### run

组合配置的客户端宿主，启动回环 SOCKS5/HTTP CONNECT 监听器并等待 Ctrl+C。默认单节点 `streamCore` 组合三承载链：基于 UDP 的 StreamCore → FastTCP raw（`lossyWan`，端口 `quicStream.port + 1`）→ 同端口 TLS-TCP 回退；三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。StreamCore 与 FastTCP raw 对 UDP 与 ICMP echo 使用原生不可靠数据报；TLS-TCP 在 TLS-TCP 流内以有界 FIFO 消息流承载 UDP 关联，并在单条流内串行承载 ICMP echo，因此较慢，但在只有 TCP 可用时可用。FastTCP raw 读取共享的 `LINGRAN_FASTTCP_ADMISSION_KEY`，并自动检测已有 Linux TUN 接口或 Windows WinDivert 供应；如果密钥、设备或权限不可用，客户端打印 `cli.fasttcp_raw_skipped` 警告并继续使用 StreamCore → TLS-TCP。`fastTcpFallback: false` 跳过 raw 层；遗留 raw-only 模式（raw 块配合 `tcpFallback: false` 且未设置 `fastTcpFallback`）失败关闭。`tlsTcp` 直接选择 TLS-TCP。`--trust-root` 必需（1–64 个 PEM CERTIFICATE 块），并替代平台信任用于所有 `quicStream` 载体。SOCKS5 UDP ASSOCIATE 经活跃承载的 UDP 路径传输；切换活跃承载会关闭已有 UDP 与 ICMP 关联，绝不迁移它们。`--system-dns` 是另一个显式 opt-in，会把系统解析器重定向到本地转发器；见下文。

当配置需要当前进程缺少的权限时，交互式 `run` 会按需请求提权；见下文“按需提权”。

**自动 TUN 宿主。** 当配置包含 `mode` 为 `split` 或 `full` 的 `tun` 配置段时，`run` 还会自动启动跨平台 TUN 宿主以及全局/分流 VPN 数据路径；不需要单独的显式启用参数。`run` 仍需要 `--trust-root` 与至少一个已连接的直接中继端点（否则为 `cli.tun_relay_unavailable`）。`--tun-state-dir <dir>` 在 Windows、Linux 与 macOS 上均可选，默认使用 LocalApplicationData/Lingran/tun 并提供安全临时回退。`--tun-adapter <name>`（默认 `Lingran`）、`--tun-create` 与 `--tun-wintun-dll <file>` 是 Windows 专用的可选控制项；Linux 与 macOS 拒绝这些参数，并自动选择平台 TUN 设备。TUN `full` 捕获全部 IPv4 流量，并在 `tun.includeIpv6` 启用（默认 true）时捕获 IPv6；`split` 只捕获配置的 CIDR。自定义 DNS、`systemProxy.enabled`、`--rule-set-store` 与 `--system-dns` 不能与 TUN 组合。发往 UDP/53 的 DNS 是普通隧道 UDP 载荷，不是本地 DNS 代理。TCP 由进程内用户态栈终结，TCP、UDP 与 ICMP 流经同一 ClientHost 策略与选中的承载分发，没有直连回退。回滚失败会保留日志并以非零退出；启动恢复要求适配器存在。见 [TUN 与 VPN](tun.md)。

StreamCore 选项：`--streamcore-rate-control fate|brutal|bbr`（默认 `fate`）、`--streamcore-rate-mbps <n>`（仅配合 `brutal`，`0 < n <= 100000`）与 `--streamcore-udp-offload`（Linux GSO/GRO，默认关闭；不支持的内核回退到托管路径）。在非 Linux 或非 StreamCore profile 上请求 `--streamcore-udp-offload` 会被拒绝。`--tls12-compatibility` 是 ServerHost 选项，对 `quicStream` 会被拒绝。

FastTCP raw 默认在两端使用 `protocolProfile: lossyWan`（BBR、100 Mbps 初始 pacing 与自适应弱网调优）；显式 `protocolProfile: default` 选择原始调优。Linux 上 TLS-TCP 可用时优先原生 OpenSSL 3 并请求 kTLS，否则使用平台 TLS；`LINGRAN_TLS_TCP_TLS_BACKEND=portable|platform|openssl|auto` 可覆盖后端，`LINGRAN_TLS_TCP_KTLS=0` 关闭 kTLS。TLS-TCP 多载体自动调优默认启用，但仅在存在有效的正数 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 探测值时选择高带宽配置（>=300 Mbps：4 个载体、固定 24 MiB 窗口、最多 8 条流；更低的值：1 个自适应载体；缺失/无效：单载体手动默认值）。`LINGRAN_TLS_TCP_AUTO_HB=0` 禁用自动策略，`LINGRAN_TLS_TCP_CARRIERS` 显式设置载体数量。

### 按需提权

在打开特权设备或修改系统状态之前，如果当前进程缺少所需权限，且标准输入、输出和错误都连接到交互式终端，CLI 会请求提权。Windows 使用 UAC 提示；Linux 与 macOS 使用 `sudo`，并通过 `--preserve-env` 保留 `LINGRAN_*` 变量以及任何配置的 FastTCP admission key 环境变量。Lingran 从不读取密码，密码仅由原生 sudo 提示处理。必选操作包括 `run --system-dns`、`tun.mode` 为 `split` 或 `full` 且操作系统要求提权来打开 TUN 设备或修改路由的 `run`、`system-dns-restore`、`system-dns-recover` 以及 Linux 的 `network-tuning apply`/`restore`。默认三级链把 FastTCP raw 提权视为可选操作：仅当 raw 密钥、设备和配置都能解析，且当前进程缺少网络管理员权限时才请求；拒绝或取消后打印警告并继续使用 StreamCore → TLS-TCP。遗留 raw-only 模式失败关闭。无法自动请求时（stdio 重定向、`LINGRAN_NO_ELEVATION=1`，或提权重启后仍缺少权限），CLI 打印提权错误和可直接复制的命令。必选提权被拒绝、取消或启动失败时退出码为 `126`；状态与校验命令从不请求提权。提权成功时，交互式父进程等待提权子进程，并以子进程退出码结束。提权后的子进程带有 `LINGRAN_ELEVATION_ATTEMPT=1`，用于防止重复启动循环。

### system-proxy-restore 与 system-proxy-recover

`systemProxy.enabled` 在每次 `check-config` 与 `run` 时都要求 `--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <已存在的绝对目录>`。macOS 上用 `--system-proxy-service <name>` 选择一个 `networksetup` 服务（只能一个值；多个值会被拒绝）。当 `systemProxy.enabled` 为 false 时这些选项无效，两个显式日志命令除外。`system-proxy-restore` 把捕获的值从日志写回后返回；`system-proxy-recover` 从被中断的会话恢复日志。正常退出会在释放监听器之前恢复值；恢复失败会保留日志并返回非零。没有崩溃自动恢复或看门狗。

### system-dns、system-dns-restore 与 system-dns-recover

`--system-dns` 是 `run` 的显式 opt-in（`check-config` 也接受以做校验），必须配合 `--system-dns-state-dir <已存在的绝对非重解析目录>`；目录中若存在 `journal.json` 与 `writer.lock`，它们必须是普通文件。它要求自定义 DNS 使用 IP 字面量端点并由 `--dns-trust-root` 保护的加密 `doh`/`dot` 上游，或位于回环地址的 `udp`/`tcp` 上游；`system` 模式、Fake-IP、远程明文与主机名端点都会被拒绝。Windows 上可用 `--system-dns-interface <名称>` 指定网卡；省略时使用活动的 IPv4 默认路由网卡。macOS 上必须用 `--system-dns-service <名称>` 选择确切的 `networksetup` 服务。Linux 拒绝这两个目标参数。

客户端在 UDP 与 TCP 上同时绑定 `127.0.0.1:53` 与 `[::1]:53`，并把查询直接转发到配置的上游，而不是经代理隧道。绑定或策略失败不会修改系统 DNS。修改前会写入带完整性校验的原始解析器状态日志；步骤失败或被取消时回滚已完成的改动并返回非零；若无法验证回滚结果，则保留日志并需要恢复。正常退出与取消会在监听器停止前恢复已修改的内容。未解决的日志会阻止下一次接管（`cli.system_dns_recovery_required`），直到用相同状态目录、目标参数和足够权限运行 `system-dns-restore`（写回捕获的值）或 `system-dns-recover`（恢复被中断的会话）。恢复失败会保留日志并返回非零。没有崩溃自动恢复或看门狗。`--system-dns` 与 TUN 模式（`tun.mode` 为 split/full）及 `--tun-*` 选项冲突。

交互式 `run --system-dns`、`system-dns-restore` 与 `system-dns-recover` 在需要时会自动请求提权（见上文“按需提权”）。

### rule-sets-bootstrap

`rule-sets-bootstrap --store <新的空目录或已初始化目录>` 离线校验内嵌的 `v20261227` 规范规则集，写入应用自有的更新清单，并设为初始活动 bundle。它不读取配置或密钥，也不发起网络请求。之后 `--rule-set-store <dir>` 让 `check-config` 离线校验活动 bundle；`simulate-policy` 只读加载；`run` 还会在到期时检查配置的公开 GitHub 订阅，并把成功更新编译到存储中供下次运行使用（不热重载）。

### network-tuning

仅限 Linux 且从不自动执行。`status` 只读。`apply --consent` 需要有效 root 权限，只把 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 的上限提高到最多 32 MiB，校验两次写回并记录原值。`apply --consent --persist` 还会安装 `/etc/sysctl.d/90-lingran-tcp-autotune.conf`；不加时只影响运行时。`restore --consent` 需要 root，恢复基线并移除自有 drop-in。它从不写 `net.core.*`；需要高 UDP 吞吐时请自行设置 `net.core.rmem_max >= 32 MiB`。

交互式 `apply`/`restore` 在需要时会自动请求提权；非交互调用则打印可直接复制的命令。

## 客户端选项

| 选项 | 说明 |
| :--- | :--- |
| `--config <file>` | `check-config`、`simulate-policy`、`run` 必需。严格的 version 1 JSON。 |
| `--facts <file>` | 仅 `simulate-policy`。严格合成流事实 JSON。 |
| `--secret-file-root <dir>` | 仅属主可访问的目录，包含文件凭据引用（`kind: file`）。 |
| `--check-secrets` | 仅 `check-config`：解析凭据并校验宿主组合；需要 `--trust-root`。 |
| `--trust-root <file>` | PEM CERTIFICATE 包（1–64 个锚点），替代平台信任用于 StreamCore、FastTCP raw 与 TLS-TCP；`run` 与 `check-config --check-secrets` 必需。 |
| `--dns-trust-root <file>` | 用于 DoH/DoT DNS 上游的 PEM CERTIFICATE 包（1–64 个锚点）；自定义 DNS 使用任一加密上游时必需。 |
| `--system-dns` | 仅 `run` 与 `check-config`：启用带本地回环 DNS 转发器的操作系统解析器接管。需要 `--system-dns-state-dir` 与自定义加密或回环 DNS 策略；`run` 需要管理员权限，交互式且缺少权限时会请求 UAC/sudo（见“按需提权”）。与 TUN 模式及 `--tun-*` 冲突。 |
| `--system-dns-state-dir <dir>` | 已存在的绝对、非重解析目录，用于接管日志；带 `--system-dns` 以及 `system-dns-restore`/`system-dns-recover` 时必需。 |
| `--system-dns-interface <name>` | Windows 目标网卡；省略时选择活动的 IPv4 默认路由网卡。可与 `--system-dns` 及两个维护命令一起使用。 |
| `--system-dns-service <name>` | macOS `networksetup` 服务名；在 macOS 上必需。可与 `--system-dns` 及两个维护命令一起使用。 |
| `--rule-set-store <dir>` | 使用已初始化本地更新存储的活动 bundle 替代内嵌规则集。启用 TUN 模式时被拒绝。 |
| `--streamcore-rate-control <mode>` | `streamCore` 流的 `fate`（默认）、`brutal` 或 `bbr`。 |
| `--streamcore-rate-mbps <n>` | 仅 `brutal` 的固定发送速率；`0 < n <= 100000`。 |
| `--streamcore-udp-offload` | 显式启用自有 StreamCore UDP socket 上的 Linux `UDP_SEGMENT`（GSO）与 `UDP_GRO`。默认关闭。 |
| `--system-proxy-consent <os>` | `windows`、`linux-gnome` 或 `macos`；托管系统代理变更的逐次显式同意。 |
| `--system-proxy-app-data <dir>` | 已存在的绝对非重解析目录，用于系统代理日志。 |
| `--system-proxy-service <name>` | macOS `networksetup` 服务名；只与 `macos` 同意一起有效。 |
| `--store <dir>` | 仅 `rule-sets-bootstrap`：新的空目录或已初始化的存储。 |
| `--consent` | `network-tuning apply` 与 `restore` 必需；从不隐含于配置或 `run`。 |
| `--persist` | 仅 `network-tuning apply`：安装自有 `sysctl.d` drop-in 以持久化。 |
| `--tun-state-dir <dir>` | 当 `tun.mode` 为 split 或 full 时，可选的绝对、非重解析目录，用于独占 TUN 宿主锁与持久路由事务日志。默认使用 LocalApplicationData/Lingran/tun 并提供安全临时回退；Windows、Linux 与 macOS 均接受。 |
| `--tun-adapter <name>` | Windows 专用可选 Wintun 适配器名称，用于启用 TUN 的 `run`；默认 `Lingran`。Linux 与 macOS 自动选择平台 TUN 设备并拒绝该参数。 |
| `--tun-create` | Windows 专用可选；使用官方 Wintun 驱动创建 Wintun 适配器，而不是打开已有适配器。Linux 与 macOS 拒绝。 |
| `--tun-wintun-dll <file>` | Windows 专用可选官方 `wintun.dll` 绝对路径；省略时只加载可执行文件旁的 DLL。Linux 与 macOS 拒绝。 |
| `-h`, `--help` | 打印帮助并退出 0。 |

## ServerHost 命令

```text
Lingran.ServerHost serve --config <file> [options]
Lingran.ServerHost check-config --config <file> [options]
Lingran.ServerHost token <issue|list|revoke|rotate> --store <dir> [options]
Lingran.ServerHost service install|uninstall|status [options]
```

`serve` 校验严格文档并启动 cover/出口监听器；`check-config` 只校验不绑定。`--config` 与 `--store` 在文档要求处必须为绝对路径。令牌管理：

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

`issue` 在需要时创建存储，并打印描述符与明文令牌一次（或用 `--output` 把令牌写入新的受保护文件）。`list` 只打印描述符。`revoke` 按 id 删除令牌。`rotate` 原子替换同一 id 与令牌目录的摘要，旧令牌立即失效；授权有效期 1–90 天（默认 30）。list/revoke/rotate 遇到缺失存储时失败关闭。

### ServerHost 选项

| 选项 | 说明 |
| :--- | :--- |
| `--config <file>` | 显式 ServerConfig JSON；`serve` 与 `check-config` 必需。 |
| `--allow-external-certificate-files` | 允许来自路径或密钥的手动 PEM/PFX 材料；`manualPem` 与 `manualPfx` 在两个命令上都需要。 |
| `--secret-file-root <dir>` | `kind: file` 的 `SecretReference` 的根目录。 |
| `--tls12-compatibility` | 为旧版/测试启用 TLS 1.2；文档包含 `quicStream` 时被拒绝。 |
| `--ephemeral-ports-for-testing` | 把公开监听器绑定到未使用的测试端口（仅测试）。 |
| `--streamcore-rate-control <mode>` | `fate`（默认）、`brutal` 或 `bbr`；显式 StreamCore 节奏/拥塞策略。 |
| `--streamcore-rate-mbps <n>` | `brutal` 的固定发送速率（Mbps）；`0 < n <= 100000`。 |
| `--streamcore-udp-offload` | 在共享 StreamCore 监听器上显式启用 Linux GSO/GRO（默认关闭）。 |
| `--fasttcp-bootstrap-port <port>` | 可选显式 bootstrap 目标端口；raw FastTCP 省略时自动挂载。 |
| `--fasttcp-bootstrap-key-env <name>` | 可选 bootstrap HMAC 密钥环境变量（base64/base64url/hex，至少 32 字节）。 |
| `--fasttcp-bootstrap-token-store <dir>` | 与 `token` 共享的持久 bearer 令牌目录（可选；显式模式默认内存）。 |
| `--fasttcp-raw-linux-tun <if>` | 在现有 Linux TUN 接口上显式启用 raw FastTCP 监听器（root 或 CAP_NET_ADMIN）。 |
| `--fasttcp-raw-windivert-dir <path>` | raw FastTCP 的可选显式 WinDivert.dll 路径或目录（Administrator）。Windows 上省略时，只要通过其他 raw 参数启用 raw FastTCP，就使用可执行文件旁随包提供的 WinDivert 2.2.2 x64 文件。 |
| `--fasttcp-raw-windivert-filter <expr>` | 可选的显式 WinDivert 网络层过滤器。Windows 上省略时，从 raw 绑定地址与端口推导窄过滤器。 |
| `--fasttcp-raw-key-env <name>` | 保存 raw FastTCP 准入密钥的环境变量（base64/base64url/hex，至少 16 字节；默认 `LINGRAN_FASTTCP_ADMISSION_KEY`）。 |
| `--fasttcp-raw-port <port>` | 显式 CLI 模式的独立 raw FastTCP TCP 监听端口（默认 `quicStream.port + 1`，不同于 `quicStream.port`）。 |
| `--fasttcp-raw-protocol-profile <default\|lossy-wan>` | raw FastTCP 协议配置；`lossy-wan`（默认）选择 BBR、100 Mbps 初始 pacing 与自适应弱网调优，且必须与客户端一致。 |
| `--windows-service <name>`、`--windows-service-log <file>` | `serve` 之前的 Windows 启动器选项；在服务控制管理器下运行，并把 stdout/stderr 追加到绝对文件。 |

Raw FastTCP 根据配置或默认值在 StreamCore 旁自动启用：端口 `quicStream.port + 1`、配置 `lossyWan`、密钥变量 `LINGRAN_FASTTCP_ADMISSION_KEY`、自动检测 Linux TUN 或 Windows WinDivert 供应，并使用 `tokenStoreDirectory` 在真实 cover 监听器上自动挂载 bootstrap 端点。它承载 TCP、UDP 与 ICMPv4/ICMPv6 echo，其中 UDP 与 ICMP echo 使用原生外观数据报通道。缺少密钥、设备或权限时会打印警告，cover/StreamCore/TLS-TCP 继续运行。`fastTcpRaw.enabled: false` 关闭 raw 监听器；显式 `enabled: true` 或显式 `--fasttcp-raw-*` CLI 参数保持严格，缺少前置条件时失败。见[服务器配置](server.md#quicstream-字段)。

服务管理（见[服务器配置](server.md#服务管理)）：

```text
Lingran.ServerHost service install --config <file> [--name <name>] [--user <user>] [--group <group>] [--dry-run]        # Linux/macOS
Lingran.ServerHost service install --config <file> [--name <name>] [--log <file>] [--no-start] [--dry-run]        # Windows
Lingran.ServerHost service uninstall [--name <name>]
Lingran.ServerHost service status [--name <name>]
```

默认名称是 `lingran-server`；`--user`/`--group` 仅 Linux/macOS，`--log`/`--no-start` 仅 Windows。失败关闭行为与平台细节见[服务器配置](server.md)。

## 退出码与输出

- `0`：成功或显示帮助。`1`：运行时、校验、认证、监听器或恢复失败。`2`：用法或参数错误。`3`：`check-config` 拒绝。
- 诊断输出到 stderr，格式为 `error: <code> [<json-path>]: <message>`（适用时带路径）；结构化校验消息可能是 `error: <code>: <message>`。
- 长时运行的 `run`、`serve` 与 `network-tuning status` 把状态行打印到 stdout；脚本中不要解析人类可读文本，需要 JSON 时使用 `LINGRAN_EMIT_JSON=1` 的 `check-config` 输出。
- 除 `run` 在到期时检查配置的公开规则集订阅外，任何命令都不会隐式发起外部请求。`simulate-policy`、`check-config` 与 `rule-sets-bootstrap` 均为离线。

## 相关页面

- [客户端配置](client.md)与[服务器配置](server.md)的 JSON 字段。
- [协议与模式](protocols.md)的载体与配置。
- [故障排查](troubleshooting.md)的常见错误代码。
- [TUN 与 VPN](tun.md) 的捕获配置、权限与限制。

---

**简体中文** | [English](../en/cli.md) · [文档索引](index.md)
