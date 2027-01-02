# 故障排查

**简体中文** | [English](../en/troubleshooting.md) · [文档索引](index.md) · [快速开始](quick-start.md)

先查看 stderr 打印的错误代码与 JSON 路径：`error: <code> [<json-path>]: <message>`。大多数错误会在绑定 socket 之前被 `check-config` 捕获。完整参数见 [CLI 参考](cli.md)。

## 初步检查

```bash
lingran --help
lingran check-config --config /abs/path/client.json
lingran check-config --config /abs/path/client.json --check-secrets --trust-root /abs/path/ca.pem
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files --secret-file-root /abs/path/secrets
```

如果错误与凭据、加密 DNS 或 TUN 选项有关，请按 [CLI 参考](cli.md) 与 [TUN 与 VPN](tun.md) 检查对应参数与字段。`check-config` 校验文档，包括 `split` 或 `full` 模式的 `tun` 配置段，但不打开设备、不创建状态目录、不修改路由也不提权。带 `--system-dns` 时只校验接管策略与状态目录。

## 配置与绝对路径

- `config.path_not_absolute`：某个路径字段是相对路径或格式错误。JSON 中每个路径都必须是绝对路径。Windows 上在 JSON 字符串里使用正斜杠或双反斜杠，例如 `C:\\lingran\\pki\\server.pem`。
- `error: --store must be an absolute directory path.`：`token` 命令收到相对 `--store`。请使用绝对目录，并与 `quicStream.tokenStoreDirectory` 保持一致。
- 未知字段、大小写错误、重复键、注释或尾逗号：JSON 校验严格。请对照[服务器](server.md)或[客户端](client.md)示例，不要添加多余字段。
- `client_host.unsupported_capability`：配置请求了所选宿主不支持的能力。`mode` 为 `split` 或 `full` 的 `tun` 配置段在 CLI 与桌面端均受支持，不需要显式启用参数；请对照 [TUN 与 VPN](tun.md) 检查字段与模式。
- 端口或监听器冲突：cover 监听器不能在绑定地址与端口上冲突。默认 `streamCore` 使用同一数值端口承载 UDP 与 TLS-TCP 回退 TCP 监听器，独立于 cover TCP 端口；FastTCP raw 在独立端口使用 `quicStream.port + 1`；`tlsTcp` 只使用 TCP 的 `quicStream` 端口。

## 证书与令牌

| 症状或代码 | 检查内容 |
| :--- | :--- |
| `host.certificate_preflight_failed` | 证书与私钥不是仅属主可访问或无法读取。Unix 上对两个文件执行 `chmod 600`。Windows 上只允许当前用户、`SYSTEM` 与 `Administrators`。 |
| 手动证书被拒绝 | 在 ServerHost `check-config` 与 `serve` 上都传入 `--allow-external-certificate-files`。`manualPem` 与 `manualPfx` 都需要。 |
| 文件密钥被拒绝 | 传入 `--secret-file-root <dir>`。密钥必须是该根目录下仅属主可访问的单个文件，最大 4096 字节。CLI 不支持 `store` 引用。 |
| `host.quic_stream_credential_store_unavailable` | `tokenStoreDirectory` 不存在或不可用。先运行 `Lingran.ServerHost token issue --store <absolute-dir> --label <label>`，并在配置中使用同一绝对目录。 |
| 客户端认证失败 | 签发新 bearer 令牌或轮换旧令牌，更新 `credential` 引用的环境变量或密钥文件，并确认客户端 `serverName`/端点主机与证书 SAN 匹配。 |
| `check-config` 报 `UntrustedChain` | 主机不信任该私有 CA。除非信任该 CA，否则浏览器与客户端会拒绝证书。该警告只是提示，不是信任声明。 |

见[服务器配置](server.md)与[快速开始](quick-start.md)。ServerHost 的 `--tls12-compatibility` 在配置 `quicStream` 时会被拒绝，不要用于 StreamCore 或 TLS-TCP。

## 网络与代理失败

- **连接被拒绝或超时：** 确认服务器正在运行、客户端端点使用正确的 profile 与端口、主机防火墙按需放行 TCP 与 UDP。默认 `streamCore` 在同一个 `quicStream` 端口同时使用 UDP 与 TCP（UDP 上为 StreamCore，TCP 上为 TLS-TCP 回退）；`tlsTcp` 只使用 TCP 的 `quicStream` 端口。FastTCP raw 默认需要 TCP 8444，并且两端需要共享准入密钥与 raw 设备/权限。
- **TLS 或证书名称错误：** 检查端点主机、`serverName`、证书 SAN/`serverAuth` EKU，以及传给 `run` 或 `check-config --check-secrets` 的准确 `--trust-root`。
- **HTTP 407 或 SOCKS5 要求认证：** 本地代理没有用户名/密码层；只有显式配置使用它的应用才能访问回环监听器。绑定仅限回环，不是局域网共享代理。
- **`dns.mode: system` 下域名失败：** CLI 中域名目标需要 `dns.mode: custom`。使用 `system` 模式时请用 IP 字面量。见[客户端配置](client.md)。
- **加密 DNS 报 `bootstrap_required`：** 基于主机名的 DoH/DoT 没有 bootstrap 地址字段。请在 `doh` URL 或 `dot.host` 中使用 IP 字面量，并传入确实信任 DNS 端点证书的单独 `--dns-trust-root`。
- **`cli.dns_fakeip_unsupported`：** Fake-IP 仅存在于 schema，CLI 会拒绝。
- **系统 DNS 策略被拒绝（`system_dns.custom_dns_required`、`system_dns.fakeip_unsupported`、`system_dns.encrypted_or_loopback_upstream_required`、`system_dns.trust_root_required`）：** 接管要求 `dns.mode: custom`、不使用 Fake-IP，并使用 IP 字面量端点且配合 `--dns-trust-root` 的 DoH/DoT，或仅指向回环 IP 地址的 UDP/TCP。不接受主机名端点与远程明文解析器。macOS 上通过 `--system-dns-service` 传入确切的 `networksetup` 服务名；Linux 拒绝 Windows/macOS 目标参数。`--system-dns` 不能与 TUN 模式（`tun.mode` 为 split 或 full）或 `--tun-*` 选项组合（`cli.system_dns_conflict`）。
- **`cli.system_dns_state_dir_required` / `cli.system_dns_state_dir_invalid` / `cli.system_dns_backend_unavailable`：** 传入已存在的绝对、非重解析 `--system-dns-state-dir`；已存在的 `journal.json` 与 `writer.lock` 必须是普通文件。平台工具或目标参数不可用时，接管会被拒绝且不修改系统 DNS。桌面端的状态目录默认位于应用程序数据目录，并在接管启动时创建。
- **接管启动时 53 端口绑定失败或访问被拒绝：** `127.0.0.1:53` 与 `[::1]:53` 都必须成功绑定 UDP 与 TCP。停止或重新配置占用 53 端口的其他本地 DNS 服务器，启用 IPv6 回环，并以管理员/root 权限运行。绑定失败时不会修改系统 DNS；应用失败会尝试回滚，若无法验证回滚结果则保留日志并需要显式恢复。
- **`cli.system_dns_recovery_required` 或桌面端 `desktop_runtime.system_dns_recovery_required`：** 状态目录中存在未解决的接管日志，没有覆盖任何内容。用与启动时相同的目标参数（Windows 为 `--system-dns-interface`，macOS 为 `--system-dns-service`）和足够权限运行 `lingran system-dns-restore --system-dns-state-dir <dir>` 或 `lingran system-dns-recover --system-dns-state-dir <dir>`。退出码 `0` 且 `outcome=Restored` 或 `outcome=Recovered` 表示日志已清除。
- **恢复失败（`cli.system_dns_restore_failed`、`cli.system_dns_recover_failed` 或桌面清理失败）：** 日志会保留以便重试恢复。查看报告的目标，运行上面的恢复命令；成功前不要重新连接或复用该状态目录。没有崩溃自动恢复或看门狗。
- **代理可用但 DNS 查询失败：** 系统 DNS 接管把查询直接转发到配置的上游，不经过代理隧道。如果直连这些上游被阻断或其 TLS 信任不正确，解析会失败，而不会回退到其他解析器。检查直连出口、`--dns-trust-root` 信任包与 IP 字面量端点，并在关闭功能前恢复或还原 DNS。
- **UDP 或 ICMP 失败关闭：** 三种承载都支持 UDP 与 ICMPv4/ICMPv6 echo。StreamCore 与 FastTCP raw 使用原生不可靠数据报；TLS-TCP 在一条 TLS-TCP 流内以有界 FIFO 消息流承载每个 UDP 关联，并在单条流内串行承载 ICMP echo，因此较慢，但在只有 TCP 可用时可用。切换活跃承载会关闭已有 UDP 与 ICMP 关联，绝不迁移它们。在原生数据报路径上，单个数据报载荷上限为 65468 字节（不做 IP 分片），超出会被丢弃。UDP 要求出口 `allow` 同时匹配目标 CIDR 与端口；ICMP echo 只要求目标位于任一已配置 CIDR 内。
- **UDP 主路径失败：** 默认 `streamCore` 要求 UDP 就绪且端口可达。如果 UDP 不可用或失联，在启用回退（默认）时新流会切到同端口 TLS-TCP；新的 UDP 关联之后使用 TLS-TCP 的有界流，已有流不迁移，失败的 Open 不重放，已有 UDP/ICMP 关联会被关闭。禁用回退时，请修复 UDP 防火墙/端口。
- **未知或已移除的 profile 被拒绝：** 使用 `streamCore` 或 `tlsTcp`，并移除不属于所选配置的字段；已移除的遗留 profile 名称与外观字段会导致校验失败。见[协议与模式](protocols.md)。
- **桌面流量一直为 0 B 或速度归零：** 计数只覆盖经桌面运行时回环入口转发的 TCP 载荷，速度按最近 3 秒平均。请确认应用使用界面显示的本地代理端点；空闲时速度降为 0 B/s，断开后计数清空。不统计 UDP、ICMP、CLI/TUN/VPN 宿主以及直接发往其他代理的流量，也不测量延迟。

## TUN、系统代理、系统 DNS 与调优

- **TUN 未启动或参数被拒绝：** 把 `tun.mode` 设为 `split`（`routes` 至少一条 CIDR）或 `full`（不接受自定义路由）；`run` 之后会自动进入 ProxyTunHost。未启用 `tun` 配置段却传入 `--tun-adapter`、`--tun-create` 或 `--tun-wintun-dll` 会以 `cli.tun_config_required` 失败；这三个参数是 Windows 专用，在 Linux/macOS 上以 `cli.tun_windows_only_option` 失败。TUN 拒绝自定义 DNS、`systemProxy.enabled`、`--rule-set-store` 与 `--system-dns`（`cli.tun_dns_unsupported`、`cli.tun_system_proxy_unsupported`、`cli.tun_rule_set_unsupported`）。见 [TUN 与 VPN](tun.md)。
- **TUN 状态、适配器或中继错误：** `cli.tun_relay_unavailable` 表示没有已连接的直接中继端点，请先建立承载连接。`--tun-state-dir` 在所有平台均可选（默认 LocalApplicationData/Lingran/tun 并提供临时回退）；如传入则必须为绝对、非重解析目录，且同一时间只能有一个客户端使用。Windows 上默认适配器为 `Lingran`；请确保它存在，或配合官方 Wintun DLL 传入 `--tun-create`。Linux/macOS 上不要传入 Windows 专用参数，并为设备与路由修改提供 root/管理员权限。启动与回滚失败会保留日志；重启前先解决，绝不删除活动状态目录。真实 TUN/提权路径尚未经过端到端验证；见 [TUN 与 VPN](tun.md) 与[客户端配置](client.md)。
- **系统代理参数被拒绝：** `--system-proxy-consent` 与 `--system-proxy-app-data` 只在 `systemProxy.enabled` 为 true 或 restore/recover 时有效。macOS 还需要 `--system-proxy-service`。中断的事务可能阻止新启动，直到用相同同意参数运行 `lingran system-proxy-recover`。见 [CLI 参考](cli.md)。
- **Windows 或 macOS 系统 DNS 目标错误：** Windows 上使用确切的网卡名称（不传 `--system-dns-interface` 时选择活动的 IPv4 默认路由网卡；没有 IPv4 默认路由的网卡不会被选中）。macOS 上服务名必须存在、已启用且与 `networksetup -listallnetworkservices` 一致；首尾空白、控制字符与开头的 `-` 会被拒绝。恢复或还原时目标参数必须与创建日志时一致。
- **Linux 的 `/etc/resolv.conf` 是符号链接或由其他 DNS 守护进程管理：** Lingran 会保存并恢复原普通文件、符号链接或文件不存在状态。其他解析器管理器可能在接管期间改写 `resolv.conf`；不要同时管理同一主机的解析器。若恢复失败，请保留日志并使用 `system-dns-recover`。
- **`network-tuning` 失败：** 仅支持 Linux；`apply` 与 `restore` 需要有效 root 权限和 `--consent`。它只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 上限（最高 32 MiB），绝不触碰 `net.core.*`。若主机被外部修改，状态可能报 `applied_inactive`；重新 apply 或 restore。见 [CLI 参考](cli.md)。
- **UDP 高吞吐受限：** 在 Linux 上自行设置 `net.core.rmem_max >= 32 MiB`。Lingran 从不写 `net.core.*`；`network-tuning` 只管理 TCP 内存设置。

## TUN 与 VPN 平台

| 代码或症状 | 检查内容 |
| :--- | :--- |
| `mobile.config.tun_split_unsupported` | Android 与 iOS 的 VPN 始终捕获全部流量。请把 `tun.mode` 设为 `full` 或 `disabled`；分流捕获可在 CLI 与桌面端使用，但 `routes` 至少需要一条 CIDR。 |
| `cli.tun_relay_unavailable` | `run` 打开 TUN 宿主前需要至少一个已连接的直接中继端点。检查节点连通性、凭据、信任根与所选策略/出口后重试。 |
| Windows TUN 后端、设备或路由失败 | TUN 需要提升的 Administrator 令牌。Windows 使用 Wintun 0.14.1 加 NetTCPIP/PowerShell 后端处理适配器、地址、路由，以及归属 TUN 事务的限定范围入站 ICMP 防火墙允许。默认适配器为 `Lingran`；其他平台不要传入 Windows 专用参数。回滚或恢复失败会保留日志，需显式修复。 |
| Linux 或 macOS TUN 设备或路由失败 | Linux 与 macOS 自动选择平台 TUN 后端，打开 utun/tun 设备与修改路由需要 root/管理员权限。不要传入 `--tun-adapter`、`--tun-create` 或 `--tun-wintun-dll`。重启前先解决日志或回滚错误。 |
| Android 或 iOS VPN 启动失败 | Android 从应用私有文件目录加载 `client.json`、`trust-roots.pem` 与 `secrets/`；iOS 从 App Group `group.to.aloen.lingran` 加载。两者都使用 ProxyTunClient 与共享 TUN 流水线、全局默认路由与失败关闭 DNS 占位地址，Android 还需要 VPN 同意。 |
| 真机上的验证状态 | Windows Wintun/NetTCPIP/防火墙与 Linux/macOS 路由后端已有代码与 fake-backend 测试；真实提权与真机 TUN/VPN 路径尚未经过端到端验证。WinDivert 2.2.2 只支撑 raw FastTCP，不用于代理 TUN。 |

## 获取更多信息

- [CLI 参考](cli.md) 中的全部参数与范围。
- [服务器配置](server.md) 与[客户端配置](client.md) 的 schema 细节。
- [安全与信任](security.md) 中的权限、令牌与信任限制。
- [TUN 与 VPN](tun.md) 中的全局/分流捕获、平台权限与限制。

---

**简体中文** | [English](../en/troubleshooting.md) · [文档索引](index.md)
