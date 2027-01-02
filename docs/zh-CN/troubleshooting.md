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

如果错误与凭据、加密 DNS、TUN 适配器或 L3 有关，请按 [CLI 参考](cli.md) 加上对应参数。`check-config` 不会绑定监听器或测试连通性；带 `--system-dns` 时只校验接管策略与状态目录。

## 配置与绝对路径

- `config.path_not_absolute`：某个路径字段是相对路径或格式错误。JSON 中每个路径都必须是绝对路径。Windows 上在 JSON 字符串里使用正斜杠或双反斜杠，例如 `C:\\lingran\\pki\\server.pem`。
- `error: --store must be an absolute directory path.`：`token` 命令收到相对 `--store`。请使用绝对目录，并与 `quicStream.tokenStoreDirectory` 保持一致。
- 未知字段、大小写错误、重复键、注释或尾逗号：JSON 校验严格。请对照[服务器](server.md)或[客户端](client.md)示例，不要添加多余字段。
- `client_host.unsupported_capability`：提供了 `tun` 配置段但没有显式 TUN 参数。普通 `run` 与 `check-config` 会拒绝它；见 [Windows TUN](windows-tun.md)，或改用独立的 `l3` 路径。
- 端口或监听器冲突：cover 监听器不能在绑定地址与端口上冲突。`http3Exit` 下 `quicStream.bind:port` 必须等于某个 cover 监听器；默认 `streamCoreV1` 使用同一数值端口承载 UDP 与 T1 回退 TCP 监听器，独立于 cover TCP 端口。

## 证书与令牌

| 症状或代码 | 检查内容 |
| :--- | :--- |
| `host.certificate_preflight_failed` | 证书与私钥不是仅属主可访问或无法读取。Unix 上对两个文件执行 `chmod 600`。Windows 上只允许当前用户、`SYSTEM` 与 `Administrators`。 |
| 手动证书被拒绝 | 在 ServerHost `check-config` 与 `serve` 上都传入 `--allow-external-certificate-files`。`manualPem` 与 `manualPfx` 都需要。 |
| 文件密钥被拒绝 | 传入 `--secret-file-root <dir>`。密钥必须是该根目录下仅属主可访问的单个文件，最大 4096 字节。CLI 不支持 `store` 引用。 |
| `host.quic_stream_credential_store_unavailable` | `tokenStoreDirectory` 不存在或不可用。先运行 `Lingran.ServerHost token issue --store <absolute-dir> --label <label>`，并在配置中使用同一绝对目录。 |
| 客户端认证失败 | 签发新 bearer 令牌或轮换旧令牌，更新 `credential` 引用的环境变量或密钥文件，并确认客户端 `serverName`/端点主机与证书 SAN 匹配。 |
| `check-config` 报 `UntrustedChain` | 主机不信任该私有 CA。除非信任该 CA，否则浏览器与客户端会拒绝证书。该警告只是提示，不是信任声明。 |

见[服务器配置](server.md)与[快速开始](quick-start.md)。ServerHost 的 `--tls12-compatibility` 在配置 `quicStream` 或 `l3` 时会被拒绝，不要用于 QUIC 监听器。

## 网络与代理失败

- **连接被拒绝或超时：** 确认服务器正在运行、客户端端点使用正确的 profile 与端口、主机防火墙按需放行 TCP 与 UDP。默认 `streamCoreV1` 在同一个 `quicStream` 端口同时使用 UDP 与 TCP（TCP 上为 T1 回退）；`http3Exit` 共享一个 cover 端口；`tlsTcpV1` 使用 TCP 的 `quicStream` 端口。
- **TLS 或证书名称错误：** 检查端点主机、`serverName`、证书 SAN/`serverAuth` EKU，以及传给 `run` 或 `check-config --check-secrets` 的准确 `--trust-root`。
- **HTTP 407 或 SOCKS5 要求认证：** 本地代理没有用户名/密码层；只有显式配置使用它的应用才能访问回环监听器。绑定仅限回环，不是局域网共享代理。
- **`dns.mode: system` 下域名失败：** CLI 中域名目标需要 `dns.mode: custom`。使用 `system` 模式时请用 IP 字面量。见[客户端配置](client.md)。
- **加密 DNS 报 `bootstrap_required`：** 基于主机名的 DoH/DoT 没有 bootstrap 地址字段。请在 `doh` URL 或 `dot.host` 中使用 IP 字面量，并传入确实信任 DNS 端点证书的单独 `--dns-trust-root`。
- **`cli.dns_fakeip_unsupported`：** Fake-IP 仅存在于 schema，CLI 会拒绝。
- **系统 DNS 策略被拒绝（`system_dns.custom_dns_required`、`system_dns.fakeip_unsupported`、`system_dns.encrypted_or_loopback_upstream_required`、`system_dns.trust_root_required`）：** 接管要求 `dns.mode: custom`、不使用 Fake-IP，并使用 IP 字面量端点且配合 `--dns-trust-root` 的 DoH/DoT，或仅指向回环 IP 地址的 UDP/TCP。不接受主机名端点与远程明文解析器。macOS 上通过 `--system-dns-service` 传入确切的 `networksetup` 服务名；Linux 拒绝 Windows/macOS 目标参数。`--system-dns` 不能与 `--l3` 或 `--tun-*` 组合（`cli.system_dns_conflict`）。
- **`cli.system_dns_state_dir_required` / `cli.system_dns_state_dir_invalid` / `cli.system_dns_backend_unavailable`：** 传入已存在的绝对、非重解析 `--system-dns-state-dir`；已存在的 `journal.json` 与 `writer.lock` 必须是普通文件。平台工具或目标参数不可用时，接管会被拒绝且不修改系统 DNS。桌面端的状态目录默认位于应用程序数据目录，并在接管启动时创建。
- **接管启动时 53 端口绑定失败或访问被拒绝：** `127.0.0.1:53` 与 `[::1]:53` 都必须成功绑定 UDP 与 TCP。停止或重新配置占用 53 端口的其他本地 DNS 服务器，启用 IPv6 回环，并以管理员/root 权限运行。绑定失败时不会修改系统 DNS；应用失败会尝试回滚，若无法验证回滚结果则保留日志并需要显式恢复。
- **`cli.system_dns_recovery_required` 或桌面端 `desktop_runtime.system_dns_recovery_required`：** 状态目录中存在未解决的接管日志，没有覆盖任何内容。用与启动时相同的目标参数（Windows 为 `--system-dns-interface`，macOS 为 `--system-dns-service`）和足够权限运行 `lingran system-dns-restore --system-dns-state-dir <dir>` 或 `lingran system-dns-recover --system-dns-state-dir <dir>`。退出码 `0` 且 `outcome=Restored` 或 `outcome=Recovered` 表示日志已清除。
- **恢复失败（`cli.system_dns_restore_failed`、`cli.system_dns_recover_failed` 或桌面清理失败）：** 日志会保留以便重试恢复。查看报告的目标，运行上面的恢复命令；成功前不要重新连接或复用该状态目录。没有崩溃自动恢复或看门狗。
- **代理可用但 DNS 查询失败：** 系统 DNS 接管把查询直接转发到配置的上游，不经过代理隧道。如果直连这些上游被阻断或其 TLS 信任不正确，解析会失败，而不会回退到其他解析器。检查直连出口、`--dns-trust-root` 信任包与 IP 字面量端点，并在关闭功能前恢复或还原 DNS。
- **UDP ASSOCIATE 失败关闭：** 仅当 StreamCore 是活跃载体时提供原生 UDP。T1/TLS-TCP 回退、`tlsTcpV1`、FastTCP raw 与 `http3Exit` 仅承载 TCP 出口并拒绝 UDP ASSOCIATE；从 StreamCore 切换走会关闭已有 UDP 关联。请恢复可用的 StreamCore 主路径。单个 UDP 数据报载荷上限为 65468 字节（不做 IP 分片），超出会被丢弃；出口还必须在已配置的允许列表中允许该数值目标。
- **UDP 主路径失败：** 默认 `streamCoreV1` 要求 UDP 就绪且端口可达。如果 UDP 不可用或失联，在启用回退（默认）时新流会切到同端口 T1；已有流不迁移，失败的 Open 不重放，已有 UDP 关联会被关闭。禁用回退时，请修复 UDP 防火墙/端口。
- **未知或不支持的 profile 被拒绝：** 使用 `streamCoreV1`、`tlsTcpV1` 或 `http3Exit`，并移除不属于所选配置的字段。见[协议与模式](protocols.md)。
- **桌面流量一直为 0 B 或速度归零：** 计数只覆盖经桌面运行时回环入口转发的 TCP 载荷，速度按最近 3 秒平均。请确认应用使用界面显示的本地代理端点；空闲时速度降为 0 B/s，断开后计数清空。不统计 UDP、CLI/TUN/L3 宿主以及直接发往其他代理的流量，也不测量延迟。

## TUN、系统代理、系统 DNS 与调优

- **`tun` 报 `client_host.unsupported_capability`：** Windows TUN 需要 Windows、显式 `run --tun-adapter <name> --tun-state-dir <abs-dir>`、有效的 Wintun 0.14.1 DLL 与提升权限。TUN 拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。见 [Windows TUN](windows-tun.md)。
- **TUN 状态或适配器错误：** 使用绝对路径、非重解析点的 `--tun-state-dir`，确保命名适配器存在或配合官方 DLL 传入 `--tun-create`，不要让两个客户端共用同一状态目录。见 [Windows TUN](windows-tun.md) 与[客户端配置](client.md)。
- **系统代理参数被拒绝：** `--system-proxy-consent` 与 `--system-proxy-app-data` 只在 `systemProxy.enabled` 为 true 或 restore/recover 时有效。macOS 还需要 `--system-proxy-service`。中断的事务可能阻止新启动，直到用相同同意参数运行 `lingran system-proxy-recover`。见 [CLI 参考](cli.md)。
- **Windows 或 macOS 系统 DNS 目标错误：** Windows 上使用确切的网卡名称（不传 `--system-dns-interface` 时选择活动的 IPv4 默认路由网卡；没有 IPv4 默认路由的网卡不会被选中）。macOS 上服务名必须存在、已启用且与 `networksetup -listallnetworkservices` 一致；首尾空白、控制字符与开头的 `-` 会被拒绝。恢复或还原时目标参数必须与创建日志时一致。
- **Linux 的 `/etc/resolv.conf` 是符号链接或由其他 DNS 守护进程管理：** Lingran 会保存并恢复原普通文件、符号链接或文件不存在状态。其他解析器管理器可能在接管期间改写 `resolv.conf`；不要同时管理同一主机的解析器。若恢复失败，请保留日志并使用 `system-dns-recover`。
- **`network-tuning` 失败：** 仅支持 Linux；`apply` 与 `restore` 需要有效 root 权限和 `--consent`。它只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 上限（最高 32 MiB），绝不触碰 `net.core.*`。若主机被外部修改，状态可能报 `applied_inactive`；重新 apply 或 restore。见 [CLI 参考](cli.md)。
- **UDP 高吞吐受限：** 在 Linux 上自行设置 `net.core.rmem_max >= 32 MiB`。Lingran 从不写 `net.core.*`；`network-tuning` 只管理 TCP 内存设置。

## L3

| 代码或症状 | 检查内容 |
| :--- | :--- |
| `cli.l3_config_required` / `cli.l3_opt_in_required` | `l3` 配置段与参数必须一致。为 `check-config` 与 `run` 传入 `--l3 --l3-state-dir <absolute-directory>`；`run` 还需要 `--trust-root`。 |
| `host.l3_tls12_conflict` | 配置 `l3` 时移除 `--tls12-compatibility`。 |
| `host.l3_platform_unsupported` | 服务端 L3 仅支持 Linux、macOS 14+ 与带 WinDivert 目录的 Windows（Windows 归档在 `server/` 中提供该目录）。检查平台与必填字段。 |
| `l3.rollback_failed` / `l3.recovery_failed` | 停止并先解决报告中的 TUN/路由/日志事务，再重新启动。不要删除活动状态目录。 |
| Windows 服务端 L3 预检失败 | 将 `l3.winDivertDllDirectory` 设为包含固定 WinDivert 2.2.2 文件的绝对目录（Windows 归档已在 `server/` 中提供）。`serve` 会校验固定的 DLL/SYS 摘要与 Authenticode；`check-config` 只检查语法。WinDivert 不是 WFP 内核 NAT。 |
| 单机无法通过 L3 或全隧道未验证 | 阅读 [QUIC-L3/1 宿主](l3-host.md)中的平台要求。不要让 L3 使用 `tun` 参数。 |

## 获取更多信息

- [CLI 参考](cli.md) 中的全部参数与范围。
- [服务器配置](server.md) 与[客户端配置](client.md) 的 schema 细节。
- [安全与信任](security.md) 中的权限、令牌与信任限制。
- [QUIC-L3/1 宿主](l3-host.md) 中的原始 IP 隧道要求与限制。

---

**简体中文** | [English](../en/troubleshooting.md) · [文档索引](index.md)
