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

如果错误与凭据、加密 DNS、TUN 适配器或 L3 有关，请按 [CLI 参考](cli.md) 加上对应参数。`check-config` 不会绑定监听器或测试连通性。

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
- **UDP ASSOCIATE 不可用：** 当前没有任何配置承载 UDP 出口。只有直连出口声明 UDP 时才接受 SOCKS5 UDP ASSOCIATE，因此 `streamCoreV1`、T1 与 `http3Exit` 都会失败关闭；请使用 TCP CONNECT。
- **UDP 主路径失败：** 默认 `streamCoreV1` 要求 UDP 就绪且端口可达。如果 UDP 不可用或失联，在启用回退（默认）时新流会切到同端口 T1；已有流不迁移，失败的 Open 不重放。禁用回退时，请修复 UDP 防火墙/端口。
- **未知或不支持的 profile 被拒绝：** 使用 `streamCoreV1`、`tlsTcpV1` 或 `http3Exit`，并移除不属于所选配置的字段。见[协议与模式](protocols.md)。
- **桌面流量一直为 0 B 或速度归零：** 计数只覆盖经桌面运行时回环入口转发的 TCP 载荷，速度按最近 3 秒平均。请确认应用使用界面显示的本地代理端点；空闲时速度降为 0 B/s，断开后计数清空。不统计 UDP、CLI/TUN/L3 宿主以及直接发往其他代理的流量，也不测量延迟。

## TUN、系统代理与调优

- **`tun` 报 `client_host.unsupported_capability`：** Windows TUN 需要 Windows、显式 `run --tun-adapter <name> --tun-state-dir <abs-dir>`、有效的 Wintun 0.14.1 DLL 与提升权限。TUN 拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。见 [Windows TUN](windows-tun.md)。
- **TUN 状态或适配器错误：** 使用绝对路径、非重解析点的 `--tun-state-dir`，确保命名适配器存在或配合官方 DLL 传入 `--tun-create`，不要让两个客户端共用同一状态目录。见 [Windows TUN](windows-tun.md) 与[客户端配置](client.md)。
- **系统代理参数被拒绝：** `--system-proxy-consent` 与 `--system-proxy-app-data` 只在 `systemProxy.enabled` 为 true 或 restore/recover 时有效。macOS 还需要 `--system-proxy-service`。中断的事务可能阻止新启动，直到用相同同意参数运行 `lingran system-proxy-recover`。见 [CLI 参考](cli.md)。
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
