# 故障排查

[English](../en/troubleshooting.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

先看 stderr 输出的确切错误码和 JSON 路径：`error: <code> [<json-path>]: <message>`。大多数失败会在绑定任何套接字之前由 `check-config` 发现。完整参数见 [CLI 参考](cli.md)。

## 首先检查

```bash
lingran --help
lingran check-config --config /abs/path/client.json
lingran check-config --config /abs/path/client.json --check-secrets --trust-root /abs/path/ca.pem
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files --secret-file-root /abs/path/secrets
```

如果错误与密钥、加密 DNS、TUN 适配器或 L3 有关，请按 [CLI 参考](cli.md)添加对应参数。`check-config` 不绑定监听器，也不测试连通性。

## 配置与绝对路径

- `config.path_not_absolute`：路径字段是相对路径或格式错误。JSON 中的所有路径必须是绝对路径。在 Windows JSON 字符串中使用正斜杠或双反斜杠，例如 `C:\\lingran\\pki\\server.pem`。
- `error: --store must be an absolute directory path.`：`token` 命令收到相对 `--store`。请使用绝对目录，并在 `quicStream.tokenStoreDirectory` 中填写同一个路径。
- 未知字段、大小写错误、重复键、注释或尾随逗号：JSON 是严格的。请对照[服务端](server.md)或[客户端](client.md)示例，而不是额外添加字段。
- `client_host.unsupported_capability`：提供了 `tun` 段但没有显式 TUN 参数。普通 `run` 与 `check-config` 会拒绝它；见 [Windows TUN](windows-tun.md)，或使用独立的 `l3` 路径。
- 端口或监听器冲突：cover 监听器不能有重复的绑定地址和端口。`http3Exit` 下 `quicStream.bind:port` 必须等于某个 cover 监听器；默认 `streamCoreV1` 的 UDP 与 T1 回退 TCP 监听器共用一个数值端口，独立于 cover TCP 端口。

## 证书与令牌

| 症状或错误码 | 检查内容 |
| :--- | :--- |
| `host.certificate_preflight_failed` | 证书和私钥不是仅所有者可访问，或无法读取。Unix 上对两个文件运行 `chmod 600`。Windows 上只允许当前用户、`SYSTEM` 和 `Administrators`。 |
| 手动证书被拒绝 | 向 ServerHost 的 `check-config` 和 `serve` 都传入 `--allow-external-certificate-files`。`manualPem` 与 `manualPfx` 都需要它。 |
| 文件密钥被拒绝 | 传入 `--secret-file-root <dir>`。密钥必须是该根目录下仅所有者可读的单个文件，最大 4096 字节。CLI 不支持 `store` 引用。 |
| `host.quic_stream_credential_store_unavailable` | `tokenStoreDirectory` 不存在或不可用。先运行 `Lingran.ServerHost token issue --store <absolute-dir> --label <label>`，并在配置中使用同一个绝对目录。 |
| 客户端认证失败 | 签发新 bearer 令牌或轮换旧令牌，更新 `credential` 引用的环境变量或密钥文件，并确认客户端 `serverName`/端点主机与证书 SAN 匹配。 |
| `check-config` 报告 `UntrustedChain` | 主机不信任该私有 CA。除非浏览器和主动探测信任该 CA，否则它们会拒绝证书。该警告不是就绪声明。 |

见[服务端：证书](server.md#证书)与[快速开始：保护 TLS 文件](quick-start.md#保护-tls-文件)。配置 `quicStream` 或 `l3` 时 ServerHost 的 `--tls12-compatibility` 会被拒绝；不要用于 QUIC 监听器。

## 网络与代理失败

- **连接被拒绝或超时：** 确认服务器正在运行，客户端端点使用正确的配置和端口，且主机防火墙按需放行 TCP 和 UDP。默认 `streamCoreV1` 在同一个 `quicStream` 端口使用 UDP 与 TCP（T1 回退走 TCP）；`http3Exit` 共享一个 cover 端口；`tlsTcpV1` 使用 `quicStream` TCP 端口。
- **TLS 或证书名称错误：** 检查端点主机、`serverName`、证书 SAN/`serverAuth` EKU，以及传给 `run` 或 `check-config --check-secrets` 的确切 `--trust-root`。
- **HTTP 407 或 SOCKS5 要求认证：** 本地代理没有用户名/密码层；只有配置为使用它的应用才能访问回环监听器。绑定仅限回环，不是局域网共享代理。
- **`dns.mode: system` 下域名失败：** CLI 中域名目标需要 `dns.mode: custom`。`system` 模式下请使用 IP 字面量。见[客户端：DNS](client.md#dns)。
- **加密 DNS 以 `bootstrap_required` 失败：** 基于主机名的 DoH/DoT 没有 bootstrap 地址字段。在 `doh` URL 或 `dot.host` 中使用 IP 字面量。传入确实信任 DNS 端点证书的独立 `--dns-trust-root`。
- **`cli.dns_fakeip_unsupported`：** Fake-IP 仅存在于 schema，会被 CLI 拒绝。
- **UDP ASSOCIATE 不可用：** 当前所有配置都不承载 UDP 出口。仅当直连出口声明 UDP 时才接受 SOCKS5 UDP ASSOCIATE，因此 `streamCoreV1`、T1 与 `http3Exit` 都失败关闭；请使用 TCP CONNECT。
- **UDP 主路径失败：** 默认 `streamCoreV1` 需要 UDP 就绪与可达的 UDP 端口。UDP 不可用或失联时，若启用回退（默认），新流会切到同端口 T1；已有流不迁移，失败的 Open 不重放。未启用回退时请修复 UDP 防火墙/端口。
- **已移除配置或 FEC 选项被拒绝：** LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0、thin-QUIC 及其字段/CLI 选项已移除。请改用 `streamCoreV1`、`tlsTcpV1` 或 `http3Exit`，并删除旧 `udpExit`/DATAGRAM/FEC 设置；见[协议与模式](protocols.md)。

## TUN、系统代理与调优

- **`tun` 触发 `client_host.unsupported_capability`：** 旧版 TUN 需要 Windows，以及显式 `run --tun-adapter <name> --tun-state-dir <abs-dir>`、有效的 Wintun 0.14.1 DLL 和提权。TUN 拒绝自定义 DNS、`systemProxy.enabled` 和 `--rule-set-store`。所有自动化 TUN 测试都只使用注入替身；没有资格验证真实 Wintun/路由路径。见 [Windows TUN](windows-tun.md)。
- **TUN 状态或适配器错误：** 使用绝对、非重解析点的 `--tun-state-dir`，确保指定名称的适配器存在或带官方 DLL 传入 `--tun-create`，并且不要让两个客户端共用同一状态目录。见 [Windows TUN](windows-tun.md)和[客户端：Windows TUN 显式启用](client.md#windows-tun-显式启用)。
- **系统代理参数被拒绝：** `--system-proxy-consent` 和 `--system-proxy-app-data` 仅在 `systemProxy.enabled` 为 true 时或 restore/recover 命令中有效。macOS 还需要 `--system-proxy-service`。中断的事务可能阻止新启动，直到使用相同同意参数运行 `lingran system-proxy-recover`。尚未验证真实操作系统代理变更。见 [CLI 参考](cli.md)。
- **`network-tuning` 失败：** 它仅支持 Linux；`apply` 与 `restore` 需要有效 root 和 `--consent`。它只修改 `net.ipv4.tcp_wmem` 和 `net.ipv4.tcp_rmem` 的最大值（最高 32 MiB），绝不触碰 `net.core.*`。如果主机外部修改了 sysctl，status 可能报告 `applied_inactive`；重新 apply 或 restore。见 [CLI 参考](cli.md)。
- **UDP 高吞吐被限制：** 在 Linux 上自行设置 `net.core.rmem_max >= 32 MiB`。Lingran 绝不写入 `net.core.*`；`network-tuning` 只管理 TCP 内存设置。

## L3

| 错误码或症状 | 检查内容 |
| :--- | :--- |
| `cli.l3_config_required` / `cli.l3_opt_in_required` | `l3` 段和参数必须一致。向 `check-config` 与 `run` 传入 `--l3 --l3-state-dir <absolute-directory>`；`run` 还需要 `--trust-root`。 |
| `host.l3_tls12_conflict` | 配置 `l3` 时移除 `--tls12-compatibility`。 |
| `host.l3_platform_unsupported` | 服务端 L3 只为 Linux、macOS 14+，以及提供 WinDivert 目录的 Windows 组合。检查平台和必需字段。 |
| `l3.rollback_failed` / `l3.recovery_failed` | 停止并解决报告中的 TUN/路由/journal 事务后再启动。不要删除仍活动的状态目录。 |
| Windows 服务端 L3 预检失败 | 提供包含 WinDivert 2.2.2 的绝对 `l3.winDivertDllDirectory`。`serve` 校验固定的 DLL/SYS 摘要和 Authenticode；`check-config` 只检查语法。WinDivert 不是 WFP 内核 NAT。WinDivert 2.2.2（LGPLv3/GPLv2）获准在落实并验证许可文本/声明/源码获取/可替换库义务后随 Windows 包分发；打包待落地，目前目录由操作者提供。 |
| L3 在单机上无法通过或全隧道未验证 | 阅读 [QUIC-L3/1 主机显式启用](l3-host.md)和[状态与限制](status.md)中的平台限制与证据。不要用 `tun` 参数运行 L3。 |

## 获取更多细节

- [CLI 参考](cli.md)：每个参数及其范围。
- [服务端配置](server.md)与[客户端配置](client.md)：schema 细节。
- [安全与信任](security.md)：权限、令牌和信任限制。
- [状态与限制](status.md)：已验证与尚未验证的内容。

---

[English](../en/troubleshooting.md) | **简体中文** · [文档索引](index.md)