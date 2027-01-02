# 安全与信任

**简体中文** | [English](../en/security.md) · [文档索引](index.md) · [快速开始](quick-start.md)

本页说明 Lingran 的安全模型、权限与运营限制。

## 信任模型

- **传输：** StreamCore（UDP）、FastTCP raw、TLS-TCP 与 QUIC-L3 仅使用 TLS 1.3；从不提供或接受 0-RTT。客户端用显式信任根（`--trust-root`）校验服务器证书并替代平台信任。加密 DNS 使用单独的 `--dns-trust-root`。
- **配置：** `streamCoreV1`（默认）、`tlsTcpV1`（直接 TLS-TCP）、`http3Exit`（cover）与 `fastTcpRaw`（raw FastTCP 中间层）是受支持的 `quicStream` 选择；Windows TUN 与原始 IP 的 QUIC-L3 是独立的显式选项。默认单节点 `streamCoreV1` 链启用 `lossyWan` 的 FastTCP raw，并推导端口、bootstrap URI 与密钥环境变量；raw 需要共享准入密钥与 raw 设备/权限。缺少前置条件时会警告并只跳过 raw 层，StreamCore 与 TLS-TCP 继续工作。未知或不受支持的 profile 名称与字段会被校验拒绝。已有流与失败的 Open 绝不重放；新流通过有界探测/熔断器使用剩余层级，证书、主机名与令牌校验绝不放松。
- **准入：** 出口会校验 bearer 令牌，并授权数值目标与端口。缺少认证不是绕过。对于 cover 请求，缺失或无效令牌按普通 cover 流量处理，而不是返回可能暴露隧道的错误页。
- **非开放中继：** 服务器允许列表默认拒绝，仅接受数值 CIDR，不接受主机名。TCP 与 UDP 允许列表相互独立。QUIC-L3/1 有自己的允许列表，包含协议与可选端口。

## 密钥、证书与权限

- 不要把原始令牌或私钥写入配置 JSON。使用 `credential`、证书 `{ "path": ... }` 或密钥引用。
- 文件凭据与 `kind: "file"` 密钥需要 `--secret-file-root <dir>`；密钥必须是该根目录下仅属主可访问的单个文件，最大 4096 字节。CLI 拒绝 `store` 密钥引用。
- `manualPem` 与 `manualPfx` 在 `check-config` 与 `serve` 上都需要 `--allow-external-certificate-files`。证书与私钥文件必须仅属主可访问，否则 ServerHost 报告 `host.certificate_preflight_failed`。Windows 上将 ACL 限制为当前用户、`SYSTEM` 与 `Administrators`；Unix 上使用 `chmod 600`。
- `selfSigned` 证书每次启动重新生成并标记为高风险，仅适合本地开发，且会破坏跨重启固定信任的客户端。
- `acme` 生命周期由主机显式管理，但公共 CA 签发与实时 DNS 校验需要你自行验证。没有独立的 ACME 管理 CLI。
- 令牌存储只在 `bearer-tokens.json` 中保存 SHA-256 摘要，不保存明文。保持存储目录私有（Unix 模式 700，Windows 限制 ACL）。明文只打印一次，或用 `--output` 写入受保护的新文件。

## 令牌与认证

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

为每个客户端或设备单独签发令牌，便于独立吊销或轮换。`--store` 必须是绝对路径。丢失明文后只能签发新令牌或轮换凭据，无法从服务器存储中恢复。客户端凭据应来自环境变量或仅属主可读的文件，而不是命令历史或仓库文件。见 [CLI 参考](cli.md) 与[服务器配置](server.md)。

## 网络行为与失败关闭

- 本地代理只监听回环 IP 字面量；拒绝局域网共享（`lanShare.enabled`）。支持的入口是 HTTP CONNECT、SOCKS5 CONNECT 与 SOCKS5 UDP ASSOCIATE。仅当 StreamCore 是活跃载体时，UDP 使用经过认证的原生 StreamCore 数据报；T1/TLS-TCP、FastTCP raw 与 HTTP/3 对 UDP 失败关闭。出口对 UDP 执行数值允许列表，不做 DNS 查询，并且只在认证与授权完成后绑定客户端数据端点。
- 当选中的出口失败时，被策略允许的流量没有直连回退。受保护、`block` 与 `reject` 决策都不会变成直连绕过。新流会跳过不健康的出口；已有流不会在传输中途改道。
- 服务器出口不执行 DNS 解析。策略域名解析在客户端显式 `dns.mode: custom` 下进程内完成，不回退到操作系统解析器；普通 `run` 不启动 DNS 监听器。显式启用系统 DNS 接管时（`run --system-dns` 或桌面「系统 DNS」开关，默认关闭），客户端仅在回环地址绑定 `127.0.0.1:53` 与 `[::1]:53` 的 UDP 与 TCP 监听器，并把查询直接转发到配置的上游。这些 DNS 查询**不经过代理隧道**，DNS 上游可以看到它们。接管只接受使用 IP 字面量端点并由显式 `--dns-trust-root` 信任的加密 DoH/DoT 上游，或仅位于回环地址的明文 UDP/TCP 上游；system 模式、Fake-IP 与主机名端点会被拒绝。
- 系统 DNS 接管、TUN、系统代理集成与 L3 都是带逐次参数、同意或显式桌面设置的 opt-in。系统 DNS 与系统代理变更会写入日志、失败时回滚，必须恢复或还原；未解决的日志会阻止新的接管。Linux `network-tuning` 从不自动执行，需要 root 与 `--consent`，只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 上限（最高 32 MiB），绝不触碰 `net.core.*`。
- Windows L3 网关使用随包（或显式配置）的 WinDivert 2.2.2 驱动，而不是 WFP 内核 NAT。共享的 `L3QuicServer` 会为超大的下行租约数据包合成有界的、发往发送方的 IPv4 Fragmentation Needed / IPv6 Packet Too Big 错误；WinDivert 转发 ICMP 错误路径只放行这些精确类型/代码的允许目标。见 [QUIC-L3 宿主](l3-host.md)。Windows TUN 使用 Wintun 0.14.1 并需要提升权限。

## Cover 流量与隐私

`http3Exit` 在 HTTP/1.1、HTTP/2 与 HTTP/3 之间共享一个 cover 端口，客户端在发出需要认证的出口请求之前先发送未认证的 cover 探测。可选的仅客户端 `lookProfile: u2Look` 选择托管的 QUIC 栈，不改变服务端语义。吞吐取决于网络条件、内核与硬件。

## 运营检查清单

- **服务管理：** 可选的 C# ServerHost `service install|uninstall|status` 命令管理 systemd、launchd 或 Windows SCM，需要提升权限；不会自动安装任何东西。见[服务器配置](server.md)。
- 证书、私钥、令牌存储与状态目录应仅属主可访问，并放在仓库之外。
- 部署前替换示例域名、端点、允许列表与路径。
- 使用能满足需求的最小目标 CIDR 与端口范围；TCP 与 UDP 允许列表保持独立；客户端丢失或可疑时轮换令牌。
- 显式传递 `--trust-root`，需要时传递 `--dns-trust-root`；绝不要关闭证书校验，也不要对 QUIC 使用 `--tls12-compatibility`。
- 保护 TUN/L3/系统代理/系统 DNS 状态目录，不要删除活动日志，重启前先解决回滚或恢复失败的错误。系统 DNS 会话被中断后，用相同状态目录、目标参数与管理员权限运行 `lingran system-dns-recover` 或 `system-dns-restore`。
- 检查日志中的认证失败、载体回退/就绪失败与配置校验错误；按照[故障排查](troubleshooting.md)处理，而不是放宽允许列表。

## 限制

Lingran 不提供签名安装器或完整通用操作系统服务管理，也不提供全系统断路开关或 Fake-IP。可选的系统 DNS 接管只是把系统解析器重定向到本地回环转发器：DNS 上游流量直连而不进隧道，代理不是全系统断路开关，异常终止会留下日志，必须显式恢复。在平台工具、权限或解析器布局无法安全控制的环境中不提供系统 DNS 管理。Android 与 iOS 客户端从应用私有文件加载配置。各平台权限与限制见 [QUIC-L3/1 宿主](l3-host.md) 与[故障排查](troubleshooting.md)。

---

**简体中文** | [English](../en/security.md) · [文档索引](index.md)
