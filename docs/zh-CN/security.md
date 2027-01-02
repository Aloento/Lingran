# 安全与信任

**简体中文** | [English](../en/security.md) · [文档索引](index.md) · [快速开始](quick-start.md)

本页说明 Lingran 的安全模型、权限与运营限制。

## 信任模型

- **传输：** StreamCore、FastTCP raw 与 TLS-TCP 仅使用 TLS 1.3；从不提供或接受 0-RTT。客户端用显式信任根（`--trust-root`）校验服务器证书并替代平台信任。加密 DNS 使用单独的 `--dns-trust-root`。
- **配置与承载：** `quicStream.profile` 为 `streamCore`（默认）或 `tlsTcp`。FastTCP raw 是 StreamCore 的可选中间层，默认选择 `lossyWan`，并推导端口、bootstrap URI 与密钥环境变量；raw 需要共享准入密钥与 raw 设备/权限。三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。缺少 raw 前置条件时会警告并只跳过 raw 层，StreamCore 与 TLS-TCP 继续工作。未知或已移除的 profile 名称与字段会被校验拒绝。各层按最优优先尝试，只有更优层不可用或失联时才使用下一层；只有新流会切换，已有流绝不迁移或重放；所有层都不可用时新流失败关闭。证书、主机名与令牌校验绝不放松。
- **准入：** 出口会校验 bearer 令牌并授权数值目标；TCP 与 UDP 还需要允许的端口。缺少认证不是绕过。对于 cover 请求，缺失或无效令牌按普通 cover 流量处理，而不是返回可能暴露隧道的错误页。
- **非开放中继：** 服务器允许列表默认拒绝，仅包含数值 CIDR 与端口，绝不接受主机名。TCP 与 UDP 必须同时匹配目标 CIDR 与列出的端口；ICMPv4/ICMPv6 echo 没有端口，只有目标地址位于已配置 CIDR 内时才获允许。规则由三种承载共用，出口不进行任何 DNS 解析。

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

- 本地代理只监听回环 IP 字面量；拒绝局域网共享（`lanShare.enabled`）。支持的入口是 HTTP CONNECT、SOCKS5 CONNECT 与 SOCKS5 UDP ASSOCIATE。UDP 经活跃承载传输：StreamCore 与 FastTCP raw 使用原生不可靠加密数据报，TLS-TCP 在一条 TLS-TCP 流内以有界 FIFO 消息流承载每个 UDP 关联，并在单条流内串行承载 ICMP echo。切换活跃承载会关闭已有 UDP 与 ICMP 关联，绝不迁移它们。出口对每条流执行数值允许列表，不做 DNS 查询；客户端数据端点只在认证与授权完成后绑定。
- 当选中的出口或承载失败时，被允许的流量没有直连回退。受保护、`block` 与 `reject` 决策都不会变成直连绕过。新流会跳过不健康的出口与承载；已有流不会在传输中途改道。
- **TUN 与 VPN：** `mode` 为 `split` 或 `full` 的 `tun` 配置段会让 CLI 自动进入 ProxyTunHost，桌面端运行同一全局/分流 TUN 路径；Android 与 iOS 运行全局隧道 VPN，并以 `mobile.config.tun_split_unsupported` 拒绝 `tun.mode: split`。TCP 由进程内用户态栈终结，并与被捕获的 UDP、ICMPv4/ICMPv6 echo 一样，经共享的 ClientHost 策略与选中的承载分发。受保护目标保持旁路，私有网段捕获需要显式路由启用，回环、本机、广播、平台保留目标与已解析的中继端点受到保护，并且需要至少一个已连接的直接中继端点。TUN 拒绝 `systemProxy.enabled`、自定义 DNS、`--rule-set-store` 与 `--system-dns`；发往 UDP/53 的 DNS 是普通隧道 UDP 载荷。启动失败会回滚或保留日志；回滚失败会进入故障状态并以非零退出。
- 服务器出口不执行 DNS 解析。策略域名解析在客户端显式 `dns.mode: custom` 下进程内完成，不回退到操作系统解析器；普通 `run` 不启动 DNS 监听器。显式启用系统 DNS 接管时（`run --system-dns` 或桌面「系统 DNS」开关，默认关闭，且不能与 TUN 同时使用），客户端仅在回环地址绑定 `127.0.0.1:53` 与 `[::1]:53` 的 UDP 与 TCP 监听器，并把查询直接转发到配置的上游。这些 DNS 查询**不经过代理隧道**，DNS 上游可以看到它们。接管只接受使用 IP 字面量端点并由显式 `--dns-trust-root` 信任的加密 DoH/DoT 上游，或仅位于回环地址的明文 UDP/TCP 上游；system 模式、Fake-IP 与主机名端点会被拒绝。
- **平台状态：** Windows 代理 TUN 使用随包的 Wintun 0.14.1 适配器，并通过 NetTCPIP/PowerShell 修改地址、路由与限定范围的入站 ICMP 防火墙规则，这些改动由持久事务日志记录并归属该事务；Linux 与 macOS 使用各自的平台 TUN 与路由后端。加载 Wintun 或 WinDivert 需要提升权限。WinDivert 2.2.2 只支撑 raw FastTCP 客户端/服务端载体，不用于代理 TUN。系统 DNS 接管、系统代理集成与 Linux `network-tuning` 仍为显式 opt-in；DNS/代理变更写入日志、失败时回滚，必须恢复或还原，未解决的日志会阻止新的接管。Linux `network-tuning` 从不自动执行，需要 root 与 `--consent`，只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 上限（最高 32 MiB），绝不触碰 `net.core.*`。

## Cover 流量与隐私

Cover 是在已配置 `listeners` 上提供的普通 HTTPS；未认证的 cover 请求以及 bearer 令牌缺失或无效的请求会收到已配置的 cover 站点。StreamCore、FastTCP raw 与 TLS-TCP 只在认证与准入完成后承载隧道流量。不存在替代的 cover 协议配置，也不存在替代的客户端外观栈。TUN/VPN 只把捕获的流量经选中的承载转发，并不是匿名系统；出口运营者可以看到策略允许的目标地址与流量元数据。吞吐取决于网络条件、内核与硬件。

## 运营检查清单

- **服务管理：** 可选的 C# ServerHost `service install|uninstall|status` 命令管理 systemd、launchd 或 Windows SCM，需要提升权限；不会自动安装任何东西。见[服务器配置](server.md)。
- 证书、私钥、令牌存储、TUN 状态目录与日志应仅属主可访问，并放在仓库之外。
- 部署前替换示例域名、端点、允许列表与路径。
- 使用能满足需求的最小目标 CIDR 与仅必需的端口。TCP 与 UDP 要求 CIDR 与端口同时匹配，但 ICMPv4/ICMPv6 echo 仅按目标 CIDR 授权，因此每个列出的 CIDR 也允许向其中地址发送 echo。客户端丢失或可疑时轮换令牌。
- 显式传递 `--trust-root`，需要时传递 `--dns-trust-root`；绝不要关闭证书校验，也不要对 `quicStream` 使用 `--tls12-compatibility`。
- 保护 TUN、系统代理与系统 DNS 状态目录，不要删除活动日志，重启前先解决回滚或恢复失败的错误。系统 DNS 会话被中断后，用相同状态目录、目标参数与管理员权限运行 `lingran system-dns-recover` 或 `system-dns-restore`。
- 检查日志中的认证失败、载体回退/就绪失败与配置校验错误；按照[故障排查](troubleshooting.md)处理，而不是放宽允许列表。

## 限制

Lingran 不提供签名安装器或完整通用操作系统服务管理，也不提供全系统断路开关或 Fake-IP。TUN/VPN 捕获取决于平台权限、设备与路由控制；Windows Wintun/NetTCPIP/防火墙与 Linux/macOS 路由后端已有代码与 fake-backend 测试，但真实提权与真机 TUN/VPN 路径尚未经过端到端验证。移动客户端只支持全局隧道。系统 DNS 接管只是把系统解析器重定向到本地回环转发器：DNS 上游流量直连而不进隧道，异常终止会留下日志，必须显式恢复。在平台工具、权限或解析器布局无法安全控制的环境中不提供系统 DNS 管理，且不能与 TUN 同时使用。各平台权限与限制见 [TUN 与 VPN](tun.md) 与[故障排查](troubleshooting.md)。

---

**简体中文** | [English](../en/security.md) · [文档索引](index.md)
