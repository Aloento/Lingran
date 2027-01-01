# CLI 参考

[English](../en/cli.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

本页列出本代码树中两个产品 CLI 已实现的命令行接口：`lingran`（客户端）和 `Lingran.ServerHost`（服务端）。参数取自当前解析器，而不是协议设想。配置结构与行为见[客户端](client.md)、[服务端](server.md)和[协议与模式](protocols.md)。

## 约定

- 两个 CLI 都拒绝未知参数和无效值。JSON 配置文件必须是 UTF-8 的 version 1 文档，要求路径的字段必须是绝对路径。
- `<file>`、`<directory>` 和 `<name>` 是占位符。Shell 中包含空格的路径请加引号。
- 客户端成功或干净关闭退出码为 `0`，配置/运行失败为 `1`，用法错误为 `2`。ServerHost `token` 遇到相对 `--store` 时以 `2` 退出。失败时向 stderr 输出 `error: ...` 行。
- `--help` / `-h` 打印用法。缺少必需参数或参数组合不兼容时会在开始工作前失败。

## 客户端命令

```text
lingran help
lingran check-config --config <file> [options]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <directory>]
lingran run --config <file> [options]
lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]
lingran rule-sets-bootstrap --store <directory>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
```

| 命令 | 作用 |
| :--- | :--- |
| `help` | 打印客户端用法。 |
| `check-config` | 解析并校验配置与策略。带 `--check-secrets` 时还会解析密钥并组合真实主机。不绑定代理套接字。 |
| `simulate-policy` | 在不访问网络、DNS 或密钥的情况下，用严格的合成流事实评估策略。 |
| `run` | 启动前台回环代理，或显式启用的 TUN/L3 路径。需要 `--trust-root`；配置了 `l3` 段时还需要 `--l3` 参数。 |
| `system-proxy-restore` | 从显式或中断的操作系统代理事务恢复代理设置。 |
| `system-proxy-recover` | 使用相同的同意和 app-data 身份恢复中断的操作系统代理事务。 |
| `rule-sets-bootstrap` | 从内置目录离线初始化本地规则集存储。 |
| `network-tuning` | 仅 Linux：查看状态，经同意应用 TCP 内存变更，或恢复变更。 |

## 客户端参数参考

### 校验与组合参数

| 参数 | 使用命令 | 含义 |
| :--- | :--- | :--- |
| `--config <file>` | `check-config`、`simulate-policy`、`run` | 显式客户端 JSON 文件。没有隐式默认路径。 |
| `--facts <file>` | `simulate-policy` | 严格的合成流事实 JSON，版本 1，1–256 条流。 |
| `--secret-file-root <dir>` | `check-config`、`run` | `credential` 中 `kind: "file"` 引用的仅所有者可访问根目录。 |
| `--check-secrets` | `check-config` | 解析密钥并校验真实主机组合。需要 `--trust-root`。 |
| `--trust-root <file>` | `check-config --check-secrets`、`run` | 含 1–64 个 `CERTIFICATE` 块、最大 1 MiB 的 PEM 信任包，替换 QUIC 的平台信任。 |
| `--dns-trust-root <file>` | `check-config --check-secrets`、`run` | 用于加密 DoH/DoT 上游的独立 PEM 信任包。 |
| `--rule-set-store <dir>` | `check-config`、`simulate-policy`、`run` | 使用已初始化本地规则集存储的活动包，而不是内置目录。 |
| `--store <dir>` | `rule-sets-bootstrap` | 离线初始化的目标目录。 |
| `--consent` | `network-tuning apply`、`network-tuning restore` | 对主机全局 TCP 内存变更的必需确认。 |
| `--persist` | `network-tuning apply` | 同时安装 `/etc/sysctl.d/90-lingran-tcp-autotune.conf`。 |
| `-h`、`--help` | 所有客户端命令 | 打印用法。 |

### 系统代理参数

| 参数 | 含义 |
| :--- | :--- |
| `--system-proxy-consent <windows\|linux-gnome\|macos>` | 显式同意的平台。仅在 `systemProxy.enabled` 为 true 或 restore/recover 命令中有效。 |
| `--system-proxy-app-data <directory>` | 存放系统代理事务 journal 的已存在绝对目录。与 `--system-proxy-consent` 一起必需。 |
| `--system-proxy-service <name>` | macOS `networksetup` 服务名；仅在 `macos` 同意下有效。 |

### Windows TUN 参数

| 参数 | 含义 |
| :--- | :--- |
| `--tun-adapter <name>` | 仅 `run`。按名称打开已有 Wintun 适配器，或指定配合 `--tun-create` 创建的名称。要求配置中含 split/full 模式的 `tun` 段和 `--tun-state-dir`。 |
| `--tun-state-dir <dir>` | 用于独占 TUN 锁和路由事务 journal 的绝对、非重解析点状态目录。与 `--tun-adapter` 一起必需。 |
| `--tun-create` | 在提权下创建 Wintun 适配器，而不是打开已有适配器。仅在带 `--tun-adapter` 时有效。 |
| `--tun-wintun-dll <file>` | 官方 `wintun.dll` 的绝对路径。省略时只加载可执行文件旁的 DLL。仅在带 `--tun-adapter` 时有效。 |

### L3 参数

| 参数 | 含义 |
| :--- | :--- |
| `--l3` | 对配置了 `l3` 段的客户端显式启用 QUIC-L3/1 原始 IP TUN 主机。需要 `--l3-state-dir` 和 `--trust-root`。与 `--tun-*`、旧版 `tun`、`systemProxy.enabled`、自定义 DNS 和 `--rule-set-store` 互斥。 |
| `--l3-state-dir <dir>` | 用于独占 L3 客户端 TUN 锁和路由事务 journal 的绝对、非重解析点状态目录。与 `--l3` 一起必需。 |

### QUIC-FEC/1 参数

这些参数适用于 `run` 和 `check-config`，按次覆盖 `quicStream.fec`。表中默认值是省略字段时的有效配置默认值。客户端和服务端都必须显式启用。

| 参数 | 范围/默认值 | 含义 |
| :--- | :--- | :--- |
| `--quic-fec` / `--no-quic-fec` | 默认关闭 | 显式启用或禁用需显式启用的 `ts1-quic-fec/1` TCP 配置档案。 |
| `--quic-fec-block-k <8..64>` | 默认 64 | 每块最大数据符号数（FEC hello `maxBlockK`）。 |
| `--quic-fec-parity-r <0..96>` | 默认 96 | 每块最大修复符号数（FEC hello `maxParityR`）。 |
| `--quic-fec-symbol-bytes <64..1400>` | 默认 1400 | 最大逻辑符号字节数。 |
| `--quic-fec-block-flush-ms <1..50>` | 默认 10 | 部分块的刷出计时器，单位毫秒。 |
| `--quic-fec-target-residual <0.0001..0.05>` | 默认 0.002 | 目标块残余失败概率。 |
| `--quic-fec-max-overhead-ratio <0..1.5>` | 默认 1.25 | 最大修复/数据比。 |
| `--quic-fec-report-interval-ms <5..100>` | 默认 20 | REPORT 间隔，单位毫秒。 |
| `--quic-fec-harq` / `--no-quic-fec-harq` | 默认开启 | 启用或禁用基于反馈的额外校验。 |
| `--quic-fec-direct-retransmit` / `--no-quic-fec-direct-retransmit` | 默认开启 | 启用或禁用截止时间驱动的 DATA 重传。 |
| `--quic-fec-flow-window-bytes <n>` | 1 MiB–64 MiB；默认 32 MiB | 每方向应用信用窗口。 |
| `--quic-fec-connection-window-bytes <n>` | 1 MiB–256 MiB；默认 64 MiB；不小于流窗口 | 每连接信用窗口。 |
| `--quic-fec-max-blocks-ahead <1..512>` | 默认 512 | 接收端向前保留的最大块状态数。 |
| `--quic-fec-allow-plain-fallback` / `--no-quic-fec-allow-plain-fallback` | 默认关闭 | 仅在服务端于 bearer 前拒绝 FEC ALPN（`0x178`）时重试普通 v1。 |

本代码树中 QUIC-FEC/1 仅支持 TCP：UDP CDF 未实现并保持失败关闭。客户端用法不提供 `--quic-fec-udp`。ServerHost 还识别 `--quic-fec-tcp` / `--no-quic-fec-tcp` 和 `--quic-fec-udp` / `--no-quic-fec-udp`：TCP 必须保持启用，UDP 请求会被拒绝。见 [QUIC-FEC/1](quic-fec.md)。

### QUIC-UDP-FEC/1 参数

这些参数适用于 `run` 和 `check-config`，按次覆盖 `quicStream.udpFec`。该配置档案是实验性的、尽力而为的，不是可靠性层。

| 参数 | 范围/默认值 | 含义 |
| :--- | :--- | :--- |
| `--quic-udp-fec` / `--no-quic-udp-fec` | 默认关闭 | 显式启用或禁用仅 UDP 的 QUIC-UDP-FEC/1 配置档案。 |
| `--quic-udp-fec-mode <tail\|block\|both>` | 默认 `tail` | tail 重复、自适应块校验或两者。 |
| `--quic-udp-fec-small-bytes <0..1400>` | 默认 128 | 可进行 k=1 tail 重复的最大载荷；`0` 禁用它。 |
| `--quic-udp-fec-small-pps <1..10000>` | 默认 200 | 每流 tail 重复令牌桶，单位为包每秒。 |
| `--quic-udp-fec-tail-min-loss <0..0.2>` | 默认 0.005 | 启用 tail/块保护的最小丢包估计。 |
| `--quic-udp-fec-block-k <8..64>` | 默认 64 | 每块最大数据符号数。 |
| `--quic-udp-fec-parity-r <0..96>` | 默认 96 | 每块最大修复符号数。 |
| `--quic-udp-fec-symbol-bytes <64..1400>` | 默认 1400 | 最大符号宽度（字节）。 |
| `--quic-udp-fec-block-flush-ms <1..20>` | 默认 5 | 从第一个 DATA 符号起的块刷出延迟。 |
| `--quic-udp-fec-target-residual <0.0001..0.05>` | 默认 0.002 | 目标块残余失败概率。 |
| `--quic-udp-fec-max-overhead-ratio <0..1.25>` | 默认 0.25 | 每块最大修复/数据比。 |
| `--quic-udp-fec-report-interval-ms <20..200>` | 默认 50 | 保留的 UDP_FEC_REPORT 间隔；尚未发送报告帧。 |
| `--quic-udp-fec-flow-window-bytes <262144..16777216>` | 默认 1 MiB | 每流每方向接收内存窗口。 |
| `--quic-udp-fec-connection-window-bytes <1048576..67108864>` | 默认 8 MiB；不小于流窗口 | 每连接共享接收内存窗口。 |
| `--quic-udp-fec-max-blocks-ahead <1..32>` | 默认 8 | 每接收端最大活动/超前编码块数。 |
| `--quic-udp-fec-allow-plain-fallback` / `--no-quic-udp-fec-allow-plain-fallback` | 默认关闭 | 仅在 bearer 前 ALPN `0x178` 时重试普通 v1 UDP。 |

自适应行为和实测限制见 [QUIC-UDP-FEC/1](quic-udp-fec.md)。

## ServerHost 命令

```text
Lingran.ServerHost serve --config <file> [options]
Lingran.ServerHost check-config --config <file> [options]
Lingran.ServerHost token <issue|list|revoke|rotate> --store <absolute-directory> [options]
Lingran.ServerHost token issue --store <absolute-directory> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list --store <absolute-directory>
Lingran.ServerHost token revoke --store <absolute-directory> --id <guid>
Lingran.ServerHost token rotate --store <absolute-directory> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

| 命令 | 作用 |
| :--- | :--- |
| `check-config --config <file> [options]` | 校验严格 schema、证书材料、令牌存储存在性、伪装设置，以及 `quicStream` 或 `l3` 配置档案规则。不绑定公网监听器。 |
| `serve --config <file> [options]` | 在前台启动伪装监听器和可选出口服务。Ctrl+C 停止。 |
| `token issue` | 创建 bearer 凭证，打印一次描述符和明文；使用 `--output` 时把明文写入新建的受保护文件。 |
| `token list` | 列出存储的凭证描述符，不恢复明文。 |
| `token revoke --id <guid>` | 禁用该 ID 的凭证。 |
| `token rotate --id <guid>` | 为该凭证替换新令牌。 |

### ServerHost 选项

| 参数 | 含义 |
| :--- | :--- |
| `--config <file>` | 显式服务端 JSON 文件，`check-config` 与 `serve` 必需。 |
| `--allow-external-certificate-files` | 允许从路径或密钥引用加载 `manualPem` 与 `manualPfx` 材料；`check-config` 与 `serve` 都需要。 |
| `--secret-file-root <dir>` | `kind: "file"` 的 `SecretReference` 根目录。不用于证书/密钥的 `{ "path": ... }` 引用。 |
| `--tls12-compatibility` | 为旧版/测试用途启用 TLS 1.2。与 `quicStream` 或 `l3` 一起会被拒绝；不符合反探测资格。 |
| `--ephemeral-ports-for-testing` | 把公网监听器绑定到未使用的测试端口。仅供测试。 |
| `--quic-fec` / `--no-quic-fec` | 启用或禁用需显式启用的 QUIC-FEC/1 TCP 监听器配置档案，覆盖 `quicStream.fec.enabled`。 |
| `--quic-fec-*` | 按次覆盖 `quicStream.fec` 调优：名称、范围和默认值与上文客户端 QUIC-FEC/1 表相同，另加上文注明的 ServerHost 专用旧版 TCP/UDP 开关。 |
| `--quic-udp-fec` / `--no-quic-udp-fec` 和 `--quic-udp-fec-*` | 按次覆盖 `quicStream.udpFec` 调优：名称、范围和默认值与上文客户端 QUIC-UDP-FEC/1 表相同。 |
| `--help` / `-h` | 打印服务端用法。 |

### 令牌命令

| 命令 | 必需和可选参数 |
| :--- | :--- |
| `token issue` | `--store <absolute-dir> --label <label>`；可选 `--lifetime-days 1-90` 与 `--output <absolute-new-file>`。 |
| `token list` | `--store <absolute-dir>`。 |
| `token revoke` | `--store <absolute-dir> --id <guid>`。 |
| `token rotate` | `--store <absolute-dir> --id <guid>`；可选 `--lifetime-days 1-90` 与 `--output <absolute-new-file>`。 |

`--store` 必须是绝对目录路径；`issue` 创建缺失的存储目录，而 `list`、`revoke` 和 `rotate` 要求存储已存在。存储把 SHA-256 令牌摘要保存在 `bearer-tokens.json` 中，不保存明文。`--output` 必须指向新建的受保护文件；明文只显示一次，无法从存储中恢复。见[服务端：Bearer 令牌](server.md#bearer-令牌)。

## 说明与失败行为

- **按次覆盖：** FEC 与 UDP-FEC CLI 参数只覆盖本次调用的配置，不会改写 JSON 文件。两端必须就所选功能达成一致。使用 `quicStream.profile: streamCoreV1` 时，客户端 CLI 会拒绝这些参数（`cli.quic_fec_config_invalid`），ServerHost 的 `check-config` 与 `serve` 会在绑定前以 `host.quic_stream_options_invalid` 拒绝所有 QUIC-FEC/UDP-FEC 参数与覆盖；`check-config` 与 `run` 输出 `carrier: StreamCoreV1`，且 `run` 与 `check-config --check-secrets` 必须提供 `--trust-root`（1–64 个 PEM 锚点）。StreamCoreV1 组合会离线校验信任根、HTTPS 端点、严格服务端名称与凭据；真实 TLS 1.3 连接需要平台提供程序支持 TLS 1.3（Windows 10 Schannel 不支持）。
- **配置档案互斥：** 服务端 `quicStream` 与 `l3` 互斥。客户端中 `l3` 与已配置的 `tun`、`systemProxy.enabled`、非 system DNS、Fake-IP 和 `--rule-set-store` 冲突。
- **TUN/L3 显式启用：** 普通 `check-config` 和 `run` 会拒绝 `tun` 段。`--l3` 与 `--l3-state-dir` 必须一起提供，且只能配合 `l3` 段。带 L3 的 `run` 还需要 `--trust-root`。
- **系统代理与调优：** 系统代理变更需要显式同意和 app-data 参数。`network-tuning apply` 与 `restore` 需要有效 root 和 `--consent`；它们绝不触碰 `net.core.*`，也绝不会由 `run` 或 `check-config` 自动调用。
- **无发布声明：** 本参考描述当前代码树。已获验证和仍未资格验证的内容见[状态与限制](status.md)。

---

[English](../en/cli.md) | **简体中文** · [文档索引](index.md)
