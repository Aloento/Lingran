# CLI 参考

**简体中文** | [English](../en/cli.md) · [文档索引](index.md) · [快速开始](quick-start.md)

本页列出 `lingran`（客户端）与 `Lingran.ServerHost`（服务端）实现的命令行界面。参数以当前解析器为准；配置见[客户端](client.md)、[服务器](server.md)与[协议与模式](protocols.md)。

## 约定

- 两个 CLI 都拒绝未知参数与无效值。JSON 配置文件必须是 UTF-8 版本 1 文档；要求绝对路径的字段保持绝对路径。
- `<file>`、`<directory>` 与 `<name>` 是占位符。包含空格的路径请加引号。
- `lingran` 成功或干净关闭退出 `0`，配置/运行时失败退出 `1`，用法错误退出 `2`。ServerHost `token` 对相对 `--store` 以退出码 `2` 拒绝。失败向 stderr 打印 `error: ...` 行。
- `--help` / `-h` 打印用法。缺少必需参数或不兼容组合会在开始工作前失败。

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

| 命令 | 用途 |
| :--- | :--- |
| `help` | 打印客户端用法。 |
| `check-config` | 解析并校验配置与策略。带 `--check-secrets` 时解析凭据并组合真实宿主，但不绑定代理套接字。 |
| `simulate-policy` | 用严格合成流事实评估策略，无网络、DNS 或密钥访问。 |
| `run` | 启动前台回环代理，或显式启用的 TUN/L3 路径。StreamCoreV1/T1 需要 `--trust-root`；L3 需要 `--l3 --l3-state-dir`。 |
| `system-proxy-restore` / `system-proxy-recover` | 用同一同意身份恢复显式或中断的 OS 代理事务。 |
| `rule-sets-bootstrap` | 从内嵌目录离线初始化本地规则集存储。 |
| `network-tuning` | 仅 Linux：带同意的 TCP 内存上限状态/应用/恢复。 |

## 客户端参数

| 参数 | 用于 | 含义 |
| :--- | :--- | :--- |
| `--config <file>` | `check-config`、`simulate-policy`、`run` | 显式客户端 JSON 文件；没有隐式默认路径。 |
| `--facts <file>` | `simulate-policy` | 严格合成流事实 JSON 版本 1，1–256 条流。 |
| `--secret-file-root <dir>` | `check-config`、`run` | `kind: "file"` 的 `credential` 引用使用的仅属主根目录。 |
| `--check-secrets` | `check-config` | 解析凭据并校验真实宿主组合；需要 `--trust-root`。 |
| `--trust-root <file>` | `check-config --check-secrets`、`run` | 含 1–64 个 `CERTIFICATE` 块的 PEM 信任包，至多 1 MiB，替代 StreamCoreV1/T1/http3Exit 的平台信任。 |
| `--dns-trust-root <file>` | `check-config --check-secrets`、`run` | 加密 DoH/DoT 上游使用的独立 PEM 信任包。 |
| `--rule-set-store <dir>` | `check-config`、`simulate-policy`、`run` | 使用已初始化本地规则集存储的活动包替代内嵌目录。 |
| `--streamcore-rate-control <fate\|brutal\|bbr>` | `check-config --check-secrets`、`run` | 显式 StreamCoreV1 速率控制模式，默认 `fate`；非 StreamCore 配置拒绝。 |
| `--streamcore-rate-mbps <n>` | `check-config --check-secrets`、`run` | Brutal 固定发送速率，`0 < n <= 100000`；只在 `brutal` 下有效。 |
| `--streamcore-udp-offload` | `check-config --check-secrets`、`run` | 在自有 StreamCoreV1 已连接 UDP socket 上显式启用 Linux `UDP_SEGMENT`（GSO）与 `UDP_GRO`；默认关闭，不支持的内核回退。非 StreamCore 配置拒绝。 |
| `--store <dir>` | `rule-sets-bootstrap` | 离线初始化目标。 |
| `--consent` / `--persist` | `network-tuning` | 主机级 TCP 内存变更的必需确认；`--persist` 安装 sysctl.d 文件。 |
| `-h`、`--help` | 所有客户端命令 | 打印用法。 |

### 系统代理参数

| 参数 | 含义 |
| :--- | :--- |
| `--system-proxy-consent <windows\|linux-gnome\|macos>` | 显式同意平台；仅当 `systemProxy.enabled` 为 true 或用于 restore/recover 命令时有效。 |
| `--system-proxy-app-data <directory>` | 存放系统代理事务日志的已存在绝对目录；需要与同意参数一起提供。 |
| `--system-proxy-service <name>` | macOS `networksetup` 服务名；仅在使用 `macos` 同意时有效。 |

### Windows TUN 参数

| 参数 | 含义 |
| :--- | :--- |
| `--tun-adapter <name>` | 仅 `run`。打开已有 Wintun 适配器，或配合 `--tun-create` 创建该名称；需要 `tun` 段与 `--tun-state-dir`。 |
| `--tun-state-dir <dir>` | 用于独占 TUN 锁与路由事务日志的绝对非重解析状态目录。 |
| `--tun-create` | 以提升权限创建 Wintun 适配器；仅与 `--tun-adapter` 一起有效。 |
| `--tun-wintun-dll <file>` | 官方 `wintun.dll` 的绝对路径；省略时只加载可执行文件旁的 DLL。 |

### L3 参数

| 参数 | 含义 |
| :--- | :--- |
| `--l3` | 对含 `l3` 配置的 QUIC-L3/1 显式启用；需要 `--l3-state-dir` 与 `--trust-root`；与 `--tun-*`、旧 `tun`、`systemProxy.enabled`、自定义 DNS 和 `--rule-set-store` 互斥。 |
| `--l3-state-dir <dir>` | 独占 L3 客户端 TUN 锁与路由日志使用的绝对非重解析状态目录。 |

## StreamCoreV1 与 T1 行为

除非配置另有指定，`run` 默认 `quicStream.profile: streamCoreV1` 且 `tcpFallback: true`。`check-config` 打印所选载体。StreamCoreV1 的 `run` 与 `check-config --check-secrets` 需要 `--trust-root`（1–64 个 PEM 锚点）；信任根、HTTPS 端点、严格服务器名与凭据会离线检查。CLI 说明支持哪些配置并拒绝已移除的 LUC/1、QUIC-FEC/1、QUIC-UDP-FEC/1、LegacyV0 与 thin-QUIC 选项；不存在 `--quic-fec-*` 或 `--quic-udp-fec-*` 覆盖。`tlsTcpV1` 直接选择 T1；`tcpFallback=false` 禁用回退；`profile: http3Exit` 选择显式 cover。StreamCore 速率控制参数只对 `streamCoreV1` 有效，`tlsTcpV1`/`http3Exit` 会拒绝。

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

| 命令 | 用途 |
| :--- | :--- |
| `check-config --config <file> [options]` | 校验严格 schema、证书材料、令牌存储是否存在、cover 设置与 `quicStream`/`l3` 配置规则，不绑定公网监听器。 |
| `serve --config <file> [options]` | 前台启动 cover 监听器与可选出口服务；Ctrl+C 停止。默认 `streamCoreV1` + 回退时，在同一绑定 IP/数值端口绑定 UDP StreamCoreV1 与 TCP T1。 |
| `token issue` | 创建 bearer 凭据，打印描述符与一次性明文，或用 `--output` 写入新的受保护文件。 |
| `token list` | 列出已存凭据描述符，不恢复明文。 |
| `token revoke --id <guid>` | 禁用该凭据。 |
| `token rotate --id <guid>` | 用新令牌替换该凭据的令牌。 |

### ServerHost 参数

| 参数 | 含义 |
| :--- | :--- |
| `--config <file>` | 显式服务器 JSON 文件，`check-config` 与 `serve` 必需。 |
| `--allow-external-certificate-files` | 允许 `manualPem`/`manualPfx` 来自路径或密钥引用；`check-config` 与 `serve` 都必需。 |
| `--secret-file-root <dir>` | `kind: "file"` 的 `SecretReference` 根目录；不用于证书/密钥路径引用。 |
| `--tls12-compatibility` | 为旧版/测试启用 TLS 1.2；对 `quicStream` 或 `l3` 拒绝，不可用于抗检测资格。 |
| `--ephemeral-ports-for-testing` | 将公共监听器绑定到未使用测试端口；仅测试。 |
| `--streamcore-rate-control <fate\|brutal\|bbr>` | 显式 StreamCoreV1 速率控制模式，默认 `fate`；其他配置拒绝。 |
| `--streamcore-rate-mbps <n>` | Brutal 发送速率（Mbps），`0 < n <= 100000`；仅与 `brutal` 一起有效。 |
| `--streamcore-udp-offload` | 在共享 StreamCoreV1 监听器上显式启用 Linux `UDP_SEGMENT`（GSO）与 `UDP_GRO`；默认关闭，不支持的内核回退。 |
| `--help` / `-h` | 打印服务端用法。 |

### 令牌命令

| 命令 | 必需与可选参数 |
| :--- | :--- |
| `token issue` | `--store <absolute-dir> --label <label>`；可选 `--lifetime-days 1-90` 与 `--output <absolute-new-file>`。 |
| `token list` | `--store <absolute-dir>`。 |
| `token revoke` | `--store <absolute-dir> --id <guid>`。 |
| `token rotate` | `--store <absolute-dir> --id <guid>`；可选 `--lifetime-days 1-90` 与 `--output <absolute-new-file>`。 |

`--store` 必须为绝对路径；`issue` 会创建缺失存储，`list`、`revoke` 与 `rotate` 需要已存在存储。存储只在 `bearer-tokens.json` 保存令牌的 SHA-256 摘要，不保存明文。`--output` 必须是新的受保护文件；明文只显示一次，不能从存储恢复。见[服务器配置](server.md)。

## 说明与失败行为

- **配置互斥：** 服务端 `quicStream` 与 `l3` 互斥。客户端 `l3` 与已配置的 `tun`、`systemProxy.enabled`、非系统 DNS、Fake-IP 和 `--rule-set-store` 冲突。已移除的配置名及 FEC/DATAGRAM/UDP 出口选项会在绑定前校验失败。
- **TUN/L3 显式启用：** 普通 `check-config` 与 `run` 拒绝 `tun` 段。`--l3` 与 `--l3-state-dir` 必须与 `l3` 段一起提供；带 L3 的 `run` 还需要 `--trust-root`。
- **系统代理与调优：** 系统代理变更需要显式同意与应用数据参数。`network-tuning apply`/`restore` 需要 root 与 `--consent`；它们从不改 `net.core.*`，也不会被 `run` 或 `check-config` 自动调用。
- **不声明发布：** 本参考描述当前代码树。已核实证据与未资格验证区域见[状态与限制](status.md)。

---

**简体中文** | [English](../en/cli.md) · [文档索引](index.md)
