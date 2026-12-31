# 故障排查

[English](../en/troubleshooting.md) | **简体中文** · [文档索引](index.md)

先看错误代码与 JSON 路径。`tsubasa` 成功或正常退出返回 `0`，配置被拒绝或运行时失败返回 `1`，用法错误返回 `2`。诊断在 stderr 上的形式为 `error: <code> [<json-path>]: <message>`。排查时请把服务端和客户端放在不同终端中运行。

## 首先检查

```text
tsubasa help
tsubasa check-config --config client.json
tsubasa check-config --config client.json --check-secrets --trust-root ca.pem
TsubasaSharp.ServerHost check-config --config server.json --allow-external-certificate-files
TsubasaSharp.ServerHost token list --store tokens
```

普通 `check-config` 只检查文档，不检查真实 TLS 连接。`--check-secrets` 为客户端增加凭据解析与宿主组合；服务端不需要它。仅当配置使用 `kind: "file"` 的密钥引用（例如客户端凭据、服务端 `privateKeyPassword`/`password`，或以密钥形式提供的证书/私钥）时才加 `--secret-file-root <dir>`；它不适用于证书/私钥的 `{ "path": "..." }` 文件引用，这些路径是绝对路径。使用 `manualPem`/`manualPfx` 时，无论证书材料来自路径还是密钥引用，服务端 `check-config` 与 `serve` 都需要 `--allow-external-certificate-files`。使用加密 DNS 时加 `--dns-trust-root <file>`。

## 配置错误

- **未知、重复或格式错误的字段：** 消息包含 `[$.path.to.field]`。与[服务端配置](server.md)或[客户端配置](client.md)对照。JSON 必须是 UTF-8 的版本 1，不能有注释、尾随逗号、错误大小写的名称或原始密钥。上限为 262,144 字节与深度 32。
- **路径被拒绝：** 路径必须是绝对路径，证书和私钥文件必须通过仅所有者可访问的检查。
- **参数被拒绝：** `--tls12-compatibility` 仅用于 cover，与 `quicStream` 冲突；`--ephemeral-ports-for-testing` 不用于部署。使用 `manualPem` 与 `manualPfx` 时服务端需要 `--allow-external-certificate-files`。请求不受支持模式的 FEC 开关（`tcpFec: false`/`--no-quic-fec-tcp` 或 `udpFec: true`/`--quic-fec-udp`）在校验时被拒绝。

## 证书与令牌

**`host.quic_stream_credential_store_unavailable [$.quicStream.tokenStoreDirectory]`** —— 令牌存储目录不存在。在服务端 `check-config` 或 `serve` 之前先签发令牌；当父目录允许私有权限时 `token issue` 会创建存储。服务器在配置校验时不会创建它。

**`host.certificate_preflight_failed [$.certificate]`** —— 证书或私钥文件可被其他账户或组读取。同时限制两个文件：演练目录布局下，Unix 执行 `chmod 600 /path/to/tsubasa/pki/server.pem /path/to/tsubasa/pki/server-key.pem`；Windows 使用[快速开始：保护 TLS 文件](quick-start.md#保护-tls-文件)中的 `icacls` 命令。只允许当前用户、`SYSTEM` 和 `Administrators`。ServerHost 会检查证书和私钥两个文件的 ACL，即使权限过宽的是证书文件，消息也可能提到私钥；仅限制文件夹并不够。

**`check-config` 警告 `trust=UntrustedChain`** —— 对私有测试 CA 是预期行为。它不阻止服务端运行，但不受信任的浏览器或探测端会拒绝该站点。客户端也必须通过 `--trust-root` 获得你的 CA 根；叶子证书必须匹配节点 endpoint（或 `serverName`）中的主机名，并带 `serverAuth` EKU。

**缺少 `--allow-external-certificate-files`** —— 使用 `manualPem` 或 `manualPfx` 时，在服务端 `check-config` 与 `serve` 中都加上它。

**令牌被拒绝或 `client_host.secret_invalid_format`** —— 确认环境变量或文件包含该服务器 `server token issue` 打印的精确令牌，没有多余字符。如果已丢失，请签发新令牌或轮换旧凭据，并更新客户端引用。

**令牌存储操作失败或无权限** —— 把存储放到当前账户控制的私有目录（Unix 模式 700；Windows 仅所有者 ACL）。继承过宽 ACL 的共享仓库或临时目录会被拒绝。存储只保存摘要，无法从中恢复明文令牌。

**文件密钥被拒绝** —— `kind: "file"` 的密钥引用需要 `--secret-file-root <dir>`；文件必须是该根目录下单个、至多 4096 字节且仅所有者可访问的文件。证书/私钥的 `{ "path": ... }` 引用是绝对路径，不使用这个根目录。CLI 不支持 `store` 密钥类型。

## 传输与运行时

**`cli.quic_stream_runtime_unavailable`** —— 未加载固定版本的 MsQuic 2.6.5 OpenSSL 运行时。Windows 上使用便携归档，或自包含发布并把 `msquic.dll` 复制到可执行文件旁边。框架依赖构建可能先从 .NET 共享运行时加载较旧的 `msquic.dll`。Linux 上使用便携归档（或把暂存的 `libmsquic.so.2` 放到自包含发布旁边），并安装 `libssl3t64` 与 `libnuma1`。macOS 上使用匹配的 `osx-arm64` 或 `osx-x64` 便携归档（或把 `libmsquic.dylib` 及版本别名放到自包含发布旁边）。见[安装](install.md)。

**客户端无法连接或握手失败** —— 按顺序检查：两端使用相同的 `quicStream.profile`；LegacyV0 节点 endpoint 使用服务端 `quicStream` UDP 端口（例如 8443），而不是 TCP cover 端口；`http3Exit` endpoint 使用共享的公共 cover 主机与端口；防火墙开放相应 TCP/UDP 端口；客户端 `--trust-root` 匹配服务端证书签发者；endpoint 主机或 `serverName` 匹配证书 SAN。对于 `http3Exit`，客户端必须先通过未认证的 cover GET 探测；其 TLS 与 HTTP/3 路径不会回退到 TCP 或 HTTP/2。

**QUIC-FEC/1 连接失败或流停滞** —— 两端都必须显式启用（`quicStream.fec.enabled: true` 或 `--quic-fec`），客户端还必须设置 `quicStream.enableDatagrams: true`。握手必须协商 DATAGRAM 且满足 `MaxDatagramSendSize - 20 >= 64`；否则连接在发送任何 bearer 前失败关闭。`tcpFec` 必须保持 `true`，`udpFec` 必须保持 `false` —— UDP FEC 在校验时被拒绝，UDP 关联失败关闭。`allowPlainFallback` 仅在显式启用且只在发送 bearer 前因 ALPN `0x178` 被拒时重试普通 v1。若两端都已配置但大流量仍停滞或失败，请查看[状态与限制](status.md)中的 FEC 可靠性跟进，并见 [QUIC-FEC/1](quic-fec.md)。

**`cli.dns_trust_root_required`** —— 加密 DNS（`doh` 或 `dot`）需要 `--dns-trust-root <file>`。DNS 信任根与 QUIC 的 `--trust-root` 是分开的。

**`cli.dns_host_rejected ... (bootstrap_required)`** —— CLI 的 DNS schema 没有为主机名 DoH/DoT 上游提供 bootstrap 地址字段。当前请在 `doh` URL 或 `dot.host` 中使用 IP 字面量。客户端绝不回退到操作系统解析器。

**IP 目标可用但域名目标失败** —— 域名目标需要 `dns.mode: custom`；默认 `system` 模式下请使用绝对 IP 目标（SOCKS5 可以直接发送 IP 字面量）。每个解析出的 A/AAAA 都会重新经过策略求值。规则需要缺失的事实时会被跳过。`fakeIp` 仅存在于 schema，会被 `cli.dns_fakeip_unsupported` 拒绝。

**UDP 不工作** —— 双方必须显式启用：客户端 `quicStream.enableDatagrams: true`，服务端 `quicStream.udpExit.allow`，且都在 `legacyV0` 上；`http3Exit` 拒绝 UDP。服务端 UDP 允许列表独立于 TCP 列表。如果未协商 DATAGRAM，SOCKS5 UDP ASSOCIATE 不可用并失败关闭。即使启用，丢包、乱序和丢弃也是预期行为，因为没有重试或分片，也没有可靠回退。Linux 上高吞吐 UDP 请设置 `net.core.rmem_max >= 32 MiB`。

## TUN、系统代理与调优

**`client_host.unsupported_capability [$.tun]`** —— 普通 `run` 与 `check-config` 拒绝配置了 `tun` 的文档。TUN 只能通过 `run --tun-adapter <name> --tun-state-dir <dir>`，配合有效的 IPv4 `split` 或 `full` 配置（`includeIpv6: false`）、Wintun 和提升权限运行。TUN 还拒绝自定义 DNS（`cli.tun_dns_unsupported`）、`systemProxy.enabled`（`cli.tun_system_proxy_unsupported`）与 `--rule-set-store`（`cli.tun_rule_set_unsupported`）。它只承载数值 IPv4 TCP。

**`cli.tun_relay_unavailable`** —— 选中的出口还没有报告已连接的中继端点，TUN 没有可保护的对象。先确保客户端可以连接，再重试。**`tun.state_locked`** 表示另一个 TUN 宿主正在使用该状态目录。**回滚或恢复失败**会保留日志并以非零退出；请在适配器仍存在时，使用相同状态目录显式重跑。没有系统服务或崩溃自动恢复。详情见 [Windows TUN 显式启用](windows-tun.md)。

**系统代理同意错误** —— 设置 `systemProxy.enabled: true`，并同时传入 `--system-proxy-consent <windows|linux-gnome|macos>` 与 `--system-proxy-app-data <已存在的绝对目录>`；macOS 还需要 `--system-proxy-service <name>`。配置关闭 systemProxy 时不要传同意参数。如果上次运行留下日志，启动会被拒绝，直到使用相同参数运行 `system-proxy-recover`。尚未验证真实操作系统代理变更。

**`network-tuning` 失败** —— 仅限 Linux，`apply`/`restore` 需要有效 root 与 `--consent`。它只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 的最大值（至多 32 MiB），绝不碰 `net.core.*`，不会由 `run` 或 `check-config` 调用，也没有自动恢复。用 `network-tuning status` 查看当前状态；测试只使用虚拟文件系统。

## 策略与代理使用

**服务端拒绝目标** —— 服务端允许列表只接受数值 CIDR 与端口，默认拒绝，不支持通配符或 `/0`。TCP 与 UDP 独立授权。添加精确的目标范围与端口，或先用允许的目标测试。出口不做 DNS。

**客户端策略阻止或路由不符合预期** —— 规则按顺序首个匹配生效；`route` 需要有效池，`block`/`reject` 不能带池。`ruleSet` 必须在 `ruleSetIds` 中声明。受保护范围不能送往远程出口。用 `tsubasa simulate-policy --config client.json --facts facts.json` 复现；离线报告会解释匹配与被跳过的规则。合成事实由调用方提供，不做 DNS；模拟出的 route 不是连接授权。

**应用没有走代理** —— Tsubasa-Sharp 默认不透明捕获流量。把应用配置为使用 HTTP 代理或 SOCKS5 代理 `127.0.0.1:7890`，或用 `curl.exe -x http://127.0.0.1:7890 -I https://1.1.1.1/` 测试。监听器仅限回环；局域网共享会被拒绝。TUN 捕获是独立的显式 Windows 模式。

**`curl` 报告目标证书错误** —— 该 TLS 会话位于 `curl` 与隧道另一端的公网目标之间；Tsubasa-Sharp 只承载原始 TCP 字节，不会替换目标证书。请使用证书与名称匹配的目标，或仅在明确测试时使用 `-k`。

## 报告问题

请附上命令、退出码、`error: <code> [<json-path>]: ...` 行、操作系统与架构、使用的是便携归档还是源码构建，以及相关的非敏感配置片段。**请脱敏** bearer 令牌、私钥、证书口令和环境变量值。不要附上令牌明文或 `bearer-tokens.json` 存储。

实际验证范围的限制见[状态与限制](status.md)。

---

[English](../en/troubleshooting.md) | **简体中文** · [文档索引](index.md)
