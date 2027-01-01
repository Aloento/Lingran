# 安全与信任

[English](../en/security.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

本页说明当前代码树的安全假设与限制。它是设计和运维指南，不是安全审计或生产就绪声明。证据和未解决缺口见[状态与限制](status.md)。

## 信任模型

- **传输：** StreamCoreV1（UDP）、T1/TLS-TCP 与 QUIC-L3/1 都只使用 TLS 1.3；绝不提供或接受 0-RTT。客户端按显式信任根（`--trust-root`）校验证书并替换平台信任。加密 DNS 使用独立的 `--dns-trust-root`。
- **配置：** 受支持的 `quicStream` 值是 `streamCoreV1`（默认）、`tlsTcpV1`（直接 T1）和 `http3Exit`（cover）；旧版 Windows TUN 与原始 IP QUIC-L3/1 是独立的显式选择。配置不匹配以及已移除的 LUC/QUIC-FEC/thin-QUIC 配置都会失败关闭。唯一自动载体重试是 StreamCoreV1 在 UDP 不可用或失联时把新流切到同端口 T1；已有流与失败的 Open 绝不重放。
- **准入：** 出口认证 bearer 令牌并授权数字目的地和端口。缺失认证不是绕过。在伪装请求中，缺失或无效令牌按普通伪装流量处理，而不是暴露隧道的错误页。
- **没有开放中继：** 服务端允许列表默认拒绝，只包含数字 CIDR，不包含主机名。TCP 和 UDP 允许列表相互独立。QUIC-L3/1 有自己的允许列表，包含协议和可选端口。

## 密钥、证书与权限

- 绝不把原始令牌或私钥写进配置 JSON。使用 `credential` 和证书 `{ "path": ... }` 或密钥引用。
- 文件凭证与 `kind: "file"` 密钥需要 `--secret-file-root <dir>`；密钥是根目录下仅所有者可读的单个文件，最大 4096 字节。CLI 拒绝 `store` 密钥引用。
- `manualPem` 与 `manualPfx` 在 `check-config` 和 `serve` 上都需要 `--allow-external-certificate-files`。证书和私钥文件必须仅所有者可访问；否则 ServerHost 报告 `host.certificate_preflight_failed`。Windows 上把 ACL 限制为当前用户、`SYSTEM` 和 `Administrators`；Unix 上使用 `chmod 600`。
- `selfSigned` 证书每次启动临时生成，并标记为高风险。它只适合本地开发，会让跨重启固定信任的客户端失败。
- `acme` 生命周期由宿主自有且需显式启用，但公共 CA 签发与实时 DNS 验证尚未资格验证。没有专用 ACME 管理 CLI。
- 令牌存储把 SHA-256 摘要保存在 `bearer-tokens.json` 中，不保存明文令牌。保持存储目录私有（Unix 模式 700，受限 Windows ACL）。明文只打印一次，或通过 `--output` 写入一次新建的受保护文件。

## 令牌与认证

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

为每个客户端或设备签发独立令牌，以便单独撤销或轮换。`--store` 必须是绝对路径。明文丢失后只能签发新令牌或轮换凭证；无法从服务端存储中恢复。客户端凭证应来自环境变量或仅所有者可读的文件，而不是命令历史或仓库文件。见 [CLI 参考](cli.md)与[服务端：Bearer 令牌](server.md#bearer-令牌)。

## 网络行为与失败关闭设计

- 本地代理只监听回环 IP 字面量；局域网共享（`lanShare.enabled`）会被拒绝。受支持的入口是 HTTP CONNECT 与 SOCKS5 CONNECT。由于当前没有配置承载 UDP 出口，SOCKS5 UDP ASSOCIATE 失败关闭。
- 选中的出口失败时，策略允许的流量没有直连回退。受保护、`block` 和 `reject` 决策绝不会成为直连绕过。新流跳过不健康出口；已有流不会中途改路由。
- 服务端出口不做 DNS 查询。使用时，名称解析在客户端进程内按显式 `dns.mode: custom` 完成；没有 OS 解析器回退，也没有 DNS 监听器。
- UDP DATAGRAM 出口、QUIC-FEC/1、QUIC-UDP-FEC/1、LUC/1 与 LegacyV0/thin-QUIC 已移除；相关字段/选项被拒绝，也不提供 UDP 出口。StreamCoreV1 的内部恢复不是已移除的 QUIC-FEC 产品配置。
- TUN、系统代理集成和 L3 都是带按次参数或同意的显式启用项。系统代理变更会记入 journal，必须恢复或恢复事务；本代码树尚未验证真实操作系统代理变更。Linux `network-tuning` 绝不自动运行，需要 root 和 `--consent`，只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 的最大值（最高 32 MiB），绝不触碰 `net.core.*`。
- Windows L3 服务端网关使用 WinDivert 2.2.2 及其签名驱动，不是 WFP 内核 NAT。官方 WinDivert 2.2.2 为 LGPLv3/GPLv2 双许可，分发选择 LGPLv3；声明/源码获取义务由打包任务处理，在该工作落地前不声明已随包分发驱动。共享 `L3QuicServer` 对超租约 MTU 的下行包合成有界、面向发送方的 IPv4 Fragmentation Needed / IPv6 Packet Too Big 错误，WinDivert 的 forward ICMP 错误路径只对允许列表目的地址放行这两个精确 type/code（见 [QUIC-L3/1 主显式启用](l3-host.md#下行-pmtu-通告)）。旧版 Windows TUN 在提权下使用 Wintun 0.14.1，只有注入替身测试。

## 隐私与反探测限制

`http3Exit` 在 HTTP/1.1、HTTP/2 和 HTTP/3 之间共享一个伪装端口，客户端在认证出口请求之前先发送未认证的伪装探测。仅客户端可选的 `lookProfile: u2Look` 选择受管 QUIC look 栈；它不改变服务端语义。这些是协议功能，不是不可检测的证明。

使用 `u2Look` 时，大文件回环吞吐实测仍比原生 MsQuic 慢约 2 倍。T1 对 Xray 的公平性运行是命名空间/回环证据（T1 在 120 ms/1% 格落后），尚未确立对 VLESS、Hysteria2 或上游 Tsubasa 的速度优势。抗检测 C1 门禁尚未通过；收敛面测试只在本地回环固定主动探针拒绝与畸形 UDP 处理。最终加固不完整，也不作生产或反审查保证。实际契约与缺口见[协议与模式](protocols.md)与[状态与限制](status.md)。

## 运维安全清单

- **服务管理：** 可选的 C# ServerHost `service install|uninstall|status` 命令管理 systemd、launchd 或 Windows SCM，需要提升权限；不会自动安装。`service/` 只包含 `service/README.md`，不附带 shell 或 PowerShell 辅助脚本。归档 smoke 只校验 README/help，C# 单元测试使用 fake runner/filesystem；真实服务管理器安装与运行时未经资格验证。
- 保持证书、私钥、令牌存储和状态目录仅所有者可访问，并放在仓库之外。
- 在真实部署前替换示例主机名、端点、允许列表和路径。
- 使用能正常工作的最窄目的地 CIDR 和端口；保持 TCP 与 UDP 允许列表分离；客户端丢失或可疑时轮换令牌。
- 传入显式 `--trust-root`，需要时传入 `--dns-trust-root`；绝不关闭证书验证，也不为 QUIC 依赖 `--tls12-compatibility`。
- 保护 TUN/L3 状态目录，不要删除活动 journal，重启前解决 `l3.rollback_failed` / `l3.recovery_failed`。
- 检查日志中的认证失败、载体回退/就绪失败与已移除配置的校验错误；按[故障排查](troubleshooting.md)处理，而不是放宽允许列表。

## 未声明事项

本代码树没有完成独立安全审计、生产资格验证、签名安装程序、通用系统服务或 v1 完成声明（macOS 仅提供未签名、显式启用的 L3 LaunchDaemon 辅助功能，见 [QUIC-L3/1 主机显式启用](l3-host.md#macos-launchdaemon-服务辅助命令)）。反探测优势尚未确立，六平台交付也未完成：Android 和 iOS 是仅有构建证据的预览，不是经过运行时资格验证的 VPN 应用。完整边界见[状态与限制](status.md)和 [QUIC-L3/1 主机显式启用](l3-host.md)。

---

[English](../en/security.md) | **简体中文** · [文档索引](index.md)
