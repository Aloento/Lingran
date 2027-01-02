# 泠然（Lingran）

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **名称由来：** 中文名“泠然”出自《庄子·逍遥游》：“夫列子御风而行，泠然善也。”意为轻妙、清爽、御风而行。

**一个全能的 C# L3 代理，专为高丢包、不稳定网络链路优化。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md)

## 它是什么

Lingran 是为高丢包、不稳定网络链路打造的 C# L3 代理。应用可以使用回环 HTTP 或 SOCKS5 代理，也可以显式启用原始 IP TUN 路径；客户端负责策略、池、规则集与可选的进程内 DNS，再把被允许的流量承载到出口服务器。默认单节点数据面是三级链：**基于 UDP 与 TLS 1.3 的 StreamCore**、使用独立端口与弱网配置的 **FastTCP raw**，以及为新流准备的 **TLS-TCP** 回退。当两端共享的准入密钥环境变量与 raw 设备都可用时启用 FastTCP raw；缺少任一项时，两端都会记录清晰警告，并继续使用 StreamCore 与 TLS-TCP，不会放松证书或身份校验。**QUIC-L3** 提供显式的原始 IP TUN 隧道，支持 IPv4/IPv6 转发、NAT 与 ICMP。服务器校验 bearer 令牌并执行数值目标允许列表；它永远不是开放中继，也没有直连回退。

## 功能

| 功能 | 说明 |
| :--- | :--- |
| **QUIC-L3 原始 IP 隧道** | 显式 opt-in（`l3` 配置段加 `--l3 --l3-state-dir`）。使用 TLS 1.3、标准 ALPN `h3`、StreamCore admission 准入、动态租约与 full/split TUN 捕获。客户端支持 Linux、Windows 与 macOS；网关在 Linux 与 macOS 14+ 使用内核转发/NAT/ICMP，在 Windows 使用 WinDivert 2.2.2 网关（Windows x64 归档已随包提供，也可显式配置目录）。见 [L3 宿主](docs/zh-CN/l3-host.md)。 |
| **StreamCore + FastTCP raw + TLS-TCP 回退** | 单节点默认链（`quicStream.profile: streamCore`）。StreamCore 使用共享 UDP 监听器、TLS 1.3 与 标准 ALPN `h3`，每个 TCP 流一个会话，每个原生 UDP 关联一个经过认证的 TLS/StreamCore admission 控制会话，速率控制支持 `fate`/`brutal`/`bbr`，并可显式启用 Linux GSO/GRO offload。FastTCP raw 监听 `quicStream.port + 1`（模板中为 8444），默认 `protocolProfile: lossyWan`；StreamCore 同端口为新流提供 TLS-TCP 回退。不可用的层级不会迁移或重放已有流。 |
| **TLS-TCP** | 自动回退或显式 `tlsTcp`。真实 TCP 上的 TLS 1.3，标准 HTTPS ALPN `h2`，长度分帧与信用窗口多路复用；Linux 上可用时优先原生 OpenSSL 3 与 kTLS。其他平台使用平台 TLS 1.3，平台不支持时使用纯 C# 便携后端。见[协议](docs/zh-CN/protocols.md)。 |
| **FastTCP raw 载体** | 准入密钥与 raw 设备可用时的默认中间层（`quicStream.fastTcpRaw`，`protocolProfile: lossyWan`）。raw 端口默认 `quicStream.port + 1`。Windows 自动发现随包的 WinDivert 2.2.2 x64 DLL 与驱动（或显式路径），Linux 自动检测已有 TUN 接口。两端把 `LINGRAN_FASTTCP_ADMISSION_KEY` 设为同一个密钥。`fastTcpFallback: false` 跳过该层；raw-only 仍需显式设置 `tcpFallback: false`。缺少密钥或设备时警告并降级。 |
| **HTTP/3 cover** | 两端显式启用 `http3Exit`，共享公开的 HTTPS/HTTP/3 cover 端口。仅支持 TCP 出口；客户端可选 `lookProfile: u2Look`。 |
| **Windows TUN** | 显式前台 opt-in，通过 Wintun 0.14.1（Windows x64 归档已随包提供）与提升权限捕获数值 IPv4 TCP。需要 `tun` 配置段与 `run --tun-adapter ... --tun-state-dir ...`。见 [Windows TUN](docs/zh-CN/windows-tun.md)。 |
| **回环代理、DNS 与策略** | 回环上的 HTTP CONNECT 与 SOCKS5 CONNECT；进程内 DNS 支持 UDP、TCP、DoH 与 DoT；有序首个匹配策略、池、保护底线与 16 个内嵌规则集，并支持 GitHub 订阅更新。StreamCore 为活跃载体时，SOCKS5 UDP ASSOCIATE 使用原生、不可靠的 StreamCore 数据报；其他载体仅承载 TCP 出口并拒绝 UDP。见[客户端](docs/zh-CN/client.md)。 |
| **出口服务器** | HTTPS cover 站点（welcome、static 或反向 mirror）、manual PEM/PFX、自签名或主机自管 ACME 证书、bearer 令牌签发/列出/吊销/轮换、数值 TCP/UDP 允许列表、前台 `serve` 与可选 `service` 管理命令。见[服务器](docs/zh-CN/server.md)。 |
| **桌面与移动端** | Fluent 2 桌面应用复用同一客户端运行时；Android 与 iOS QUIC-L3 客户端从应用私有存储（Android 为 `files/l3/`，iOS 为 App Group）加载共享客户端 JSON，并可在应用内导入配置 JSON 与信任根。见 [Android](docs/zh-CN/android-client.md) 与 [iOS](docs/zh-CN/ios-client.md)。 |

## 快速开始

完整步骤见[快速开始：服务端与客户端](docs/zh-CN/quick-start.md)。简要流程：

1. 获取对应平台的便携归档或[从源码构建](docs/zh-CN/install.md)，校验 `SHA256SUMS`，在解压目录运行 `python smoke.py`。
2. 在服务端 PKI 目录放入 `ca.pem`、`server.pem` 与 `server-key.pem`；私钥仅属主可访问。
3. 把打包的服务端模板复制为 `server.json`，替换 `edge.example.com` 等占位值，创建允许列表项与 bearer 令牌，用 `check-config` 校验后运行 `serve`。
4. 把打包的客户端模板复制为 `client.json`，设置端点域名，导出令牌为 `LINGRAN_EDGE_A_TOKEN`，用 `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem` 校验，再运行 `lingran run --config client.json --trust-root pki/ca.pem`，并把应用指向 `127.0.0.1:7890`。

为启用默认的 FastTCP raw 中间层，请在两端设置相同的 `LINGRAN_FASTTCP_ADMISSION_KEY`（至少 16 字节）并确保 raw 设备可用（带 CAP_NET_ADMIN/root 的 Linux TUN，或 Windows 上随包的 WinDivert 驱动与提升权限）。缺少密钥或设备时，Lingran 会警告并继续使用 StreamCore 与 TLS-TCP。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 文档总览与模式选择 |
| [安装与运行时要求](docs/zh-CN/install.md) | 便携归档、源码构建、MsQuic 运行时与权限 |
| [快速开始](docs/zh-CN/quick-start.md) | TLS 文件、令牌签发与首次代理请求 |
| [服务器配置](docs/zh-CN/server.md) | 证书、cover、监听器、允许列表、令牌与服务管理 |
| [客户端配置](docs/zh-CN/client.md) | 代理、节点、池、策略、规则集、DNS、TUN、系统代理与调优 |
| [协议与模式](docs/zh-CN/protocols.md) | 一览 StreamCore、TLS-TCP、FastTCP、HTTP/3 cover 与 QUIC-L3 |
| [CLI 参考](docs/zh-CN/cli.md) | `lingran` 与 `ServerHost` 的命令、参数、默认值与退出码 |
| [安全与信任](docs/zh-CN/security.md) | 信任边界、密钥、权限与限制 |
| [故障排查](docs/zh-CN/troubleshooting.md) | 配置、证书、传输、DNS、TUN、L3 与策略错误的修复 |
| [QUIC-L3 宿主](docs/zh-CN/l3-host.md) | 原始 IP TUN 隧道配置、网关与平台要求 |
| [Windows TUN](docs/zh-CN/windows-tun.md) | 前台 IPv4 TCP 捕获、日志、清理与限制 |
| [Android 客户端](docs/zh-CN/android-client.md) | 应用私有配置、凭据、VPN 捕获与限制 |
| [iOS 客户端](docs/zh-CN/ios-client.md) | App Group 配置、分组隧道与限制 |
| [发布说明](docs/zh-CN/release-notes.md) | v1.0.0 范围、升级说明与已知限制 |

## 构建与测试

使用固定版本 .NET SDK 11.0.101 与 Python 3.10+ 从源码构建：

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
```

为桌面 RID（`win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 或 `osx-arm64`）构建便携归档：

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py --bundle artifacts/release/lingran-1.0.0-linux-x64 --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

## 安全与权限

- 不要把 bearer 令牌或私钥写入配置 JSON。凭据使用环境变量或仅属主可读的文件引用；证书文件、令牌存储与状态目录应仅属主可访问。
- 本地代理只监听回环地址，不是局域网共享代理。没有直连回退、开放中继或出口侧 DNS 解析。
- 证书必须匹配客户端使用的域名，并通过显式 `--trust-root` 信任（加密 DNS 另用 `--dns-trust-root`）。
- TUN 与 L3 模式需要显式参数、相应的管理员/提升权限，并谨慎处理路由日志与状态目录。见[安全与信任](docs/zh-CN/security.md)。

## 已知限制

- StreamCore 承载 TCP 出口与原生 SOCKS5 UDP 数据报；TLS-TCP、HTTP/3 cover 与 FastTCP raw 仅承载 TCP 出口并对 UDP 失败关闭。QUIC-L3 承载 IPv4/IPv6 原始 IP，是独立的显式模式。
- 桌面与移动应用可在应用内从 JSON 文件或剪贴板导入配置。Android 与 iOS 客户端从应用私有存储或 App Group 加载共享客户端 JSON。Android 包使用 debug 签名，iOS 模拟器包未签名；不提供商店签名的移动版本或 IPA。
- 自定义 DNS 与 Fake-IP 不会运行在 TUN 或 L3 捕获模式内；不提供全系统断路开关，系统 DNS 接管为显式 opt-in。桌面运行时统计经其本地回环入口转发的 TCP 载荷流量与实时速度；CLI、TUN、L3 与移动端宿主不报告这些桌面计数。
- Windows TUN 与 Windows L3 网关需要提升权限才能加载内核驱动。Windows x64 归档包含未修改的官方 `wintun.dll` 0.14.1 与 WinDivert 2.2.2 x64 `WinDivert.dll`/`WinDivert64.sys`；WinDivert 从上游双许可中选择 LGPL-3.0-only，许可、声明、来源与校验文件位于 `licenses/`。
- 系统 DNS 接管、HTTP/3 cover、Linux GSO/GRO 与 Windows TUN 需要显式 opt-in 或按说明配置。FastTCP raw 与 `lossyWan` 属于默认三级配置，缺少准入密钥或 raw 设备/权限时会记录清晰警告并跳过 raw 层。Linux TLS-TCP 自动调优仅在存在有效的 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 探测值时才选择高带宽多载体配置，否则保持单载体默认值。

## 许可

Lingran 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方组件与本地运行时来源见[第三方声明](docs/legal/THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
