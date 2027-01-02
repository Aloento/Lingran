# 泠然（Lingran）

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **名称由来：** 中文名“泠然”出自《庄子·逍遥游》：“夫列子御风而行，泠然善也。”意为轻妙、清爽、御风而行。

**一个全能的 C# 代理，专为高丢包、不稳定网络链路优化，以三种承载传输 TCP、UDP 与 ICMP，并在全平台提供 TUN/VPN。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md)

## 它是什么

Lingran 是为高丢包、不稳定网络链路打造的 C# 代理与 TUN/VPN 客户端。应用可以使用回环 HTTP 或 SOCKS5 代理，也可以使用 Windows、Linux、macOS、Android 与 iOS 上的流量捕获隧道；客户端负责策略、池、规则集与可选的进程内 DNS，再把被允许的流量承载到出口服务器。默认单节点数据面是有序的三承载链：**基于 UDP 与 TLS 1.3 的 StreamCore**、使用独立端口与弱网配置的 **FastTCP raw**，以及 **TLS-TCP**。每种承载都端到端承载 TCP、UDP 与 ICMPv4/ICMPv6 echo：StreamCore 与 FastTCP raw 使用原生不可靠数据报路径，TLS-TCP 在 TLS 流内使用有界、按关联划分的消息流，速度较慢，但在 TCP 路径可用时始终可用。当两端共享的准入密钥环境变量与 raw 设备都可用时启用 FastTCP raw；缺少任一项时，两端都会记录清晰警告，并继续使用 StreamCore 与 TLS-TCP，不会放松证书或身份校验。服务器校验 bearer 令牌并执行数值目标允许列表；它永远不是开放中继，也没有直连回退。

## 功能

| 功能 | 说明 |
| :--- | :--- |
| **StreamCore + FastTCP raw + TLS-TCP** | 单节点默认链（`quicStream.profile: streamCore`）。StreamCore 使用共享 UDP 监听器、TLS 1.3 与 ALPN `h3`，每个 TCP 流一个会话，速率控制支持 `fate`/`brutal`/`bbr`，并可显式启用 Linux GSO/GRO offload。FastTCP raw 监听 `quicStream.port + 1`（模板中为 8444），默认 `protocolProfile: lossyWan`；TLS-TCP 与 StreamCore 共用端口，为新流提供服务。只有更优承载不可用时才使用较低层，已有流不会迁移或重放。 |
| **每种承载都承载 TCP、UDP 与 ICMP** | StreamCore 通过经过认证的不可靠 `LRUD` 数据报承载 UDP 关联，并通过无端口加密控制关联承载 ICMPv4/ICMPv6 echo。FastTCP raw 使用原生外观数据报承载 UDP 与 ICMP echo，不回退到其可靠 TCP 流。TLS-TCP 在 TLS 流内以有界 FIFO 消息流承载 UDP 关联，并串行承载 ICMP echo。出口允许列表按目标 CIDR 与端口授权 TCP、UDP，按目标 CIDR 授权 ICMP echo。 |
| **TLS-TCP** | 自动回退或显式 `tlsTcp`。真实 TCP 上的 TLS 1.3，ALPN `h2`，长度分帧与信用窗口多路复用；Linux 上可用时优先原生 OpenSSL 3 与 kTLS。其他平台使用平台 TLS 1.3，平台不支持时使用纯 C# 便携后端。见[协议](docs/zh-CN/protocols.md)。 |
| **FastTCP raw 载体** | 准入密钥与 raw 设备可用时的默认中间层（`quicStream.fastTcpRaw`，`protocolProfile: lossyWan`）。raw 端口默认 `quicStream.port + 1`。Windows 自动发现随包的 WinDivert 2.2.2 x64 DLL 与驱动（或显式路径），Linux 自动检测已有 TUN 接口。两端把 `LINGRAN_FASTTCP_ADMISSION_KEY` 设为同一个密钥。缺少密钥或设备时警告并降级。 |
| **全平台 TUN 与 VPN** | CLI 与桌面端通过同一用户态流水线运行全局或分流 TUN：TCP 由进程内 TCP 栈终结，TCP、UDP（包括发往 UDP/53 的 DNS）以及在捕获 IPv6 时的 ICMPv6 均经同一策略与选中的承载分发，没有直连回退。Android 与 iOS 以相同的客户端组合运行全局 VPN。见 [TUN 与 VPN](docs/zh-CN/tun.md)。 |
| **回环代理、DNS 与策略** | 回环上的 HTTP CONNECT 与 SOCKS5 CONNECT；SOCKS5 UDP ASSOCIATE 经当前活跃承载的 UDP 路径传输；进程内 DNS 支持 UDP、TCP、DoH 与 DoT；有序首个匹配策略、池、保护底线与 16 个内嵌规则集，并支持 GitHub 订阅更新。见[客户端](docs/zh-CN/client.md)。 |
| **出口服务器** | HTTPS cover 站点（welcome、static 或反向 mirror）、manual PEM/PFX、自签名或主机自管 ACME 证书、bearer 令牌签发/列出/吊销/轮换、TCP、UDP 与 ICMP echo 共用的数值允许规则、前台 `serve` 与可选 `service` 管理命令。见[服务器](docs/zh-CN/server.md)。 |
| **桌面与移动端** | Fluent 2 桌面应用复用同一客户端运行时；Android 与 iOS 客户端从应用私有存储或 iOS App Group 加载标准客户端 JSON、信任根与凭据文件，并可在应用内导入配置 JSON 与信任根。见 [Android](docs/zh-CN/android-client.md) 与 [iOS](docs/zh-CN/ios-client.md)。 |

## 快速开始

完整步骤见[快速开始：服务端与客户端](docs/zh-CN/quick-start.md)。简要流程：

1. 获取对应平台的便携归档或[从源码构建](docs/zh-CN/install.md)，校验 `SHA256SUMS`，在解压目录运行 `python smoke.py`。
2. 在服务端 PKI 目录放入 `ca.pem`、`server.pem` 与 `server-key.pem`；私钥仅属主可访问。
3. 把打包的服务端模板复制为 `server.json`，替换 `edge.example.com` 等占位值，创建允许列表项与 bearer 令牌，用 `check-config` 校验后运行 `serve`。
4. 把打包的客户端模板复制为 `client.json`，设置端点域名，导出令牌为 `LINGRAN_EDGE_A_TOKEN`，用 `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem` 校验，再运行 `lingran run --config client.json --trust-root pki/ca.pem`，并把应用指向 `127.0.0.1:7890`。

为启用默认的 FastTCP raw 中间层，请在两端设置相同的 `LINGRAN_FASTTCP_ADMISSION_KEY`（至少 16 字节）并确保 raw 设备可用（带 CAP_NET_ADMIN/root 的 Linux TUN，或 Windows 上随包的 WinDivert 驱动与提升权限）。缺少密钥或设备时，Lingran 会警告并继续使用 StreamCore 与 TLS-TCP。若要捕获系统流量而不是配置回环代理，把 `tun.mode` 设为 `split` 或 `full`；CLI 会自动启动 TUN 宿主。见 [TUN 与 VPN](docs/zh-CN/tun.md)。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 文档总览与模式选择 |
| [安装与运行时要求](docs/zh-CN/install.md) | 便携归档、源码构建、MsQuic 运行时与权限 |
| [快速开始](docs/zh-CN/quick-start.md) | TLS 文件、令牌签发与首次代理请求 |
| [服务器配置](docs/zh-CN/server.md) | 证书、cover、监听器、允许列表、令牌与服务管理 |
| [客户端配置](docs/zh-CN/client.md) | 代理、节点、池、策略、规则集、DNS、TUN、系统代理与调优 |
| [协议与模式](docs/zh-CN/protocols.md) | 承载 TCP、UDP 与 ICMP 的 StreamCore、FastTCP raw 与 TLS-TCP |
| [CLI 参考](docs/zh-CN/cli.md) | `lingran` 与 `ServerHost` 的命令、参数、默认值与退出码 |
| [TUN 与 VPN](docs/zh-CN/tun.md) | 共享 TUN 数据路径、权限、平台限制与真实验证状态 |
| [Windows TUN](docs/zh-CN/windows-tun.md) | Wintun、NetTCPIP、防火墙允许、日志、清理与限制 |
| [安全与信任](docs/zh-CN/security.md) | 信任边界、密钥、权限与限制 |
| [故障排查](docs/zh-CN/troubleshooting.md) | 配置、证书、传输、DNS、TUN 与策略错误的修复 |
| [Android 客户端](docs/zh-CN/android-client.md) | 应用私有配置、凭据与全局隧道 VPN |
| [iOS 客户端](docs/zh-CN/ios-client.md) | App Group 配置、全局隧道 VPN 与限制 |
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

- 不要把 bearer 令牌或私钥写入配置 JSON。凭据使用环境变量或仅属主可读的文件引用；证书文件、令牌存储与 TUN 状态目录应仅属主可访问。
- 本地代理只监听回环地址，不是局域网共享代理。没有直连回退、开放中继或出口侧 DNS 解析。
- 证书必须匹配客户端使用的域名，并通过显式 `--trust-root` 信任（加密 DNS 另用 `--dns-trust-root`）。
- TUN 与 VPN 捕获在操作系统要求时需管理员/提升权限，并需谨慎处理路由日志与状态目录。TUN 捕获失败关闭，绝不会绕过选中的承载。见 [TUN 与 VPN](docs/zh-CN/tun.md) 与[安全与信任](docs/zh-CN/security.md)。

## 已知限制

- 三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo，但行为不同：StreamCore 与 FastTCP raw 使用原生不可靠数据报；TLS-TCP 在 TLS-TCP 流内以有界流承载 UDP 与 ICMP，因此较慢，并受按关联的排序与丢包行为影响。切换活跃承载会关闭已有 UDP 与 ICMP 流，绝不会迁移这些流。TCP 与 UDP 出口规则必须同时匹配目标 CIDR 与列出的端口；ICMP echo 只需目标 CIDR。
- CLI、桌面端、Android 与 iOS 已有全平台 TUN/VPN 代码，包含 Windows Wintun/NetTCPIP/防火墙事务代码与 Linux/macOS 路由后端。自动测试使用 fake 后端与进程内测试；真实提权、真实 TUN 设备与端到端 VPN 流量尚未在目标机器上验证。依赖捕获前请先验证你的网络拓扑。见 [TUN 与 VPN](docs/zh-CN/tun.md)。
- TUN 与 VPN 捕获不提供自定义 DNS、Fake-IP、本地 DNS 监听器、全系统断路开关或系统代理集成。发往 UDP/53 的 DNS 查询是普通隧道 UDP 载荷；任何捕获路径都不会绕过策略。移动客户端仅支持全局隧道，并拒绝 `tun.mode: split`。
- 桌面流量计数只统计经桌面运行时本地回环入口转发的 TCP 载荷；CLI、TUN、VPN 与移动端宿主不报告这些计数。Android 包使用 debug 签名，iOS 模拟器包未签名；不提供商店签名的移动版本或 IPA。
- Windows x64 归档包含未修改的官方 `wintun.dll` 0.14.1，供代理 TUN 与 raw FastTCP 使用，并包含 WinDivert 2.2.2 x64 `WinDivert.dll`/`WinDivert64.sys`，供 raw FastTCP 使用；raw FastTCP 在 Linux 上也使用已有 Linux TUN 接口。加载任一驱动都需要提升权限。WinDivert 从上游双许可中选择 LGPL-3.0-only，许可、声明、来源与校验文件位于 `licenses/`。Linux TLS-TCP 自动调优仅在存在有效的 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 探测值时才选择高带宽多载体配置，否则保持单载体默认值。

## 许可

Lingran 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方组件与本地运行时来源见[第三方声明](docs/legal/THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
