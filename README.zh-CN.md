# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**一个轻量的 QUIC 代理：承载 TCP，并可选用 UDP；配套一个小巧、失败关闭的出口服务器。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md)

> [!IMPORTANT]
> **源码构建的预发布版本。** 撰写时没有带标签的 v1.0.0 发布、安装器、软件包、系统服务或生产资格验证。QUIC-STREAM/1 家族（LegacyV0 与显式启用的 QUIC-FEC/1 TCP 配置）是唯一接入 CLI 与 ServerHost 的载体。QUIC-L3/1 核心、回环会话与 Linux 网关后端（M2）已在代码树中，但尚未接入 CLI、ServerHost 或跨平台 TUN 宿主。Android 客户端基础仅作为构建已验证的脚手架存在：尚未在 Android 上做运行时验证，其 VPN 启动会失败关闭。iOS 客户端基础也在代码树中：它接入 App Group L3 配置、`NETunnelProviderManager` 控制器、NetworkExtension 数据包隧道 provider 以及经 `NEPacketTunnelFlow` 的共享 QUIC-L3/1 客户端，并链接 CI 构建的固定静态 MsQuic/OpenSSL 归档；其未签名模拟器应用与内嵌 `.appex` 在 CI 构建，55 个托管测试通过。尚未在设备上运行，未签名也未配置 provisioning，操作者仍需自行写入 App Group 配置文件。精确边界见[状态与限制](docs/zh-CN/status.md)。

## 它是什么

Tsubasa-Sharp 把回环 HTTP/SOCKS5 代理上被允许的流，经 QUIC v1 与 TLS 1.3 承载到出口服务器。应用使用标准本地代理；客户端通过策略与池选择出口；服务器在连接目标前检查 bearer 令牌与数值目标允许列表。默认配置是 **LegacyV0 QUIC-STREAM/1**，承载可靠 TCP 出口。

可选功能都需要显式启用：LegacyV0 上尽力而为的 UDP DATAGRAM；面向 TCP 出口的编码 FEC/丢包恢复配置（QUIC-FEC/1）；仅承载 TCP 出口的 HTTP/3 cover 配置（可选仅客户端的 `u2Look` 外观栈）；以及仅承载数值 IPv4 TCP 的前台 Windows TUN 模式。没有直连回退、开放中继或出口侧 DNS 解析。

## 功能

| 功能 | 状态 | 说明 |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP 出口** | 已接入；默认 | QUIC v1 + TLS 1.3、ALPN `ts1-quic-stream/1`、bearer 准入、每条客户端流承载一条 TCP 流、禁用 0-RTT。CLI、ServerHost 与桌面预览均支持。 |
| **QUIC-FEC/1 TCP 丢包恢复** | 两端显式启用；默认关闭；已接入 CLI 与 ServerHost（未接入 Desktop） | 独立 ALPN `ts1-quic-fec/1`，沿用相同的 QUIC v1/TLS 1.3 bearer 准入；仅支持 TCP 流。基于 RFC 9221 DATAGRAM 的系统 Cauchy Reed-Solomon 与可靠控制流，并带接收端 credit。UDP FEC 未实现且失败关闭。见 [QUIC-FEC/1](docs/zh-CN/quic-fec.md)。 |
| **UDP DATAGRAM** | 两端显式启用 | 仅 LegacyV0。尽力而为，不保证排序、重传、去重、FEC、分片，也没有可靠回退。桌面中关闭；`http3Exit` 拒绝。Linux 高吞吐使用需要操作者设置 `net.core.rmem_max >= 32 MiB`；产品绝不修改 `net.core.*`。 |
| **HTTP/3 cover 配置** | 两端显式启用 | `http3Exit` 共享一个公共 cover 监听器/端口：TCP 提供 HTTP/1.1+HTTP/2，UDP 提供 HTTP/3。仅 TCP 出口；无 WebTransport、0-RTT 或 HTTP/3 数据报。不声明生产/抗检测资格。 |
| **QuicLook U2 客户端外观（M3）** | 仅客户端显式启用，依赖 `http3Exit` | `lookProfile: u2Look` 在 CLI 与桌面中选择受管的 U2 外观栈；服务端与认证不变。拒绝相互冲突的窗口/缓冲/BBR/DATAGRAM 调优；仅 CUBIC。不声明性能或最终抗检测资格。 |
| **Windows TUN** | 显式启用的前台 CLI 切片 | 仅数值 IPv4 TCP；复用同一策略与选中出口。所有自动化测试都使用注入替身；未验证真实 Wintun 或真实路由变更。没有系统服务或崩溃自动恢复。 |
| **平台与原生运行时** | Windows、Linux 与 macOS 源码构建/发布 | 固定 MsQuic 2.6.5 OpenSSL 产物覆盖 win-x64、win-arm64、linux-x64、linux-arm64、osx-arm64 与 osx-x64，另有源码构建的 Android 共享库与 iOS 静态归档（由 CI 构建，绝不提交）。CI 在 Windows x64、Ubuntu 24.04 x64 及 macOS 15 arm64/Intel 上运行原生门控测试；ARM64 产物只交叉构建。工作流有 8 个任务定义，展开后共 12 个任务：仓库检查、三个 `build-test` leg、两个 `macos-native` leg、两个 ARM64 `cross-build` leg、`android-build`（Android 原生供给、托管与原生门控测试及 APK 检查；无设备或模拟器）、`ios-native-build`（在 macOS 上构建并校验固定 MsQuic/OpenSSL iOS 真机与模拟器 arm64 静态归档；无设备运行时）、`ios-build`（iOS 托管测试、含内嵌扩展并静态链接下载归档的未签名模拟器应用；无设备、签名或 provisioning）与 `packaging-windows-x64`（唯一打包切片：Windows x64 参考包构建、完整 smoke、清单/旁文件校验与产物上传）。 |
| **回环代理入口** | 已接入 | HTTP CONNECT 与 SOCKS5 CONNECT；只有协商了 DATAGRAM 才提供 SOCKS5 UDP ASSOCIATE。仅限回环；局域网共享被拒绝。 |
| **自定义 DNS** | 按需启用的进程内路径 | UDP、TCP、DoH 与 DoT 上游。加密 DNS 需要 `--dns-trust-root`；当前主机名形式的 DoH/DoT 上游会失败关闭——请使用 IP 字面量。每个解析地址都会重新求值。不回退操作系统解析器；CLI 拒绝 Fake-IP。 |
| **策略与规则集** | 已接入 | 有序首个匹配、池、保护底线、无直连回退。内嵌目录 `v20261227`，含 16 个规则集；订阅使用 GitHub HTTPS + 摘要（没有离线发布者签名）。更新在下次启动生效。 |
| **平台辅助功能** | 显式启用 | 事务化系统代理命令与 Linux `network-tuning`（root + `--consent`；只改 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值，绝不碰 `net.core.*`）。尚未验证真实操作系统代理变更或实时调优。 |
| **QUIC-L3/1 库与 Linux 网关后端（M1/M2-L）** | 库切片；已有回环会话与 Linux 网关后端；尚未接入 CLI/ServerHost/Windows TUN/Desktop | `TsubasaSharp.L3` 提供 QUIC-L3/1 协议核心，`TsubasaSharp.L3.Quic` 提供基于 MsQuic 的回环客户端/服务端会话。`TsubasaSharp.L3.Hosts` 增加库级 Linux 网关后端/宿主（M2-L：自有 TUN、nftables 策略/NAT/MSS、带日志的回滚/恢复、netlink conntrack 清理），并已在 A1 Ubuntu aarch64 宿主上记录真实 Linux netns 门禁通过；它没有 CLI 或 JSON 配置接线，也未接入 Android。Android 基础的 `Mobile.Core` 以适配器和基于 fd 的 TUN 设备封装会话，但尚未在 Android 上做运行时验证，其 VPN 启动失败关闭。不交付生产级 L3 客户端宿主、Windows/macOS 网关后端或完整的跨平台网关/IPv6 宿主路径；Relay 未交付。 |
| **Android 客户端基础** | 构建已验证的脚手架；Android 运行时未验证 | 源码构建的 APK/AAB 通过已记录的构建、签名、对齐、清单与托管运行时检查；共享移动核心有 64 个托管单元测试和 2 个主机侧原生门控回环测试。尚未在设备或模拟器上启动；未在 Android 上加载原生 `libmsquic.so` 或建立 VPN 会话；共享 L3 配置尚未接入，因此 VPN 启动失败关闭。没有 OpenWrt 应用。见 [Android 客户端基础](docs/zh-CN/android-client.md)。 |
| **iOS 客户端基础** | 静态链接固定 MsQuic 的未签名模拟器构建；设备运行时未验证 | Avalonia.iOS 外壳、生产 `NETunnelProviderManager` 控制器，以及基于 `NEPacketTunnelFlow` 的真实 `NEPacketTunnelProvider` 扩展；App Group 的 L3 配置/信任根/密钥加载接入共享 `L3QuicTunClient`/`L3QuicClientSession`；支持完整或分流捕获；**55 个托管测试通过**。CI run `52756280980` 构建并按清单校验固定的 `ios-arm64`/`iossimulator-arm64` 静态 MsQuic/OpenSSL 归档，链接模拟器 appex，并验证 bundle id、扩展点、principal class、架构与静态链接符号（其 iOS 任务均成功；整个 run 仅因无关的桌面 `QuicLook` 测试失败——见[状态与限制](docs/zh-CN/status.md)）。尚无设备/模拟器运行时、签名、provisioning 或配置 UI。见 [iOS 客户端基础](docs/zh-CN/ios-client.md)。 |

## 快速开始

完整步骤见[快速开始：服务端与客户端](docs/zh-CN/quick-start.md)。简要流程：

1. [安装 Windows x64 参考包，或发布自包含二进制文件](docs/zh-CN/install.md)，并配上固定版本的 MsQuic 2.6.5 OpenSSL 运行时。
2. 准备服务器主机名的证书与私钥，以及签发它的信任根；保持文件仅所有者可访问。
3. 编写 `server.json`，用 `TsubasaSharp.ServerHost token issue` 签发 bearer 令牌，经 `check-config` 校验后 `serve`。
4. 编写 `client.json`，用 `tsubasa check-config --check-secrets --trust-root ca.pem` 校验，再 `tsubasa run --trust-root ca.pem`，把应用指向 `127.0.0.1:7890`。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图与路径选择 |
| [安装与运行时要求](docs/zh-CN/install.md) | 参考包、源码发布、MsQuic 暂存、权限与平台状态 |
| [快速开始](docs/zh-CN/quick-start.md) | 从 TLS 文件与令牌签发到首次代理请求 |
| [Android 客户端基础](docs/zh-CN/android-client.md) | 构建已验证的脚手架、L3 适配器、VPN 生命周期与 Android 剩余缺口 |
| [iOS 客户端基础](docs/zh-CN/ios-client.md) | App Group L3 配置、NetworkExtension 数据包隧道路径、静态 MsQuic 链接；Apple/设备运行时与 provisioning 缺口 |
| [服务端配置](docs/zh-CN/server.md) | 证书、cover 模式、监听器、允许列表、配置与令牌 |
| [客户端配置](docs/zh-CN/client.md) | 代理、节点、池、策略、自定义 DNS、调优与命令 |
| [协议与功能](docs/zh-CN/protocols.md) | QUIC-STREAM/1 家族、QUIC-FEC/1、UDP DATAGRAM、HTTP/3 cover、TUN 与平台辅助 |
| [QUIC-FEC/1 TCP 配置](docs/zh-CN/quic-fec.md) | 编码丢包恢复的线格式、credit、校验与限制 |
| [安全与信任](docs/zh-CN/security.md) | 信任边界、密钥、限制与非目标 |
| [故障排查](docs/zh-CN/troubleshooting.md) | 错误代码、证书、传输、UDP、DNS、TUN 与策略问题 |
| [Windows TUN 显式启用](docs/zh-CN/windows-tun.md) | 要求、捕获/保护、日志、清理与缺口 |
| [状态与限制](docs/zh-CN/status.md) | 哪些已接入、显式启用、未验证或未交付 |
| [开发与测试](docs/zh-CN/development.md) | 构建、原生测试、仓库检查、打包与贡献规则 |
| [架构](docs/zh-CN/architecture.md) · [模块地图](docs/zh-CN/modules.md) | 组件如何组合，以及它们位于何处 |

## 构建与验证

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
python scripts/ci/check-docs.py
```

截至 2026-12-30，本分支（`v1/agent/mobile-ios-l3`，基于 main `4fa40b8f`）包含两个解决方案共 **102 个项目**：`TsubasaSharp.slnx` 有 95 个（51 个源码、44 个测试），`TsubasaSharp.Mobile.slnx` 有 7 个移动项目（5 个源码、2 个测试）；`check-docs.py` 校验 17 对双语文档。`TsubasaSharp.Mobile.iOS.Tests` 记录 **55 个测试：55 通过、0 跳过、0 失败**。CI run `52756280980` 在 Xcode 27.3 上验证了 iOS 托管测试、按清单固定的 arm64 真机与模拟器静态 MsQuic 归档，以及含内嵌扩展且静态链接符号的未签名模拟器应用。该 run 整体标记失败仅因两个无关的桌面 `QuicLook` 测试任务失败；其 `checks`、`ios-native-build` 与 `ios-build` 任务均成功。主分支 `adbc72cc` 最近的完整套件快照（在 Linux 网关与 QUIC-FEC/1 合并前）在 42 个程序集记录了 **3,832 个测试：3,699 通过、133 跳过、0 失败**，单独的 `TsubasaSharp.Mobile.Core.Tests` 记录 **66 个测试：64 通过、2 跳过、0 失败**。日期快照与 CI 矩阵见[状态与限制](docs/zh-CN/status.md)；QUIC-FEC/1 内核与回环验证证据汇总见 [QUIC-FEC/1](docs/zh-CN/quic-fec.md)。

构建要求、固定 SDK、暂存原生运行时与原生门控测试命令见[开发与测试](docs/zh-CN/development.md)。Windows x64 参考包（CLI + ServerHost、清单、SBOM、校验和与 smoke 测试）位于 [packaging/windows-x64](packaging/windows-x64/README.md)；由 CI 的 `packaging-windows-x64` 任务构建并运行完整 smoke 测试，它不是安装器，也不是 v1.0.0 发布。

## 许可

Tsubasa-Sharp 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
