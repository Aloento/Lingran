# Tsubasa-Sharp 文档

**简体中文** | [English](../en/index.md) · [项目 README](../../README.zh-CN.md)

本页是 Tsubasa-Sharp 最终用户与开发者文档的入口，说明 v0.5.0 由哪些组件组成、各平台支持什么，以及已验证与未验证的边界。精确的命令行选项见 [CLI 参考](cli.md)，配置字段见[配置](configuration.md)，协议细节见[协议](protocol.md)。

## 版本范围：v0.5.0 与 latest-only

- **v0.5.0 是预览版。** v1.0.0 的硬性实测性能门槛尚未通过：与固定上游相比，自动载体与 fake-TCP 仍有约 1.3 倍的 CPU 开销，auto 交付率约为 94 对 96，干净链路的基准吞吐与尾延迟仍有差距。
- **只有一条协议路径。** 最新 raw-IP Transport 在经认证的会话中承载两种流量：桌面 `tun` 的完整 IPv4/IPv6 原始数据包（Layer 3）与上游流/数据报（TCP 与 `udp:` 目标）。`serve` 在同一监听器和密钥环上同时提供 Layer 3 网关与流中继。
- **旧实现已移除。** 旧 TSMS/TSLV、CapTsm 与私有复用能力位、可靠 fake-TCP、旧 TUN 流水线、gVisor、`client` 与 `server` 直连命令都不再存在，也没有回退开关。旧的 `--l3-vpn` 开关已由 `tun` 本身（raw-IP Layer 3）替代。
- **服务端不再有预设。** `setup server` 现在生成严格校验的 `tsubasa-sharp.server.config` v4，默认启用流、FEC 16/2、HARQ 与重排，始终要求混合后量子会话，并自动识别明文、PSK 混淆与 Look 外层。
- **完整性与硬件验证分开看。** 回环互操作测试、单元测试和发布构建覆盖了协议与多数数据路径，但提权后的桌面 TUN、真实网络上的 fake-TCP、Windows 服务生命周期、移动端 VPN 与 iOS 扩展运行时没有在所有平台完成实体硬件验证。详见[开发](development.md)与[运维与故障排查](operations.md)。

## 文档地图

| 页面 | 内容 |
| --- | --- |
| [快速开始](getting-started.md) | 安装、启动服务端、首次连接、验证连通性 |
| [服务端](server.md) | `setup server`、`serve`、统一网关、控制 API、服务安装与状态 |
| [客户端](client.md) | 桌面 GUI 与三种捕获方式、Android 与 iOS、CLI 客户端 |
| [CLI 参考](cli.md) | 全部命令、选项、控制输出、JSON 与退出码 |
| [配置](configuration.md) | 服务端 v4 配置、分享 URI、客户端配置档案、桌面首选项、恢复账本与更新信任 |
| [协议](protocol.md) | 公开能力位、Transport、raw-IP Layer 3、流与数据报、Look/obfs、上游互操作 |
| [安全与隐私](security.md) | 信任模型、密码学、机密、权限、签名与漏洞报告 |
| [开发](development.md) | 工具链、构建、测试、互操作/性能脚本、CI 与发布 |
| [运维与故障排查](operations.md) | 诊断、服务、TUN 恢复、系统代理恢复、更新与常见故障 |

## 组件

| 组件 | 职责 |
| --- | --- |
| `tsubasa-sharp` CLI | 发布包中的 NativeAOT 可执行文件；提供 `serve`、`setup server`、`relay`、`socks5`、`http`、`tun`、`profile`、`share`、`status`、`doctor`、`update`、`upgrade`/`rollback`/`rollout`、`system-proxy`、`version`。 |
| 统一服务端 `serve` | 读取 v4 配置，在一个监听器上同时运行 raw-IP Layer 3 网关和上游流中继（`streams=true` 时）；使用共享口令与/或命名对端密钥环。 |
| raw-IP Layer 3 网关 | 转发允许网络内的 IPv4/IPv6 TCP 与 UDP，终止本地 TCP/UDP NAT 与 DNS，应答网关本地的 ICMP echo，并向客户端声明的源前缀回包。 |
| `tun` | 打开系统 TUN 适配器，原样收发 IPv4/IPv6 TCP/UDP/ICMP 包；可选 IPv6 探测、MTU、路径、FEC/HARQ/重排、混淆或 Look；不是本地代理，也没有用户态 TCP 栈。 |
| 普通代理 `socks5` / `http` / `relay` | 通过最新 Transport 的上游流层提供本地 SOCKS5（含 UDP ASSOCIATE）与 HTTP 代理、中继或中继链；支持 `--system-proxy` 恢复账本。 |
| 桌面应用 | Windows、Linux、macOS 上的 Avalonia 界面；捕获方式为 TUN（Layer 3 VPN）、系统代理、仅本地代理；管理配置档案、日志与手动暂存的更新。 |
| Android / iOS | 使用最新 raw-IP Transport 客户端的移动 VPN 应用；Android 用 `VpnService`，iOS 用 Network Extension 数据包隧道扩展。 |
| 互操作与性能工具 | `scripts/interop/upstream` 与 `scripts/bench/parity` 对照固定上游运行回环场景；不随应用分发。 |

## 平台与功能矩阵

| 平台 | 发布构建 | 说明 |
| --- | --- | --- |
| Windows | x64、arm64 桌面与服务端 CLI | TUN 用 Wintun；fake-TCP 只在 x64 上可用，使用 WinDivert 且需管理员；Windows 服务安装器。 |
| Linux | x64、arm64 桌面与服务端 CLI | TUN 需 root/`CAP_NET_ADMIN`、`iproute2` 与 `resolvectl`/`resolvconf`；fake-TCP 用原始套接字与限定范围 RST 抑制；systemd 安装器。 |
| macOS | arm64 桌面与服务端 CLI | 桌面 TUN 使用 utun 并需提权；fake-TCP 不可用；服务端脚本只安装当前用户 CLI 与起始配置，不注册 launchd。 |
| Android | 通用 APK（`arm64-v8a` + `x86_64`） | `VpnService`；旁加载，不在应用商店；未做实体设备验证。 |
| iOS | arm64 自签名 IPA，可选 Apple 签名构建 | 自签名包不能启用 Network Extension；需付费 Apple Developer 团队重签；未做实体设备验证。 |

桌面应用只在这三个平台发布；服务端 CLI 在全部五个桌面/服务器构建中提供。移动应用没有应用内更新，也没有应用商店发布渠道。

## 兼容性与验证边界

- **固定上游引用。** 互操作与性能脚本固定引用 tsubasa `0fcb1e03` 与 yamabiko `f1d997d`（v312.25 generation）。它们是参考实现，本产品不包含其代码。
- **互操作脚本覆盖的内容。** 公开能力位 `0x8199`（CapPq、CapStream、CapDatagram、Cap310、Cap312）用于上游流（`relay`）与 raw-IP 网关（`serve`）场景；中继做中间节点时提供 `0x81f9`（加 CapHops 与 CapCarry），Look 会话另可协商 CapBack `0x1000`。普通流客户端对只提供 CapPq、不支持流的旧上游必须失败，这是负向测试。
- **脚本不算硬件验证。** 互操作测试只在回环/本机进行；跳过（SKIP）不算通过；没有丢包、高延迟或吞吐结论；不验证 WinDivert/WinTun 捕获。真实 TUN 场景需要 Linux root 网络命名空间，fake-TCP IPv6 需要额外权限。
- **协议是 latest-only。** 服务端按每个共享或命名凭据识别随机 5 字节前缀或 TLS 记录形状的 PSK 混淆、QUIC Look，以及 fake-TCP 上的 TLS 记录 Look；UDP 监听器可同时接受这些形式。会话始终使用 ML-KEM-768 与 X25519 混合密钥建立，没有 `off`。
- **Look 与混淆不是 TLS 服务。** QUIC Look 仅模仿握手与报文形状，不回退到真实 QUIC 站点；外层 PSK 混淆与 TLS 记录 Look 都不是到站点的 TLS。它们不能替代独立的端到端加密，也不承诺审查规避。
- **性能门槛未过。** 当前实测的自动载体与 fake-TCP 仍有约 1.3 倍 CPU 开销，auto 交付率约 94 对 96，干净链路吞吐与尾延迟落后。不要据“功能已合并”推断生产就绪；请按自己的网络与平台评估。
- **已知未在实体硬件上验证的路径。** 提权的桌面 TUN 路由/授权、物理网络上的 fake-TCP、Android VPN、iOS 扩展运行时与 Windows 服务生命周期主要依赖单元、模拟或部分集成覆盖。

## 术语

| 术语 | 含义 |
| --- | --- |
| Transport | 最新加密会话/载体层；UDP 或不可靠 fake-TCP（DatagramTcp）承载，带认证与加密。 |
| Layer 3 网关 | `serve` 中处理 raw IPv4/IPv6 包、NAT、DNS 与 ICMP echo 的网关组件。 |
| 命名对端 | `setup server --peer NAME:CIDR` 创建的独立口令与源前缀受限的客户端凭据。 |
| Look | 以 QUIC 形状（UDP）或 TLS 记录形状（fake-TCP）呈现的握手/外层；由同一密钥环认证，可协商 CapBack。 |
| CapBack | `0x1000`，Look 会话在 29 秒无应用活动后休息（rest），新的 Back 流恢复同一会话的能力。 |
| CapCarry / CapHops | `0x20` / `0x40`，只在显式中继链场景使用；普通出口与内层会话仍只提供 `0x8199`。 |

返回[快速开始](getting-started.md)开始安装。
