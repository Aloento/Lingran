# TUN 与 VPN

**简体中文** | [English](../en/tun.md) · [文档索引](index.md) · [快速开始](quick-start.md)

Lingran 在每个平台通过同一套共享代理 TUN 栈捕获系统流量。CLI 与桌面端提供全局（`full`）与分流捕获；Android 与 iOS 运行全局隧道 VPN。被捕获的 TCP、UDP 与 ICMPv4/ICMPv6 echo 由与回环代理相同的三种承载——StreamCore、FastTCP raw 与 TLS-TCP——传输，执行失败关闭策略且没有直连回退。

## TUN 与 VPN 捕获是什么

TUN 模式不是独立的数据面、承载或策略引擎。宿主打开平台 TUN 设备、应用捕获路由、在进程内用户态栈中终结 TCP，并把 TCP、UDP 与 ICMP 流送入共享的 `ClientHost` 组合。不存在单独的遗留原始 IP 宿主，也不存在原始 IP 透传：所有被捕获的流量都由客户端策略、最新出口健康检查与选中的已连接出口评估。没有可用承载或出口时，被捕获的流失败关闭。

隧道内发往 UDP/53 的 DNS 是普通隧道 UDP 载荷，不是本地 DNS 代理。TUN 宿主不拦截 DNS、不实现 Fake-IP、不进行域名解析，也不修改系统 DNS 或系统代理设置。

## 配置

`tun` 配置段在每个平台上配置捕获：

| 字段 | 默认 | 规则 |
| :--- | :--- | :--- |
| `mode` | `disabled` | `disabled`、`split` 或 `full`。`disabled` 不接受自定义路由且要求 `includeIpv6` 为 false；`split` 需要 1–128 条规范且唯一的 CIDR `routes`；`full` 不接受自定义 `routes`，捕获全部 IPv4，并在启用时捕获 IPv6。 |
| `includeIpv6` | 已启用的 `tun` 配置段为 `true`；`disabled` 省略时为 `false` | 布尔值。IPv6 路由要求它为 true。全局捕获只有它为 true 时才包含 IPv6。 |
| `routes` | 无 | 仅用于 `split` 模式的捕获 CIDR。条目必须是规范且唯一的 CIDR；IPv6 条目要求 `includeIpv6: true`。`full` 必须省略该字段。 |
| `bypassLan` | `true` | 布尔值。为 true（默认）时，私有局域网网段——RFC1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、CGNAT `100.64.0.0/10` 与 IPv6 ULA `fc00::/7`——即使在 `full` 模式下也不会被捕获，覆盖它们的显式 `split` 路由会被降为绕过路由。设为 `false` 显式恢复旧的私有网段捕获行为。回环、链路本地（`169.254.0.0/16`、`fe80::/10`）、组播、广播、本机接口地址与中继端点无论该开关如何都会排除。若保护后不存在有效捕获路由（例如 `bypassLan` 为 true 且 split 仅包含私有网段），启动以 `tun.no_effective_capture` 失败关闭。 |
| `mtu` | `1400` | 接口 MTU，范围 `1280` 到 `1500`。默认值为原生 FastTCP 数据报封装留出余量；该值应用到适配器并作为数据包边界。 |

```json
"tun": {
  "mode": "split",
  "includeIpv6": true,
  "routes": ["203.0.113.0/24", "2001:db8:1::/48"],
  "bypassLan": true,
  "mtu": 1400
}
```

`mode: full` 省略 `routes`；`mode: disabled` 保持 TUN 宿主关闭，并继续使用仅回环代理宿主。`bypassLan` 默认为 `true`，因此全局隧道只捕获公网目标，局域网、链路本地与组播流量留在物理网络；省略该字段即使用默认值。依赖旧版全局模式捕获私有网段的配置必须显式设置 `bypassLan: false`。未知字段以及已移除的遗留配置段、承载 profile 名称或外观字段都无法通过校验。示例地址属于文档保留网段。

## 流量如何承载

```text
TUN 设备（IPv4，可选 IPv6，捕获门控）
  → 共享 TunPipeline
      ├─ TCP → 进程内用户态 TCP 栈
      ├─ UDP → 代理 UDP 适配器
      └─ ICMPv4/ICMPv6 echo → 代理 ICMP echo 适配器
  → ClientHost 策略 + 最新出口健康状态 + 选中的已连接出口
  → StreamCore / FastTCP raw / TLS-TCP
```

管线检查数据包有效性，并丢弃不支持或分片的数据包。TCP、UDP 与 ICMP echo 不是独立隧道：每条被捕获的流先由策略匹配，再通过共享的 `ClientHost` API 在选中的承载上打开。受保护、被阻止与被拒绝的目标绝不会变成直连绕过。

| 承载 | TCP | UDP | ICMPv4/ICMPv6 echo | 角色 |
| :--- | :--- | :--- | :--- | :--- |
| StreamCore | TLS 1.3 StreamCore 会话 | 共享 UDP 监听器上的原生不可靠加密数据报 | 无端口认证控制关联上的原生加密数据报 | 默认主路径；UDP 与 ICMP 的最快原生数据报路径 |
| FastTCP raw | FastTCP 会话 | 原生不可靠外观数据报通道，即原生 UDP 快路 | 原生外观数据报关联 | 可选中间层；两端需要共享准入密钥与 raw 设备 |
| TLS-TCP | 按 credit 窗口多路复用的 TLS-TCP 流 | 每条 UDP 关联在一条 TLS-TCP 流内使用有界 FIFO 消息流（UDP-over-TLS-TCP 风格回退），有界队列、尽力而为有序 | 在单条 TLS-TCP 流内串行承载；超时会关闭该流 | 比原生数据报慢，但在只有 TCP 可用时仍可用 |

- **默认层顺序：** StreamCore → FastTCP raw → TLS-TCP。各层按最优优先尝试；只有更优层不可用或失联时才使用下一层。恢复探测只切换新流。已有 TCP、UDP 与 ICMP 流归原承载所有，原承载失效时这些流失败；绝不迁移或重放。切换活跃承载会关闭已有 UDP 与 ICMP 关联。所有层都不可用时，新流失败关闭。没有 DIRECT 路径。
- **原生数据报上限：** StreamCore 单个 UDP 数据报最多携带 65468 字节载荷（线上 65507 字节）。FastTCP raw 的单帧受伪 TCP MTU 约束：1500 字节 MTU 下 IPv4 最多 1413 字节载荷、IPv6 最多 1393 字节（启用 TCP 时间戳时为 1401/1381）。原生路径会丢弃更大的数据报，不做协议分片。TLS-TCP 把 UDP 放在有界流中承载，不使用这条原生数据报路径。共享代理 TUN 默认 MTU 为 1400，使最大捕获 UDP 与 ICMP 报文无需 IP 分片即可装入两条原生数据报通道。
- **FastTCP raw 前置条件：** 两端需要相同的 `LINGRAN_FASTTCP_ADMISSION_KEY`（至少 16 字节，base64/base64url/hex），以及已有 Linux TUN 接口加 CAP_NET_ADMIN/root，或在 Windows 上使用随包的 WinDivert 2.2.2 x64 DLL 与驱动并提权。密钥、设备或权限不可用时，raw 会警告并跳过，流量继续使用 StreamCore → TLS-TCP。可用时 raw 是原生 UDP 快路。
- **TLS-TCP 回退：** TLS-TCP 比原生数据报慢，但在只有 TCP 的网络中可用。StreamCore UDP 失败或失联时，只把新流切到 TLS-TCP；新的 UDP 关联之后使用其有界消息流，新的 ICMP echo 流在单条流内串行承载。已有流不迁移。
- **出口允许列表：** 服务器 `allow` 规则由三种承载共用。TCP 与 UDP 必须同时匹配目标 CIDR 与列出的端口；ICMPv4/ICMPv6 echo 没有端口，只有目标地址位于已配置 CIDR 内时才获允许。默认拒绝，出口不进行 DNS 解析。

## 平台与权限

| 平台 | 捕获 | 权限与后端 |
| :--- | :--- | :--- |
| Windows CLI/桌面端 | 全局或分流 | 需要 Administrator 提权来打开 Wintun 0.14.1，并修改适配器、地址、MTU、路由或限定范围的入站 ICMP 防火墙状态。随包 `wintun.dll` 位于可执行文件旁；`--tun-wintun-dll` 可用另一份官方副本覆盖。路由通过 PowerShell worker 使用 NetTCPIP。默认适配器名称为 `Lingran`。见 [Windows TUN](windows-tun.md)。 |
| Linux CLI/桌面端 | 全局或分流 | 平台 TUN 与路由后端。打开 TUN 设备与修改路由需要 root 或等效的网络管理能力；特权端口与 raw FastTCP 各有自己的权限要求。Windows 专用 TUN 参数会被拒绝。 |
| macOS CLI/桌面端 | 全局或分流 | 平台 TUN（utun）与路由后端。打开设备与修改路由需要管理员/sudo 权限。Windows 专用 TUN 参数会被拒绝。 |
| Android | 仅全局 VPN | 需要用户同意的 `VpnService`；前台服务（`specialUse`）。分流捕获会以 `mobile.config.tun_split_unsupported` 被拒绝。debug 签名 APK。见 [Android 客户端](android-client.md)。 |
| iOS | 仅全局 VPN | 通过 `NEPacketTunnelFlow` 的 NetworkExtension 分组隧道；没有原始 TUN 文件描述符。分流捕获会以 `mobile.config.tun_split_unsupported` 被拒绝。未签名模拟器构建；设备签名由操作者提供。见 [iOS 客户端](ios-client.md)。 |

**CLI 行为。** 把 `tun.mode` 设为 `split` 或 `full` 会让 `run` 自动进入代理 TUN 宿主；不需要单独的显式启用参数。`run` 仍需要 `--trust-root` 与至少一个已连接的直接中继端点（否则为 `cli.tun_relay_unavailable`）。`check-config` 校验 `tun` 配置段、路由与选项时不打开设备、不创建状态目录、不修改路由也不提权。`--tun-state-dir` 在所有平台均可选，默认使用 LocalApplicationData/Lingran/tun 并提供安全临时回退。`--tun-adapter <name>`（默认 `Lingran`）、`--tun-create` 与 `--tun-wintun-dll <file>` 是 Windows 专用的可选控制项；Linux 与 macOS 自动选择平台 TUN 设备并拒绝它们（`cli.tun_windows_only_option`）。未启用 TUN 模式却传入这些参数会以 `cli.tun_config_required` 失败。

**桌面端行为。** 桌面端在现有客户端 JSON 中为 `tun.mode`、`tun.includeIpv6` 与 `tun.routes` 提供结构化编辑器，并保留其他配置段。其运行时对全局或分流捕获运行同一 `ProxyTunHost`，观察故障以便完成回滚，并在启用 TUN 时阻止冲突的系统 DNS 接管。Android 与 iOS 从应用私有存储或 App Group 容器读取同一标准客户端 JSON，并运行作为全局隧道的 `ProxyTunClient`。

**冲突项。** TUN 拒绝 `systemProxy.enabled`。当 `dns.mode` 为 `system` 时，TUN 捕获的发往 UDP/53 的 DNS 流量是普通隧道 UDP 载荷；TUN 路径上的自定义 DNS、Fake-IP、`--rule-set-store` 与 `--system-dns` 支持见 DNS 与规则集章节。仍不支持局域网共享（`lanShare.enabled`）。

## 捕获、保护与日志

- **全局与分流：** 全局模式捕获公网 IPv4，并在 `includeIpv6` 为 true 时捕获公网 IPv6 供策略派发；默认情况下私有局域网网段、链路本地与组播保持绕过。分流模式只捕获配置的公网 CIDR，并且只有存在已启用的 IPv6 路由时才捕获 IPv6。设置 `tun.bypassLan: false` 可显式把私有网段（RFC1918、CGNAT、IPv6 ULA）重新纳入捕获；强制保护仍然优先。
- **受保护目标：** 宿主保护实时出口报告的实际已连接中继端点、本机地址与子网广播、隧道地址、回环、链路本地、组播、广播以及配置的平台保留前缀。如果不存在已连接的直接中继端点，启动会被拒绝。
- **私有网段：** `bypassLan: true`（默认）时，私有目标在全局与分流模式下都保持绕过；中继端点、本机地址、回环、链路本地、组播与广播始终绕过。`bypassLan: false` 保留旧的显式私有网段 opt-in（全局模式 opt-in 非受保护私有地址；覆盖私有网段的 split 路由只 opt-in 被覆盖的部分）。捕获路由会围绕受保护前缀切分，并为受保护、默认私有与范围外目标生成绕向路由。保护后没有有效捕获时，启动会被拒绝。
- **状态目录与日志：** 宿主在生命周期内持有独占锁，并在状态目录中使用持久、经过校验、原子替换的路由事务日志。启动在适配器存在时从新到旧恢复过期日志。正常停止、Ctrl+C 或数据包管线意外退出时，在适配器仍打开时回滚路由事务。启动失败会回滚或保留日志；回滚失败进入 `Faulted`、保留日志并以非零退出。
- **无守护进程：** TUN 是前台宿主。没有 Windows 服务、看门狗、崩溃自动恢复或后台守护进程。如果进程被杀死，路由会保留，直到之后使用同一状态目录的显式运行在适配器存在时恢复日志。绝不删除活动状态目录或日志。
- **边界与背压：** 默认值包括 MTU 1280–1500（默认 1400，为 FastTCP 数据报留有包头余量）、IPv4 隧道地址 `10.77.0.1`、IPv6 隧道地址 `fd00::1`、至多 1024 个 UDP 流、1024 项的 UDP 接收队列、至多 64 个并发 ICMP echo（超时 5 秒），以及 10 秒的流打开超时。队列有界；溢出或超时按流类型失败关闭或丢弃，没有直连回退。

## 移动端 VPN

- **存储：** Android 从应用私有 `FilesDir` 加载 `client.json`、`trust-roots.pem` 与可选 `secrets/<name>`；iOS 从 App Group `group.to.aloen.lingran` 加载。两个应用都为配置 JSON 与信任根提供带校验与原子替换的应用内导入；绝不导入凭据与私钥。
- **仅全局隧道：** 移动端 VPN 始终捕获全部流量。启用 TUN 时需要 `tun.mode: full`；`tun.mode: split` 会以 `mobile.config.tun_split_unsupported` 失败（`Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.`）。
- **Android 服务：** 通过 `VpnService.prepare` 请求 VPN 同意。前台服务（`specialUse`）建立 TUN，并安装 `/32` IPv4 与 `/128` IPv6 接口地址及默认路由。应用通过 `AddDisallowedApplication` 把自己排除，使其自身承载 socket 绕过 TUN。
- **iOS 扩展：** 分组隧道扩展独立加载相同文件，使用 `NEPacketTunnelFlow` 而没有原始 TUN 文件描述符，安装 `/32` IPv4 与 `/128` IPv6 接口地址及默认路由 `0.0.0.0/0`、`::/0`，并通过 `SetTunnelNetworkSettings` 应用设置。Stop、reassert 与故障清理串行化，使过期清理不能清除较新的隧道。
- **失败关闭 DNS：** 两个移动端 VPN 都使用 RFC 5737 占位地址 `192.0.2.53` 作为隧道 DNS 服务器。发往 UDP/53 的 DNS 数据包会被捕获，并只作为普通隧道 UDP 载荷经选中的承载传输；不存在本地 DNS 代理，也不会回退到外部解析器。
- **凭据与限制：** 文件凭据必须是 `secrets/` 下仅属主可访问的常规文件，最大 4096 字节；信任根是 1–32 个 CERTIFICATE 块的严格 UTF-8 PEM 文件，最大 1 MiB。没有 Keystore/Keychain 支持的密钥存储、二维码引导、内置凭据、局域网共享或系统代理集成。Android APK 使用 debug 签名；iOS 模拟器构建未签名，也不交付签名 IPA。

## 验证状态与限制

- **已有测试覆盖：** Windows Wintun/NetTCPIP/防火墙、Linux 与 macOS 路由后端、TUN 宿主管线、CLI TUN 选项与移动端配置逻辑已有代码以及 fake-backend 或托管单元测试。
- **尚未端到端验证：** 真实 Windows 提权、真实 Wintun/NetTCPIP/防火墙修改、真实 Linux/macOS TUN 设备与路由、真机 Android VPN 与真机 iOS 分组隧道尚未经过端到端验证。平台 TUN/VPN 在用于生产前需要你在自己的设备与提权环境中验证。
- **WinDivert 不用于代理 TUN：** Windows x64 归档为代理 TUN 提供 Wintun 0.14.1，仅为 raw FastTCP 客户端/服务端载体提供 WinDivert 2.2.2。raw FastTCP 缺少前置条件时会被跳过。见 [安装与运行时要求](install.md) 与 [协议与模式](protocols.md)。
- **无全系统断路开关：** TUN 没有全系统断路开关、Fake-IP、DNS 代理、本地 DNS 监听器、服务自启动或自动崩溃恢复。日志回滚或恢复错误必须在重启前解决。系统 DNS 接管只修改解析器设置，且不能与 TUN 同时使用。

## 相关页面

- [CLI 参考](cli.md) 中的 TUN 参数、提权与退出码。
- [客户端配置](client.md) 中的 `tun`、策略、节点与信任。
- [服务器配置](server.md) 中的 `quicStream`、FastTCP raw 与允许列表。
- [协议与模式](protocols.md) 中的 StreamCore、FastTCP raw 与 TLS-TCP 细节。
- [Windows TUN](windows-tun.md) 中的 Wintun、NetTCPIP、防火墙与日志细节。
- [Android 客户端](android-client.md) 与 [iOS 客户端](ios-client.md) 中的移动端 VPN 部署。
- [安全与信任](security.md) 与 [故障排查](troubleshooting.md) 中的边界与错误代码。

---

**简体中文** | [English](../en/tun.md) · [文档索引](index.md)
