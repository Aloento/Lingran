# 发布说明：v1.0.0

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md)

## 要点

- **默认数据面：** 单节点默认使用基于 UDP 与 TLS 1.3 的 StreamCore → FastTCP raw（`quicStream.port + 1` 上的 `lossyWan` 配置）→ 为新流准备的 TLS-TCP 回退（`quicStream.tcpFallback` 默认 `true`）。三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo：StreamCore 与 FastTCP raw 对 UDP 与 ICMP echo 使用原生不可靠数据报（FastTCP raw 使用其原生外观数据报通道），TLS-TCP 在一条 TLS-TCP 流内以有界 FIFO 消息流承载每个 UDP 关联，并在单条流内串行承载 ICMP echo。TLS-TCP 比原生数据报慢，但在只有 TCP 可用时仍可用。各层按最优优先尝试；只有更优层不可用或失联时才由新流切到下一层，已有流绝不迁移或重放。FastTCP raw 使用共享的 `LINGRAN_FASTTCP_ADMISSION_KEY` 与可用的 raw 设备；缺少任一项时两端警告并只跳过 raw，继续使用 StreamCore → TLS-TCP。
- **全平台 TUN 与 VPN：** CLI 与桌面端支持全局（`full`）与分流 TUN 捕获；把 `tun.mode` 设为 `split` 或 `full` 会让 CLI 自动进入 ProxyTunHost，桌面端在客户端 JSON 中编辑同一 `tun` 设置。Android 与 iOS 从应用私有存储或 iOS App Group 加载标准客户端 JSON，并通过 ProxyTunClient 运行全局隧道 VPN；两者都以 `mobile.config.tun_split_unsupported` 拒绝 `tun.mode: split`。被捕获的 TCP 由进程内用户态栈终结，TCP、UDP 与 ICMPv4/ICMPv6 echo 经共享的 ClientHost 策略、最新出口健康状态和选中的 StreamCore、FastTCP raw 或 TLS-TCP 承载分发，没有直连回退。发往 UDP/53 的 DNS 是普通隧道 UDP 载荷。Windows 使用 Wintun 0.14.1，并通过 NetTCPIP/PowerShell 处理地址、MTU、路由与限定范围的入站 ICMP 防火墙状态，由持久事务日志记录；Linux 与 macOS 使用平台 TUN 与路由后端。
- **共享数值允许列表：** 服务器 `allow` 规则由三种承载共用。TCP 与 UDP 必须同时匹配目标 CIDR 与列出的端口；ICMPv4/ICMPv6 echo 没有端口，目标地址位于已配置 CIDR 内即获允许。出口不进行 DNS 解析并默认拒绝。
- **高级传输：** `tlsTcp` 直接选择 TLS-TCP；FastTCP raw 默认作为中间层启用，`fastTcpFallback: false` 或服务端 `fastTcpRaw.enabled: false` 可关闭。Linux 上 TLS-TCP 可用时优先原生 OpenSSL 3 与 kTLS；多载体自动调优默认开启，但只在存在有效的 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 探测值时生效。Linux GSO/GRO 仍是 StreamCore UDP 的可选路径。
- **按需提权：** 已加载配置缺少权限时，交互式客户端 CLI 会按需请求 Windows UAC 或 Unix `sudo`（FastTCP raw、系统 DNS、操作系统要求提权来访问设备/路由时的 TUN，或仅 root 可执行的维护命令）；桌面端在 Windows 请求 UAC，把配置交给提权实例后关闭原窗口，在其他平台则显示本地化的管理员/sudo 提示。非交互 CLI 运行会打印可直接复制的命令；`LINGRAN_NO_ELEVATION=1` 禁用自动请求；必选提权被拒绝或失败时退出码为 `126`（默认三承载 CLI 链在可选 FastTCP raw 提权被拒时回退到 StreamCore → TLS-TCP）。
- **客户端与服务器：** 回环 HTTP/SOCKS5 代理、带 16 个内嵌规则集的有序策略、基于 UDP/TCP/DoH/DoT 的进程内 DNS、Fluent 2 桌面应用、Android 与 iOS 全局隧道 VPN 客户端，以及带 bearer 令牌生命周期管理的 HTTPS cover。

## 配置与升级说明

- 配置文件使用严格的 UTF-8 version 1 JSON。未知字段、重复键、注释、尾逗号与相对路径都会被拒绝。已移除的遗留原始 IP 配置段、承载 profile 名称与外观字段不再通过校验。
- `quicStream.profile` 默认 `streamCore`，也可以是 `tlsTcp`；省略或为 null 的 `tcpFallback` 表示 `true`，单节点 FastTCP raw 中间层默认启用，在 `quicStream.port + 1` 上使用 `protocolProfile: lossyWan`。打包的服务端与客户端模板显式写出这些默认值，并从 `LINGRAN_FASTTCP_ADMISSION_KEY` 读取准入密钥。
- TUN 配置使用 `tun` 配置段：`mode` 为 `disabled`（默认）、`split`（1–128 条规范且唯一的 CIDR `routes`）或 `full`（不接受自定义路由）；已启用的 `tun` 配置段中 `includeIpv6` 默认 `true`，IPv6 路由要求它启用。`run` 对 `split` 或 `full` 自动启动 TUN 宿主；`check-config` 校验 TUN 配置时不打开设备、不创建状态目录、不修改路由也不提权。`--tun-state-dir` 在所有平台均可选；`--tun-adapter`、`--tun-create` 与 `--tun-wintun-dll` 是 Windows 专用的可选控制项。TUN 拒绝自定义 DNS、`systemProxy.enabled`、`--rule-set-store` 与 `--system-dns`。
- 三承载 FastTCP 组合会在两端推导一致的 raw 服务端端口（比 StreamCore/TLS-TCP 端口大 1）、协议配置与密钥变量。显式 `fastTcpRaw.serverPort` 与服务端 `fastTcpRaw.port` 或 `--fasttcp-raw-port` 可覆盖端口，且两端必须一致。客户端 `fastTcpFallback: false` 使用普通 StreamCore/TLS-TCP 路径；服务端 `fastTcpRaw.enabled: false` 禁用 raw 监听器；raw-only 仍需同时配置 `tcpFallback: false` 且不设置 `fastTcpFallback`。
- Windows x64 归档随包分发未修改的官方 Wintun 0.14.1 DLL 与 WinDivert 2.2.2 x64 DLL 及驱动，并附带许可、声明、来源与校验文件。Wintun 支撑代理 TUN；WinDivert 只支撑 raw FastTCP，不用于代理 TUN。Linux FastTCP raw 自动检测已有 TUN 接口并需要 CAP_NET_ADMIN/root；Windows raw 自动发现随包 WinDivert 供应或使用 `winDivertDllPath`，并需要提升权限。

## 已知限制

- StreamCore、FastTCP raw 与 TLS-TCP 都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。StreamCore 单个数据报上限为 65468 字节 UDP 载荷（线上 65507 字节）；FastTCP raw 受伪 TCP MTU 约束（1500 字节 MTU 下 IPv4 1413 / IPv6 1393 字节），超出会被丢弃且不做协议分片；TLS-TCP 对 UDP 使用较慢的有界 FIFO 流，并串行承载 ICMP echo。切换活跃承载会关闭已有 UDP 与 ICMP 关联，绝不迁移它们。桌面流量统计仅统计经本地回环入口转发的 TCP 载荷、活跃流与三秒平均速度；CLI、TUN、VPN 与移动端宿主不报告这些计数。
- TUN 与 VPN 路径不提供自定义 DNS、Fake-IP、本地 DNS 监听器、全系统断路开关或系统代理集成。TUN 固定保护会绕过回环、本机、广播、平台保留与中继目标；私有网段捕获需要显式路由。回滚失败会保留日志并需要显式恢复；没有服务、看门狗或自动崩溃恢复。
- Windows Wintun/NetTCPIP/防火墙与 Linux/macOS 路由后端已有代码与 fake-backend 测试，但真实提权与真机 TUN/VPN 路径尚未经过端到端验证。Android 与 iOS 只支持全局隧道（`tun.mode: split` 会被拒绝）。
- Android 与 iOS 包从应用私有文件或 iOS App Group 加载配置，并在应用内提供配置 JSON 与信任根导入；不会导入令牌与私钥。没有 Keystore/Keychain 集成、DNS 代理或应用商店签名；Android APK 使用 debug 签名，iOS 模拟器构建未签名，不交付签名 IPA。
- FastTCP raw 与 `lossyWan` 是默认单节点三承载配置的一部分，缺少准入密钥或 raw 设备/权限时会记录清晰警告并跳过。直接 TLS-TCP、Linux GSO/GRO、系统代理、系统 DNS 接管与 Linux 网络调优仍为显式 opt-in。TLS-TCP 高带宽多载体调优仅在存在有效探测值时启用，否则保持单载体默认值。

---

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md)
