# 发布说明：v1.0.0

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md)

## 要点

- **默认数据面：** 单节点默认使用基于 UDP 与 TLS 1.3 的 StreamCore → FastTCP raw（`quicStream.port + 1` 上的弱网配置）→ 为新流准备的 TLS-TCP 回退（`quicStream.tcpFallback` 默认 `true`）。FastTCP raw 使用共享的 `LINGRAN_FASTTCP_ADMISSION_KEY` 与可用的 raw 设备；缺少任一项时两端会警告并继续使用 StreamCore → TLS-TCP。已有流不迁移、不重放。
- **原始 IP L3 隧道：** QUIC-L3 已在 CLI 与 ServerHost 中提供，支持 IPv4/IPv6 TUN 捕获，Linux 与 macOS 14+ 内核网关，以及 Windows 的 WinDivert 网关。客户端支持 Linux、Windows 与 macOS。
- **高级传输：** `tlsTcp` 直接选择 TLS-TCP；`http3Exit` 启用 HTTP/3 cover 配置，并可选用仅客户端的 `u2Look`；FastTCP raw 默认作为中间层启用，`fastTcpFallback: false` 或服务端 `fastTcpRaw.enabled: false` 可关闭。Linux 上 TLS-TCP 可用时优先原生 OpenSSL 3 与 kTLS；多载体自动调优默认开启，但只在存在有效的 `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` 探测值时生效。
- **捕获与宿主选项：** Windows TUN 是数值 IPv4 TCP 的前台 opt-in；Linux GSO/GRO 是 StreamCore UDP 的可选路径；系统代理与 Linux TCP 内存调优需要显式同意参数。
- **按需提权：** 已加载配置缺少权限时，交互式客户端 CLI 会按需请求 Windows UAC 或 Unix `sudo`（FastTCP raw、系统 DNS、Windows TUN、QUIC-L3 或仅 root 可执行的维护命令）；桌面端在 Windows 请求 UAC，把配置交给提权实例后关闭原窗口，在其他平台则显示本地化的管理员/sudo 提示。非交互 CLI 运行会打印可直接复制的命令；`LINGRAN_NO_ELEVATION=1` 禁用自动请求；必选提权被拒绝或失败时退出码为 `126`（默认三级 CLI 链在可选 FastTCP raw 提权被拒时回退到 StreamCore → TLS-TCP）。
- **客户端与服务器：** 回环 HTTP/SOCKS5 代理、带 16 个内嵌规则集的有序策略、基于 UDP/TCP/DoH/DoT 的进程内 DNS、Fluent 2 桌面应用、Android 与 iOS L3 客户端，以及带 bearer 令牌生命周期管理的 HTTPS cover。

## 配置与升级说明

- 配置文件使用严格的 UTF-8 version 1 JSON。未知字段、重复键、注释、尾逗号与相对路径都会被拒绝。
- `quicStream.profile` 默认 `streamCore`；省略或为 null 的 `tcpFallback` 表示 `true`，单节点 FastTCP raw 中间层默认启用，在 `quicStream.port + 1` 上使用 `protocolProfile: lossyWan`。打包的服务端与客户端模板显式写出这些默认值，并从 `LINGRAN_FASTTCP_ADMISSION_KEY` 读取准入密钥。
- 未知 profile 名称与已移除字段无法通过校验。请使用 `streamCore`、`tlsTcp` 或 `http3Exit`。
- 三级 FastTCP 组合会在两端推导一致的 raw 服务端端口（比 StreamCore/TLS-TCP 端口大 1）、协议配置与密钥变量。显式 `fastTcpRaw.serverPort` 与服务端 `fastTcpRaw.port` 或 `--fasttcp-raw-port` 可覆盖端口，且两端必须一致。客户端 `fastTcpFallback: false` 使用普通 StreamCore/TLS-TCP 路径；服务端 `fastTcpRaw.enabled: false` 禁用 raw 监听器；raw-only 仍需同时配置 `tcpFallback: false` 且不设置 `fastTcpFallback`。
- Windows x64 归档现随包分发未修改的官方 WinDivert 2.2.2 x64 DLL 与驱动，并附带许可、声明、来源与校验文件。Linux FastTCP raw 自动检测已有 TUN 接口并需要 CAP_NET_ADMIN/root；Windows 自动发现随包 WinDivert 供应或使用 `winDivertDllPath`，并需要提升权限。Windows L3 网关使用随包文件或显式 `winDivertDllDirectory`，并需要提升权限。

## 已知限制

- StreamCore 承载 TCP 出口与原生 UDP 数据报；TLS-TCP、HTTP/3 cover 与 FastTCP raw 仅承载 TCP 出口，并对 SOCKS5 UDP ASSOCIATE 失败关闭。QUIC-L3 在独立的显式模式中承载 IPv4/IPv6 原始 IP。桌面流量统计仅统计经本地回环入口转发的 TCP 载荷、活跃流与三秒平均速度；CLI、TUN、L3 与移动端宿主不报告这些计数。
- TUN 与 L3 模式不提供自定义 DNS、Fake-IP、本地 DNS 监听器、全系统断路开关或系统代理集成。TUN 捕获仅限 IPv4 TCP。
- Windows 客户端到 Windows WinDivert 服务端的 L3，以及 macOS 全隧道路由，可能需要额外的驱动配置并在你的拓扑上测试。
- Android 与 iOS 包从应用私有文件或 iOS App Group 加载配置，并在应用内提供配置 JSON 与信任根导入；不会导入令牌与私钥。没有 Keystore 集成、DNS 代理或应用商店签名。
- FastTCP raw 与 `lossyWan` 是默认单节点三级链的一部分，缺少准入密钥或 raw 设备/权限时会记录清晰警告并跳过。直接 TLS-TCP、HTTP/3 cover、Linux GSO/GRO 与 Windows TUN 仍为显式 opt-in。TLS-TCP 高带宽多载体调优仅在存在有效探测值时启用，否则保持单载体默认值。

---

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md)
