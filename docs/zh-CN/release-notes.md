# 发布说明：v1.0.0

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md)

## 要点

- **默认数据面：** 基于 UDP 与 TLS 1.3 的 StreamCoreV1，并在 UDP 不可用或失联时，为新流自动回退到同端口的 T1/TLS-TCP（`quicStream.tcpFallback` 默认 `true`）。已有流不迁移、不重放。
- **原始 IP L3 隧道：** QUIC-L3/1 已在 CLI 与 ServerHost 中提供，支持 IPv4/IPv6 TUN 捕获，Linux 与 macOS 14+ 内核网关，以及 Windows 的 WinDivert 网关。客户端支持 Linux、Windows 与 macOS。
- **显式传输：** `tlsTcpV1` 直接选择 T1；`http3Exit` 启用 HTTP/3 cover 配置，并可选用仅客户端的 `u2Look`；`quicStream.fastTcpRaw` 可单独启用 raw FastTCP，或组成 StreamCoreV1 → FastTCP → T1 三级链。
- **捕获与宿主选项：** Windows TUN 是数值 IPv4 TCP 的前台 opt-in；Linux GSO/GRO 是 StreamCoreV1 UDP 的可选路径；系统代理与 Linux TCP 内存调优需要显式同意参数。
- **客户端与服务器：** 回环 HTTP/SOCKS5 代理、带 16 个内嵌规则集的有序策略、基于 UDP/TCP/DoH/DoT 的进程内 DNS、Fluent 2 桌面应用、Android 与 iOS L3 客户端，以及带 bearer 令牌生命周期管理的 HTTPS cover。

## 配置与升级说明

- 配置文件使用严格的 UTF-8 version 1 JSON。未知字段、重复键、注释、尾逗号与相对路径都会被拒绝。
- `quicStream.profile` 默认 `streamCoreV1`；省略或为 null 的 `tcpFallback` 表示 `true`。打包的服务端与客户端模板显式写出这些默认值，且不包含 `fastTcpRaw`。
- 未知 profile 名称与已移除字段无法通过校验。请使用 `streamCoreV1`、`tlsTcpV1` 或 `http3Exit`。
- 三级 FastTCP 组合需要独立的 raw 服务端端口（`--fasttcp-raw-port` 或 `fastTcpRaw.Port`）、客户端 `fastTcpRaw.serverPort`、`fastTcpFallback: true` 以及启用的 `tcpFallback`。raw-only 模式使用 `tcpFallback: false`。
- Windows x64 归档现随包分发未修改的官方 WinDivert 2.2.2 x64 DLL 与驱动，并附带许可、声明、来源与校验文件。Windows L3 网关仍需绝对 `winDivertDllDirectory`（例如归档中的 `server` 目录）；显式 raw FastTCP 与 Windows L3 网关需要提升权限。

## 已知限制

- StreamCoreV1 承载 TCP 出口与原生 UDP 数据报；T1/TLS-TCP、HTTP/3 cover 与 FastTCP raw 仅承载 TCP 出口，并对 SOCKS5 UDP ASSOCIATE 失败关闭。QUIC-L3/1 在独立的显式模式中承载 IPv4/IPv6 原始 IP。
- TUN 与 L3 模式不提供自定义 DNS、Fake-IP、本地 DNS 监听器、全系统断路开关或系统代理集成。TUN 捕获仅限 IPv4 TCP。
- Windows 客户端到 Windows WinDivert 服务端的 L3，以及 macOS 全隧道路由，可能需要额外的驱动配置并在你的拓扑上测试。
- Android 与 iOS 包从应用私有文件或 iOS App Group 加载配置，并在应用内提供配置 JSON 与信任根导入；不会导入令牌与私钥。没有 Keystore 集成、DNS 代理或应用商店签名。
- FastTCP raw、`lossyWan`、T1 直选、HTTP/3 cover、Linux GSO/GRO 与 Windows TUN 都是显式 opt-in，默认不启用。

---

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md)
