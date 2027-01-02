# 发布说明：v1.0.0 候选版

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md) · [发布检查清单](release-checklist.md)

> [!IMPORTANT]
> 以下是 main `e5dfbe80`（2027-01-02）的候选版说明，尚未正式发布。不存在 `v1.0.0` tag 或 GitHub Release。证据边界见[状态与限制](status.md)，未关闭门禁见[发布检查清单](release-checklist.md)。

## 候选范围

- **默认两级数据平面：** 经 TLS 1.3 的 StreamCoreV1 over UDP，并在 UDP 不可用或失联时对**新流**使用同端口 T1/TLS-TCP 回退（`quicStream.tcpFallback` 省略或为 null 表示 `true`）。已有流不迁移、不重放。
- **直接与显式模式：** `tlsTcpV1` 直接选择 T1；`http3Exit` 是显式启用的 HTTP/3 cover；QUIC-L3/1、Windows 前台 TUN 与 Linux GSO/GRO 是独立显式启用项。它们都不改变默认 UDP/TCP 路径。
- **显式启用的第三级：** raw 包 FastTCP 载体已接入 ClientHost、CLI、Desktop 与 ServerHost。`fastTcpRaw` 未配置 `fastTcpFallback` 时是 raw-only 且要求 `tcpFallback=false`；`fastTcpFallback=true` 在启用 `tcpFallback` 并提供独立 raw 端口时启用 StreamCoreV1 → FastTCP → T1；`fastTcpFallback=false` 是 kill switch。默认仍是 StreamCoreV1 → T1，FastTCP 不是经资格验证的默认项。
- **显式调优：** `protocolProfile: lossyWan`（服务端 `--fasttcp-raw-protocol-profile lossy-wan`）要求两端一致，并把这类 raw 会话交给共享 TunnelCore mux 与 `AdaptiveFlowWindow`（4 MiB 接收窗、最小 1 MiB、2× BDP、35 Mbps 升级）；它与旧的直连 `lossyWan` 对端线协议不兼容，默认关闭。T1 高带宽档必须显式设置 `LINGRAN_T1_AUTO_HB=1` 且探针有效（N=4、固定 24 MiB 窗口、24 MiB 接收窗、最多 8 条流）；T1 auto、striping 与 adaptive window 默认关闭。
- **产物：** 流水线定义五个未签名便携桌面归档（win-x64、linux-x64、linux-arm64、osx-x64、osx-arm64）以及独立的 Android 调试签名预览与未签名 iOS 模拟器预览。没有签名安装器、自动更新通道或商店包。

## 配置与升级说明

- 默认产品行为不变：`quicStream.profile` 默认 `streamCoreV1`；省略或 null 的 `tcpFallback` 启用 T1 回退。随包服务端与客户端模板现在显式写出这两个默认值，且不包含 `fastTcpRaw`，因此第三级保持关闭。现有默认配置无需迁移。
- 三级组合要求客户端 `fastTcpRaw` 显式提供 `serverPort`，服务端使用不同的 `--fasttcp-raw-port`（或 `fastTcpRaw.Port`）；客户端还需要 `fastTcpFallback: true` 与启用的 `tcpFallback`。见 [FastTCP bootstrap 接线](fasttcp-bootstrap-wiring.md)。
- 已移除的配置与字段（`LUC/1`、`QUIC-FEC/1`、`QUIC-UDP-FEC/1`、LegacyV0、thin-QUIC/`QUIC-STREAM/1` 以及旧窗口/拥塞字段）会被拒绝，不会回退到它们。见[协议与模式](protocols.md)。
- WinDivert 2.2.2 仍暂停：未 vendored、未随包，也不在 manifest 或 SBOM 中。raw FastTCP 的 Windows 路径需要操作者提供 WinDivert 并提权。

## 候选版已记录验证

- 本次 release-prep 清理之前，干净 `e5dfbe80` 上的本地 Windows x64 归档构建与完整归档 smoke 已记录通过：manifest `source.commit=e5dfbe80...`、1,256 个文件、80 个 SBOM 组件，归档 SHA-256 为 `ca1f2c9860c88e79e2ea191094ef7b48988cc66a479aa844839eafb5c8038a59`。该归档早于当前模板与文档改动，必须从最终提交重建。见 [packaging/release](../../packaging/release/README.md)。
- 仓库守卫与打包单测已在 release-prep 分支通过；精确命令与结果见[发布检查清单](release-checklist.md)。这些是仓库检查，不是产品、网络或托管 CI 资格验证。
- `e5dfbe80` 没有托管 `ci.yml` 运行，只有 CodeQL 成功完成。较早的托管运行属于历史，不能为该候选版提供资格。

## 已知限制

- 性能、公平性与抗检测硬门未达到。low-spec C1 smoke 仅为测量，不是门禁；没有获批准的 C1 抓包、模型、保管人、R1/R2 裁决或优势声明。同栈 Tsubasa、Hysteria2 与 VLESS/REALITY 对比仍不完整。
- 真实 Linux TUN `lossyWan`、提权 Windows WinDivert `lossyWan`、Windows/macOS 特权 L3 重验与 TCP/UDP-only nftables 隔离仍未完成。没有 OS 级 kill switch、DNS 监听器/系统 DNS 接管或 Fake-IP；SOCKS5 UDP 出口失败关闭。
- Desktop 真实窗口/DPI/输入/屏幕阅读器验收与 GUI 实际出站验证仍未完成。归档 smoke 不启动 Desktop GUI，也不会强制阻断 UDP 来验证 T1 回退。
- Android 与 iOS 仍仅为预览：未验证设备/模拟器运行时、VPN 授权、DNS 代理、Keystore、provisioning 或商店签名。桌面服务管理器安装、系统代理变更与 Linux 网络调优均未经运行时资格验证。
- 法律/合规签署未完成，包括 LGPL-2.1-only 义务与独立的移动预览许可 pass。只有 win-x64 有已记录的本地构建；其余四个桌面 RID、七归档 release index 与移动打包在该候选版上仍未验证。

---

**简体中文** | [English](../en/release-notes.md) · [文档索引](index.md) · [发布检查清单](release-checklist.md)
