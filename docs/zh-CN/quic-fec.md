# QUIC-FEC/1 配置退役记录

**简体中文** | [English](../en/quic-fec.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

> **已退役。** QUIC-FEC/1（`ts1-quic-fec/1`）、其 `Lingran.QuicFec` 实现及相关配置/CLI 选项在载体收敛 `bc0d059e` 中移除。当前配置拒绝该配置与旧 ALPN；没有当前产品路径默认或接受它。

## 已退役内容

- 旧 CDRL/DATAGRAM/FEC 线协议契约、`fec` 字段与专属项目/测试属于历史且不受支持，不是 v1 的兼容承诺。
- 该配置的旧吞吐或验证数字不是当前 main 测量，不能用于任何性能或抗检测门禁。

## 当前行为

- 受支持的 `quicStream.profile` 值为 `streamCoreV1`（默认 UDP）、`tlsTcpV1`（直接 T1/TLS-TCP）与显式 `http3Exit` cover；原始 IP QUIC-L3/1 是独立显式启用项。见[协议与模式](protocols.md)与[状态与限制](status.md)。
- StreamCoreV1 内部的 GF(256)/Cauchy FEC 不是已移除的 QUIC-FEC/1 配置。StreamCoreV1/T1 仍是默认两级；raw FastTCP 是显式 opt-in（raw-only 或三级），默认关闭且未过门。

---

**简体中文** | [English](../en/quic-fec.md) · [状态与限制](status.md)
