# QUIC-UDP-FEC/1 配置退役记录

**简体中文** | [English](../en/quic-udp-fec.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

> **已退役。** QUIC-UDP-FEC/1（`ts1-quic-udp-fec/1`）、其 tail/block 校验实现及相关 `udpFec` 字段/CLI 选项在载体收敛 `bc0d059e` 中移除。当前配置拒绝它们；没有当前配置提供 UDP DATAGRAM 出口。

## 已退役内容

- 旧 tail/block 校验设计、参数默认值、`UDP_FEC_REPORT` 说明与回环数字描述的是已移除代码，不是当前 main 行为，也不是 v1 的兼容承诺。
- 该配置没有通过任何基准或抗检测门禁；其历史声明不延续到 StreamCoreV1。

## 当前行为

- StreamCoreV1 是当前唯一 UDP 载体，带 T1/TLS-TCP 回退；当前配置下 SOCKS5 UDP ASSOCIATE 失败关闭。见[协议与模式](protocols.md)与[状态与限制](status.md)。
- raw FastTCP 是显式 opt-in 第三级（raw-only，或配 `fastTcpFallback=true` 的三级）；默认仍为两级 StreamCoreV1 → T1，FastTCP 未过门。StreamCoreV1 的内部恢复/FEC 是独立机制，不是这个已退役配置。

---

**简体中文** | [English](../en/quic-udp-fec.md) · [状态与限制](status.md)
