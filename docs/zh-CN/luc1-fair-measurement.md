# LUC/1 公平测量预案与退役记录

**简体中文** | [English](../en/luc1-fair-measurement.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

> **已退役。** LUC/1 及其 `Lingran.UdpCarrier` 原型在载体收敛 `bc0d059e` 中移除。本页仅作为历史索引条目保留：当前没有配置、CLI 选项、线协议 ALPN 或项目构建/接受 LUC/1，旧预案无法在当前 main 复现。

## 已退役内容

- `Lingran.UdpCarrier` 及其测试/项目已不在任一解决方案中。当前默认 UDP 载体是带 T1/TLS-TCP 回退的 StreamCoreV1。
- 原型留下的旧回环数字与计划的 A1/Hysteria2 对比属于历史，不是当前 main 测量，不能用于任何门禁资格。证据边界记录在[状态与限制](status.md)。
- 未复制或翻译任何 Tsubasa 或 Hysteria2 源码；只学习公开机制。

## 当前替代

- 当前 StreamCoreV1/T1 行为与目标三级回落 StreamCoreV1 → FastTCP → T1 见[协议与模式](protocols.md)。没有性能、公平性或抗检测门槛通过。

---

**简体中文** | [English](../en/luc1-fair-measurement.md) · [状态与限制](status.md)
