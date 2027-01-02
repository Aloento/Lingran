# 本机 Windows 回环上的 Hysteria2 UDP 对照：退役记录

**简体中文** | [English](../en/hysteria2-udp-comparison.md) · [状态与限制](status.md) · [传输研究](transport-research.md)

> **已退役的历史记录。** 原本机回环对照针对已移除的 thin-QUIC/LegacyV0 与早期 StreamCoreV1 配置。那些旧结果属于历史，不是当前 main 门禁证据；原专属测量页已替换为本退役说明与[状态与限制](status.md)中的摘要。

## 门禁状态

- 用户硬门（同一环境下可复现地严格快于 Hysteria2 UDP 与 VLESS/REALITY TCP）**尚未达到**。持平或更慢不视为胜利。
- 最新 A1 产品栈记录：全线落后 Hysteria2，Brutal A 64.86 对 87.48、wire/app 1.166、endpoint CPU 173 对 97。这些是交接报告的对比记录，不是性能门禁通过，本次文档工作未重跑。

## 当前参考

- 当前载体语义见[协议与模式](protocols.md)：StreamCoreV1（UDP）带 T1/TLS-TCP 回退，以及显式 opt-in 的 raw FastTCP（raw-only，或配 `fastTcpFallback=true` 的三级），默认关闭且未过门。Hysteria2 仅作为外部参考；未复制源码。
- 三级共享核心设计研究与淘汰线见[传输研究](transport-research.md)。不声明任何性能、公平性或抗检测门槛通过。

---

**简体中文** | [English](../en/hysteria2-udp-comparison.md) · [状态与限制](status.md)
