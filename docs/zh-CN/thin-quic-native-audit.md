# Thin QUIC-STREAM/1 TCP 中继审计退役记录

**简体中文** | [English](../en/thin-quic-native-audit.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

> **已退役。** LegacyV0、thin-QUIC/QUIC-STREAM/1 中继及相关显式配置/代码/测试在载体收敛 `bc0d059e` 中移除。原原生互操作、CUBIC/BBR 与回环/弱网审计数字属于历史，不是当前 main 测量，也不构成任何性能或抗检测门禁资格。

## 仍然有效的部分

- MsQuic 2.6.5 OpenSSL 仍固定用于显式 HTTP/3 cover（`http3Exit`）、原始 IP QUIC-L3/1 与原生门控测试；见 [MsQuic 来源](../legal/msquic-PROVENANCE.md)与[状态与限制](status.md)。它不是默认 StreamCoreV1/T1 载体。
- 当前配置拒绝已移除的 LegacyV0/thin-QUIC 字段与配置。受支持配置为 `streamCoreV1`（默认 UDP）、`tlsTcpV1`（直接 T1）与显式 `http3Exit`；见[协议与模式](protocols.md)。

## 第三方边界

- Tsubasa 官方公开发行版（最新稳定版 v314.72，PolyForm Noncommercial 1.0.0）只作为外部非商业黑盒基准，放在被忽略的 `tmp/`，并按官方 SHA-256 校验。不把上游源码、二进制、协议表或混淆模板复制进本仓库、构建、夹具或发布物。FairBench runner 仍在进行；本页不存在已完成的 Tsubasa 对比。
- 没有速度、公平性或抗检测门槛通过。默认仍为两级 StreamCoreV1 → T1；raw FastTCP 是显式 opt-in（raw-only 或三级），默认关闭且仍等待同场淘汰线。

---

**简体中文** | [English](../en/thin-quic-native-audit.md) · [状态与限制](status.md)
