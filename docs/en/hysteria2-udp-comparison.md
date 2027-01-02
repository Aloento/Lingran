# Hysteria2 UDP comparison on local Windows loopback: retirement record

**English** | [简体中文](../zh-CN/hysteria2-udp-comparison.md) · [Status and limits](status.md) · [Transport research](transport-research.md)

> **Retired historical record.** The original local loopback comparison targeted removed thin-QUIC/LegacyV0 and early StreamCoreV1 profiles. Those legacy results are historical, not current-main gate evidence; the dedicated measurement page has been replaced by this retirement note and the summary in [Status and limits](status.md).

## Gate status

- The user's hard gate (reproducibly strictly faster in the same setting than Hysteria2 UDP and VLESS/REALITY TCP) is **not met**. Equal or slower is not accepted as a win.
- Latest A1 product-stack record: all lines trail Hysteria2, with Brutal A 64.86 vs 87.48, wire/app 1.166, endpoint CPU 173 vs 97. These are reported comparison records, not a performance gate, and this docs pass did not re-run them.

## Current references

- Current carrier semantics are in [Protocols and modes](protocols.md): StreamCoreV1 (UDP) with T1/TLS-TCP fallback, and explicit opt-in raw FastTCP (raw-only or three-tier with `fastTcpFallback=true`), off by default and unqualified. Hysteria2 remains an external reference only; no source was copied.
- The three-tier shared-core design study and elimination lines are in [Transport research](transport-research.md). No performance, fairness or anti-detection gate is claimed.

---

**English** | [简体中文](../zh-CN/hysteria2-udp-comparison.md) · [Status and limits](status.md)
