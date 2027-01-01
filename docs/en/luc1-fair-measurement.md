# LUC/1 fair measurement plan and retirement record

**English** | [简体中文](../zh-CN/luc1-fair-measurement.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

> **Retired.** LUC/1 and its `Lingran.UdpCarrier` prototype were removed in carrier convergence `bc0d059e`. This page is retained only as a historical index entry: no current profile, CLI option, wire ALPN or project builds or accepts LUC/1, and the old plan cannot be reproduced on current main.

## What was retired

- `Lingran.UdpCarrier` and its tests/projects are no longer in either solution. The current default UDP carrier is StreamCoreV1 with T1/TLS-TCP fallback.
- Old loopback numbers and the planned A1/Hysteria2 comparison from the prototype are historical, not current-main measurements, and qualify no gate. The evidence boundary is recorded in [Status and limits](status.md).
- No Tsubasa or Hysteria2 source was copied or translated; only public mechanisms were studied.

## Current replacement

- Current StreamCoreV1/T1 behavior and the target three-tier fallback StreamCoreV1 → FastTCP → T1 are described in [Protocols and modes](protocols.md). No performance, fairness or anti-detection gate is met.

---

**English** | [简体中文](../zh-CN/luc1-fair-measurement.md) · [Status and limits](status.md)
