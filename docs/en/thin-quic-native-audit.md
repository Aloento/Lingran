# Thin QUIC-STREAM/1 TCP relay audit retirement record

**English** | [简体中文](../zh-CN/thin-quic-native-audit.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

> **Retired.** LegacyV0, thin-QUIC/QUIC-STREAM/1 relay and related explicit profiles/code/tests were removed in carrier convergence `bc0d059e`. The former native-interop, CUBIC/BBR and loopback/weak-network audit numbers are historical, not current-main measurements, and qualify no performance or anti-detection gate.

## What remains current

- MsQuic 2.6.5 OpenSSL is still pinned for explicit HTTP/3 cover (`http3Exit`), raw-IP QUIC-L3/1 and native-gated tests; see [MsQuic provenance](../legal/msquic-PROVENANCE.md) and [Status and limits](status.md). It is not the default StreamCoreV1/T1 carrier.
- Current configuration rejects removed LegacyV0/thin-QUIC fields and profiles. Supported profiles are `streamCoreV1` (default UDP), `tlsTcpV1` (direct T1) and explicit `http3Exit`; see [Protocols and modes](protocols.md).

## Third-party boundary

- Tsubasa official public releases (latest stable v314.72, PolyForm Noncommercial 1.0.0) are considered only as external black-box noncommercial baselines in ignored `tmp/`, verified against official SHA-256. No upstream source, binaries, protocol tables or obfuscation templates are copied into this repository, builds, fixtures or release artifacts. FairBench runner work is in progress; no completed Tsubasa comparison exists here.
- No speed, fairness or anti-detection gate is met. The default remains two tiers StreamCoreV1 → T1; raw FastTCP is an explicit opt-in (raw-only or three-tier), off by default and awaiting the same-field elimination line.

---

**English** | [简体中文](../zh-CN/thin-quic-native-audit.md) · [Status and limits](status.md)
