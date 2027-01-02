# QUIC-UDP-FEC/1 profile retirement record

**English** | [简体中文](../zh-CN/quic-udp-fec.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

> **Retired.** QUIC-UDP-FEC/1 (`ts1-quic-udp-fec/1`), its tail/block parity implementation and related `udpFec` fields/CLI options were removed in carrier convergence `bc0d059e`. Current configuration rejects them; no current profile provides a UDP DATAGRAM exit.

## What was retired

- The old tail/block parity design, parameter defaults, `UDP_FEC_REPORT` notes and loopback numbers describe removed code, not current main behavior. They are not a compatibility promise for v1.
- No benchmark or anti-detection gate was passed by that profile; its historical claims do not carry over to StreamCoreV1.

## Current behavior

- StreamCoreV1 is the sole current UDP carrier with T1/TLS-TCP fallback; SOCKS5 UDP ASSOCIATE fails closed for current profiles. See [Protocols and modes](protocols.md) and [Status and limits](status.md).
- Raw FastTCP is an explicit opt-in third tier (raw-only or three-tier with `fastTcpFallback=true`); the default remains two-tier StreamCoreV1 → T1, and FastTCP is unqualified. StreamCoreV1's internal recovery/FEC is a separate mechanism, not this retired profile.

---

**English** | [简体中文](../zh-CN/quic-udp-fec.md) · [Status and limits](status.md)
