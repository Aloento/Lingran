# QUIC-FEC/1 profile retirement record

**English** | [简体中文](../zh-CN/quic-fec.md) · [Status and limits](status.md) · [Protocols and modes](protocols.md)

> **Retired.** QUIC-FEC/1 (`ts1-quic-fec/1`), its `Lingran.QuicFec` implementation and related configuration/CLI options were removed in carrier convergence `bc0d059e`. Current configuration rejects the profile and old ALPN; no current product path defaults to or accepts it.

## What was retired

- The old CDRL/DATAGRAM/FEC wire contract, `fec` fields and dedicated projects/tests are historical and unsupported. They are not a compatibility promise for v1.
- Old throughput or validation numbers from this profile are not current-main measurements and qualify no performance or anti-detection gate.

## Current behavior

- Supported `quicStream.profile` values are `streamCoreV1` (default UDP), `tlsTcpV1` (direct T1/TLS-TCP) and explicit `http3Exit` cover; raw-IP QUIC-L3/1 is a separate opt-in. See [Protocols and modes](protocols.md) and [Status and limits](status.md).
- StreamCoreV1's internal GF(256)/Cauchy FEC is not the removed QUIC-FEC/1 profile. StreamCoreV1/T1 remain the default two tiers; raw FastTCP is an explicit opt-in (raw-only or three-tier), off by default and unqualified.

---

**English** | [简体中文](../zh-CN/quic-fec.md) · [Status and limits](status.md)
