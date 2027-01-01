# Lingran.L3

Carrier-independent protocol core for the self-owned **QUIC-L3/1** path (ALPN `ts1-quic-l3/1`) introduced for Lingran v1.0.0. This project contains only deterministic, BCL-only logic and has no QUIC or OS TUN dependency.

## Scope (M0a plus M1 prerequisites)

- L3C/1 control-frame codec (`L3ControlCodec`): 4-byte header (`version`, `type`, `u16` payload length) and 8 fixed-length frame types (HELLO/OFFER/CONFIRM/CONFIRMED/RENEW/RENEWED/BYE/ERROR), 6–38 bytes each.
- 16-byte DATA datagram header and codec (`L3DatagramCodec`), tunnel-layer fragmentation (`L3PacketFragmenter`) and bounded reassembly (`L3Reassembler`, 8 slots, 576–32768 byte budget, 1 s default timeout, 8 tombstones; only byte-identical duplicates are idempotent).
- IPv4/IPv6 boundary validation and header checksum (`L3IpPacket`): lengths, version, enabled families, unicast, optional required source/destination. Upper layers are left opaque.
- Conservative special-purpose destination table (`L3SpecialAddresses`), canonical CIDR prefixes (`L3IpPrefix`), and a destination allowlist policy model (`L3PolicyTable`). A prefix is rejected only when the union of special blocks covers it completely (for example `fe80::/9`).
- Lease/address-pool state machine (`L3LeaseManager`) with reservations, confirmation, renewal, revoke/flush/quarantine cleanup. Validates families, canonical pools/gateways, fixed 10-second reservation budget, allocatable capacity and lease transitions; pool exhaustion maps to `0x1002 CapacityExceeded`. Cross-checks between pools and allowlists, egress interface subnets or server local prefixes require deployment configuration and are deferred to the M1/M2 preflight layer — this core does not claim them yet.
- Downstream PMTU signal builder (`L3PmtuSignal`): for an oversized complete downstream packet destined to a lease, builds only a standard sender-directed IPv4 ICMP type 3 code 4 (next-hop MTU = lease MTU, total length ≤ 576, quote ≤ 548 bytes) or IPv6 ICMPv6 type 2 code 0 (MTU = lease MTU, total length ≤ 1280, quote ≤ 1232 bytes) with correct IPv4/ICMP/ICMPv6 checksums; rejects fragments, spoofed/pool/special sources, IGMP/unknown/extension protocols, ICMP error types and malformed TCP/UDP headers. `L3PmtuRateLimiter` is a bounded per-lease token bucket (burst 8, refill 8/s, at most `MaxSessions` tracked leases, 120 s idle prune, LRU eviction, explicit remove).
- Per-session local packet/byte token buckets (`L3CreditBucket`) with hard configuration caps (1,000,000 pps, 1,000,000,000 B/s, 65,536 packet burst, 16 MiB byte burst); these are local rate limits, not a wire frame.
- Close/error mapping (`L3CloseCodes`, `L3ErrorCodes`, `L3LeaseError` extensions).
- M1 prerequisites: transport-neutral `IL3DatagramTransport`, single-packet `IL3TunDevice`, bounded `L3MemoryTun` test double and `L3ManualClock` deterministic `TimeProvider`. These are protocol-level test seams, not production TUN or a QUIC implementation.

## Non-goals

- No TLS, QUIC transport, DATAGRAM callback, authentication or server/client session code in this project; the real MsQuic session layer lives in `Lingran.L3.Quic`.
- No OS TUN devices, routing, firewalls, NAT, conntrack cleanup, CLI, configuration binding or server gateway runtime.
- No L4 logic, ICMP echo engine or user-space TCP stack; real endpoints forward raw IP through the platform kernel.
- No compatibility with the old TS1/L3 adapters or upstream wire formats.

## Tests

`tests/Lingran.L3.Tests` contains golden wire vectors, malformed-input/error-code negative tests, lifecycle and cleanup tests, deterministic fuzz inputs (control codec 120,000; datagram/reassembler 140,000; IP validation 100,000), fake TUN/clock tests, and `PmtuSignalTests` (IPv4/IPv6 signal format/checksums/quote truncation/MTU values, rejection boundaries, and bounded rate-limiter burst/refill/eviction/pruning). Local verification 2027-01-01: 79/79 passing (Release). Run:

```text
dotnet test tests/Lingran.L3.Tests/Lingran.L3.Tests.csproj -c Release
```

See `tmp/v1.0.0-run/decisions/l3-full-design.zh-CN.md` (§3–§4, §13 M0) for the protocol specification and milestone gates.
