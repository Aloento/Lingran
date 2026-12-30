# TsubasaSharp.L3

Carrier-independent protocol core for the self-owned **QUIC-L3/1** path (ALPN `ts1-quic-l3/1`) introduced for Tsubasa-Sharp v1.0.0. This project contains only deterministic, BCL-only logic and has no QUIC or TUN/OS dependency.

## Scope (M0a)

- 8-byte control frame codec (`L3ControlCodec`): HELLO/OFFER/CONFIRM/CONFIRMED/RENEW/RENEWED/BYE/ERROR with fixed lengths and strict validation.
- 16-byte DATA datagram header and codec (`L3DatagramCodec`), tunnel-layer fragmentation (`L3PacketFragmenter`) and bounded reassembly (`L3Reassembler`).
- IPv4/IPv6 boundary validation and header checksum (`L3IpPacket`): lengths, version, enabled families, unicast, optional required source/destination. Upper layers are left opaque.
- Conservative special-purpose destination table (`L3SpecialAddresses`), canonical CIDR prefixes (`L3IpPrefix`), and a destination allowlist policy model (`L3PolicyTable`).
- Lease/address-pool state machine (`L3LeaseManager`) with reservations, confirmation, renewal, revoke/flush/quarantine cleanup and fail-closed pool validation.
- Per-session local packet/byte token buckets (`L3CreditBucket`); these are local rate limits, not a wire frame.
- Close/error mapping (`L3CloseCodes`, `L3ErrorCodes`, `L3LeaseError` extensions).

## Non-goals

- No TLS, QUIC transport, DATAGRAM callback, authentication or server/client session code. A stream-to-DATAGRAM transport adapter and fake TUN/clock belong to the next (M1) milestone.
- No OS TUN devices, routing, firewalls, NAT, conntrack cleanup, CLI, configuration binding or server gateway runtime.
- No L4 logic, ICMP echo engine or user-space TCP stack; real endpoints forward raw IP through the platform kernel.
- No compatibility with the old TS1/L3 adapters or upstream wire formats.

## Tests

`tests/TsubasaSharp.L3.Tests` contains golden wire vectors, malformed-input/error-code negative tests, lifecycle and cleanup tests, and 360,000 deterministic fuzz inputs across the control codec, datagram/reassembler and IP validation. Run:

```text
dotnet test tests/TsubasaSharp.L3.Tests/TsubasaSharp.L3.Tests.csproj -c Release
```

See `tmp/v1.0.0-run/decisions/l3-full-design.zh-CN.md` (§3–§4, §13 M0) for the protocol specification and milestone gates.
