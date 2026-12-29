# Security model

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)

> [!NOTE]
> This describes design intent and the boundaries tested in this repository. It is not an independent audit or a production security claim. v1.0.0 has not shipped.

## Trust boundaries

| Boundary | Trusted side | Assumptions and controls |
| :--- | :--- | :--- |
| **Local applications → loopback entry** | User's own loopback processes | `Entry` listens on loopback SOCKS5/HTTP CONNECT. It is not a LAN-sharing proxy. UDP ASSOCIATE is refused. |
| **Client host → remote QUIC-STREAM/1 exit** | Local client config and explicit trust roots | The client verifies the server certificate strictly against caller-provided PEM anchors with TLS 1.3, ALPN `ts1-quic-stream/1`, SNI/hostname checks and no 0-RTT. Trust roots come from `--trust-root` (CLI) and are never stored in config. There is no legacy ALPN fallback. |
| **Bearer admission** | Token store and server config | Client stream 0 carries a `TS1Q` bearer frame and a one-byte reply. The server checks the token against its store before admitting exit flows; bounds limit inbound streams and live flows per connection. |
| **Exit authorization → destination** | Server config allow rules and OS socket | Each TCP flow carries a numeric `TcpExitProtocol` open header; the server authorizes the destination against numeric allow rules/ports before connecting via `SocketTcpExitConnector`. No DNS resolution happens in the exit path. |
| **Configuration → runtime** | Local operator | Strict version-1 JSON rejects unknown/duplicate fields. Validation checks schema, sizes and cross-field constraints; secrets/tokens live outside the config document. Changing config requires restart. |
| **Remote authentication data** | Token directory on server | Bearer tokens are stored atomically; keys are unencrypted at rest in this pre-release. Token lifecycle includes issue/list/revoke/rotate. |
| **Policy and DNS** | Compiled snapshots and explicit trust | Policy evaluates immutable snapshots fail-closed. Domain TCP targets are admitted as domains, then every resolved A/AAAA address is re-evaluated. Custom DNS uses explicit trust roots and never falls back to plaintext or the OS resolver. Regex timeouts fail closed. |
| **Platform mutation** | Explicit operator opt-in | System-proxy apply/restore require per-run CLI consent; `network-tuning` requires effective-root Linux plus `--consent`; the Windows TUN slice requires `run --tun-adapter` and `--tun-state-dir` with a valid `tun` config, and is never implicit. Its backends, device and flow opener are tested with injected doubles; live Wintun/route mutation is unverified. |

## QUIC-STREAM/1 profile

- Carrier: QUIC v1 over TLS 1.3, native MsQuic 2.6.5 OpenSSL x64 supplied by the operator (not committed).
- ALPN: `ts1-quic-stream/1` only for this profile. The client never falls back to the old direct-TS1 ALPN; tests assert refusal of a server offering only `ts1-msquic-direct/1`.
- **Disabled features:** 0-RTT and DATAGRAM (QUIC v0). HTTP/3 is not implemented. No migration to another carrier exists.
- **Stream 0** performs bearer admission (`TS1Q` frame, one-byte reply) before any exit flow. Later client-initiated bidirectional streams carry exactly one `TcpExitProtocol` flow each: numeric open header (IPv4 9 / IPv6 21 bytes), two-byte `[1, TcpExitStatus]` reply, then raw relay bytes.
- **Bounds:** defaults are 66 inbound server bidirectional streams, capped at 258 (`max(66, MaxConcurrentFlowsPerConnection + 2)`), 64 live flows per connection, 16 MiB stream and 64 MiB connection receive windows within a 256 MiB budget, 64 KiB buffer, 5 s header timeout and 10 s handshake/admission/connect timeouts. Supported client tuning: stream window 16 MiB, buffer 64 KiB, connection window 64 MiB, congestion control `cubic` (default) or `bbr`.
- **Certificate handling:** strict validation via `MsQuicStrictCertificateValidator` and host protocol helpers retained in `MsQuic.Hosting`; the server listener selects the cover host's current certificate snapshot for each new handshake and reloads it live for new handshakes (established connections keep their certificate). Certificate validation failures are terminal for that attempt.
- **UDP unavailable:** the profile disables DATAGRAM, so UDP exit cannot be carried. SOCKS5 UDP ASSOCIATE is refused; retained `UdpExitProtocol`/connector/authorizer interfaces are compile-time seams only. This is documented fail-closed behaviour pending a thin DATAGRAM transport.

## Client host guarantees

- A flow is admitted only when policy permits the target **and** selects a permitted exit; otherwise no exit connection is attempted. Direct fallback does not exist.
- Exit health is derived from the live runtime exit; unhealthy exits are skipped for new flows and failover applies only to new flows. There is no mid-flow reroute.
- When custom DNS is configured, resolution stays in-process (`DnsHost`) with no OS-resolver or plaintext fallback; every resolved address is re-evaluated by policy.
- Binding errors, refusal statuses and failed health checks are mapped to explicit entry replies or failure states; they are not silently retried on a different carrier.

## Opt-in Windows TUN slice

- TUN capture applies only to the explicit `run` flags; plain `run` and `check-config` still reject a configured `tun` section. The path is IPv4 TCP only: DNS interception is disabled, UDP (including port 53), ICMP, fragments, IPv6 and protected destinations are dropped, and there is no domain resolution or direct fallback.
- Capture planning protects actual connected relay endpoints, local host addresses/broadcasts, the tunnel `/32`, loopback/link-local/multicast/broadcast, platform-reserved prefixes, and private defaults outside explicit capture. Protected captures are fragmented around those exclusions, and `full` is explicit `0.0.0.0/0` capture with the same protections.
- TUN options reject custom DNS, `systemProxy.enabled` and `--rule-set-store` before startup. The state directory holds an exclusive lock and durable journals with atomic replacement; corrupt journals fail closed. Normal stop/cancel rolls routes back while the adapter is open; rollback failure retains the durable journal and marks the host `Faulted`. There is no service, watchdog or crash auto-restore; a later explicit run with the same state directory attempts recovery while the adapter exists.
- No live Wintun adapter, real elevated route/MTU/address change, driver installation, real remote-node TUN session or system TUN capture is verified. The Windows route backend remains fake-runner tested plus a read-only snapshot probe.

## Pre-release limitations

- No independent security audit, fuzzing campaign, production hardening review or side-channel assessment is claimed.
- Native MsQuic test cases are environment-gated and were not re-run for the retirement snapshot; the former TS1/Session, HTTP-lane and legacy exit-service security tests were removed with those runtimes.
- The Windows TUN slice has injected-double tests only. It is not a production VPN boundary and does not establish system-wide capture or leak-free OS routing on a live machine.
- Desktop, ACME, Relay and Gateway runtimes are not production-qualified. ACME has no public CA issuance or live DNS verification tests. Relay/Gateway retain models only, not forwarding runtimes.
- Token storage keys are unencrypted at rest; production secret storage and key rotation hardware are out of scope.
- No claim is made about lossy networks, remote nodes, Linux/ARM64 or production throughput/anti-detection.

## Related documentation

- [Architecture](architecture.md) — components and flow
- [Project status](status.md) — capabilities and verified evidence
- [Module reference](modules.md) — every project by role
- [Development and testing](development.md) — build and test workflow
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/security.md)