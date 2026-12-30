# Security model

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)

> [!NOTE]
> This describes design intent and the boundaries tested in this repository. It is not an independent audit or a production security claim. v1.0.0 has not shipped.

## Trust boundaries

| Boundary | Trusted side | Assumptions and controls |
| :--- | :--- | :--- |
| **Local applications → loopback entry** | User's own loopback processes | `Entry` listens on loopback SOCKS5/HTTP CONNECT and advertises SOCKS5 UDP ASSOCIATE only when the composed direct exit negotiated RFC 9221 DATAGRAM (client `quicStream.enableDatagrams: true`, server `quicStream.udpExit.allow`); otherwise UDP ASSOCIATE is refused/unavailable. It is not a LAN-sharing proxy. |
| **Client host → remote QUIC-STREAM/1 exit** | Local client config and explicit trust roots | The client verifies the server certificate strictly against caller-provided PEM anchors with TLS 1.3, ALPN `ts1-quic-stream/1`, SNI/hostname checks and no 0-RTT. Trust roots come from `--trust-root` (CLI) and are never stored in config. There is no legacy ALPN fallback. UDP DATAGRAM is an opt-in extension and fails closed as unavailable if not negotiated. |
| **Bearer admission** | Token store and server config | Client stream 0 carries a `TS1Q` bearer frame and a one-byte reply. The server checks the token against its store before admitting exit flows; bounds limit inbound streams and live flows per connection. |
| **Exit authorization → destination** | Server config allow rules and OS socket | Each TCP flow carries a numeric `TcpExitProtocol` open header; the server authorizes the destination against numeric TCP allow rules/ports before connecting via `SocketTcpExitConnector`. An optional UDP association uses a `0x02`-tagged control open and three-byte `UdpExitProtocol` status with sibling DATAGRAMs carrying `u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`; the server authorizes numeric UDP destinations against the independent `udpExit.allow` list before using `SocketUdpExitConnector`. No DNS resolution happens in the exit path. |
| **Configuration → runtime** | Local operator | Strict version-1 JSON rejects unknown/duplicate fields. Validation checks schema, sizes and cross-field constraints; secrets/tokens live outside the config document. Changing config requires restart. |
| **Remote authentication data** | Token directory on server | Bearer tokens are stored atomically; keys are unencrypted at rest in this pre-release. Token lifecycle includes issue/list/revoke/rotate. |
| **Policy and DNS** | Compiled snapshots and explicit trust | Policy evaluates immutable snapshots fail-closed with matching TCP or UDP transport facts. Domain TCP and UDP targets are admitted as domains, then every resolved A/AAAA address is re-evaluated. Custom DNS uses explicit trust roots and never falls back to plaintext or the OS resolver. Regex timeouts fail closed. |
| **Platform mutation** | Explicit operator opt-in | System-proxy apply/restore require per-run CLI consent; `network-tuning` requires effective-root Linux plus `--consent` and touches only `net.ipv4.tcp_wmem`/`tcp_rmem`; `net.core.*` is operator-owned and never read or written by the product. The Windows TUN slice requires `run --tun-adapter` and `--tun-state-dir` with a valid `tun` config, and is never implicit. Its backends, device and flow opener are tested with injected doubles; live Wintun/route mutation is unverified. |

## QUIC-STREAM/1 profile

- Carrier: QUIC v1 over TLS 1.3, native MsQuic 2.6.5 OpenSSL runtime supplied app-locally by the operator or staged from pinned artifacts via `scripts/ci/stage-msquic.py` (not committed).
- ALPN: `ts1-quic-stream/1` for the LegacyV0 profile and `h3` for the opt-in `http3Exit` profile; the two are separate profiles with no in-place negotiation or fallback between them. The LegacyV0 client never falls back to the old direct-TS1 ALPN; tests assert refusal of a server offering only `ts1-msquic-direct/1`.
- **Profiles and disabled features:** `quicStream.profile` defaults to `legacyV0` and accepts `http3Exit` as explicit opt-in. In `http3Exit`, the configured public cover listener serves HTTP/1.1+HTTP/2 over TCP and HTTP/3 over UDP on the same address/port using one shared certificate snapshot (live reload rotates new TCP and UDP handshakes; existing connections survive). Unauthenticated or invalid-auth H3 requests are passed unchanged to the cover pipeline; authenticated H3 POST flows carry the same `TcpExitProtocol` 9/21-byte open header and `[1, TcpExitStatus]` prefix. 0-RTT is disabled; HTTP/3 datagrams, WebTransport and a UDP exit under `http3Exit` are not implemented (`udpExit` and `enableDatagrams` are rejected with `http3Exit`). RFC 9221 DATAGRAM is opt-in only for the LegacyV0 optional UDP exit and default off (`quicStream.enableDatagrams: false` on the client; omitting server `quicStream.udpExit` disables it). No migration to another carrier exists.
- **Client-only U2 look (`lookProfile: u2Look`):** optional on the client `http3Exit` profile only; default `http3Exit` keeps the native MsQuic client and `legacyV0` is unchanged. Under `u2Look` the client uses `TsubasaSharp.QuicLook` for the U2 TLS/QUIC look and HTTP/3 framing, with strict explicit-root TLS 1.3 validation and an unauthenticated cover GET before any bearer is revealed; there is no fallback to MsQuic, TCP, or another ALPN. The U2 wire flow-control transport parameters are fixed and all client window/buffer tuning, DATAGRAM, and BBR are rejected in this mode. The H3 server schema and flow semantics are unchanged; see ADR-0002.
- **Stream 0 and TCP flows:** stream 0 performs bearer admission (`TS1Q` frame, one-byte reply) before any exit flow. Later client-initiated bidirectional streams carry either one untagged `TcpExitProtocol` flow (numeric open header IPv4 9 / IPv6 21 bytes, two-byte `[1, TcpExitStatus]` reply, then raw relay bytes) or a UDP control stream beginning with `0x02` followed by `UdpExitProtocol.EncodeOpen` (10/22 bytes) and a three-byte `UdpExitProtocol` status. Application bytes after the UDP status are a protocol failure; the reliable control stream is read only to observe FIN, RESET or STOP_SENDING.
- **Bounds:** TCP defaults are 66 inbound server bidirectional streams, capped at 258 (`max(66, MaxConcurrentFlowsPerConnection + 2)`), 64 live flows per connection, 16 MiB stream and 64 MiB connection receive windows within a 256 MiB budget, 64 KiB buffer, 5 s header timeout and 10 s handshake/admission/connect timeouts. Supported client tuning: stream window 16 MiB, buffer 64 KiB, connection window 64 MiB, congestion control `cubic` (default) or `bbr`. UDP defaults/bounds: max payload `min(65507, MaxDatagramSendSize - 6)`, at most 32 inbound datagrams queued before admission (drained and discarded, never relayed), 16 pending datagrams per flow (drop-oldest), open/auth 5 s, connect 10 s, idle 60 s, max flow lifetime 5 min, cleanup 5 s, shared TCP/UDP flow caps; malformed open accounting remains three strikes per connection (`0x1003`), open timeout `0x2004`, exit socket errors reset the control stream `0x2002`.
- **Certificate handling:** strict validation via `MsQuicStrictCertificateValidator` and host protocol helpers retained in `MsQuic.Hosting`; the server listener selects the cover host's current certificate snapshot for each new handshake and reloads it live for new handshakes (established connections keep their certificate). Certificate validation failures are terminal for that attempt.
- **UDP DATAGRAM exit (opt-in):** requires both peers to negotiate RFC 9221 (`EnableDatagrams`, server `udpExit.allow`). Datagrams use big-endian `u32 flow_id | u8 version=1 | u8 kind=0x02 | UDP payload` (6-byte header) where `flow_id` equals the reliable control stream id. Invalid, unknown, closed, not-yet-successfully-established or malformed datagrams are dropped silently without closing the connection; payloads are never split. The association is best effort with no ordering, retransmission, deduplication, FEC or fragmentation, and there is no reliable-stream fallback; FIN/RESET/STOP_SENDING closes the association. Without negotiation the client fails closed as `Unavailable` without opening a control stream, and the server answers a UDP control open with `UdpExitStatus.InvalidRequest` + FIN.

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
- Native MsQuic test cases are environment-gated Windows x64 loopback tests; they are not a remote-node, Linux, lossy-network or production security assessment. The former TS1/Session, HTTP-lane and legacy exit-service security tests were removed with those runtimes.
- The Windows TUN slice has injected-double tests only. It is not a production VPN boundary and does not establish system-wide capture or leak-free OS routing on a live machine.
- Desktop, ACME, Relay and Gateway runtimes are not production-qualified. ACME has no public CA issuance or live DNS verification tests. Relay/Gateway retain models only, not forwarding runtimes.
- Token storage keys are unencrypted at rest; production secret storage and key rotation hardware are out of scope.
- No claim is made about lossy networks, remote nodes, Linux/ARM64 or production throughput/anti-detection.
- Linux high-throughput thin QUIC DATAGRAM deployments require operator-set `net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself and the product only documents/warns, never mutating `net.core.*` sysctls.

## Related documentation

- [Architecture](architecture.md) — components and flow
- [Project status](status.md) — capabilities and verified evidence
- [Module reference](modules.md) — every project by role
- [Development and testing](development.md) — build and test workflow
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/security.md)
