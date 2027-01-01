<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->
# T1/TLS-TCP carrier (TCP exits only)

**English** | [简体中文](../zh-CN/tls-tcp.md) · [Documentation index](index.md)

T1 is the sole TCP fallback carrier for the default StreamCoreV1 UDP path and an explicit direct carrier (`quicStream.profile: tlsTcpV1`) for TCP-only operation. It uses a real TCP connection protected by TLS 1.3 and carries a length-framed, credit-windowed multiplexer for the existing TcpExit protocol; it is not a custom TCP header and does not run per-frame ACK, SACK or retransmission logic. With `streamCoreV1`, `tcpFallback` defaults to `true` and the server listens for T1 on the same bind IP and numeric UDP port. The removed LegacyV0/thin-QUIC profiles are no longer accepted. The session and flow-mux engine is now shared with T2 through [Shared tunnel core](tunnel-core.md). See [Protocols and modes](protocols.md) for the complete profile list.

## Architecture

| Layer | Mechanism |
| :--- | :--- |
| Transport | Kernel TCP socket with `NoDelay`; no user-space TCP state machine. Reliability, congestion control and loss recovery belong to the kernel TCP stack. |
| Security | TLS 1.3 only, ALPN `ts1-tls-tcp/1`, on top of the server's cover certificate. Linux and Windows Server 20348+ use platform `SslStream`; Windows 10 selects the C# portable TLS 1.3 backend (`PortableTlsTcpStreamFactory`). |
| Admission | Existing TS1Q bearer admission runs once inside TLS against the existing token store; failures close the connection before any flow is accepted. |
| Framing | 10-byte big-endian header: type u8, flags u8 (must be 0), flow id u32, payload length u32. Types are Open, OpenResult, Data (1–65536 bytes), WindowUpdate, Fin and Reset. |
| Flow mux | Client flow ids are strictly sequential and never reused. Open carries the existing TcpExit request; the server applies the numeric allowlist and connector, then returns OpenResult. One TLS/TCP session carries up to `maxConcurrentFlows` simultaneous flows (default 64). |
| Flow control | Per-flow receive credit defaults to 4 MiB and is advertised by WindowUpdate after roughly a quarter is consumed. Credit, queued bytes and concurrency are bounded; the server validates the total receive-window budget. |
| Data path | Frame reads use a 128 KiB prefetch buffer and frame writes coalesce header and payload into one stream write. The server exit relay and CLI T1 entry relay use 256 KiB relay buffers. Half-close is carried by Fin; cancellation and errors use Reset or connection close. |

## Configuration

Explicit T1 on both ends. The client endpoint is an HTTPS URL used for host, port and SNI; the T1 listener is a TLS/TCP listener, not an HTTP/3 cover listener.

```json
"quicStream": {
  "profile": "tlsTcpV1",
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "/var/lib/lingran/tokens",
  "allow": [ { "cidr": "203.0.113.10/32", "ports": [443] } ],
  "tlsTcpFlowWindowBytes": 4194304
}
```

```json
"quicStream": {
  "profile": "tlsTcpV1",
  "tlsTcpFlowWindowBytes": 4194304
},
"nodes": [ {
  "id": "edge-a",
  "endpoint": "https://edge.example.com:8443/",
  "serverName": "edge.example.com",
  "credential": { "kind": "environment", "name": "LINGRAN_EDGE_TOKEN" }
} ]
```

Default UDP-first with T1 fallback on `streamCoreV1`. Both sides use the same bind IP and numeric port; the server starts a shared StreamCore UDP listener and, when `tcpFallback` is enabled, a T1 TLS/TCP listener. Omitting `profile` selects `streamCoreV1`; omitting or null `tcpFallback` means `true`.

```json
"quicStream": { "profile": "streamCoreV1", "tcpFallback": true }
```

The client first requires a real UDP readiness probe. Bounded exponential-recovery probes and a circuit breaker move **new** flows to T1 when UDP cannot start, handshakes or is lost. Existing flows are never migrated or replayed, an open failure is not replayed on the other carrier, and background probes affect only later flows. With fallback active, a UDP ASSOCIATE request fails closed because T1 carries TCP exits only. If both carriers are unavailable the host state is Unavailable and new opens fail closed; there is no DIRECT path or per-packet reconnect.

## Limits and tuning

| Field | Default | Allowed values / rules |
| :--- | :--- | :--- |
| `quicStream.profile` | `streamCoreV1` | `http3Exit`, `streamCoreV1`, `tlsTcpV1`; removed/unknown values fail validation. T1 is selected directly only by `tlsTcpV1`. |
| `quicStream.tcpFallback` | `true` on `streamCoreV1` | Boolean; only valid with `streamCoreV1` (omitted/null means `true`, `false` disables). Server starts the extra same-port TCP listener; client composes the UDP-first/TCP-fallback host. |
| `quicStream.tlsTcpFlowWindowBytes` | 4194304 (4 MiB) | 4096–16777216 bytes; valid for `tlsTcpV1` or `streamCoreV1` fallback. Server effective flow count × window must fit `receiveWindowBudgetBytes` (default 256 MiB). |
| `quicStream.streamReceiveBufferBytes` | 65536 | QUIC-only. A non-default value is rejected for `tlsTcpV1`; use `tlsTcpFlowWindowBytes` instead. |
| T1 concurrency | 4 sessions, 64 flows per connection, 64 flows total | Bounded by `maxConcurrentSessions`, `maxConcurrentFlowsPerConnection`, `maxConcurrentFlows`; the server validates flow and window limits together. |
| T1 server receive-window budget | 268435456 bytes (256 MiB) | Shared `receiveWindowBudgetBytes`; lower flow caps or raise the budget before raising the per-flow window. |

T1 rejects removed UDP exit, DATAGRAM and FEC settings, HTTP/3 cover co-binding, `lookProfile`, QUIC receive-window/congestion tuning and StreamCore rate-control overrides. It carries TCP exit flows only; it has no UDP exit, DATAGRAM, FEC, HTTP cover handshake or 0-RTT. Removed/unknown profile names fail validation, and TLS 1.2 compatibility mode is rejected whenever `quicStream` is configured.

## Security boundary

Clients require explicit trust roots (`--trust-root`), an HTTPS endpoint and strict `serverName` validation; system roots are never trusted implicitly. Certificate, TLS or bearer-admission failures move the T1 session to Faulted and fail closed without retrying another carrier. TLS 1.3 and ALPN are mandatory. Inside TLS, TS1Q admission is the existing bearer protocol. Unknown frame types, non-zero flags, invalid lengths, future/out-of-order flow ids, DATA before OpenResult, duplicate FIN and credit overflow close the whole connection; oversized window credit and exceeded concurrency are rejected. The per-flow receive window, flow counts, queue limits and server budget bound buffered data. No custom TCP header, per-frame ACK/SACK/retransmission, anti-detect C1 pass, superiority or censorship-resistance claim is made.

## Verification and measurements

Local Windows 10 real TLS 1.3 (portable backend) SOCKS5 end-to-end tests pass 42/42, including a real T1 fallback flow after a primary startup failure, fail-closed behavior when both carriers are unavailable, concurrent multi-flow opens over one TLS/TCP session, and recovery on a replacement T1 listener; Config tests pass 344/344. On A1 (Ubuntu 26.04 aarch64, 4 cores, .NET 11.0.1, platform `SslStream`) TlsTcp tests pass 42/42. The FairBench T1 product runner and the unmodified official Xray-core v26.12.31 VLESS/REALITY black-box runner were measured on A1 in the same network namespace with loopback MTU 1500. Workload: 32 MiB total (8 MiB warm-up), 64 KiB chunks, 100 Mbps both directions, 1024 KiB netem limit, seeds 1–3, three repetitions per cell, arm order alternating (T1→Xray, Xray→T1, T1→Xray). All 24 runs reported valid=true with exact bytes and matching SHA-256. An earlier T1-only run in FairBench's isolated namespace produced similar medians (A 74.38, B 72.65, C 58.40, D 73.64 Mbps).

| Cell (100 Mbps, 32+8 MiB) | Arm | Goodput Mbps median [min..max] | p95 chunk ms median [min..max] | CPU s/GiB median [min..max] |
| :--- | :--- | :--- | :--- | :--- |
| 20 ms RTT, 0% loss | T1/TLS-TCP | 74.41 [74.33..74.45] | 694.4 [692.9..729.5] | 53.00 [49.70..55.79] |
| 20 ms RTT, 0% loss | Xray VLESS/REALITY | 73.79 [73.54..73.95] | 708.4 [699.2..714.4] | 25.12 [24.33..29.24] |
| 120 ms RTT, 0% loss | T1/TLS-TCP | 74.78 [67.05..74.87] | 659.6 [652.2..939.3] | 35.28 [33.42..37.77] |
| 120 ms RTT, 0% loss | Xray VLESS/REALITY | 73.73 [72.57..74.97] | 656.6 [635.0..658.9] | 17.55 [17.03..18.04] |
| 120 ms RTT, 1% loss | T1/TLS-TCP | 57.11 [50.30..67.84] | 1249.7 [871.9..1279.9] | 21.74 [20.38..24.31] |
| 120 ms RTT, 1% loss | Xray VLESS/REALITY | 62.93 [62.19..66.70] | 939.8 [830.9..983.4] | 14.51 [12.69..15.28] |
| 20 ms RTT, 1% loss | T1/TLS-TCP | 73.61 [72.41..73.85] | 730.8 [721.0..745.7] | 51.42 [47.16..52.76] |
| 20 ms RTT, 1% loss | Xray VLESS/REALITY | 73.32 [72.92..74.39] | 699.8 [697.2..729.8] | 22.25 [20.74..23.13] |

These are 4-core A1 network-namespace loopback measurements, not WAN results. Standard FairBench `tcp-netem` creates an isolated namespace without external connectivity, where the REALITY runner timed out because its `www.microsoft.com:443` destination was unreachable. The comparison therefore used a dedicated namespace with a veth+NAT route and DNS for the REALITY destination handshake; FairBench's inner mode ran the same loopback `tc prio/netem` commands, shaping only TCP to/from the proxy server port (delay RTT/2 each way, forward-only 1% loss, MTU 1500, kernel PRNG not seed-controlled). Xray payload stayed on loopback; REALITY destination handshakes traversed the NAT route unshaped. T1 and Xray goodput were near parity at 20 ms/0%, 120 ms/0% and 20 ms/1%; at 120 ms/1% T1 delivered lower median goodput (57.11 vs 62.93 Mbps) and higher median p95 (1249.7 vs 939.8 ms). T1 total CPU was 1.3–2.2× Xray's across cells. CPU totals include endpoint and harness processes but exclude kernel softirq/netem CPU for both. Xray was the unmodified official Go binary with the committed runner configuration; T1 used default 4 MiB flow-window product binaries; neither side was tuned, and this single-host loopback test does not establish a speed win, reproducibility or gate pass. The full runner and caveats are in the [FairBench README](../../tests/Lingran.FairBench/README.md).

An in-process, unshaped A1 benchmark of the real SOCKS5 -> T1 mux -> server -> SocketTcpExitConnector -> TCP echo path (32 MiB total / 8 MiB warm-up, 64 KiB chunks, 4 MiB flow window, combined client+server+echo+harness CPU) delivered 1176.4 Mbps, 15.50 CPU-s/GiB and 99.3 ms p95 with one flow (7 server-side flow-credit stalls totaling 47.1 ms), and 1311.9 Mbps, 15.34 CPU-s/GiB and 125.4 ms p95 with four concurrent flows over one TLS/TCP session (4 stalls totaling 40.9 ms). Bytes were exact in both runs; these are unshaped loopback figures, not shaped/WAN comparisons.

## Related pages

- [Protocols and modes](protocols.md)
- [Client configuration and use](client.md)
- [Server configuration and operation](server.md)
- [Status and limits](status.md)
- [FairBench audit harness](../../tests/Lingran.FairBench/README.md)
