# Protocols and modes

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)

> [!IMPORTANT]
> Current main `e5dfbe80` (2027-01-02) has one default UDP carrier, **StreamCoreV1**, and one TCP fallback, **T1/TLS-TCP** (`quicStream.tcpFallback` defaults to `true`). `tlsTcpV1` selects T1 directly and `http3Exit` is explicit opt-in cover. The removed LUC/1, QUIC-FEC/1, QUIC-UDP-FEC/1, LegacyV0 and thin-QUIC profiles are no longer accepted by configuration. The final target is three tiers sharing one tunnel core: StreamCoreV1 (UDP) → FastTCP (fake-TCP) → T1 (kernel TCP + TLS 1.3), with each carrier keeping the sole capacity authority and no upper-layer constant-rate pump bypassing congestion control. The default configuration remains two-tier StreamCoreV1 → T1; current main adds an explicit opt-in three-tier chain (`fastTcpRaw` plus `fastTcpFallback=true` and a dedicated raw port; raw-only is available with `tcpFallback=false`), while FastTCP remains off by default, has not passed the same-field elimination line and is not a qualified product default. For raw sessions, `protocolProfile: lossyWan` is a further both-end opt-in using shared TunnelCore mux + AdaptiveFlowWindow; it is not wire-compatible with the old direct lossyWan peer.

## At a glance

| Mode / profile | ALPN | Transport | Exits | Status |
| :--- | :--- | :--- | :--- | :--- |
| **StreamCoreV1** (`streamCoreV1`, default) | `ts1-streamcore/1` | UDP + TLS 1.3, one StreamCore session per TCP flow | TCP only | Wired; default UDP carrier for CLI, ServerHost and Desktop runtime |
| **T1/TLS-TCP** (`tlsTcpV1`, or default fallback) | `ts1-tls-tcp/1` | Real TCP + TLS 1.3 multiplexing | TCP only | Wired; sole fallback and direct TCP-only option |
| **HTTP/3 cover** (`http3Exit`) | `h3` with cover listener | UDP HTTP/3 plus TCP HTTP/1.1+HTTP/2 cover | TCP only | Explicit opt-in |
| **QUIC-L3/1** (`l3` section) | `ts1-quic-l3/1` | QUIC DATAGRAM over TUN | IPv4/IPv6 raw IP | Explicit opt-in CLI/ServerHost |

## StreamCoreV1 and T1 fallback

`quicStream.profile` defaults to `streamCoreV1` on both client and server; omitted or null `tcpFallback` on `streamCoreV1` means `true`. The server binds a shared UDP listener for StreamCoreV1 and, when fallback is enabled, a T1 TLS listener on the **same bind IP and numeric port**. TCP and UDP therefore coexist on that port; the public HTTPS cover listener still needs an overlapping port as documented in [Server configuration](server.md).

StreamCoreV1 uses TLS 1.3 with mandatory ALPN `ts1-streamcore/1`, TS1Q bearer admission inside TLS, strict remote-endpoint/session-id demultiplexing, a StreamCore cookie handshake and one TLS/StreamCore session per TCP exit flow. The exit then applies the existing numeric allowlist and TcpExit connector. TLS backend selection is `auto` (default), `platform` or `portable`; only `streamCoreV1` accepts a non-auto setting. Callers must provide PEM trust roots; certificate hostname verification is strict. There is no 0-RTT, DATAGRAM exit, UDP exit or mux over the StreamCore flow.

Wire v3 is negotiated by default (`ProtocolConfig.EnableWireV3 = true`): the session announces v3 capability over a v2 frame and, once the peer announces too, switches its send direction to the compact 27-byte header with an 8-byte derived session tag; v2-only peers keep the 40-byte header. `ProtocolConfig.SymbolBytes` defaults to 1412 and shared batch receive (`EnableSharedBatchReceive`) is enabled by default. These current-main defaults have not been qualified by a hosted CI run or a gate-eligible A1 run.

On startup the client performs a real UDP readiness probe. If UDP cannot start, handshake, or stops carrying traffic, bounded exponential-recovery probes and a circuit breaker mark the UDP primary unavailable and open **new** flows over T1. Existing flows are not migrated or replayed; an Open failure is not retried on the other carrier. Background probes affect only later flows, and the fallback is disabled by `tcpFallback: false`. T1 accepts only TCP exits, so a UDP ASSOCIATE request fails closed while fallback is active. The real fallback and dual-listener behavior are pinned by main's focused tests (`e54e2a35`, with failover race fix `1159bf3f`).

StreamCoreV1 exposes rate-control modes `fate` (default), `brutal` and `bbr` through `--streamcore-rate-control` (or config), with `--streamcore-rate-mbps` valid only for `brutal`. Linux builds have a shared UDP `recvmmsg`/`sendmmsg` fast path and opt-in `UDP_SEGMENT` (GSO)/`UDP_GRO` offload (`--streamcore-udp-offload`, default off) on client owned sockets and the server shared listener; non-Linux or failed probes fall back to managed paths. On 2027-01-01 A1 Linux executed the connected-engine path with non-zero `BatchGsoSendmsgCalls`/`BatchGroDatagrams` and exact short 16/64 Mbps loopback samples; shared-listener offload E2E and the full quiet-window matrix remain unverified. Recorded A1 samples and later branch-level weak-network candidates are not gate results; no speed, fairness or anti-detection pass is claimed on current main. See [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md).

## TLS 1.3 stream backend

`Lingran.TlsPortable` is the pure C# TLS 1.3-only stream backend used by portable/Desktop T1 paths. It supports AES-GCM/ChaCha20-Poly1305 with mandatory exact ALPN, explicit custom-root trust only, and no 0-RTT, PSK, tickets, resumption, client certificates, CRL, OCSP or CT. Server private keys must be exportable. It may have lower throughput and higher CPU than native TLS; see [TLS 1.3 and T1/TLS-TCP](tls-tcp.md) for framing, measured evidence and limits.

## HTTP/3 cover profile

`quicStream.profile: http3Exit` must be set on both ends and must match a public cover listener/port. The server serves HTTP/1.1 and HTTP/2 on TCP and HTTP/3 on UDP; exit flows are TCP only. There is no WebTransport, 0-RTT, HTTP/3 DATAGRAM or HTTP/2 fallback. A client on `http3Exit` may set `lookProfile: u2Look` to select the managed QuicLook client look; server authentication and configuration do not change. u2Look is CUBIC-only and rejects conflicting window/buffer/datagram tuning. It is an appearance option, not a speed or anti-detection qualification, and recorded loopback throughput remained about 2x slower than native MsQuic.

## QUIC-L3/1 raw-IP tunnel

QUIC-L3/1 is independent of `quicStream`: configure an `l3` section and run with `--l3 --l3-state-dir`. It uses ALPN `ts1-quic-l3/1`, strict TLS 1.3 MsQuic sessions, TS1Q admission, dynamic leases, TUN capture and kernel-handled forwarding/NAT/ICMP. Clients exist for Linux, Windows and macOS; gateways exist for Linux, macOS 14+ and Windows (WinDivert Model R2). The gateway synthesizes bounded sender-directed IPv4 Fragmentation Needed / IPv6 Packet Too Big for eligible oversized complete TUN packets and permits exact PMTU errors on TCP/UDP-only policies. The 2027-01-01 Linux x86_64 PMTU run passed IPv4/IPv6 target-probe EMSGSIZE, small recovery and cleanup; TCP/UDP-only nft `related` isolation, Windows-to-Windows gateway topology and macOS full-tunnel remain unproven. See [L3 host](l3-host.md).

## Removed profiles

LUC/1, QUIC-FEC/1, QUIC-UDP-FEC/1, LegacyV0 and thin-QUIC were deleted in `bc0d059e`. Unknown or removed `quicStream.profile` strings, legacy `legacyV0`, FEC/DATAGRAM/UDP-exit fields and old thin-QUIC settings fail configuration validation. `Lingran.QuicStreams` and MsQuic remain in the tree for the opt-in HTTP/3 cover/u2Look path and L3, not as a hidden default TCP carrier. No fallback to a removed profile exists; StreamCore's internal recovery is not the removed QUIC-FEC/1 product profile.

## Transport limits

- TCP exits only for StreamCoreV1, T1 and http3Exit; no current profile carries UDP exit traffic. SOCKS5 UDP ASSOCIATE is accepted only if a direct exit advertises UDP, which none does, so it fails closed.
- No direct fallback, open relay, exit-side DNS lookup, QUIC DATAGRAM exit, 0-RTT, HTTP/2 fallback, WebTransport or traffic/speed measurement.
- No performance, fairness, anti-detection or production qualification; see [Status and limits](status.md).
