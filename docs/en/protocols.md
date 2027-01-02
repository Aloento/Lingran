# Protocols and modes

**English** | [简体中文](../zh-CN/protocols.md) · [Documentation index](index.md)

Lingran has one default UDP carrier, **StreamCore**, and one TCP fallback, **TLS-TCP**. `tlsTcp` selects TLS-TCP directly, `http3Exit` enables the HTTP/3 cover profile, `quicStream.fastTcpRaw` enables the raw FastTCP carrier, and the `l3` section enables the raw-IP QUIC-L3 tunnel. Only StreamCore and TLS-TCP are active in the default configuration.

## At a glance

| Mode / profile | ALPN | Transport | Exits | Availability |
| :--- | :--- | :--- | :--- | :--- |
| **StreamCore** (`streamCore`, default) | `h3` | UDP + TLS 1.3, one session per TCP flow and one TLS/StreamCore admission control session per UDP association | TCP + native UDP | Default UDP carrier; same-port TLS-TCP fallback enabled by default |
| **TLS-TCP** (`tlsTcp`, or default fallback) | `h2` | Real TCP + TLS 1.3 multiplexing | TCP only | Automatic fallback and direct TCP-only option |
| **HTTP/3 cover** (`http3Exit`) | `h3` with cover listener | UDP HTTP/3 plus TCP HTTP/1.1+HTTP/2 cover | TCP only | Explicit opt-in on both ends |
| **FastTCP raw** (`quicStream.fastTcpRaw`) | TLS 1.3 + admission inside the raw FastTCP carrier | Raw IP packets over Linux TUN or WinDivert, plus Kestrel bootstrap/cover | TCP only | Explicit opt-in, off by default |
| **QUIC-L3** (`l3` section) | `h3` | QUIC DATAGRAM over TUN | IPv4/IPv6 raw IP | Explicit opt-in in CLI and ServerHost |

## StreamCore and TLS-TCP fallback

`quicStream.profile` defaults to `streamCore` on both client and server; omitted or null `tcpFallback` on `streamCore` means `true`. The server binds a shared UDP listener for StreamCore and, when fallback is enabled, a TLS-TCP listener on the **same bind IP and numeric port**. TCP and UDP therefore coexist on that port; the public HTTPS cover listener still needs its own port as documented in [Server configuration](server.md).

StreamCore uses TLS 1.3 with the standard ALPN `h3`, StreamCore bearer admission inside TLS, strict remote-endpoint/session-id demultiplexing, a StreamCore cookie handshake and one TLS/StreamCore session per TCP exit flow. The exit then applies the numeric allowlist and TcpExit connector. TLS backend selection is `auto` (default), `platform` or `portable`; only `streamCore` accepts a non-auto setting. Callers must provide PEM trust roots; certificate hostname verification is strict. There is no 0-RTT, QUIC DATAGRAM or multiplexing over the StreamCore reliable flow.

**Native UDP exit.** SOCKS5 UDP ASSOCIATE is available while StreamCore is the active carrier. Association setup and lifetime use a dedicated authenticated TLS 1.3 + StreamCore admission control session; a random association id and two independent AES-256-GCM keys are returned inside that TLS session. User payloads travel as unreliable, unordered native datagrams (magic `LRUD`) directly on the shared UDP listener, with a per-packet authenticated header covering direction, association id, counter and length, and a 64-packet replay window. The exit binds the client's data endpoint to the first authenticated datagram only after local authorization and upstream socket creation, then forwards payloads to a connected UDP socket for the authorized numeric destination. No retransmission, ordering or head-of-line blocking is added. A single datagram carries at most 65468 payload bytes (65507 bytes on the wire); there is no IP fragmentation and oversized datagrams are dropped. The exit applies the configured numeric allow-list to UDP and never resolves names; domain targets are resolved only on the client through custom DNS, and the SOCKS5 UDP reply header preserves the original domain name. Server limits include per-association idle timeout, bounded queued datagrams, per-association packet rate, and global/per-IP association caps; authentication failures never bind or forward.

Wire v3 is negotiated by default: the session announces v3 capability over a v2 frame and, once the peer announces too, switches its send direction to the compact 27-byte header with an 8-byte derived session tag; v2-only peers keep the 40-byte header. `ProtocolConfig.SymbolBytes` defaults to 1412 and shared batch receive (`EnableSharedBatchReceive`) is enabled by default.

On startup the client performs a real UDP readiness probe. If UDP cannot start, handshake, or stops carrying traffic, bounded exponential-recovery probes and a circuit breaker mark the UDP primary unavailable and open **new** flows over TLS-TCP. Existing flows are not migrated or replayed; an Open failure is not retried on the other carrier. Background probes affect only later flows, and fallback is disabled by `tcpFallback: false`. Switching the active carrier away from StreamCore closes existing UDP associations, and UDP ASSOCIATE fails closed on TLS-TCP until StreamCore is active again.

StreamCore exposes rate-control modes `fate` (default), `brutal` and `bbr` through `--streamcore-rate-control` (or config), with `--streamcore-rate-mbps` valid only for `brutal`. Linux builds have a shared UDP `recvmmsg`/`sendmmsg` fast path and opt-in `UDP_SEGMENT` (GSO)/`UDP_GRO` offload (`--streamcore-udp-offload`, default off) on client owned sockets and the server shared listener; non-Linux or failed probes fall back to managed paths.

## TLS 1.3 and TLS-TCP

TLS-TCP is a real TCP connection secured by TLS 1.3 with the standard HTTPS ALPN `h2` and StreamCore bearer admission inside TLS. It multiplexes TCP exit flows with 10-byte frames, a 64 KiB maximum data frame, credit-windowed per-flow receive windows (4 MiB default), half-close support and kernel TCP congestion control. `tlsTcp` selects it directly; `tcpFallback=false` disables the automatic fallback listener.

`Lingran.TlsPortable` is the pure C# TLS 1.3-only stream backend used by portable and Desktop paths when platform TLS 1.3 is unavailable. It supports AES-GCM and ChaCha20-Poly1305 with mandatory exact ALPN, explicit custom-root trust only, and no 0-RTT, PSK, tickets, resumption, client certificates, CRL, OCSP or CT. Server private keys must be exportable. It may have lower throughput and higher CPU use than native TLS.

## HTTP/3 cover profile

`quicStream.profile: http3Exit` must be set on both ends and must match a public cover listener/port. The server serves HTTP/1.1 and HTTP/2 on TCP and HTTP/3 on UDP; exit flows are TCP only. There is no WebTransport, 0-RTT, HTTP/3 DATAGRAM or HTTP/2 fallback. A client on `http3Exit` may set `lookProfile: u2Look` to select the managed QuicLook client stack; server authentication and configuration do not change. u2Look is CUBIC-only and rejects conflicting window/buffer/datagram tuning. It is an appearance option, not a speed guarantee, and may be slower than native MsQuic.

## FastTCP raw carrier

Raw FastTCP is an explicit opt-in under `quicStream.fastTcpRaw`, off by default. It is not a `quicStream.profile`. Configure a client `fastTcpRaw` block with a distinct `serverPort` and admission-key environment variable, and a server with `--fasttcp-raw-port` (or `fastTcpRaw.Port`). With `fastTcpFallback: true` and an enabled `tcpFallback`, new flows use the three-tier chain StreamCore → FastTCP → TLS-TCP; `fastTcpFallback: false` disables the middle tier. Without `fastTcpFallback`, raw-only mode requires `tcpFallback: false`.

FastTCP needs Linux TUN with CAP_NET_ADMIN or the WinDivert 2.2.2 driver on Windows (bundled with Windows x64 archives; an explicit directory can override it). `protocolProfile: lossyWan` (server `--fasttcp-raw-protocol-profile lossy-wan`) is a further both-end opt-in that selects BBR and the lossy-WAN tuning profile.

## QUIC-L3 raw-IP tunnel

QUIC-L3 is independent of `quicStream`: configure an `l3` section and run with `--l3 --l3-state-dir`. It uses the standard ALPN `h3`, strict TLS 1.3 MsQuic sessions, StreamCore admission, dynamic leases, TUN capture and kernel-handled forwarding/NAT/ICMP. Clients exist for Linux, Windows and macOS; gateways exist for Linux, macOS 14+ and Windows (WinDivert Model R2). See [L3 host](l3-host.md).

## ALPN and active probing

TLS-TCP (including the StreamCore fallback) advertises and requires the standard HTTPS ALPN `h2`; UDP StreamCore and QUIC-L3 advertise and require the standard HTTP/3 ALPN `h3`. Servers accept only these values, so peers offering the old project-specific tokens fail the TLS handshake. These standard tokens are not a complete camouflage: StreamCore and TLS-TCP still bind their own port instead of the public HTTPS cover listener, the TLS handshake completes before StreamCore bearer admission, the TCP listener does not implement HTTP/2, StreamCore is TLS over UDP rather than QUIC, and QUIC-L3 carries raw IP rather than HTTP/3 requests. Active probes against those dedicated ports can still distinguish the service.

## Transport limits

- StreamCore carries TCP exits and native UDP datagrams; TLS-TCP, http3Exit and FastTCP raw are TCP-exit only and fail closed for SOCKS5 UDP ASSOCIATE (UDP is never carried over TCP). QUIC-L3 carries IPv4/IPv6 raw IP in its own explicit mode.
- No direct fallback, open relay, exit-side DNS lookup, QUIC DATAGRAM exit, 0-RTT, HTTP/2 fallback or WebTransport. Traffic and speed counters cover only TCP payload through the desktop runtime's loopback entry (see [Desktop traffic metrics](client.md#desktop-traffic-metrics)); CLI, TUN, L3 and mobile hosts do not report them.
- FastTCP raw, Windows TUN, Linux GSO/GRO and L3 require explicit configuration and elevated privileges where noted; Windows x64 archives include the required Wintun and WinDivert drivers, while Linux features rely on OS capabilities.
